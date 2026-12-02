#!/usr/bin/env python3
# Copyright 2026 Arpio, Inc.

# Local test harness for arpio_resolver_rule_failover.py.
#
# Replays the sample Arpio lifecycle events in ../events against the real handler, with the
# Route 53 Resolver API replaced by an in-memory stub.  Nothing here touches AWS, so no
# credentials, no deployed function, and no Arpio test recovery are required.
#
# Usage:
#   ./tests/test-handler.py                      # run the tests
#   ./tests/test-handler.py --show-function-log  # also show the function's own log output
#
# Exits 0 if every check passed, 1 otherwise.

import json
import logging
import os
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVENTS_DIR = HERE.parent / 'events'

sys.path.insert(0, str(HERE.parent / 'python'))

try:
    import boto3  # noqa: F401
except ImportError:
    # The handler imports boto3 at module scope, but this harness never lets it reach AWS: it
    # replaces the client outright.  Stubbing the import lets the tests run with no dependencies
    # installed.
    sys.modules['boto3'] = types.ModuleType('boto3')

import arpio_resolver_rule_failover as handler  # noqa: E402

PRODUCTION = ['10.0.1.10', '10.0.1.11']
RECOVERED = ['10.90.1.10', '10.90.1.11']

SHOW_FUNCTION_LOG = '--show-function-log' in sys.argv


class FakeResolverClient:
    """
    Stands in for boto3's route53resolver client, holding one rule in memory and counting the
    UpdateResolverRule calls so the tests can assert that redelivered events change nothing.
    """

    def __init__(self, target_ips):
        self.rule = {
            'Id': 'rslvr-rr-0123456789abcdef0',
            'Name': 'corp-example-com-forward',
            'DomainName': 'corp.example.com.',
            'ResolverEndpointId': 'rslvr-out-0123456789abcdef0',
            'TargetIps': [{'Ip': ip, 'Port': 53} for ip in target_ips],
        }
        self.update_count = 0

    def get_resolver_rule(self, ResolverRuleId):  # noqa: N803 - matches the boto3 signature
        return {'ResolverRule': self.rule}

    def update_resolver_rule(self, ResolverRuleId, Config):  # noqa: N803 - matches boto3
        self.update_count += 1
        self.rule['TargetIps'] = Config['TargetIps']

    @property
    def target_ips(self):
        return [t['Ip'] for t in self.rule['TargetIps']]


def load_event(name):
    with open(EVENTS_DIR / f'{name}.json') as f:
        return json.load(f)


def configure(production_ips=None, application_id='', dry_run='false'):
    os.environ['RESOLVER_RULE_ID'] = 'rslvr-rr-0123456789abcdef0'
    os.environ['PRODUCTION_DC_IPS'] = ','.join(production_ips or PRODUCTION)
    os.environ['ARPIO_APPLICATION_ID'] = application_id
    os.environ['DRY_RUN'] = dry_run
    os.environ.pop('DNS_PORT', None)


class Results:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def check(self, label, actual, expected):
        if actual == expected:
            self.passed += 1
            print(f'  PASS  {label}')
        else:
            self.failed += 1
            print(f'  FAIL  {label}')
            print(f'          expected: {expected}')
            print(f'          actual:   {actual}')


def show_decisions(results):
    """Print what the handler decides for each sample event, without applying anything."""
    print('\nDecisions for each sample event')
    print('-' * 78)
    configure()
    config = handler.read_config()

    expected = {
        'recovery-start-failover': 'production',
        'recovery-start-standby': 'production',
        'recovery-start-failover-test': None,
        'upsert-dc1-test-done': 'recovered',
        'upsert-dc2-test-done': 'recovered',
        'upsert-dc-processing': None,
        'upsert-dc-real-failover': None,
        'upsert-non-dc': None,
    }

    for name in sorted(expected):
        action, payload = handler.decide(load_event(name), config)
        detail = payload if action else f'({payload})'
        print(f'  {name:32} -> {str(action):11} {detail}')
        results.check(f'{name} decides {expected[name]}', action, expected[name])


def run_scenario(results):
    """
    Replay a full test-and-conclude cycle, asserting the rule's targets after each event.

    The domain controllers arrive out of order on purpose: Arpio sends one event per resource,
    so the handler has to converge on the full recovered set without stored state.
    """
    print('\nScenario: a test recovery, then concluding it, then a real failover')
    print('-' * 78)
    configure()
    client = FakeResolverClient(PRODUCTION)
    handler.boto3.client = lambda *args, **kwargs: client

    steps = [
        ('standby, nothing happening', 'recovery-start-standby', PRODUCTION, False),
        ('test starts', 'recovery-start-failover-test', PRODUCTION, False),
        ('an app server is recovered', 'upsert-non-dc', PRODUCTION, False),
        ('DC1 is still building', 'upsert-dc-processing', PRODUCTION, False),
        ('DC2 lands first', 'upsert-dc2-test-done', [PRODUCTION[0], RECOVERED[1]], True),
        ('DC1 lands second', 'upsert-dc1-test-done', RECOVERED, True),
        ('DC1 event redelivered', 'upsert-dc1-test-done', RECOVERED, False),
        ('test is concluded', 'recovery-start-standby', PRODUCTION, True),
        ('a real failover starts', 'recovery-start-failover', PRODUCTION, False),
        ('DC1 recovered during failover', 'upsert-dc-real-failover', PRODUCTION, False),
    ]

    for label, event_name, expected_targets, expected_change in steps:
        before = client.update_count
        result = handler.lambda_handler(load_event(event_name), None)
        changed = client.update_count > before

        print(f'\n  {label}')
        print(f'    event    {event_name}')
        print(f'    targets  {", ".join(client.target_ips)}')
        print(f'    reason   {result.get("reason", "applied")}')
        results.check(f'{label}: targets', client.target_ips, expected_targets)
        results.check(f'{label}: resolver rule written', changed, expected_change)


def run_safety_checks(results):
    """Cases where the handler must decline to act."""
    print('\nSafety checks')
    print('-' * 78)

    # Dry run must compute the change but never write it.
    configure(dry_run='true')
    client = FakeResolverClient(PRODUCTION)
    handler.boto3.client = lambda *args, **kwargs: client
    result = handler.lambda_handler(load_event('upsert-dc1-test-done'), None)
    results.check('dry run leaves the rule alone', client.target_ips, PRODUCTION)
    results.check('dry run reports what it would do', result.get('targetIps'),
                  '10.90.1.10:53, 10.0.1.11:53')

    # An event for a different Arpio application must be ignored.
    configure(application_id='someOtherApplicationId')
    config = handler.read_config()
    action, reason = handler.decide(load_event('recovery-start-failover'), config)
    results.check('other application ignored', action, None)
    print(f'    reason   {reason}')

    # Applications in differing phases are ambiguous without ARPIO_APPLICATION_ID.
    configure()
    config = handler.read_config()
    ambiguous = load_event('recovery-start-failover')
    ambiguous['detail']['application-restore-phase']['aSecondApplicationId'] = 'standby'
    action, reason = handler.decide(ambiguous, config)
    results.check('ambiguous multi-application event ignored', action, None)
    print(f'    reason   {reason}')

    # A single configured domain controller is a legitimate setup.
    configure(production_ips=['10.0.1.10'])
    config = handler.read_config()
    action, payload = handler.decide(load_event('upsert-dc1-test-done'), config)
    targets = handler.build_target_ips(action, payload, [], config)
    results.check('single domain controller', handler.format_target_ips(targets), '10.90.1.10:53')

    # Required configuration is enforced.
    for missing in ('RESOLVER_RULE_ID', 'PRODUCTION_DC_IPS'):
        configure()
        del os.environ[missing]
        try:
            handler.read_config()
            results.check(f'{missing} is required', 'no error', 'RuntimeError')
        except RuntimeError:
            results.check(f'{missing} is required', 'RuntimeError', 'RuntimeError')


def main():
    if not SHOW_FUNCTION_LOG:
        logging.getLogger().setLevel(logging.CRITICAL)

    print(f'Testing {handler.__file__}')
    print(f'Events  {EVENTS_DIR}')

    results = Results()
    show_decisions(results)
    run_scenario(results)
    run_safety_checks(results)

    print('\n' + '=' * 78)
    print(f'{results.passed} passed, {results.failed} failed')
    return 1 if results.failed else 0


if __name__ == '__main__':
    sys.exit(main())
