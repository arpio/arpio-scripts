# Copyright 2026 Arpio, Inc.

# This AWS Lambda function repoints a Route 53 Resolver forwarding rule in response to Arpio
# lifecycle event notifications, so that DNS queries originating in the recovery environment are
# forwarded to the right Active Directory domain controllers for whatever Arpio is doing:
#
#   Arpio phase     Resolver rule TargetIps
#   -------------   --------------------------------------------------------------
#   failover_test   the domain controller(s) recovered INTO the recovery environment
#   failover        the PRODUCTION domain controller(s)
#   standby         the PRODUCTION domain controller(s)   (safe resting state)
#
# It is driven by two EventBridge rules on the arpio-lifecycle-events-<ARPIO_ACCOUNT_ID> bus in
# the recovery environment.  See README.md in this directory for the event patterns, the IAM
# policy, and deployment instructions.
#
# Runtime: python3.12 (or later).  Handler: arpio_resolver_rule_failover.lambda_handler
#
# Configuration (environment variables):
#   RESOLVER_RULE_ID       (required) Route 53 Resolver FORWARD rule to manage, e.g. rslvr-rr-0123456789abcdef0
#   PRODUCTION_DC_IPS      (required) Comma-separated production domain controller IPs, e.g. "10.0.1.10,10.0.1.11"
#   DNS_PORT               (optional) Forwarding port.  Default 53.
#   ARPIO_APPLICATION_ID   (optional) Only act on this Arpio application's phase.  Required if a single
#                                     recovery environment hosts applications that fail over independently.
#   DRY_RUN                (optional) "true" to log the intended change without calling UpdateResolverRule.
#   LOG_LEVEL              (optional) Default INFO.

import json
import logging
import os

import boto3

LOGGER = logging.getLogger()
LOGGER.setLevel(os.environ.get('LOG_LEVEL', 'INFO'))

ARPIO_EVENT_SOURCE = 'io.arpio'

# The Arpio schema version this function was written against.  Arpio bumps this only when fields are
# removed or change type, and sends both old and new messages for a transition period, so a mismatch
# is a warning rather than a failure.
SUPPORTED_SCHEMA_VERSION = '0'

# Point the rule at production domain controllers.
ACTION_PRODUCTION = 'production'

# Point the rule at the domain controllers recovered into the recovery environment.
ACTION_RECOVERED = 'recovered'


def read_config() -> dict:
    """
    Read and validate this function's configuration from the environment.

    :returns: the configuration as a dict
    :raises RuntimeError: if a required setting is missing or malformed
    """
    rule_id = os.environ.get('RESOLVER_RULE_ID', '').strip()
    if not rule_id:
        raise RuntimeError('RESOLVER_RULE_ID environment variable is required')

    production_ips = [ip.strip() for ip in os.environ.get('PRODUCTION_DC_IPS', '').split(',') if ip.strip()]
    if not production_ips:
        raise RuntimeError('PRODUCTION_DC_IPS environment variable is required, as a comma-separated list')

    try:
        dns_port = int(os.environ.get('DNS_PORT', '53'))
    except ValueError:
        raise RuntimeError(f'DNS_PORT must be a number, not {os.environ.get("DNS_PORT")!r}')

    return {
        'resolver_rule_id': rule_id,
        'production_ips': production_ips,
        'dns_port': dns_port,
        'application_id': os.environ.get('ARPIO_APPLICATION_ID', '').strip() or None,
        'dry_run': os.environ.get('DRY_RUN', '').strip().lower() in ('1', 'true', 'yes'),
    }


def get_application_phase(detail: dict, application_id: str | None) -> tuple[str | None, str | None]:
    """
    Pull the restore phase out of an ArpioRecoveryStart or ArpioRecoveryEnd event's
    application-restore-phase map, which is keyed by Arpio application ID.

    :param detail: the "detail" object from the Arpio event
    :param application_id: the configured Arpio application ID, or None to accept any single phase
    :returns: a (phase, reason) tuple.  Exactly one is set; reason explains why no phase was found.
    """
    phases = detail.get('application-restore-phase') or {}
    if not phases:
        return None, 'event carries no application-restore-phase'

    if application_id:
        phase = phases.get(application_id)
        if phase is None:
            return None, f'event does not cover application {application_id}'
        return phase, None

    distinct = set(phases.values())
    if len(distinct) != 1:
        return None, (f'event covers applications in differing phases ({sorted(distinct)}); '
                      f'set ARPIO_APPLICATION_ID to choose which one drives the resolver rule')

    return distinct.pop(), None


def find_domain_controllers(dns_entry_map: dict, production_ips: list) -> dict:
    """
    Pick the domain controllers out of an ArpioResourceUpsert event's dns-entry-map, which maps
    source DNS entries (names or IPs) to their recovery-environment counterparts.  An entry is a
    domain controller if its source address is one of the configured production DC addresses.

    This is also how we tell a domain controller's event apart from every other resource's event,
    so no tagging convention is required.

    :param dns_entry_map: the "dns-entry-map" object from the Arpio event, possibly empty
    :param production_ips: the configured production domain controller IPs
    :returns: a dict of production IP -> recovery IP, empty if this event is not about a DC
    """
    wanted = set(production_ips)
    return {src: str(tgt) for src, tgt in dns_entry_map.items() if src in wanted and tgt}


def decide(event: dict, config: dict) -> tuple[str | None, dict | str]:
    """
    Work out what, if anything, this event means for the resolver rule.

    :param event: the full EventBridge event
    :param config: this function's configuration
    :returns: an (action, payload) tuple.  Action is ACTION_PRODUCTION, ACTION_RECOVERED, or None.
              For ACTION_RECOVERED the payload is the production IP -> recovery IP map; when the
              action is None the payload is a string explaining why we're doing nothing.
    """
    source = event.get('source')
    if source != ARPIO_EVENT_SOURCE:
        return None, f'ignoring event from source {source!r}'

    detail = event.get('detail') or {}

    schema_version = detail.get('arpio-schema-version')
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        LOGGER.warning('Event uses Arpio schema version %r but this function was written for version %r. '
                       'Fields may have moved; verify the resulting resolver rule.',
                       schema_version, SUPPORTED_SCHEMA_VERSION)

    detail_type = event.get('detail-type')

    if detail_type == 'ArpioRecoveryStart':
        phase, reason = get_application_phase(detail, config['application_id'])
        if phase is None:
            return None, reason

        # A failover is starting: production domain controllers are the authority, and their
        # addresses are static, so we can repoint before any recovered server boots.
        #
        # Standby means a test or failover was just concluded, or a new recovery point was
        # published.  Either way the recovery environment is dormant and the rule should rest
        # pointing at production, so that a sandbox DC address can never be the starting state
        # for a real failover.
        if phase in ('failover', 'standby'):
            return ACTION_PRODUCTION, None

        # failover_test: we don't know the recovered DC's address yet.  The ArpioResourceUpsert
        # rule picks it up as soon as Arpio reports the instance.
        return None, f'no action at the start of a {phase!r} update'

    if detail_type == 'ArpioResourceUpsert':
        # Only tests repoint at the recovery environment.  During a real failover the rule must
        # keep pointing at production, which the ArpioRecoveryStart branch above already did.
        phase = detail.get('restore-phase')
        if phase != 'failover_test':
            return None, f'ignoring resource upsert in {phase!r} phase'

        # Arpio also reports deletions as upserts, and reports resources that are still being
        # built, so wait until the resource is actually in place.
        state = detail.get('recovery-resource-state')
        if state != 'done':
            return None, f'ignoring resource upsert with recovery-resource-state {state!r}'

        domain_controllers = find_domain_controllers(detail.get('dns-entry-map') or {}, config['production_ips'])
        if not domain_controllers:
            return None, (f'{detail.get("primary-resource-name") or detail.get("primary-resource-arn")} '
                          f'is not a configured domain controller')

        return ACTION_RECOVERED, domain_controllers

    return None, f'ignoring event of type {detail_type!r}'


def build_target_ips(action: str, domain_controllers: dict, current: list, config: dict) -> list:
    """
    Build the complete TargetIps list to write to the resolver rule.  UpdateResolverRule replaces
    TargetIps wholesale, so this is always the full desired list, never a delta.

    Target slots are positional: slot i always corresponds to PRODUCTION_DC_IPS[i].  That matters
    for the recovered case, because Arpio sends one event per resource, so a single event may
    reveal only one of several domain controllers.  Slots this event tells us about get the
    recovered address; slots it doesn't keep whatever we wrote last time.  Successive events
    therefore converge on the full recovered set, in any order, with no stored state.

    :param action: ACTION_PRODUCTION or ACTION_RECOVERED
    :param domain_controllers: production IP -> recovery IP, for ACTION_RECOVERED
    :param current: the rule's existing TargetIps, as returned by GetResolverRule
    :param config: this function's configuration
    :returns: a list of TargetAddress dicts
    """
    port = config['dns_port']

    if action == ACTION_PRODUCTION:
        return [{'Ip': ip, 'Port': port} for ip in config['production_ips']]

    targets = []
    for slot, production_ip in enumerate(config['production_ips']):
        if production_ip in domain_controllers:
            targets.append({'Ip': domain_controllers[production_ip], 'Port': port})
        elif slot < len(current):
            targets.append({'Ip': current[slot].get('Ip'), 'Port': current[slot].get('Port') or port})
        else:
            # Nothing known about this slot and nothing to carry forward.  Fail safe to production
            # rather than leaving a hole in the forwarding list.
            targets.append({'Ip': production_ip, 'Port': port})

    return targets


def format_target_ips(target_ips: list) -> str:
    """Render a TargetIps list for logging, e.g. "10.0.1.10:53, 10.0.1.11:53"."""
    if not target_ips:
        return '(none)'
    return ', '.join(f'{t.get("Ip")}:{t.get("Port")}' for t in target_ips)


def same_target_ips(a: list, b: list) -> bool:
    """Compare two TargetIps lists by address and port, in order."""
    return [(t.get('Ip'), t.get('Port')) for t in a] == [(t.get('Ip'), t.get('Port')) for t in b]


def lambda_handler(event: dict, context) -> dict:
    """
    Handle one Arpio lifecycle event.

    Exceptions are allowed to propagate so that Lambda records the invocation as failed and your
    retry or dead-letter configuration applies.  EventBridge delivers at least once, so this
    function is written to be idempotent: it computes the full desired TargetIps list from the
    event and skips the API call when the rule already says that.
    """
    config = read_config()
    LOGGER.info('Arpio event: %s', json.dumps(event))

    action, payload = decide(event, config)
    if action is None:
        LOGGER.info('No resolver rule change: %s', payload)
        return {'changed': False, 'reason': payload}

    route53resolver = boto3.client('route53resolver')
    rule = route53resolver.get_resolver_rule(ResolverRuleId=config['resolver_rule_id'])['ResolverRule']
    current = rule.get('TargetIps') or []

    if any(t.get('Ipv6') for t in current):
        LOGGER.warning('Resolver rule %s has IPv6 targets. This function manages IPv4 targets only, '
                       'and rewriting TargetIps will drop them.', config['resolver_rule_id'])

    targets = build_target_ips(action, payload if action == ACTION_RECOVERED else {}, current, config)

    if same_target_ips(current, targets):
        LOGGER.info('Resolver rule %s (%s) already forwards to %s; nothing to do',
                    config['resolver_rule_id'], rule.get('DomainName'), format_target_ips(targets))
        return {'changed': False, 'reason': 'already correct', 'targetIps': format_target_ips(targets)}

    LOGGER.info('Repointing resolver rule %s (%s) at the %s domain controllers: %s -> %s',
                config['resolver_rule_id'], rule.get('DomainName'), action,
                format_target_ips(current), format_target_ips(targets))

    if config['dry_run']:
        LOGGER.warning('DRY_RUN is set, so not calling UpdateResolverRule')
        return {'changed': False, 'reason': 'dry run', 'targetIps': format_target_ips(targets)}

    # Name and ResolverEndpointId are carried over unchanged; only TargetIps is being replaced.
    rule_config = {'TargetIps': targets}
    if rule.get('Name'):
        rule_config['Name'] = rule['Name']
    if rule.get('ResolverEndpointId'):
        rule_config['ResolverEndpointId'] = rule['ResolverEndpointId']

    route53resolver.update_resolver_rule(ResolverRuleId=config['resolver_rule_id'], Config=rule_config)

    LOGGER.info('Resolver rule %s now forwards to %s', config['resolver_rule_id'], format_target_ips(targets))
    return {'changed': True, 'action': action, 'targetIps': format_target_ips(targets)}
