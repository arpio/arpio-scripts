# Resolver Rule Failover

Repoint a Route 53 Resolver forwarding rule automatically, in response to
[Arpio lifecycle event notifications](https://docs.arpio.io/arpio-lifecycle-event-notifications).

The scenario: your recovery environment forwards DNS for an Active Directory domain to domain
controllers through an outbound Route 53 Resolver endpoint. Which domain controllers it should
forward to depends on what Arpio is doing.

| Arpio phase | Resolver rule should forward to | Why |
|---|---|---|
| `failover_test` | the domain controller(s) Arpio recovered **into the recovery environment** | A test runs in a network sandbox and must resolve against its own isolated copy of AD |
| `failover` | the **production** domain controller(s) | A real failover joins the live network, where production AD is authoritative |
| `standby` | the **production** domain controller(s) | Nothing is recovered; this is the safe resting state between tests |

Two example implementations are provided. They are behaviourally identical and share the same
sample events and test scenarios — deploy one or the other, not both against the same rule.

| Implementation | Runtime | Handler | Template |
|---|---|---|---|
| `python/arpio_resolver_rule_failover.py` | `python3.12` | `arpio_resolver_rule_failover.lambda_handler` | `template-python.yaml` |
| `powershell/ArpioResolverRuleFailover.ps1` | `provided.al2023` + [PowerShell custom runtime](https://github.com/awslabs/aws-lambda-powershell-runtime) | `ArpioResolverRuleFailover.ps1::Invoke-ArpioResolverRuleFailover` | `template-powershell.yaml` |

---

## Layout

```
resolver-rule-failover/
├── template-python.yaml          SAM template: Python function, EventBridge rules, IAM
├── template-powershell.yaml      SAM template: PowerShell function, EventBridge rules, IAM
├── python/
│   └── arpio_resolver_rule_failover.py
├── powershell/
│   ├── ArpioResolverRuleFailover.ps1
│   └── Makefile                  sam build recipe: bundles the AWS.Tools modules
├── events/                       sample Arpio lifecycle events, for tests and manual invokes
└── tests/
    ├── test-handler.py           local harness for the Python implementation
    └── Test-Handler.ps1          local harness for the PowerShell implementation
```

---

## How it works

Arpio publishes lifecycle events to an EventBridge bus named `arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>`
**in your recovery environment** (the recovery account, in the recovery region). Everything here is
deployed there, alongside that bus and the Resolver rule it manages.

Each template creates two EventBridge rules:

1. **`<function-name>-recovery-start`** — matches `ArpioRecoveryStart`. If the application's phase
   is `failover` or `standby`, the function writes the production DC addresses. Those addresses are
   static configuration, so this happens at the *start* of a failover, before any recovered server
   boots and asks a question.

2. **`<function-name>-domain-controller-recovered`** — matches `ArpioResourceUpsert` filtered to
   `restore-phase: failover_test`, `recovery-resource-state: done`, and EC2 instances. This fires as
   each resource lands in the recovery environment during a test, and is where the recovered DC's
   address becomes knowable.

The function identifies a domain controller using the event's `dns-entry-map`, which maps each
source DNS entry to its recovery-environment counterpart. An entry whose *source* address is one of
your configured production DC addresses is a domain controller, and its *target* is where DNS should
now point. No tagging convention is required.

```
dns-entry-map in the ArpioResourceUpsert event        PRODUCTION_DC_IPS
{                                                      10.0.1.10
  "10.0.1.10": "10.90.1.10",   <-- matches  ---------> 10.0.1.11
  "10.0.1.11": "10.90.1.11"    <-- matches
}
                      |
                      v
         resolver rule TargetIps = 10.90.1.10:53, 10.90.1.11:53
```

### Target slots

`UpdateResolverRule` replaces `TargetIps` wholesale, so the function always writes the complete
list. Arpio sends one event per resource, though, so a single event may reveal only one of several
domain controllers.

Targets are therefore positional: slot *i* always corresponds to the *i*th address in
`PRODUCTION_DC_IPS`. Slots an event tells us about get the recovered address; slots it doesn't keep
whatever was written last time. Successive events converge on the full recovered set in any order,
with no stored state:

```
start (standby)   10.0.1.10:53,  10.0.1.11:53
DC2 recovered     10.0.1.10:53,  10.90.1.11:53
DC1 recovered     10.90.1.10:53, 10.90.1.11:53
test concluded    10.0.1.10:53,  10.0.1.11:53
```

The function reads the rule before every change and skips the API call when the rule already says
what it wants. That makes redelivery harmless (EventBridge delivers at least once) and keeps the
frequent `standby` events quiet — Arpio emits an `ArpioRecoveryStart` every time a new recovery
point is published.

---

## Prerequisites

- An **existing** outbound Route 53 Resolver endpoint, a `FORWARD` rule for your AD domain, and an
  association between that rule and your recovery VPC. The function only rewrites the rule's target
  addresses — it never creates, deletes, or re-associates anything.
- That Resolver rule is **owned by the recovery account**, which is also where the Arpio event bus
  lives. These samples do not handle a rule shared in from another account via AWS RAM; only the
  owning account can update a shared rule.
- The Arpio CloudFormation access template installed in the recovery environment, which is what
  creates the `arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>` bus.
- Your Arpio account ID, your production domain controllers' IP addresses, and the Resolver rule ID.
- [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
  to deploy.
- For the PowerShell version only: `make` and PowerShell 7.4+ on the machine you build from.

---

## Try it locally first

Both harnesses replay the sample events in `events/` against the real handler with the Route 53
Resolver API stubbed out. They need no AWS credentials, no deployed function, and no Arpio test
recovery, and they print the resolver rule's targets after each step.

```bash
# Python - no dependencies needed
./tests/test-handler.py

# PowerShell - needs the AWS.Tools modules for the TargetAddress and ResolverRuleConfig types
pwsh -File ./tests/Test-Handler.ps1
```

Both run the same scenario and should report the same result:

```
  DC2 lands first
    event    upsert-dc2-test-done
    targets  10.0.1.10, 10.90.1.11
    reason   applied

  DC1 lands second
    event    upsert-dc1-test-done
    targets  10.90.1.10, 10.90.1.11
    reason   applied

  DC1 event redelivered
    event    upsert-dc1-test-done
    targets  10.90.1.10, 10.90.1.11
    reason   already correct
...
35 passed, 0 failed
```

Add `--show-function-log` (Python) or `-ShowFunctionLog` (PowerShell) to see the function's own log
output as well. If you adapt the handler, these are the tests to extend.

---

## Template parameters

Both templates take the same parameters, apart from `PwshRuntimeLayerArn`.

| Parameter | Required | Description |
|---|---|---|
| `ArpioAccountId` | Yes | Your Arpio account ID, used to address the `arpio-lifecycle-events-<id>` bus |
| `ResolverRuleId` | Yes | The Resolver rule to manage, e.g. `rslvr-rr-0123456789abcdef0` |
| `ProductionDcIps` | Yes | Comma-separated production DC addresses, in a stable order |
| `PwshRuntimeLayerArn` | PowerShell only | ARN of the PowerShell custom runtime layer, with version |
| `Architecture` | PowerShell only | Must match the architecture the runtime layer was built for, since it ships architecture-specific PowerShell binaries. Default `x86_64` |
| `DnsPort` | No | Forwarding port. Default `53` |
| `ArpioApplicationId` | No | Act only on this Arpio application's phase. Needed if one recovery environment hosts applications that fail over independently; without it, an event covering applications in differing phases is ignored |
| `DryRun` | No | Default `true` — logs the intended change without calling `UpdateResolverRule` |
| `FunctionName` | No | Default `arpio-resolver-rule-failover` |
| `LogRetentionInDays` | No | Default `30` |

`DryRun` defaults to `true` on purpose, so a first deployment cannot touch DNS. See
[Verifying it](#verifying-it) below.

The function reads these as the environment variables `RESOLVER_RULE_ID`, `PRODUCTION_DC_IPS`,
`DNS_PORT`, `ARPIO_APPLICATION_ID`, `DRY_RUN` and (Python only) `LOG_LEVEL`, so you can also
change behaviour on a deployed function without redeploying the stack.

---

## Deploying the Python function

From this directory, with credentials for the **recovery** account and region:

```bash
sam build --template template-python.yaml
sam deploy --guided --template template-python.yaml --stack-name arpio-resolver-rule-failover
```

`--guided` prompts for each parameter and saves your answers to `samconfig.toml`, so later
deployments are just `sam deploy`.

The deployment package is the single `.py` file: `boto3` is provided by the Lambda runtime, so
there is nothing to install and no `requirements.txt`.

---

## Deploying the PowerShell function

There is no managed PowerShell runtime in Lambda. This example runs native PowerShell on
`provided.al2023` using the
[PowerShell custom runtime](https://github.com/awslabs/aws-lambda-powershell-runtime), with no
compilation step.

**1. Deploy the runtime layer** once per account and region, and note the layer ARN it outputs:

```bash
git clone https://github.com/awslabs/aws-lambda-powershell-runtime
cd aws-lambda-powershell-runtime/powershell-runtime
sam build
sam deploy --guided
```

**2. Deploy this function**, passing that ARN as `PwshRuntimeLayerArn`:

```bash
sam build --template template-powershell.yaml
sam deploy --guided --template template-powershell.yaml --stack-name arpio-resolver-rule-failover
```

`sam build` runs `powershell/Makefile`, which copies the handler and downloads
`AWS.Tools.Common` and `AWS.Tools.Route53Resolver` from the PowerShell Gallery into the deployment
package. The runtime adds `/modules/<module>/<version>/` inside the package to `PSModulePath`,
which is the layout `Save-Module` produces. If you deploy several PowerShell functions needing the
same modules, put them in a layer instead — see `powershell-modules/` in the runtime repository.

The PowerShell function is configured with a 60 second timeout and 1024 MB, against 30 seconds and
256 MB for Python, because a PowerShell cold start takes seconds rather than milliseconds. Nothing
waits synchronously on the result, so that is fine.

---

## What the template creates

- The Lambda function and its execution role, scoped to `route53resolver:GetResolverRule` and
  `route53resolver:UpdateResolverRule` on **the one rule** named in `ResolverRuleId`, plus
  CloudWatch Logs.
- The two EventBridge rules described above, on the Arpio lifecycle bus, with the
  `AWS::Lambda::Permission` that lets EventBridge invoke the function.
- A log group with a retention policy, so the logs do not accumulate forever.

If you would rather wire this up by hand, the event patterns are:

```json
{
  "source": ["io.arpio"],
  "detail-type": ["ArpioRecoveryStart"]
}
```

```json
{
  "source": ["io.arpio"],
  "detail-type": ["ArpioResourceUpsert"],
  "detail": {
    "restore-phase": ["failover_test"],
    "recovery-resource-state": ["done"],
    "resource-type": ["AWS::EC2::Instance"]
  }
}
```

The narrow filter on the second one matters: without it the function is invoked for every resource
Arpio touches, instead of only for recovered EC2 instances.

---

## Verifying it

**1. Invoke the deployed function with a sample event.** This exercises the real function, its real
IAM role, and your real Resolver rule, without waiting for Arpio:

```bash
aws lambda invoke \
  --function-name arpio-resolver-rule-failover \
  --payload fileb://events/upsert-dc1-test-done.json \
  --region <recovery-region> \
  response.json && cat response.json
```

The sample events use the placeholder addresses `10.0.1.10` and `10.0.1.11`, so edit the
`dns-entry-map` to match your own production DC addresses first, or the function will correctly
report that the resource is not a configured domain controller.

You can also run them through `sam local invoke` if you have Docker:

```bash
sam local invoke --template template-python.yaml \
  --event events/upsert-dc1-test-done.json ArpioResolverRuleFailoverPythonFunction
```

**2. Run a real Arpio test recovery with `DryRun=true`** and watch the function's log group. It
logs the event it received, the change it would make, and `DRY_RUN is set`. Events it decides not
to act on are logged with the reason, so an unexpectedly quiet function explains itself.

**3. Set `DryRun=false`** once the logged before-and-after look right, and confirm after the next
test recovery:

```bash
aws route53resolver get-resolver-rule \
  --resolver-rule-id rslvr-rr-0123456789abcdef0 \
  --region <recovery-region> \
  --query 'ResolverRule.TargetIps'
```

---

## Limitations and things to watch

- **During a test, there is a window where DNS forwarding is broken.** From the moment the test
  starts until Arpio reports the recovered domain controller, the rule still points at production
  DCs, which the network sandbox cannot reach. Queries fail rather than resolve to the wrong
  answer. If servers in your recovery environment need DNS before the DC is up, stage their
  startup accordingly.
- **IPv4 and Do53 only.** The function writes `Ip` and `Port`. Rules using IPv6 targets or DoH
  (`Ipv6`, `Protocol`, `ServerNameIndication`) will lose those settings when the rule is rewritten;
  the function logs a warning if it sees IPv6 targets.
- **Keep `ProductionDcIps` stable and in order.** Reordering it reshuffles the target slots. If you
  change it mid-test, conclude and restart the test so the rule is rebuilt cleanly.
- **The function does not verify that a recovered DC is actually serving DNS.** It acts when Arpio
  reports `recovery-resource-state: done`, which means the instance exists, not that AD DS has
  finished starting.
- **Arpio schema versions.** The function is written for `arpio-schema-version` `0`. A different
  version is logged as a warning and otherwise processed normally. Arpio notifies customers before
  schema changes, and sends both old and new messages during a transition — if you would rather
  ignore future versions outright, add `"arpio-schema-version": ["0"]` to the event patterns'
  `detail` objects.
- **Deleting the stack.** Per the Arpio documentation, CloudFormation cannot delete the
  `arpio-lifecycle-events` bus while rules are attached to it. Delete this stack before removing
  the Arpio CloudFormation stack from the recovery environment.
