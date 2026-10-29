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

Two example implementations are provided. They are behaviourally identical — deploy one or the other,
not both against the same rule.

| File | Runtime | Handler |
|---|---|---|
| `arpio_resolver_rule_failover.py` | `python3.12` | `arpio_resolver_rule_failover.lambda_handler` |
| `ArpioResolverRuleFailover.ps1` | `provided.al2023` + [PowerShell custom runtime](https://github.com/awslabs/aws-lambda-powershell-runtime) | `ArpioResolverRuleFailover.ps1::Invoke-ArpioResolverRuleFailover` |

---

## How it works

Arpio publishes lifecycle events to an EventBridge bus named `arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>`
**in your recovery environment** (the recovery account, in the recovery region). Everything below is
deployed there, alongside that bus.

Two EventBridge rules drive the function:

1. **`ArpioRecoveryStart`** — fires when Arpio begins an update. If the application's phase is
   `failover` or `standby`, the function writes the production DC addresses. Those addresses are
   static configuration, so this happens at the *start* of a failover, before any recovered server
   boots and asks a question.

2. **`ArpioResourceUpsert`**, filtered to `restore-phase: failover_test` — fires as each resource
   lands in the recovery environment. When the resource is a domain controller, the function writes
   the recovered DC's address. This is the earliest moment that address is knowable.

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
  association between that rule and your recovery VPC. This function only rewrites the rule's target
  addresses — it never creates, deletes, or re-associates anything.
- The Arpio CloudFormation access template installed in the recovery environment, which is what
  creates the `arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>` bus.
- Your production domain controllers' IP addresses.
- For the PowerShell version: PowerShell 7.4+ locally to package the modules.

---

## Configuration

Both implementations read the same environment variables.

| Variable | Required | Description |
|---|---|---|
| `RESOLVER_RULE_ID` | Yes | The Resolver rule to manage, e.g. `rslvr-rr-0123456789abcdef0` |
| `PRODUCTION_DC_IPS` | Yes | Comma-separated production DC addresses, in a stable order, e.g. `10.0.1.10,10.0.1.11` |
| `DNS_PORT` | No | Forwarding port. Default `53` |
| `ARPIO_APPLICATION_ID` | No | Act only on this Arpio application's phase. Required if one recovery environment hosts applications that fail over independently; without it, an event covering applications in differing phases is ignored |
| `DRY_RUN` | No | `true` logs the intended change without calling `UpdateResolverRule`. Default `false` |
| `LOG_LEVEL` | No | Python only. Default `INFO` |

---

## IAM

The function's execution role needs CloudWatch Logs (`AWSLambdaBasicExecutionRole`) plus:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAndRepointTheResolverRule",
      "Effect": "Allow",
      "Action": [
        "route53resolver:GetResolverRule",
        "route53resolver:UpdateResolverRule"
      ],
      "Resource": "arn:aws:route53resolver:<recovery-region>:<recovery-account>:resolver-rule/<resolver-rule-id>"
    }
  ]
}
```

> **If the Resolver rule is shared into the recovery account via AWS RAM**, this will not work as
> written. A shared rule can only be updated by its owning account, typically a central networking
> account. You will need to give the function `sts:AssumeRole` into that account and create the
> Route 53 Resolver client with the assumed credentials — in Python, pass the temporary credentials
> to `boto3.client('route53resolver', ...)`; in PowerShell, pass `-Credential` from
> `Use-STSRole` to the `*-R53RResolverRule` cmdlets.

---

## EventBridge rules

Create both rules on the `arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>` bus in the recovery
environment, each with the Lambda function as its target.

**Rule 1 — `arpio-recovery-start`**

```json
{
  "source": ["io.arpio"],
  "detail-type": ["ArpioRecoveryStart"]
}
```

**Rule 2 — `arpio-domain-controller-recovered`**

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

The narrow filter on rule 2 matters: without it the function is invoked for every resource Arpio
touches, instead of only for recovered EC2 instances.

If your recovery environment hosts applications that fail over independently, scope rule 1 to the
one you care about by adding its Arpio application ID, and set `ARPIO_APPLICATION_ID` to match:

```json
{
  "source": ["io.arpio"],
  "detail-type": ["ArpioRecoveryStart"],
  "detail": {
    "application-restore-phase": {
      "gRM8TmEKCtEY7Ud8J8ride": ["failover", "standby"]
    }
  }
}
```

Creating rule 1 from the CLI:

```bash
aws events put-rule \
  --name arpio-recovery-start \
  --event-bus-name arpio-lifecycle-events-<ARPIO_ACCOUNT_ID> \
  --event-pattern file://recovery-start-pattern.json \
  --region <recovery-region>

aws events put-targets \
  --rule arpio-recovery-start \
  --event-bus-name arpio-lifecycle-events-<ARPIO_ACCOUNT_ID> \
  --targets Id=1,Arn=arn:aws:lambda:<recovery-region>:<recovery-account>:function:arpio-resolver-rule-failover \
  --region <recovery-region>

# EventBridge needs permission to invoke the function. Note that a rule on a custom bus
# has the bus name in its ARN.
aws lambda add-permission \
  --function-name arpio-resolver-rule-failover \
  --statement-id arpio-recovery-start \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com \
  --source-arn arn:aws:events:<recovery-region>:<recovery-account>:rule/arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>/arpio-recovery-start \
  --region <recovery-region>
```

Repeat for rule 2.

---

## Deploying the Python function

```bash
cd resolver-rule-failover
zip function.zip arpio_resolver_rule_failover.py

aws lambda create-function \
  --function-name arpio-resolver-rule-failover \
  --runtime python3.12 \
  --handler arpio_resolver_rule_failover.lambda_handler \
  --role arn:aws:iam::<recovery-account>:role/arpio-resolver-rule-failover \
  --zip-file fileb://function.zip \
  --timeout 30 \
  --environment 'Variables={RESOLVER_RULE_ID=rslvr-rr-0123456789abcdef0,PRODUCTION_DC_IPS="10.0.1.10\,10.0.1.11",DRY_RUN=true}' \
  --region <recovery-region>
```

`boto3` is provided by the Lambda runtime, so the deployment package is just the one file. The
commas inside `PRODUCTION_DC_IPS` have to be escaped as `\,` in the CLI's shorthand syntax,
otherwise they are parsed as variable separators.

---

## Deploying the PowerShell function

There is no managed PowerShell runtime in Lambda. This example uses the
[PowerShell custom runtime](https://github.com/awslabs/aws-lambda-powershell-runtime), which runs
native PowerShell on `provided.al2023` with no compilation step.

**1. Deploy the runtime layer** once per account and region, and note the layer ARN it outputs:

```bash
git clone https://github.com/awslabs/aws-lambda-powershell-runtime
cd aws-lambda-powershell-runtime/powershell-runtime
sam build
sam deploy --guided
```

**2. Package the function with its AWS modules.** The runtime adds `/modules/<module>/<version>/`
inside the deployment package to `PSModulePath`, which is exactly the layout `Save-Module` produces:

```powershell
cd resolver-rule-failover
Save-Module -Name AWS.Tools.Common          -Path ./modules -Repository PSGallery
Save-Module -Name AWS.Tools.Route53Resolver -Path ./modules -Repository PSGallery
Compress-Archive -Path ./ArpioResolverRuleFailover.ps1, ./modules -DestinationPath ./function.zip
```

For several functions sharing these modules, put them in a Lambda layer instead — see
`powershell-modules/` in the runtime repository.

**3. Create the function:**

```bash
aws lambda create-function \
  --function-name arpio-resolver-rule-failover \
  --runtime provided.al2023 \
  --handler 'ArpioResolverRuleFailover.ps1::Invoke-ArpioResolverRuleFailover' \
  --role arn:aws:iam::<recovery-account>:role/arpio-resolver-rule-failover \
  --zip-file fileb://function.zip \
  --layers arn:aws:lambda:<recovery-region>:<recovery-account>:layer:PwshRuntimeLayer:<version> \
  --timeout 60 \
  --memory-size 1024 \
  --environment 'Variables={DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1,RESOLVER_RULE_ID=rslvr-rr-0123456789abcdef0,PRODUCTION_DC_IPS="10.0.1.10\,10.0.1.11",DRY_RUN=true}' \
  --region <recovery-region>
```

`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` is **required** on `provided.al2023`; without it the
function fails with an ICU package error. The generous timeout and memory are for the PowerShell
cold start, which takes seconds rather than milliseconds — fine here, since nothing is waiting
synchronously on the result.

---

## Testing it

Deploy with `DRY_RUN=true` first. Run an Arpio test recovery and watch the function's CloudWatch
log group: it will log the event it received, the change it would make, and `DRY_RUN is set`. When
the logged before-and-after look right, set `DRY_RUN=false`.

To check the result after a test recovery has come up:

```bash
aws route53resolver get-resolver-rule \
  --resolver-rule-id rslvr-rr-0123456789abcdef0 \
  --region <recovery-region> \
  --query 'ResolverRule.TargetIps'
```

Events the function decides not to act on are logged with the reason, so an unexpectedly unchanged
rule should explain itself in the log.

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
- **Keep `PRODUCTION_DC_IPS` stable and in order.** Reordering it reshuffles the target slots. If
  you change it mid-test, conclude and restart the test so the rule is rebuilt cleanly.
- **The function does not verify that a recovered DC is actually serving DNS.** It acts when Arpio
  reports `recovery-resource-state: done`, which means the instance exists, not that AD DS has
  finished starting.
- **Arpio schema versions.** The function is written for `arpio-schema-version` `0`. A different
  version is logged as a warning and otherwise processed normally. Arpio notifies customers before
  schema changes, and sends both old and new messages during a transition — if you would rather
  ignore future versions outright, add `"arpio-schema-version": ["0"]` to the event patterns'
  `detail` objects.
- **Removing the Arpio CloudFormation stack.** Per the Arpio documentation, CloudFormation cannot
  delete the `arpio-lifecycle-events` bus while rules are attached to it. Delete these rules first.
