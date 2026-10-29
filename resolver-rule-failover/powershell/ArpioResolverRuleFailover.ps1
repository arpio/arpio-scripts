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
# This script targets the PowerShell custom runtime for AWS Lambda:
#   https://github.com/awslabs/aws-lambda-powershell-runtime
#
# Runtime: provided.al2023, with the PwshRuntimeLayer and an AWS.Tools layer attached.
# Handler: ArpioResolverRuleFailover.ps1::Invoke-ArpioResolverRuleFailover
#
# Configuration (environment variables):
#   RESOLVER_RULE_ID       (required) Route 53 Resolver FORWARD rule to manage, e.g. rslvr-rr-0123456789abcdef0
#   PRODUCTION_DC_IPS      (required) Comma-separated production domain controller IPs, e.g. "10.0.1.10,10.0.1.11"
#   DNS_PORT               (optional) Forwarding port.  Default 53.
#   ARPIO_APPLICATION_ID   (optional) Only act on this Arpio application's phase.  Required if a single
#                                     recovery environment hosts applications that fail over independently.
#   DRY_RUN                (optional) "true" to log the intended change without calling UpdateResolverRule.

# Fail the invocation if an AWS cmdlet errors, rather than carrying on with a half-applied change.
$ErrorActionPreference = 'Stop'

# Imported at script scope so the cost is paid once, during the cold start, rather than per invoke.
Import-Module -Name 'AWS.Tools.Common'
Import-Module -Name 'AWS.Tools.Route53Resolver'

$script:ArpioEventSource = 'io.arpio'

# The Arpio schema version this function was written against.  Arpio bumps this only when fields are
# removed or change type, and sends both old and new messages for a transition period, so a mismatch
# is a warning rather than a failure.
$script:SupportedSchemaVersion = '0'

# Point the rule at production domain controllers.
$script:ActionProduction = 'production'

# Point the rule at the domain controllers recovered into the recovery environment.
$script:ActionRecovered = 'recovered'


function Read-ArpioConfig {
    <#
    .SYNOPSIS
        Read and validate this function's configuration from the environment.
    #>
    [CmdletBinding()]
    param()

    $ruleId = "$($env:RESOLVER_RULE_ID)".Trim()
    if (-not $ruleId) {
        throw 'RESOLVER_RULE_ID environment variable is required'
    }

    $productionIps = @("$($env:PRODUCTION_DC_IPS)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($productionIps.Count -eq 0) {
        throw 'PRODUCTION_DC_IPS environment variable is required, as a comma-separated list'
    }

    $dnsPort = 53
    if ("$($env:DNS_PORT)".Trim()) {
        $dnsPort = [int]"$($env:DNS_PORT)".Trim()
    }

    $applicationId = "$($env:ARPIO_APPLICATION_ID)".Trim()

    [pscustomobject]@{
        ResolverRuleId = $ruleId
        ProductionIps  = $productionIps
        DnsPort        = $dnsPort
        ApplicationId  = if ($applicationId) { $applicationId } else { $null }
        DryRun         = @('1', 'true', 'yes') -contains "$($env:DRY_RUN)".Trim().ToLowerInvariant()
    }
}


function Get-ArpioApplicationPhase {
    <#
    .SYNOPSIS
        Pull the restore phase out of an ArpioRecoveryStart or ArpioRecoveryEnd event's
        application-restore-phase map, which is keyed by Arpio application ID.
    .OUTPUTS
        An object with Phase and Reason.  Exactly one is set; Reason explains why no phase was found.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Detail,
        [Parameter()] [string] $ApplicationId
    )

    $phaseMap = $Detail.'application-restore-phase'
    if (-not $phaseMap) {
        return [pscustomobject]@{ Phase = $null; Reason = 'event carries no application-restore-phase' }
    }

    $entries = @($phaseMap.PSObject.Properties)

    if ($ApplicationId) {
        $entry = $entries | Where-Object { $_.Name -eq $ApplicationId } | Select-Object -First 1
        if (-not $entry) {
            return [pscustomobject]@{ Phase = $null; Reason = "event does not cover application $ApplicationId" }
        }
        return [pscustomobject]@{ Phase = [string]$entry.Value; Reason = $null }
    }

    $distinct = @($entries | ForEach-Object { [string]$_.Value } | Sort-Object -Unique)
    if ($distinct.Count -ne 1) {
        $reason = "event covers applications in differing phases ($($distinct -join ', ')); " +
                  'set ARPIO_APPLICATION_ID to choose which one drives the resolver rule'
        return [pscustomobject]@{ Phase = $null; Reason = $reason }
    }

    return [pscustomobject]@{ Phase = $distinct[0]; Reason = $null }
}


function Find-ArpioDomainController {
    <#
    .SYNOPSIS
        Pick the domain controllers out of an ArpioResourceUpsert event's dns-entry-map, which maps
        source DNS entries (names or IPs) to their recovery-environment counterparts.  An entry is a
        domain controller if its source address is one of the configured production DC addresses.

        This is also how we tell a domain controller's event apart from every other resource's
        event, so no tagging convention is required.
    .OUTPUTS
        A hashtable of production IP -> recovery IP, empty if this event is not about a DC.
    #>
    [CmdletBinding()]
    param(
        [Parameter()] $DnsEntryMap,
        [Parameter(Mandatory)] [string[]] $ProductionIps
    )

    $found = @{}
    if ($DnsEntryMap) {
        foreach ($entry in $DnsEntryMap.PSObject.Properties) {
            if (($ProductionIps -contains $entry.Name) -and $entry.Value) {
                $found[$entry.Name] = [string]$entry.Value
            }
        }
    }

    return $found
}


function Get-ArpioResolverAction {
    <#
    .SYNOPSIS
        Work out what, if anything, an Arpio event means for the resolver rule.
    .OUTPUTS
        An object with Action ('production', 'recovered', or $null), DomainControllers (a
        hashtable of production IP -> recovery IP), and Reason (why no action is being taken).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $ArpioEvent,
        [Parameter(Mandatory)] $Config
    )

    if ($ArpioEvent.source -ne $script:ArpioEventSource) {
        return [pscustomobject]@{
            Action = $null; DomainControllers = @{}; Reason = "ignoring event from source '$($ArpioEvent.source)'"
        }
    }

    $detail = $ArpioEvent.detail
    if (-not $detail) {
        return [pscustomobject]@{ Action = $null; DomainControllers = @{}; Reason = 'event carries no detail' }
    }

    $schemaVersion = [string]$detail.'arpio-schema-version'
    if ($schemaVersion -ne $script:SupportedSchemaVersion) {
        Write-Warning ("Event uses Arpio schema version '$schemaVersion' but this function was written for " +
                       "version '$($script:SupportedSchemaVersion)'. Fields may have moved; verify the " +
                       'resulting resolver rule.')
    }

    $detailType = [string]$ArpioEvent.'detail-type'

    if ($detailType -eq 'ArpioRecoveryStart') {
        $result = Get-ArpioApplicationPhase -Detail $detail -ApplicationId $Config.ApplicationId
        if (-not $result.Phase) {
            return [pscustomobject]@{ Action = $null; DomainControllers = @{}; Reason = $result.Reason }
        }

        # A failover is starting: production domain controllers are the authority, and their
        # addresses are static, so we can repoint before any recovered server boots.
        #
        # Standby means a test or failover was just concluded, or a new recovery point was
        # published.  Either way the recovery environment is dormant and the rule should rest
        # pointing at production, so that a sandbox DC address can never be the starting state
        # for a real failover.
        if (@('failover', 'standby') -contains $result.Phase) {
            return [pscustomobject]@{ Action = $script:ActionProduction; DomainControllers = @{}; Reason = $null }
        }

        # failover_test: we don't know the recovered DC's address yet.  The ArpioResourceUpsert
        # rule picks it up as soon as Arpio reports the instance.
        return [pscustomobject]@{
            Action = $null; DomainControllers = @{}; Reason = "no action at the start of a '$($result.Phase)' update"
        }
    }

    if ($detailType -eq 'ArpioResourceUpsert') {
        # Only tests repoint at the recovery environment.  During a real failover the rule must
        # keep pointing at production, which the ArpioRecoveryStart branch above already did.
        $phase = [string]$detail.'restore-phase'
        if ($phase -ne 'failover_test') {
            return [pscustomobject]@{
                Action = $null; DomainControllers = @{}; Reason = "ignoring resource upsert in '$phase' phase"
            }
        }

        # Arpio also reports deletions as upserts, and reports resources that are still being
        # built, so wait until the resource is actually in place.
        $state = [string]$detail.'recovery-resource-state'
        if ($state -ne 'done') {
            return [pscustomobject]@{
                Action = $null; DomainControllers = @{}
                Reason = "ignoring resource upsert with recovery-resource-state '$state'"
            }
        }

        $domainControllers = Find-ArpioDomainController -DnsEntryMap $detail.'dns-entry-map' `
                                                        -ProductionIps $Config.ProductionIps
        if ($domainControllers.Count -eq 0) {
            $resource = $detail.'primary-resource-name'
            if (-not $resource) { $resource = $detail.'primary-resource-arn' }
            return [pscustomobject]@{
                Action = $null; DomainControllers = @{}
                Reason = "$resource is not a configured domain controller"
            }
        }

        return [pscustomobject]@{
            Action = $script:ActionRecovered; DomainControllers = $domainControllers; Reason = $null
        }
    }

    return [pscustomobject]@{ Action = $null; DomainControllers = @{}; Reason = "ignoring event of type '$detailType'" }
}


function New-ArpioTargetAddress {
    <#
    .SYNOPSIS
        Build a Route 53 Resolver TargetAddress for an IPv4 address and port.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Ip,
        [Parameter(Mandatory)] [int] $Port
    )

    $target = New-Object 'Amazon.Route53Resolver.Model.TargetAddress'
    $target.Ip = $Ip
    $target.Port = $Port
    return $target
}


function New-ArpioTargetIpList {
    <#
    .SYNOPSIS
        Build the complete TargetIps list to write to the resolver rule.  UpdateResolverRule
        replaces TargetIps wholesale, so this is always the full desired list, never a delta.

        Target slots are positional: slot i always corresponds to PRODUCTION_DC_IPS[i].  That
        matters for the recovered case, because Arpio sends one event per resource, so a single
        event may reveal only one of several domain controllers.  Slots this event tells us about
        get the recovered address; slots it doesn't keep whatever we wrote last time.  Successive
        events therefore converge on the full recovered set, in any order, with no stored state.
    .OUTPUTS
        A List[TargetAddress] ready to assign to a ResolverRuleConfig.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Action,
        [Parameter()] [hashtable] $DomainControllers = @{},
        [Parameter()] $CurrentTargetIps = @(),
        [Parameter(Mandatory)] $Config
    )

    $targets = New-Object 'System.Collections.Generic.List[Amazon.Route53Resolver.Model.TargetAddress]'
    $current = @($CurrentTargetIps)

    if ($Action -eq $script:ActionProduction) {
        foreach ($ip in $Config.ProductionIps) {
            $targets.Add((New-ArpioTargetAddress -Ip $ip -Port $Config.DnsPort))
        }
        # Comma prefix stops PowerShell unrolling the list into the pipeline.
        return , $targets
    }

    for ($slot = 0; $slot -lt $Config.ProductionIps.Count; $slot++) {
        $productionIp = $Config.ProductionIps[$slot]

        if ($DomainControllers.ContainsKey($productionIp)) {
            $targets.Add((New-ArpioTargetAddress -Ip $DomainControllers[$productionIp] -Port $Config.DnsPort))
        }
        elseif ($slot -lt $current.Count) {
            $port = $Config.DnsPort
            if ($current[$slot].Port) { $port = [int]$current[$slot].Port }
            $targets.Add((New-ArpioTargetAddress -Ip $current[$slot].Ip -Port $port))
        }
        else {
            # Nothing known about this slot and nothing to carry forward.  Fail safe to production
            # rather than leaving a hole in the forwarding list.
            $targets.Add((New-ArpioTargetAddress -Ip $productionIp -Port $Config.DnsPort))
        }
    }

    return , $targets
}


function Format-ArpioTargetIps {
    <#
    .SYNOPSIS
        Render a TargetIps list for logging and comparison, e.g. "10.0.1.10:53, 10.0.1.11:53".
    #>
    [CmdletBinding()]
    param([Parameter()] $TargetIps)

    $items = @($TargetIps)
    if ($items.Count -eq 0) { return '(none)' }
    return (@($items | ForEach-Object { "$($_.Ip):$($_.Port)" }) -join ', ')
}


function Invoke-ArpioResolverRuleFailover {
    <#
    .SYNOPSIS
        Lambda handler.  Handles one Arpio lifecycle event.

        Exceptions are allowed to propagate so that Lambda records the invocation as failed and
        your retry or dead-letter configuration applies.  EventBridge delivers at least once, so
        this function is written to be idempotent: it computes the full desired TargetIps list
        from the event and skips the API call when the rule already says that.
    #>
    [CmdletBinding()]
    param(
        [Parameter()] $LambdaInput,
        [Parameter()] $LambdaContext
    )

    $config = Read-ArpioConfig
    Write-Host "Arpio event: $($LambdaInput | ConvertTo-Json -Depth 10 -Compress)"

    $decision = Get-ArpioResolverAction -ArpioEvent $LambdaInput -Config $config
    if (-not $decision.Action) {
        Write-Host "No resolver rule change: $($decision.Reason)"
        return [pscustomobject]@{ changed = $false; reason = $decision.Reason }
    }

    $rule = Get-R53RResolverRule -ResolverRuleId $config.ResolverRuleId
    $current = @($rule.TargetIps)

    if ($current | Where-Object { $_.Ipv6 }) {
        Write-Warning ("Resolver rule $($config.ResolverRuleId) has IPv6 targets. This function manages " +
                       'IPv4 targets only, and rewriting TargetIps will drop them.')
    }

    $targets = New-ArpioTargetIpList -Action $decision.Action `
                                    -DomainControllers $decision.DomainControllers `
                                    -CurrentTargetIps $current `
                                    -Config $config

    $currentText = Format-ArpioTargetIps $current
    $targetsText = Format-ArpioTargetIps $targets

    if ($currentText -eq $targetsText) {
        Write-Host ("Resolver rule $($config.ResolverRuleId) ($($rule.DomainName)) already forwards to " +
                    "$targetsText; nothing to do")
        return [pscustomobject]@{ changed = $false; reason = 'already correct'; targetIps = $targetsText }
    }

    Write-Host ("Repointing resolver rule $($config.ResolverRuleId) ($($rule.DomainName)) at the " +
                "$($decision.Action) domain controllers: $currentText -> $targetsText")

    if ($config.DryRun) {
        Write-Warning 'DRY_RUN is set, so not calling UpdateResolverRule'
        return [pscustomobject]@{ changed = $false; reason = 'dry run'; targetIps = $targetsText }
    }

    # Name and ResolverEndpointId are carried over unchanged; only TargetIps is being replaced.
    $ruleConfig = New-Object 'Amazon.Route53Resolver.Model.ResolverRuleConfig'
    if ($rule.Name) { $ruleConfig.Name = $rule.Name }
    if ($rule.ResolverEndpointId) { $ruleConfig.ResolverEndpointId = $rule.ResolverEndpointId }
    $ruleConfig.TargetIps = $targets

    # -Force skips the confirmation prompt, which has nothing to answer it inside Lambda.
    Update-R53RResolverRule -ResolverRuleId $config.ResolverRuleId -Config $ruleConfig -Force | Out-Null

    Write-Host "Resolver rule $($config.ResolverRuleId) now forwards to $targetsText"
    return [pscustomobject]@{ changed = $true; action = $decision.Action; targetIps = $targetsText }
}
