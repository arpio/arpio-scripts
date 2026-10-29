# Copyright 2026 Arpio, Inc.

<#
.SYNOPSIS
    Local test harness for ArpioResolverRuleFailover.ps1.

.DESCRIPTION
    Replays the sample Arpio lifecycle events in ../events against the real handler, with the
    Route 53 Resolver cmdlets replaced by in-memory stubs.  Nothing here touches AWS, so no
    credentials, no deployed function, and no Arpio test recovery are required.

    Mirrors tests/test-handler.py; both should report the same results.

    Requires PowerShell 7.4+ and the AWS.Tools.Common and AWS.Tools.Route53Resolver modules,
    which supply the TargetAddress and ResolverRuleConfig types the handler builds:

        Install-Module AWS.Tools.Common, AWS.Tools.Route53Resolver -Scope CurrentUser

    Exits 0 if every check passed, 1 otherwise.

.PARAMETER ShowFunctionLog
    Also show the handler's own log output, which is suppressed by default.

.PARAMETER ModulePath
    Directory holding the AWS.Tools modules, if they are not installed for the current user.
    For example a folder populated with Save-Module -Path.

.EXAMPLE
    ./tests/Test-Handler.ps1

.EXAMPLE
    ./tests/Test-Handler.ps1 -ShowFunctionLog
#>

#Requires -Version 7.4

[CmdletBinding()]
param(
    [switch] $ShowFunctionLog,
    [string] $ModulePath
)

$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $PSCommandPath
$eventsDir = Join-Path (Split-Path -Parent $here) 'events'
$handlerPath = Join-Path (Split-Path -Parent $here) 'powershell/ArpioResolverRuleFailover.ps1'

if ($ModulePath) {
    $env:PSModulePath = (Resolve-Path $ModulePath).Path + [IO.Path]::PathSeparator + $env:PSModulePath
}

foreach ($moduleName in 'AWS.Tools.Common', 'AWS.Tools.Route53Resolver') {
    if (-not (Get-Module -ListAvailable -Name $moduleName)) {
        throw "$moduleName is not available. Install it with " +
              "'Install-Module AWS.Tools.Common, AWS.Tools.Route53Resolver -Scope CurrentUser', " +
              'or point -ModulePath at a folder containing it.'
    }
}

$productionIps = @('10.0.1.10', '10.0.1.11')
$recoveredIps = @('10.90.1.10', '10.90.1.11')

# Dot-source the handler into this scope, so the stub cmdlets below are the ones it finds.
. $handlerPath


##########################################################################
#  Stubs                                                                 #
##########################################################################

$script:FakeRule = $null
$script:UpdateCount = 0

function Reset-FakeRule {
    <#
    .SYNOPSIS
        Put the in-memory resolver rule back to a known set of target addresses.
    #>
    param([Parameter(Mandatory)] [string[]] $TargetIps)

    $list = [System.Collections.Generic.List[Amazon.Route53Resolver.Model.TargetAddress]]::new()
    foreach ($ip in $TargetIps) {
        $list.Add((New-ArpioTargetAddress -Ip $ip -Port 53))
    }

    $script:FakeRule = [pscustomobject]@{
        Id                 = 'rslvr-rr-0123456789abcdef0'
        Name               = 'corp-example-com-forward'
        DomainName         = 'corp.example.com.'
        ResolverEndpointId = 'rslvr-out-0123456789abcdef0'
        TargetIps          = $list
    }
    $script:UpdateCount = 0
}

# These shadow the real AWS.Tools cmdlets.  In PowerShell a function takes precedence over a
# cmdlet of the same name, so the handler's calls land here instead of going to AWS.
function Get-R53RResolverRule {
    param([string] $ResolverRuleId)
    return $script:FakeRule
}

function Update-R53RResolverRule {
    param([string] $ResolverRuleId, $Config, [switch] $Force)
    $script:UpdateCount++
    $script:FakeRule.TargetIps = $Config.TargetIps
}

function Get-FakeRuleTargetIps {
    return @($script:FakeRule.TargetIps | ForEach-Object { $_.Ip })
}


##########################################################################
#  Harness helpers                                                       #
##########################################################################

$script:Passed = 0
$script:Failed = 0

function Assert-Equal {
    param(
        [Parameter(Mandatory)] [string] $Label,
        [Parameter()] $Actual,
        [Parameter()] $Expected
    )

    $actualText = (@($Actual) -join ', ')
    $expectedText = (@($Expected) -join ', ')

    if ($actualText -eq $expectedText) {
        $script:Passed++
        Write-Host "  PASS  $Label"
    }
    else {
        $script:Failed++
        Write-Host "  FAIL  $Label"
        Write-Host "          expected: $expectedText"
        Write-Host "          actual:   $actualText"
    }
}

function Get-SampleEvent {
    param([Parameter(Mandatory)] [string] $Name)
    return (Get-Content (Join-Path $eventsDir "$Name.json") -Raw | ConvertFrom-Json)
}

function Invoke-Handler {
    param([Parameter(Mandatory)] $ArpioEvent)

    if ($ShowFunctionLog) {
        return Invoke-ArpioResolverRuleFailover -LambdaInput $ArpioEvent -LambdaContext $null
    }
    # Streams 6 and 3 are Write-Host and Write-Warning, which the handler uses for its logging.
    return Invoke-ArpioResolverRuleFailover -LambdaInput $ArpioEvent -LambdaContext $null 6> $null 3> $null
}

function Set-HandlerConfig {
    param(
        [string[]] $ProductionIps = $productionIps,
        [string] $ApplicationId = '',
        [string] $DryRun = 'false'
    )

    $env:RESOLVER_RULE_ID = 'rslvr-rr-0123456789abcdef0'
    $env:PRODUCTION_DC_IPS = ($ProductionIps -join ',')
    $env:ARPIO_APPLICATION_ID = $ApplicationId
    $env:DRY_RUN = $DryRun
    $env:DNS_PORT = ''
}


##########################################################################
#  Tests                                                                 #
##########################################################################

function Test-Decisions {
    Write-Host "`nDecisions for each sample event"
    Write-Host ('-' * 78)

    Set-HandlerConfig
    $config = Read-ArpioConfig

    $expected = [ordered]@{
        'recovery-start-failover'      = 'production'
        'recovery-start-failover-test' = ''
        'recovery-start-standby'       = 'production'
        'upsert-dc-processing'         = ''
        'upsert-dc-real-failover'      = ''
        'upsert-dc1-test-done'         = 'recovered'
        'upsert-dc2-test-done'         = 'recovered'
        'upsert-non-dc'                = ''
    }

    foreach ($name in $expected.Keys) {
        $decision = Get-ArpioResolverAction -ArpioEvent (Get-SampleEvent $name) -Config $config 3> $null
        $detail = if ($decision.Action) { ($decision.DomainControllers.Keys -join ', ') } else { "($($decision.Reason))" }
        Write-Host ("  {0,-32} -> {1,-11} {2}" -f $name, "'$($decision.Action)'", $detail)
        Assert-Equal -Label "$name decides '$($expected[$name])'" -Actual $decision.Action -Expected $expected[$name]
    }
}

function Test-Scenario {
    Write-Host "`nScenario: a test recovery, then concluding it, then a real failover"
    Write-Host ('-' * 78)

    Set-HandlerConfig
    Reset-FakeRule -TargetIps $productionIps

    # The domain controllers arrive out of order on purpose: Arpio sends one event per resource,
    # so the handler has to converge on the full recovered set without stored state.
    $steps = @(
        @{ Label = 'standby, nothing happening';    Event = 'recovery-start-standby';       Targets = $productionIps;                          Changed = $false }
        @{ Label = 'test starts';                   Event = 'recovery-start-failover-test'; Targets = $productionIps;                          Changed = $false }
        @{ Label = 'an app server is recovered';    Event = 'upsert-non-dc';                Targets = $productionIps;                          Changed = $false }
        @{ Label = 'DC1 is still building';         Event = 'upsert-dc-processing';         Targets = $productionIps;                          Changed = $false }
        @{ Label = 'DC2 lands first';               Event = 'upsert-dc2-test-done';         Targets = @($productionIps[0], $recoveredIps[1]);  Changed = $true }
        @{ Label = 'DC1 lands second';              Event = 'upsert-dc1-test-done';         Targets = $recoveredIps;                           Changed = $true }
        @{ Label = 'DC1 event redelivered';         Event = 'upsert-dc1-test-done';         Targets = $recoveredIps;                           Changed = $false }
        @{ Label = 'test is concluded';             Event = 'recovery-start-standby';       Targets = $productionIps;                          Changed = $true }
        @{ Label = 'a real failover starts';        Event = 'recovery-start-failover';      Targets = $productionIps;                          Changed = $false }
        @{ Label = 'DC1 recovered during failover'; Event = 'upsert-dc-real-failover';      Targets = $productionIps;                          Changed = $false }
    )

    foreach ($step in $steps) {
        $before = $script:UpdateCount
        $result = Invoke-Handler -ArpioEvent (Get-SampleEvent $step.Event)
        $changed = $script:UpdateCount -gt $before

        Write-Host "`n  $($step.Label)"
        Write-Host "    event    $($step.Event)"
        Write-Host "    targets  $((Get-FakeRuleTargetIps) -join ', ')"
        Write-Host "    reason   $(if ($result.reason) { $result.reason } else { 'applied' })"
        Assert-Equal -Label "$($step.Label): targets" -Actual (Get-FakeRuleTargetIps) -Expected $step.Targets
        Assert-Equal -Label "$($step.Label): resolver rule written" -Actual $changed -Expected $step.Changed
    }
}

function Test-Safety {
    Write-Host "`nSafety checks"
    Write-Host ('-' * 78)

    # Dry run must compute the change but never write it.
    Set-HandlerConfig -DryRun 'true'
    Reset-FakeRule -TargetIps $productionIps
    $result = Invoke-Handler -ArpioEvent (Get-SampleEvent 'upsert-dc1-test-done')
    Assert-Equal -Label 'dry run leaves the rule alone' -Actual (Get-FakeRuleTargetIps) -Expected $productionIps
    Assert-Equal -Label 'dry run reports what it would do' -Actual $result.targetIps -Expected '10.90.1.10:53, 10.0.1.11:53'

    # An event for a different Arpio application must be ignored.
    Set-HandlerConfig -ApplicationId 'someOtherApplicationId'
    $config = Read-ArpioConfig
    $decision = Get-ArpioResolverAction -ArpioEvent (Get-SampleEvent 'recovery-start-failover') -Config $config 3> $null
    Assert-Equal -Label 'other application ignored' -Actual $decision.Action -Expected ''
    Write-Host "    reason   $($decision.Reason)"

    # Applications in differing phases are ambiguous without ARPIO_APPLICATION_ID.
    Set-HandlerConfig
    $config = Read-ArpioConfig
    $ambiguous = Get-SampleEvent 'recovery-start-failover'
    $ambiguous.detail.'application-restore-phase' |
        Add-Member -NotePropertyName 'aSecondApplicationId' -NotePropertyValue 'standby' -Force
    $decision = Get-ArpioResolverAction -ArpioEvent $ambiguous -Config $config 3> $null
    Assert-Equal -Label 'ambiguous multi-application event ignored' -Actual $decision.Action -Expected ''
    Write-Host "    reason   $($decision.Reason)"

    # A single configured domain controller is a legitimate setup.
    Set-HandlerConfig -ProductionIps @('10.0.1.10')
    $config = Read-ArpioConfig
    $decision = Get-ArpioResolverAction -ArpioEvent (Get-SampleEvent 'upsert-dc1-test-done') -Config $config 3> $null
    $targets = New-ArpioTargetIpList -Action $decision.Action -DomainControllers $decision.DomainControllers `
                                     -CurrentTargetIps @() -Config $config
    Assert-Equal -Label 'single domain controller' -Actual (Format-ArpioTargetIps $targets) -Expected '10.90.1.10:53'

    # Required configuration is enforced.
    foreach ($name in 'RESOLVER_RULE_ID', 'PRODUCTION_DC_IPS') {
        Set-HandlerConfig
        Set-Item "env:$name" ''
        try {
            $null = Read-ArpioConfig
            Assert-Equal -Label "$name is required" -Actual 'no error' -Expected 'error'
        }
        catch {
            Assert-Equal -Label "$name is required" -Actual 'error' -Expected 'error'
        }
    }
}


##########################################################################
#  Main                                                                  #
##########################################################################

Write-Host "Testing $handlerPath"
Write-Host "Events  $eventsDir"

Test-Decisions
Test-Scenario
Test-Safety

Write-Host ("`n" + ('=' * 78))
Write-Host "$script:Passed passed, $script:Failed failed"

exit $(if ($script:Failed) { 1 } else { 0 })
