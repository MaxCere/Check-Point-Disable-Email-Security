<#
.SYNOPSIS
    Emergency bypass for Check Point Email Security (Prevent / Inline mode) in Exchange Online.
    Disables, restores or reports the Check Point mail flow (transport) rules.

.DESCRIPTION
    This script lets an Exchange Online administrator quickly take Check Point Email Security
    out of the Microsoft 365 mail flow, for example when the Check Point service is unavailable,
    and put it back afterwards.

    What it does:
      - Finds the transport rules created by Check Point (name matches '^Check Point\s*-',
        which also covers 'Check Point- Encryption').
      - -Status  : read-only report of those rules (plus read-only view of Check Point connectors).
      - -Disable : backs up the current state of the rules (JSON + CSV), then disables ONLY the
                   Check Point rules that are currently Enabled.
      - -Restore : reads a backup and re-enables ONLY the rules that were Enabled before the bypass.
                   Rules that were already Disabled before the bypass stay Disabled.
      - -Monitor : read-only. Polls the Exchange Online message trace and, for every message,
                   tells whether it went through Check Point (a Check Point rule or connector
                   appears in the trace detail) or not. It reports when the bypass becomes
                   effective and how long after -Disable that happened.
      - After every change the rules are read again to verify the expected state.
      - Every run writes a timestamped log file (operator, action, rules touched, result).

    What it does NOT do:
      - It never deletes rules (Remove-TransportRule is never called).
      - It never changes connectors, rule priorities, DNS or MX records.
      - It never touches rules whose name does not match the Check Point pattern.
      - It does not uninstall the Check Point Enterprise Application.

    IMPORTANT
      - The bypass is NOT immediate. Exchange Online can take 30 minutes or more to apply
        transport rule changes. Check message headers and message trace to confirm.
      - In automatic onboarding mode Check Point may re-create or re-enable its rules.
        Run -Status periodically during the bypass, and contact Check Point Support / your
        Check Point SE whenever the bypass is used (setting the policy to Detect or pausing it
        in the Check Point portal may also be required).
      - This is an operational bypass. It does not replace the official Check Point
        deactivation / offboarding procedure.

    Required permissions: an Exchange Online role that can manage mail flow rules,
    for example Exchange Administrator or a role group with the 'Transport Rules' role.

    Requires the ExchangeOnlineManagement module, version 3.0.0 or later.

.PARAMETER Status
    Read-only. Shows the current state of the Check Point transport rules. This is the default
    when no action is given.

.PARAMETER Disable
    Backs up the rule state, then disables the Check Point rules that are currently Enabled.

.PARAMETER Restore
    Re-enables the Check Point rules that were Enabled according to a backup file.

.PARAMETER Monitor
    Read-only. Watches the message trace to show whether mail still goes through Check Point.
    Send inbound and outbound test messages while it runs. Needs permission to run message trace.

.PARAMETER IntervalMinutes
    -Monitor: minutes between polls. Default: 5.

.PARAMETER LookbackMinutes
    -Monitor: how far back each poll looks in the message trace. Default: 30.

.PARAMETER DurationMinutes
    -Monitor: how long to monitor. 0 = until Ctrl+C. Default: 120.

.PARAMETER SenderAddress
    -Monitor: only messages from these sender addresses (e.g. the test mailboxes).

.PARAMETER RecipientAddress
    -Monitor: only messages to these recipient addresses (e.g. the test mailboxes).

.PARAMETER MaxMessagesPerPoll
    -Monitor: maximum messages read per poll; each one needs a trace detail call. Default: 30.

.PARAMETER BackupPath
    Backup file (.json, or .csv) to use with -Restore. If omitted, the most recent backup that
    has not been restored yet is used from <OutputDirectory>\Backups.

.PARAMETER Force
    Skips the interactive confirmation of -Disable and -Restore (non-interactive use).

.PARAMETER OutputDirectory
    Folder for backups and logs. Default: a 'CheckPointBypass' folder next to the script.
    Backups go to <OutputDirectory>\Backups, logs to <OutputDirectory>\Logs.

.PARAMETER UserPrincipalName
    Admin account to use for Connect-ExchangeOnline (interactive sign-in, MFA supported).
    If an Exchange Online session already exists in this PowerShell window, it is reused.

.PARAMETER DisconnectWhenDone
    Disconnects the Exchange Online session at the end, if this script opened it.

.PARAMETER PassThru
    Also writes the rule / result objects to the pipeline (for automation or Export-Csv).

.PARAMETER VerifyRetries
    How many times the post-operation verification re-reads the rules before reporting a
    mismatch. Default: 3.

.PARAMETER VerifyDelaySeconds
    Seconds between verification attempts. Default: 10.

.PARAMETER WhatIf
    Dry run: shows what -Disable or -Restore would change, without changing anything
    and without writing a backup file. A log file is still written.

.EXAMPLE
    .\Invoke-CheckPointMailFlowBypass.ps1 -Status
    Shows the Check Point rules, their state and priority. Changes nothing.

.EXAMPLE
    .\Invoke-CheckPointMailFlowBypass.ps1 -Disable -WhatIf
    Shows which Check Point rules would be disabled. Changes nothing.

.EXAMPLE
    .\Invoke-CheckPointMailFlowBypass.ps1 -Disable -UserPrincipalName admin@contoso.onmicrosoft.com
    Backs up the rule state and disables the enabled Check Point rules, after confirmation.

.EXAMPLE
    .\Invoke-CheckPointMailFlowBypass.ps1 -Restore
    Restores the state saved by the most recent -Disable that has not been restored yet.

.EXAMPLE
    .\Invoke-CheckPointMailFlowBypass.ps1 -Restore -BackupPath .\CheckPointBypass\Backups\CheckPointRules_Backup_20261214_101500.json -Force
    Restores a specific backup without asking for confirmation.

.EXAMPLE
    .\Invoke-CheckPointMailFlowBypass.ps1 -Monitor -RecipientAddress test1@contoso.com, external.test@example.org -IntervalMinutes 2 -DurationMinutes 60
    After -Disable: every 2 minutes, checks in the message trace whether mail to the test
    mailboxes still goes through Check Point, for one hour.

.OUTPUTS
    With -PassThru:
    -Status : one object per Check Point rule (Name, Guid, State, Priority, Mode).
    -Disable / -Restore : one result object per rule (Name, Guid, PreviousState, TargetState,
    Result, Verified, Error).
    -Monitor : one object per message observed (Received, Direction, Sender, Recipient, Status,
    Verdict = ViaCheckPoint | Bypassed | Unknown, Evidence, MessageTraceId).

    Exit codes: 0 = success / nothing to do, 1 = completed with failures or unverified rules,
    2 = fatal error (nothing or not everything was attempted), 3 = cancelled by the operator.

.NOTES
    Version : 1.1.0
    Compatible with PowerShell 7.x (recommended) and Windows PowerShell 5.1.
    Reference: Check Point Harmony Email & Collaboration Admin Guide - Mail Flow Rules / Connectors.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Status')]
    [switch]$Status,

    [Parameter(Mandatory = $true, ParameterSetName = 'Disable')]
    [switch]$Disable,

    [Parameter(Mandatory = $true, ParameterSetName = 'Restore')]
    [switch]$Restore,

    [Parameter(Mandatory = $true, ParameterSetName = 'Monitor')]
    [switch]$Monitor,

    [Parameter(ParameterSetName = 'Restore')]
    [string]$BackupPath,

    [Parameter(ParameterSetName = 'Monitor')]
    [ValidateRange(1, 60)]
    [int]$IntervalMinutes = 5,

    [Parameter(ParameterSetName = 'Monitor')]
    [ValidateRange(5, 1440)]
    [int]$LookbackMinutes = 30,

    [Parameter(ParameterSetName = 'Monitor')]
    [ValidateRange(0, 1440)]
    [int]$DurationMinutes = 120,

    [Parameter(ParameterSetName = 'Monitor')]
    [string[]]$SenderAddress,

    [Parameter(ParameterSetName = 'Monitor')]
    [string[]]$RecipientAddress,

    [Parameter(ParameterSetName = 'Monitor')]
    [ValidateRange(1, 200)]
    [int]$MaxMessagesPerPoll = 30,

    [Parameter(ParameterSetName = 'Disable')]
    [Parameter(ParameterSetName = 'Restore')]
    [switch]$Force,

    [string]$OutputDirectory,

    [string]$UserPrincipalName,

    [switch]$DisconnectWhenDone,

    [switch]$PassThru,

    [ValidateRange(1, 20)]
    [int]$VerifyRetries = 3,

    [ValidateRange(1, 300)]
    [int]$VerifyDelaySeconds = 10
)

# ---------------------------------------------------------------------------------------------
# Constants and run context
# ---------------------------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'

$ScriptVersion = '1.1.0'

# Matches 'Check Point - ...' and 'Check Point- Encryption' (no space before the dash).
$RulePattern = '^Check Point\s*-'

# Rule names documented by Check Point (used only to report differences, never to select rules).
# Compared after normalisation: spaces around the dash and a trailing ' Rule' are ignored, because
# tenants show e.g. 'Check Point - Protect' for the documented 'Check Point - Protect Rule'.
$DocumentedRuleNames = @(
    'Check Point - Protect Outgoing Rule'
    'Check Point - Protect Internal Rule'
    'Check Point - Protect Rule'
    'Check Point - Whitelist Rule'
    'Check Point - Junk Filter Low Rule'
    'Check Point - Junk Filter Rule'
    'Check Point- Encryption'
)

$script:Cmdlet            = $PSCmdlet
$script:Action            = $PSCmdlet.ParameterSetName      # Status | Disable | Restore | Monitor
$script:TenantName        = ''
$script:IsWhatIf          = [bool]$WhatIfPreference
$script:ExitCode          = 0
$script:Results           = @()
$script:LogFile           = $null
$script:ConnectedByScript = $false
$script:Connection        = $null
$script:SimilarRules      = @()

if ($Force) { $ConfirmPreference = 'None' }

$RunStamp     = Get-Date -Format 'yyyyMMdd_HHmmss'
$LocalUser    = '{0}\{1}' -f [Environment]::UserDomainName, [Environment]::UserName
$ComputerName = [Environment]::MachineName

if (-not $OutputDirectory) {
    $baseFolder = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $OutputDirectory = Join-Path $baseFolder 'CheckPointBypass'
}
$BackupDir = Join-Path $OutputDirectory 'Backups'
$LogDir    = Join-Path $OutputDirectory 'Logs'

# ---------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------
function Write-Log {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK', 'ACTION')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'), $Level.PadRight(6), $Message
    $color = switch ($Level) {
        'WARN'   { 'Yellow' }
        'ERROR'  { 'Red' }
        'OK'     { 'Green' }
        'ACTION' { 'Cyan' }
        default  { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
    if ($script:LogFile) {
        try {
            Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop
        }
        catch {
            Write-Warning "Unable to write to the log file '$($script:LogFile)': $($_.Exception.Message)"
        }
    }
}

function Write-LogBlock {
    # Writes a multi-line block (e.g. a formatted table) to console and log.
    param([string]$Text)
    Write-Host $Text
    if ($script:LogFile -and $Text) {
        try { Add-Content -LiteralPath $script:LogFile -Value $Text -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop } catch { }
    }
}

function Initialize-OutputFolders {
    foreach ($dir in @($BackupDir, $LogDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false -Confirm:$false | Out-Null
        }
    }
    $script:LogFile = Join-Path $LogDir ('CheckPointBypass_{0}_{1}.log' -f $RunStamp, $script:Action)
}

function Get-ExoConnection {
    # Returns the active Exchange Online (not Security & Compliance) connection, if any.
    if (-not (Get-Command -Name Get-ConnectionInformation -ErrorAction SilentlyContinue)) { return $null }
    $conn = Get-ConnectionInformation -ErrorAction SilentlyContinue |
        Where-Object { $_.State -eq 'Connected' -and -not $_.IsEopSession -and -not $_.ModulePrefix } |
        Select-Object -First 1
    return $conn
}

function Connect-ExoIfNeeded {
    $module = Get-Module -ListAvailable -Name ExchangeOnlineManagement |
        Sort-Object -Property Version -Descending | Select-Object -First 1
    if (-not $module) {
        throw 'The ExchangeOnlineManagement module is not installed. Install it with: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    if ($module.Version -lt [version]'3.0.0') {
        throw "ExchangeOnlineManagement $($module.Version) found; version 3.0.0 or later is required. Update it with: Update-Module ExchangeOnlineManagement"
    }
    Import-Module -Name ExchangeOnlineManagement -MinimumVersion 3.0.0 -ErrorAction Stop | Out-Null

    $conn = Get-ExoConnection
    if ($conn) {
        Write-Log ("Reusing the existing Exchange Online session: {0} (tenant {1})." -f $conn.UserPrincipalName, $conn.TenantID)
        return $conn
    }

    $connectParams = @{ ShowBanner = $false; ErrorAction = 'Stop' }
    if ($UserPrincipalName) { $connectParams['UserPrincipalName'] = $UserPrincipalName }
    Write-Log 'Connecting to Exchange Online (interactive sign-in, MFA supported)...'
    Connect-ExchangeOnline @connectParams
    $script:ConnectedByScript = $true

    $conn = Get-ExoConnection
    if (-not $conn) { throw 'Connect-ExchangeOnline completed, but no active Exchange Online session was found.' }
    Write-Log ("Connected as {0} (tenant {1}, organization {2})." -f $conn.UserPrincipalName, $conn.TenantID, $conn.Organization) -Level OK
    return $conn
}

function Get-CheckPointRules {
    # Reads all transport rules once and returns only the Check Point ones as plain objects.
    $all = @(Get-TransportRule -ResultSize Unlimited -ErrorAction Stop)

    # Rules that mention Check Point but do not match the pattern: reported only, never touched.
    $script:SimilarRules = @($all | Where-Object { $_.Name -notmatch $RulePattern -and $_.Name -match 'Check\s*Point' })

    $cp = @($all | Where-Object { $_.Name -match $RulePattern } | Sort-Object -Property Priority | ForEach-Object {
        [pscustomobject]@{
            Name     = [string]$_.Name
            Guid     = ([string]$_.Guid).ToLowerInvariant()
            State    = [string]$_.State
            Priority = [int]$_.Priority
            Mode     = [string]$_.Mode
        }
    })
    return , $cp
}

function Show-Rules {
    param([object[]]$Rules, [string]$Title)
    Write-Log $Title
    $table = $Rules | Format-Table -Property Name, State, Priority, Mode, Guid -AutoSize | Out-String -Width 250
    Write-LogBlock $table.TrimEnd()
    Write-Host ''
}

function Get-NormalizedRuleName {
    param([string]$Name)
    return (($Name -replace '\s*-\s*', '-') -replace '\s+Rule$', '').Trim().ToLowerInvariant()
}

function Show-RuleInventoryNotes {
    param([object[]]$Rules)
    $foundNames = @($Rules | ForEach-Object { $_.Name })
    $foundNorm  = @($foundNames | ForEach-Object { Get-NormalizedRuleName $_ })
    $docNorm    = @($DocumentedRuleNames | ForEach-Object { Get-NormalizedRuleName $_ })
    $missing    = @($DocumentedRuleNames | Where-Object { $foundNorm -notcontains (Get-NormalizedRuleName $_) })
    $extra      = @($foundNames | Where-Object { $docNorm -notcontains (Get-NormalizedRuleName $_) })

    if ($extra.Count -gt 0) {
        Write-Log ("Check Point rules found that are not in the documented list (they ARE included): {0}" -f ($extra -join '; ')) -Level WARN
    }
    if ($missing.Count -gt 0) {
        Write-Log ("Documented Check Point rules not present in this tenant (may be normal for this configuration): {0}" -f ($missing -join '; '))
    }
    if ($script:SimilarRules.Count -gt 0) {
        $names = @($script:SimilarRules | ForEach-Object { '{0} [{1}]' -f $_.Name, $_.State })
        Write-Log ("Rules mentioning 'Check Point' that do NOT match the pattern '{0}' and will NOT be touched: {1}" -f $RulePattern, ($names -join '; ')) -Level WARN
    }
}

function Get-CheckPointConnectors {
    # Read-only. Returns the Check Point connectors as plain objects (test-mode connectors included).
    $rows = @()
    foreach ($spec in @(@{ Cmd = 'Get-InboundConnector'; Dir = 'Inbound' }, @{ Cmd = 'Get-OutboundConnector'; Dir = 'Outbound' })) {
        $params = @{ ErrorAction = 'Stop' }
        $cmd = Get-Command -Name $spec.Cmd -ErrorAction Stop
        if ($cmd.Parameters.ContainsKey('IncludeTestModeConnectors')) { $params['IncludeTestModeConnectors'] = $true }
        $rows += @(& $spec.Cmd @params | Where-Object { $_.Name -match 'Check\s*Point' } | ForEach-Object {
            $scoped = 'n/a'
            $hosts  = @()
            if ($spec.Dir -eq 'Outbound') {
                $scoped = [bool]$_.IsTransportRuleScoped
                $hosts  = @($_.SmartHosts | ForEach-Object { ([string]$_).Trim('[', ']') } | Where-Object { $_ })
            }
            [pscustomobject]@{
                Direction           = $spec.Dir
                Name                = [string]$_.Name
                Enabled             = [bool]$_.Enabled
                TransportRuleScoped = $scoped
                IsJournaling        = ([string]$_.Name -match 'Journal')
                SmartHosts          = $hosts
            }
        })
    }
    return , $rows
}

function Show-CheckPointConnectors {
    # Read-only view of the Check Point connectors. Nothing is ever changed on connectors.
    try { $rows = Get-CheckPointConnectors }
    catch {
        Write-Log "Could not read connectors (informational only): $($_.Exception.Message)" -Level WARN
        return
    }
    if ($rows.Count -eq 0) {
        Write-Log 'No Check Point connectors found (informational).'
        return
    }
    Write-Log 'Check Point connectors (read-only, not modified by this script):'
    Write-LogBlock (($rows | Format-Table -Property Direction, Name, Enabled, TransportRuleScoped -AutoSize | Out-String -Width 250).TrimEnd())

    $journaling = @($rows | Where-Object { $_.IsJournaling -and $_.Enabled })
    if ($journaling.Count -gt 0) {
        Write-Log ("Journaling connector(s): {0}. They are used by journal rules to send copies of mail to Check Point; they are not in the delivery path and are not affected by the bypass." -f (($journaling | ForEach-Object { $_.Name }) -join '; '))
    }
    $unscoped = @($rows | Where-Object { $_.Direction -eq 'Outbound' -and -not $_.IsJournaling -and $_.Enabled -and $_.TransportRuleScoped -ne $true })
    if ($unscoped.Count -gt 0) {
        Write-Log ("Enabled outbound Check Point connector(s) NOT scoped to transport rules: {0}. Disabling the rules may not stop outbound routing through them." -f (($unscoped | ForEach-Object { $_.Name }) -join '; ')) -Level WARN
    }
    Write-Host ''
}

function Read-BackupFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Backup file not found: $Path" }

    $meta = $null
    if ($Path -match '\.csv$') {
        $rules = @(Import-Csv -LiteralPath $Path)
    }
    else {
        $meta  = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $rules = @($meta.Rules)
    }
    foreach ($r in $rules) {
        if (-not $r.Guid -or -not $r.State -or -not $r.Name) {
            throw "Backup file '$Path' is not valid: every rule needs Name, Guid and State."
        }
    }
    return [pscustomobject]@{ Path = $Path; Meta = $meta; Rules = $rules }
}

function Test-BackupIsOpen {
    # A backup is "open" while the bypass it records has not been restored or superseded.
    param($Meta)
    return (-not $Meta.RestoredAt -and -not $Meta.SupersededBy)
}

function Find-LatestOpenBackup {
    $files = @(Get-ChildItem -LiteralPath $BackupDir -Filter 'CheckPointRules_Backup_*.json' -File -ErrorAction SilentlyContinue |
        Sort-Object -Property Name -Descending)
    foreach ($f in $files) {
        try { $m = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } catch { continue }
        if (Test-BackupIsOpen $m) { return $f.FullName }
    }
    return $null
}

function Set-BackupProperties {
    param([string]$Path, [hashtable]$Values)
    $doc = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($key in $Values.Keys) {
        $doc | Add-Member -NotePropertyName $key -NotePropertyValue $Values[$key] -Force
    }
    $doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop
}

function Save-Backup {
    param([object[]]$Rules, [hashtable]$InheritedStates, [string]$InheritedFrom)
    $base = Join-Path $BackupDir ('CheckPointRules_Backup_{0}' -f $RunStamp)

    $backupRules = @($Rules | ForEach-Object {
        $original = $_.State
        if ($InheritedStates -and $InheritedStates.ContainsKey($_.Guid)) { $original = $InheritedStates[$_.Guid] }
        [pscustomobject]@{
            Name          = $_.Name
            Guid          = $_.Guid
            State         = $original      # state to restore (state before the first bypass)
            ObservedState = $_.State       # state read at backup time
            Priority      = $_.Priority
            Mode          = $_.Mode
        }
    })

    $doc = [ordered]@{
        SchemaVersion = 1
        ScriptVersion = $ScriptVersion
        CreatedAt     = (Get-Date).ToString('o')
        CreatedBy     = $script:OperatorDescription
        TenantId      = [string]$script:Connection.TenantID
        Organization  = [string]$script:TenantName
        RulePattern   = $RulePattern
        InheritedFrom = $InheritedFrom
        RestoredAt    = $null
        RestoredBy    = $null
        SupersededBy  = $null
        Rules         = $backupRules
    }

    $jsonPath = "$base.json"
    $csvPath  = "$base.csv"
    $doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop
    $backupRules | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop

    # Make sure the backup can be read back before anything is changed.
    $check = Read-BackupFile -Path $jsonPath
    if (@($check.Rules).Count -ne $backupRules.Count) { throw "Backup verification failed for $jsonPath." }

    Write-Log "Backup written: $jsonPath (and .csv)" -Level OK
    return $jsonPath
}

function Confirm-Operation {
    param([string]$Query, [string]$Caption)
    if ($Force -or $script:IsWhatIf) { return $true }
    try {
        return $script:Cmdlet.ShouldContinue($Query, $Caption)
    }
    catch {
        throw "Interactive confirmation is not available in this host. Re-run with -Force to confirm non-interactively. ($($_.Exception.Message))"
    }
}

function New-Result {
    param($Rule, [string]$PreviousState, [string]$TargetState, [string]$Result, [string]$ErrorText)
    [pscustomobject]@{
        Name          = $Rule.Name
        Guid          = $Rule.Guid
        PreviousState = $PreviousState
        TargetState   = $TargetState
        Result        = $Result      # Success | Failed | WhatIf | Skipped | AlreadyInState | NotFound
        Verified      = $null
        Error         = $ErrorText
    }
}

function Confirm-ExpectedState {
    # Re-reads the rules and checks that every 'Success' result reached its target state.
    param([object[]]$Results)
    $toCheck = @($Results | Where-Object { $_.Result -eq 'Success' })
    if ($toCheck.Count -eq 0) { return @() }

    $current = @()
    for ($attempt = 1; $attempt -le $VerifyRetries; $attempt++) {
        $current = Get-CheckPointRules
        $byGuid = @{}
        foreach ($r in $current) { $byGuid[$r.Guid] = $r }

        $pending = 0
        foreach ($res in $toCheck) {
            $now = $byGuid[$res.Guid]
            $res.Verified = [bool]($now -and $now.State -eq $res.TargetState)
            if (-not $res.Verified) { $pending++ }
        }
        if ($pending -eq 0) { break }
        if ($attempt -lt $VerifyRetries) {
            Write-Log ("Verification attempt {0}/{1}: {2} rule(s) not yet in the expected state, retrying in {3}s..." -f $attempt, $VerifyRetries, $pending, $VerifyDelaySeconds) -Level WARN
            Start-Sleep -Seconds $VerifyDelaySeconds
        }
    }
    return , $current
}

function Write-Summary {
    param([object[]]$Results)
    Write-Host ''
    Write-Log '----- Summary -----'
    Write-LogBlock (($Results | Format-Table -Property Name, PreviousState, TargetState, Result, Verified, Error -AutoSize -Wrap | Out-String -Width 250).TrimEnd())

    $failed     = @($Results | Where-Object { $_.Result -eq 'Failed' })
    $unverified = @($Results | Where-Object { $_.Result -eq 'Success' -and $_.Verified -ne $true })
    $notFound   = @($Results | Where-Object { $_.Result -eq 'NotFound' })

    foreach ($f in $failed)     { Write-Log ("FAILED: {0} - {1}" -f $f.Name, $f.Error) -Level ERROR }
    foreach ($u in $unverified) { Write-Log ("NOT VERIFIED: {0} - change sent, but the rule is not yet reported as {1}." -f $u.Name, $u.TargetState) -Level ERROR }
    foreach ($n in $notFound)   { Write-Log ("NOT FOUND: {0} ({1}) - not present in the tenant or no longer matches the pattern; not touched." -f $n.Name, $n.Guid) -Level WARN }

    if ($failed.Count -gt 0 -or $unverified.Count -gt 0) { $script:ExitCode = 1 }
}

# ---------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------
function Invoke-StatusAction {
    $rules = Get-CheckPointRules
    if ($rules.Count -eq 0) {
        Write-Log "No transport rule matching '$RulePattern' was found in this tenant. Nothing to report." -Level ERROR
        Show-RuleInventoryNotes -Rules @()
        $script:ExitCode = 2
        return
    }
    Show-Rules -Rules $rules -Title ("Check Point transport rules found: {0}" -f $rules.Count)
    Show-RuleInventoryNotes -Rules $rules

    $enabled  = @($rules | Where-Object { $_.State -eq 'Enabled' }).Count
    $disabled = $rules.Count - $enabled
    Write-Log ("Enabled: {0}  Disabled: {1}" -f $enabled, $disabled)

    $open = Find-LatestOpenBackup
    if ($open) {
        Write-Log "A bypass backup that has not been restored exists: $open. A bypass may be in progress." -Level WARN
        if ($enabled -gt 0) {
            Write-Log 'Some Check Point rules are Enabled while a bypass appears to be active. They may have been re-enabled (by an admin or by Check Point).' -Level WARN
        }
    }
    Write-Host ''
    Show-CheckPointConnectors
    $script:Results = $rules
}

function Invoke-DisableAction {
    $rules = Get-CheckPointRules
    if ($rules.Count -eq 0) {
        Write-Log "No transport rule matching '$RulePattern' was found in this tenant. Nothing to disable; stopping." -Level ERROR
        Show-RuleInventoryNotes -Rules @()
        $script:ExitCode = 2
        return
    }
    Show-Rules -Rules $rules -Title ("Check Point transport rules found: {0}" -f $rules.Count)
    Show-RuleInventoryNotes -Rules $rules

    $toDisable = @($rules | Where-Object { $_.State -eq 'Enabled' })
    if ($toDisable.Count -eq 0) {
        Write-Log 'All Check Point rules are already Disabled. Nothing to do; no backup written.' -Level OK
        return
    }

    # If an earlier bypass was never restored, keep the original (pre-bypass) states from it.
    $inherited = @{}
    $previousPath = Find-LatestOpenBackup
    if ($previousPath) {
        $previous = Read-BackupFile -Path $previousPath
        $prevTenant = [string]$previous.Meta.TenantId
        if ($prevTenant -and $prevTenant -ne [string]$script:Connection.TenantID) {
            Write-Log "An open backup exists for a different tenant ($prevTenant) and is ignored: $previousPath" -Level WARN
            $previousPath = $null
        }
        else {
            foreach ($r in $previous.Rules) { $inherited[([string]$r.Guid).ToLowerInvariant()] = [string]$r.State }
            Write-Log "A previous bypass backup has not been restored: $previousPath. Its original rule states are carried into the new backup, so -Restore returns to the state before the first bypass." -Level WARN
        }
    }

    $names = ($toDisable | ForEach-Object { "  - $($_.Name)" }) -join [Environment]::NewLine
    $query = ("Tenant: {0}{1}{1}The following {2} Check Point rule(s) will be DISABLED:{1}{3}{1}{1}Mail will stop being routed through Check Point once Exchange Online applies the change (not immediate, can take 30 minutes or more).{1}Notify Check Point Support / your SE. Continue?" -f $script:TenantName, [Environment]::NewLine, $toDisable.Count, $names)
    if (-not (Confirm-Operation -Query $query -Caption 'Check Point Email Security - emergency bypass')) {
        Write-Log 'Operation cancelled by the operator. Nothing was changed.' -Level WARN
        $script:ExitCode = 3
        return
    }

    $backupFile = $null
    if ($script:IsWhatIf) {
        Write-Log 'WhatIf: no backup is written and no rule is changed.' -Level ACTION
    }
    else {
        $backupFile = Save-Backup -Rules $rules -InheritedStates $inherited -InheritedFrom $previousPath
        if ($previousPath) {
            Set-BackupProperties -Path $previousPath -Values @{ SupersededBy = $backupFile }
            Write-Log "Previous backup marked as superseded by $backupFile."
        }
    }

    $results = @()
    foreach ($rule in $rules) {
        if ($rule.State -ne 'Enabled') {
            $results += New-Result -Rule $rule -PreviousState $rule.State -TargetState 'Disabled' -Result 'AlreadyInState'
            continue
        }
        if ($script:Cmdlet.ShouldProcess($rule.Name, 'Disable-TransportRule')) {
            try {
                Disable-TransportRule -Identity $rule.Guid -Confirm:$false -ErrorAction Stop
                Write-Log "Disabled: $($rule.Name) ($($rule.Guid))" -Level ACTION
                $results += New-Result -Rule $rule -PreviousState 'Enabled' -TargetState 'Disabled' -Result 'Success'
            }
            catch {
                Write-Log "Failed to disable $($rule.Name): $($_.Exception.Message)" -Level ERROR
                $results += New-Result -Rule $rule -PreviousState 'Enabled' -TargetState 'Disabled' -Result 'Failed' -ErrorText $_.Exception.Message
            }
        }
        else {
            Write-Log "WhatIf: would disable $($rule.Name) ($($rule.Guid))" -Level ACTION
            $results += New-Result -Rule $rule -PreviousState 'Enabled' -TargetState 'Disabled' -Result 'WhatIf'
        }
    }

    if (-not $script:IsWhatIf) {
        Write-Log 'Verifying the new rule state...'
        $current = Confirm-ExpectedState -Results $results
        $stillEnabled = @($current | Where-Object { $_.State -eq 'Enabled' })
        if ($stillEnabled.Count -gt 0) {
            Write-Log ("Check Point rule(s) still Enabled after the operation: {0}" -f (($stillEnabled | ForEach-Object { $_.Name }) -join '; ')) -Level ERROR
            $script:ExitCode = 1
        }
    }

    $script:Results = $results
    Write-Summary -Results $results

    if (-not $script:IsWhatIf) {
        Write-Host ''
        Write-Log 'Bypass requested. Exchange Online may need 30 minutes or more to apply it to mail flow: confirm with message trace and message headers.' -Level WARN
        Write-Log 'Check Point may re-enable or re-create its rules in automatic mode: run -Status periodically and contact Check Point Support / your SE.' -Level WARN
        Write-Log "To undo: .\Invoke-CheckPointMailFlowBypass.ps1 -Restore -BackupPath `"$backupFile`"" -Level INFO
    }
}

function Invoke-RestoreAction {
    $path = $BackupPath
    if (-not $path) {
        $path = Find-LatestOpenBackup
        if (-not $path) {
            Write-Log "No open (not yet restored) backup found in $BackupDir. Specify one with -BackupPath." -Level ERROR
            $script:ExitCode = 2
            return
        }
        Write-Log "Using the most recent open backup: $path"
    }
    $path = (Resolve-Path -LiteralPath $path).Path
    $backup = Read-BackupFile -Path $path

    if ($backup.Meta) {
        $bTenant = [string]$backup.Meta.TenantId
        if ($bTenant -and $bTenant -ne [string]$script:Connection.TenantID) {
            throw "The backup was taken in tenant $bTenant, but the current session is connected to tenant $($script:Connection.TenantID). Restore aborted."
        }
        Write-Log ("Backup created {0} by {1}." -f $backup.Meta.CreatedAt, $backup.Meta.CreatedBy)
        if ($backup.Meta.RestoredAt) {
            Write-Log ("This backup was already restored on {0} by {1}. Rules disabled since then on purpose would be re-enabled." -f $backup.Meta.RestoredAt, $backup.Meta.RestoredBy) -Level WARN
        }
        if ($backup.Meta.SupersededBy) {
            Write-Log "This backup was superseded by $($backup.Meta.SupersededBy). Normally you should restore that one instead." -Level WARN
        }
    }
    else {
        Write-Log 'CSV backup: tenant cannot be checked. Make sure you are connected to the right tenant.' -Level WARN
    }

    $rules = Get-CheckPointRules
    if ($rules.Count -eq 0) {
        Write-Log "No transport rule matching '$RulePattern' was found in this tenant. Nothing can be restored; stopping." -Level ERROR
        $script:ExitCode = 2
        return
    }
    Show-Rules -Rules $rules -Title ("Current Check Point transport rules: {0}" -f $rules.Count)
    Show-RuleInventoryNotes -Rules $rules

    $currentByGuid = @{}
    foreach ($r in $rules) { $currentByGuid[$r.Guid] = $r }
    $backupGuids = @{}

    $results  = @()
    $toEnable = @()
    foreach ($b in $backup.Rules) {
        $guid = ([string]$b.Guid).ToLowerInvariant()
        $backupGuids[$guid] = $true
        $bRule = [pscustomobject]@{ Name = [string]$b.Name; Guid = $guid }
        $now = $currentByGuid[$guid]

        if ([string]$b.State -ne 'Enabled') {
            $prev = if ($now) { $now.State } else { 'n/a' }
            Write-Log "Left as is: $($b.Name) was $($b.State) before the bypass."
            $results += New-Result -Rule $bRule -PreviousState $prev -TargetState ([string]$b.State) -Result 'Skipped'
            continue
        }
        if (-not $now) {
            $results += New-Result -Rule $bRule -PreviousState 'n/a' -TargetState 'Enabled' -Result 'NotFound'
            continue
        }
        if ($now.State -eq 'Enabled') {
            $results += New-Result -Rule $now -PreviousState 'Enabled' -TargetState 'Enabled' -Result 'AlreadyInState'
            continue
        }
        if ($null -ne $b.Priority -and [string]$b.Priority -ne '' -and [int]$b.Priority -ne $now.Priority) {
            Write-Log ("Priority of {0} changed since the backup ({1} -> {2}). Priorities are not modified by this script." -f $now.Name, $b.Priority, $now.Priority) -Level WARN
        }
        $toEnable += $now
    }

    foreach ($r in $rules) {
        if (-not $backupGuids.ContainsKey($r.Guid)) {
            Write-Log ("Rule not in the backup, left untouched: {0} [{1}]" -f $r.Name, $r.State) -Level WARN
        }
    }

    if ($toEnable.Count -eq 0) {
        Write-Log 'No rule needs to be re-enabled.' -Level OK
        $script:Results = $results
        Write-Summary -Results $results
        if (-not $script:IsWhatIf -and $backup.Meta -and $script:ExitCode -eq 0) {
            Set-BackupProperties -Path $path -Values @{ RestoredAt = (Get-Date).ToString('o'); RestoredBy = $script:OperatorDescription }
            Write-Log "Backup marked as restored: $path"
        }
        return
    }

    $names = ($toEnable | ForEach-Object { "  - $($_.Name)" }) -join [Environment]::NewLine
    $query = ("Tenant: {0}{1}{1}The following {2} Check Point rule(s) will be RE-ENABLED (they were Enabled before the bypass):{1}{3}{1}{1}Mail will be routed through Check Point again once Exchange Online applies the change. Continue?" -f $script:TenantName, [Environment]::NewLine, $toEnable.Count, $names)
    if (-not (Confirm-Operation -Query $query -Caption 'Check Point Email Security - restore')) {
        Write-Log 'Operation cancelled by the operator. Nothing was changed.' -Level WARN
        $script:ExitCode = 3
        return
    }

    foreach ($rule in $toEnable) {
        if ($script:Cmdlet.ShouldProcess($rule.Name, 'Enable-TransportRule')) {
            try {
                Enable-TransportRule -Identity $rule.Guid -Confirm:$false -ErrorAction Stop
                Write-Log "Enabled: $($rule.Name) ($($rule.Guid))" -Level ACTION
                $results += New-Result -Rule $rule -PreviousState 'Disabled' -TargetState 'Enabled' -Result 'Success'
            }
            catch {
                Write-Log "Failed to enable $($rule.Name): $($_.Exception.Message)" -Level ERROR
                $results += New-Result -Rule $rule -PreviousState 'Disabled' -TargetState 'Enabled' -Result 'Failed' -ErrorText $_.Exception.Message
            }
        }
        else {
            Write-Log "WhatIf: would enable $($rule.Name) ($($rule.Guid))" -Level ACTION
            $results += New-Result -Rule $rule -PreviousState 'Disabled' -TargetState 'Enabled' -Result 'WhatIf'
        }
    }

    if (-not $script:IsWhatIf) {
        Write-Log 'Verifying the new rule state...'
        $null = Confirm-ExpectedState -Results $results
    }

    $script:Results = $results
    Write-Summary -Results $results

    if (-not $script:IsWhatIf) {
        if ($script:ExitCode -eq 0 -and $backup.Meta) {
            Set-BackupProperties -Path $path -Values @{ RestoredAt = (Get-Date).ToString('o'); RestoredBy = $script:OperatorDescription }
            Write-Log "Backup marked as restored: $path"
        }
        elseif ($script:ExitCode -ne 0) {
            Write-Log 'The backup is NOT marked as restored because of failures. Fix the cause and run -Restore again.' -Level WARN
        }
        Write-Log 'Exchange Online may need 30 minutes or more to apply the change: confirm with a test message that Check Point inspects mail again.' -Level WARN
    }
}

# ---------------------------------------------------------------------------------------------
# Mail flow monitoring (read-only, based on message trace)
# ---------------------------------------------------------------------------------------------
function Get-TraceCommands {
    if (Get-Command -Name Get-MessageTraceV2 -ErrorAction SilentlyContinue) {
        return [pscustomobject]@{ Trace = 'Get-MessageTraceV2'; Detail = 'Get-MessageTraceDetailV2'; IsV2 = $true }
    }
    if (Get-Command -Name Get-MessageTrace -ErrorAction SilentlyContinue) {
        return [pscustomobject]@{ Trace = 'Get-MessageTrace'; Detail = 'Get-MessageTraceDetail'; IsV2 = $false }
    }
    throw 'Neither Get-MessageTraceV2 nor Get-MessageTrace is available in this session. Message trace needs a role with message tracking permissions.'
}

function ConvertTo-LocalTime {
    # Message trace returns UTC times.
    param($Value)
    $d = [datetime]$Value
    if ($d.Kind -eq [DateTimeKind]::Local) { return $d }
    return [datetime]::SpecifyKind($d, [DateTimeKind]::Utc).ToLocalTime()
}

function Get-RecentTraceMessages {
    param($Commands, [datetime]$Start, [datetime]$End)
    $p = @{ StartDate = $Start; EndDate = $End; ErrorAction = 'Stop' }
    if ($SenderAddress)    { $p['SenderAddress']    = $SenderAddress }
    if ($RecipientAddress) { $p['RecipientAddress'] = $RecipientAddress }
    if ($Commands.IsV2) { $p['ResultSize'] = $MaxMessagesPerPoll } else { $p['PageSize'] = $MaxMessagesPerPoll }
    return , @(& $Commands.Trace @p)
}

function Get-CheckPointEvidencePatterns {
    # What in a trace detail proves that a message went through Check Point:
    # a Check Point rule (name or GUID), a non-journaling Check Point connector or its smart host.
    param([object[]]$Rules, [object[]]$Connectors)
    $list = @()
    foreach ($r in $Rules) {
        $list += [pscustomobject]@{ Label = "rule '$($r.Name)'"; Regex = [regex]::Escape($r.Guid) }
        $list += [pscustomobject]@{ Label = "rule '$($r.Name)'"; Regex = [regex]::Escape($r.Name) }
    }
    foreach ($c in @($Connectors | Where-Object { -not $_.IsJournaling })) {
        $list += [pscustomobject]@{ Label = "connector '$($c.Name)'"; Regex = [regex]::Escape($c.Name) }
        foreach ($h in $c.SmartHosts) {
            $list += [pscustomobject]@{ Label = "smart host '$h' ($($c.Name))"; Regex = [regex]::Escape($h) }
        }
    }
    $list += [pscustomobject]@{ Label = "'Check Point' reference"; Regex = 'Check\s*Point' }
    return , $list
}

function Get-MessageVerdict {
    param($Commands, $Message, [object[]]$Patterns)
    $p = @{ MessageTraceId = $Message.MessageTraceId; RecipientAddress = $Message.RecipientAddress; ErrorAction = 'Stop' }
    try { $details = @(& $Commands.Detail @p) }
    catch { return [pscustomobject]@{ Verdict = 'Unknown'; Evidence = "trace detail not available: $($_.Exception.Message)" } }

    if ($details.Count -eq 0) {
        return [pscustomobject]@{ Verdict = 'Unknown'; Evidence = 'no trace detail yet' }
    }
    foreach ($d in $details) {
        # Journaling sends a copy to Check Point; it does not mean the message itself went through it.
        if ([string]$d.Event -match 'Journal') { continue }
        $text = '{0} | {1} | {2} | {3}' -f $d.Event, $d.Action, $d.Detail, $d.Data
        foreach ($pt in $Patterns) {
            if ($text -match $pt.Regex) {
                return [pscustomobject]@{ Verdict = 'ViaCheckPoint'; Evidence = ('{0}: {1}' -f $d.Event, $pt.Label) }
            }
        }
    }
    if ([string]$Message.Status -match 'Pending|GettingStatus') {
        return [pscustomobject]@{ Verdict = 'Unknown'; Evidence = "message still in transit ($($Message.Status))" }
    }
    return [pscustomobject]@{ Verdict = 'Bypassed'; Evidence = 'no Check Point rule or connector in the trace detail' }
}

function Get-MessageDirection {
    param($Message, [string[]]$Domains)
    if (-not $Domains -or $Domains.Count -eq 0) { return 'Unknown' }
    $s = ([string]$Message.SenderAddress -split '@')[-1].ToLowerInvariant()
    $r = ([string]$Message.RecipientAddress -split '@')[-1].ToLowerInvariant()
    $senderInternal    = $Domains -contains $s
    $recipientInternal = $Domains -contains $r
    if ($senderInternal -and $recipientInternal) { return 'Internal' }
    if ($senderInternal)    { return 'Outbound' }
    if ($recipientInternal) { return 'Inbound' }
    return 'Other'
}

function Write-MonitorAssessment {
    param([object[]]$Observations, $BypassStart)
    $known = @($Observations | Where-Object { $_.Verdict -ne 'Unknown' } | Sort-Object -Property Received)
    if ($known.Count -eq 0) {
        Write-Log 'Assessment: no classified message yet. Send inbound and outbound test messages.'
        return
    }
    $cp     = @($known | Where-Object { $_.Verdict -eq 'ViaCheckPoint' })
    $by     = @($known | Where-Object { $_.Verdict -eq 'Bypassed' })
    $lastCp = if ($cp.Count -gt 0) { $cp[-1].Received } else { $null }
    $latest = $known[-1]

    if ($latest.Verdict -eq 'Bypassed') {
        $firstAfter = @($by | Where-Object { -not $lastCp -or $_.Received -gt $lastCp })[0].Received
        $msg = 'Assessment: BYPASS EFFECTIVE - the latest message ({0:HH:mm:ss}) did not go through Check Point; no message through Check Point since {1:HH:mm:ss}.' -f $latest.Received, $firstAfter
        if ($lastCp) { $msg += ' Last message through Check Point: {0:HH:mm:ss}.' -f $lastCp }
        if ($BypassStart) {
            $upper = [math]::Round(($firstAfter - $BypassStart).TotalMinutes, 1)
            if ($lastCp -and $lastCp -gt $BypassStart) {
                $lower = [math]::Round(($lastCp - $BypassStart).TotalMinutes, 1)
                $msg += ' The change took effect between {0} and {1} minutes after -Disable.' -f $lower, $upper
            }
            else {
                $msg += ' The change took effect within {0} minutes of -Disable.' -f $upper
            }
        }
        Write-Log $msg -Level OK
    }
    else {
        $msg = 'Assessment: MAIL GOES THROUGH CHECK POINT - the latest message ({0:HH:mm:ss}, {1}) was routed through Check Point.' -f $latest.Received, $latest.Direction
        if ($BypassStart) {
            $msg += ' That is {0} minutes after -Disable: the bypass is not effective (yet).' -f [math]::Round(($latest.Received - $BypassStart).TotalMinutes, 1)
            Write-Log $msg -Level WARN
        }
        else { Write-Log $msg }
    }

    $byDirection = @($known | Group-Object -Property Direction | ForEach-Object {
        $last = @($_.Group | Sort-Object -Property Received)[-1]
        '{0}: {1} at {2:HH:mm:ss}' -f $_.Name, $last.Verdict, $last.Received
    })
    Write-Log ('Latest verdict by direction: {0}' -f ($byDirection -join '; '))
}

function Invoke-MonitorAction {
    $commands = Get-TraceCommands
    Write-Log "Message trace cmdlets: $($commands.Trace) / $($commands.Detail)"

    $domains = @()
    try { $domains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object { ([string]$_.DomainName).ToLowerInvariant() }) }
    catch { Write-Log "Could not read accepted domains, direction will be 'Unknown': $($_.Exception.Message)" -Level WARN }

    $connectors = @()
    try { $connectors = Get-CheckPointConnectors }
    catch { Write-Log "Could not read connectors; detection relies on rule names only: $($_.Exception.Message)" -Level WARN }

    $bypassStart = $null
    $open = Find-LatestOpenBackup
    if ($open) {
        $meta = (Read-BackupFile -Path $open).Meta
        $bypassStart = [datetime]$meta.CreatedAt
        Write-Log ("Open bypass backup: {0} (-Disable at {1:yyyy-MM-dd HH:mm:ss}). Propagation time is measured from that moment." -f $open, $bypassStart)
    }
    else {
        Write-Log 'No open bypass backup: the monitor only reports whether mail goes through Check Point.'
    }

    $csvPath = Join-Path $LogDir ('MessageTrace_{0}.csv' -f $RunStamp)
    $filters = @()
    if ($SenderAddress)    { $filters += 'sender: ' + ($SenderAddress -join ', ') }
    if ($RecipientAddress) { $filters += 'recipient: ' + ($RecipientAddress -join ', ') }
    if ($filters.Count -eq 0) { $filters += 'none (all messages)' }
    $durationText = if ($DurationMinutes -gt 0) { "$DurationMinutes min" } else { 'until Ctrl+C' }
    Write-Log ("Monitoring every {0} min, looking back {1} min, for {2}. Filter: {3}. Max {4} messages per poll." -f $IntervalMinutes, $LookbackMinutes, $durationText, ($filters -join '; '), $MaxMessagesPerPoll)
    Write-Log "Observations are saved to $csvPath (no message subjects or content)."
    Write-Log 'Message trace is not real time: messages appear with a delay. Keep that in mind when reading the propagation time. Press Ctrl+C to stop.' -Level WARN

    $seen  = @{}
    $endAt = if ($DurationMinutes -gt 0) { (Get-Date).AddMinutes($DurationMinutes) } else { [datetime]::MaxValue }
    $poll  = 0
    while ($true) {
        $poll++
        $now = Get-Date
        Write-Host ''
        Write-Log ('----- Poll {0} at {1:HH:mm:ss} -----' -f $poll, $now)

        $rules = @()
        try { $rules = Get-CheckPointRules }
        catch { Write-Log "Could not read transport rules: $($_.Exception.Message)" -Level WARN }
        $enabled = @($rules | Where-Object { $_.State -eq 'Enabled' }).Count
        Write-Log ('Check Point rules enabled: {0}/{1}' -f $enabled, $rules.Count)
        if ($open -and $enabled -gt 0) {
            Write-Log 'A bypass is open, but some Check Point rules are Enabled (re-enabled by an admin or by Check Point?). Run -Status.' -Level WARN
        }
        $patterns = Get-CheckPointEvidencePatterns -Rules $rules -Connectors $connectors

        $messages = @()
        try { $messages = Get-RecentTraceMessages -Commands $commands -Start $now.AddMinutes(-$LookbackMinutes) -End $now }
        catch { Write-Log "Message trace failed: $($_.Exception.Message)" -Level ERROR }

        $reported = 0
        foreach ($m in @($messages | Sort-Object -Property Received)) {
            $key = '{0}|{1}' -f $m.MessageTraceId, $m.RecipientAddress
            if ($seen.ContainsKey($key) -and $seen[$key].Verdict -ne 'Unknown') { continue }

            $v   = Get-MessageVerdict -Commands $commands -Message $m -Patterns $patterns
            $obs = [pscustomobject]@{
                Received       = ConvertTo-LocalTime $m.Received
                Direction      = Get-MessageDirection -Message $m -Domains $domains
                Sender         = [string]$m.SenderAddress
                Recipient      = [string]$m.RecipientAddress
                Status         = [string]$m.Status
                Verdict        = $v.Verdict
                Evidence       = $v.Evidence
                MessageTraceId = [string]$m.MessageTraceId
            }
            $isNew = -not $seen.ContainsKey($key)
            $seen[$key] = $obs
            if (-not $isNew -and $obs.Verdict -eq 'Unknown') { continue }

            $level = switch ($obs.Verdict) { 'Bypassed' { 'OK' } 'ViaCheckPoint' { 'ACTION' } default { 'INFO' } }
            Write-Log ('{0:yyyy-MM-dd HH:mm:ss}  {1,-8}  {2} -> {3}  [{4}]  {5}' -f $obs.Received, $obs.Direction, $obs.Sender, $obs.Recipient, $obs.Verdict, $obs.Evidence) -Level $level
            if ($obs.Verdict -ne 'Unknown') {
                try { $obs | Export-Csv -LiteralPath $csvPath -Append -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop }
                catch { Write-Log "Could not write $csvPath : $($_.Exception.Message)" -Level WARN }
            }
            $reported++
        }
        if ($reported -eq 0) { Write-Log 'No new messages in the message trace for this window.' }

        Write-MonitorAssessment -Observations @($seen.Values) -BypassStart $bypassStart

        if ((Get-Date).AddMinutes($IntervalMinutes) -gt $endAt) { break }
        Start-Sleep -Seconds ($IntervalMinutes * 60)
    }

    $script:Results = @($seen.Values | Sort-Object -Property Received)
    Write-Log "Monitoring finished. Observations saved to $csvPath"
}

# ---------------------------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------------------------
try {
    Initialize-OutputFolders
    Write-Log ("===== Invoke-CheckPointMailFlowBypass v{0} - action: {1}{2} =====" -f $ScriptVersion, $script:Action, $(if ($script:IsWhatIf) { ' (WhatIf)' } else { '' }))
    Write-Log ("Local operator: {0} on {1}; PowerShell {2} ({3})" -f $LocalUser, $ComputerName, $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
    Write-Log "Log file: $($script:LogFile)"

    $script:Connection = Connect-ExoIfNeeded
    $script:OperatorDescription = '{0} on {1} (Exchange Online: {2})' -f $LocalUser, $ComputerName, $script:Connection.UserPrincipalName
    $script:TenantName = [string]$script:Connection.Organization
    if (-not $script:TenantName) {
        try { $script:TenantName = [string](Get-OrganizationConfig -ErrorAction Stop).Name } catch { }
    }
    if (-not $script:TenantName) { $script:TenantName = [string]$script:Connection.TenantID }
    Write-Log ("Exchange Online operator: {0}; tenant: {1} ({2})" -f $script:Connection.UserPrincipalName, $script:TenantName, $script:Connection.TenantID)

    switch ($script:Action) {
        'Status'  { Invoke-StatusAction }
        'Disable' { Invoke-DisableAction }
        'Restore' { Invoke-RestoreAction }
        'Monitor' { Invoke-MonitorAction }
    }
}
catch {
    $script:ExitCode = 2
    $msg = "Fatal error: $($_.Exception.Message)"
    if ($script:LogFile) { Write-Log $msg -Level ERROR } else { Write-Host $msg -ForegroundColor Red }
}
finally {
    if ($DisconnectWhenDone -and $script:ConnectedByScript) {
        try {
            Disconnect-ExchangeOnline -Confirm:$false -ErrorAction Stop | Out-Null
            Write-Log 'Disconnected from Exchange Online.'
        }
        catch { Write-Log "Disconnect failed: $($_.Exception.Message)" -Level WARN }
    }
    if ($script:LogFile) {
        Write-Log ("===== End - action: {0}; exit code: {1} =====" -f $script:Action, $script:ExitCode)
    }
}

if ($PassThru -and $script:Results) { $script:Results }
exit $script:ExitCode
