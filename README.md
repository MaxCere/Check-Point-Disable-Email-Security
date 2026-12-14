# Invoke-CheckPointMailFlowBypass.ps1

Emergency bypass for **Check Point Email Security** (Prevent / Inline mode) in **Microsoft 365 / Exchange Online**.

The script disables the Check Point mail flow (transport) rules so that mail stops being routed through Check Point. It can restore them later, exactly as they were. A read-only `-Monitor` mode reads the message trace to confirm whether mail still goes through Check Point. It does **not** delete rules, change connectors, priorities, DNS or MX, or uninstall the Check Point Enterprise Application.

> This is an operational bypass for emergencies. It does not replace the official Check Point deactivation / offboarding procedure.

## Before you use it in production

- **Notify Check Point Support / your Check Point SE** every time the bypass is used.
- **The bypass is not immediate.** Exchange Online can take 30 minutes or more to apply transport rule changes. Confirm the effect with `-Monitor` (message trace) and message headers. Don't assume it from the `-Disable` output.
- **Check Point may re-enable or re-create its rules** in automatic onboarding mode. Run `-Status` periodically during the bypass. Ask Check Point Support whether the policy must also be set to Detect or paused in the Check Point portal.
- Test the full procedure in a test tenant first (see *Acceptance test* below).

## Prerequisites

| Item | Requirement |
|---|---|
| PowerShell | 7.x (recommended) or Windows PowerShell 5.1 |
| Module | `ExchangeOnlineManagement` 3.0.0 or later: `Install-Module ExchangeOnlineManagement -Scope CurrentUser` |
| Permissions | An Exchange Online role that can manage mail flow rules, e.g. **Exchange Administrator**, or a role group with the **Transport Rules** role ([Microsoft reference](https://learn.microsoft.com/en-us/exchange/security-and-compliance/mail-flow-rules/manage-mail-flow-rules)). `-Monitor` also needs permission to run message trace (included in Exchange Administrator). |
| Sign-in | Interactive, MFA supported. An existing `Connect-ExchangeOnline` session in the same window is reused. |

If the script was downloaded, you may need to unblock it: `Unblock-File .\Invoke-CheckPointMailFlowBypass.ps1`.

## Which rules are affected

Only transport rules whose name matches `^Check Point\s*-`. That covers the rules documented by Check Point. In real tenants the names may lack the trailing " Rule" (e.g. `Check Point - Protect`); the script treats them as the same rule. Documented rules:

- `Check Point - Protect Outgoing Rule`
- `Check Point - Protect Internal Rule`
- `Check Point - Protect Rule`
- `Check Point - Whitelist Rule`
- `Check Point - Junk Filter Low Rule`
- `Check Point - Junk Filter Rule`
- `Check Point- Encryption` (no space before the dash)

The script also reports, without touching them:
- Check Point rules found in the tenant that are not in the documented list (these **are** included);
- documented rules that are missing;
- rules that mention "Check Point" but do not match the pattern (these are **not** touched);
- the Check Point connectors (`-Status` only, read-only). It warns if an enabled outbound connector is not scoped to transport rules. The `Check Point Journaling Outbound` connector is expected to be unscoped: journal rules use it to send copies to Check Point, it is not in the delivery path and the bypass does not affect it.

## Usage

```powershell
# Read-only status (default action)
.\Invoke-CheckPointMailFlowBypass.ps1 -Status

# Dry run: show what would be disabled, change nothing, write no backup
.\Invoke-CheckPointMailFlowBypass.ps1 -Disable -WhatIf

# Emergency bypass (asks for confirmation)
.\Invoke-CheckPointMailFlowBypass.ps1 -Disable -UserPrincipalName admin@contoso.onmicrosoft.com

# Watch the message trace for 1 hour, polling every 2 minutes, only for the test mailboxes
.\Invoke-CheckPointMailFlowBypass.ps1 -Monitor -RecipientAddress test1@contoso.com, external.test@example.org -IntervalMinutes 2 -DurationMinutes 60

# Restore the most recent bypass that has not been restored yet
.\Invoke-CheckPointMailFlowBypass.ps1 -Restore -WhatIf
.\Invoke-CheckPointMailFlowBypass.ps1 -Restore

# Restore a specific backup without a prompt (non-interactive)
.\Invoke-CheckPointMailFlowBypass.ps1 -Restore -BackupPath .\CheckPointBypass\Backups\CheckPointRules_Backup_20261214_101500.json -Force
```

Full help: `Get-Help .\Invoke-CheckPointMailFlowBypass.ps1 -Full`

### Parameters

| Parameter | Description |
|---|---|
| `-Status` | Read-only report (default). |
| `-Disable` | Backs up the rule state, then disables only the Check Point rules that are currently Enabled. |
| `-Restore` | Re-enables only the rules that were Enabled in the backup. Rules that were already Disabled before the bypass stay Disabled. |
| `-Monitor` | Read-only. Polls the message trace and tells, for every message, whether it went through Check Point. See *Monitoring the bypass*. |
| `-IntervalMinutes`, `-LookbackMinutes`, `-DurationMinutes` | `-Monitor`: poll interval (default 5), trace window per poll (default 30), total duration (default 120; 0 = until Ctrl+C). |
| `-SenderAddress`, `-RecipientAddress` | `-Monitor`: only messages from / to these addresses (recommended: the test mailboxes). |
| `-MaxMessagesPerPoll` | `-Monitor`: maximum messages examined per poll (default 30). |
| `-BackupPath` | Backup to restore (`.json`, or `.csv`). Default: most recent backup not yet restored. |
| `-WhatIf` | Dry run for `-Disable` / `-Restore`. |
| `-Force` | No confirmation prompt (for non-interactive use). |
| `-OutputDirectory` | Folder for backups and logs. Default: `CheckPointBypass` next to the script. |
| `-UserPrincipalName` | Admin account for the sign-in. |
| `-DisconnectWhenDone` | Disconnects from Exchange Online at the end, if the script opened the session. |
| `-PassThru` | Also writes the rule / result objects to the pipeline. |
| `-VerifyRetries`, `-VerifyDelaySeconds` | Post-operation verification: number of re-reads (default 3) and pause between them (default 10 s). |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or nothing to do |
| 1 | Completed, but at least one rule failed or could not be verified (see summary and log) |
| 2 | Fatal error (e.g. no Check Point rule found, connection failed, backup not writable) |
| 3 | Cancelled by the operator at the confirmation prompt |

## Monitoring the bypass

`-Monitor` changes nothing. Every `-IntervalMinutes` it:

1. reads the Check Point rule state and warns if rules are Enabled while a bypass is open (re-enabled by an admin or by Check Point);
2. reads the message trace for the last `-LookbackMinutes` (`Get-MessageTraceV2`, or `Get-MessageTrace` where V2 is not available);
3. for every new message, reads the trace detail and classifies it:
   - **ViaCheckPoint**: a Check Point rule (name or GUID), a Check Point connector or its smart host appears in the trace detail. Journaling events are ignored;
   - **Bypassed**: the trace detail is complete and shows none of them;
   - **Unknown**: trace detail not available yet, or the message is still in transit (checked again at the next poll);
4. prints an assessment: **BYPASS EFFECTIVE** or **MAIL GOES THROUGH CHECK POINT**, the latest verdict per direction (Inbound / Outbound / Internal, based on the accepted domains). If a `-Disable` backup is open, it also prints how many minutes after `-Disable` the change took effect.

Typical use: run `-Disable`, start `-Monitor` filtered on the test mailboxes, send test messages in every direction every few minutes, and wait for **BYPASS EFFECTIVE** in all directions. After `-Restore`, run it again to see mail go back through Check Point.

Keep in mind:
- Message trace is not real time. Messages appear with a delay, so the measured propagation time is an upper bound.
- The classification relies on how Check Point rules and connectors appear in the trace detail. Check the first results against the message headers during the test.
- Each message needs one trace-detail call. Use the address filters and `-MaxMessagesPerPoll` to stay within Exchange Online throttling limits.
- The observations go to `Logs\MessageTrace_<timestamp>.csv`: time, direction, sender, recipient, status, verdict and evidence. Subjects and message content are not written. Handle these files as mail metadata.

## Files produced

```
CheckPointBypass\
  Backups\CheckPointRules_Backup_<yyyyMMdd_HHmmss>.json   # used by -Restore
  Backups\CheckPointRules_Backup_<yyyyMMdd_HHmmss>.csv    # same data, human-readable
  Logs\CheckPointBypass_<yyyyMMdd_HHmmss>_<Action>.log
  Logs\MessageTrace_<yyyyMMdd_HHmmss>.csv                 # -Monitor observations
```

- The **backup** is written and read back **before** any rule is changed. If that fails, nothing is changed. It contains, for every Check Point rule, `Name`, `Guid`, `State` (the state to restore), `ObservedState`, `Priority`, `Mode`, plus the tenant ID, operator and timestamp.
- The **log** records the local user and machine, the Exchange Online account, the tenant, the action, every rule touched and the result.
- `-Restore` checks that the backup belongs to the tenant you are connected to. When it succeeds, it marks the backup as restored.
- If `-Disable` is run again before a restore (for example after a partial failure), the new backup keeps the original pre-bypass states from the earlier one. A single `-Restore` then brings everything back to the state before the first bypass.

Keep the `CheckPointBypass` folder. Without the backup, `-Restore` cannot know which rules were enabled before the bypass.

## Behaviour on errors

- Each rule is handled in its own `try/catch`. A failure on one rule does not stop the others, and the summary lists it.
- After the change, the rules are read again to confirm the expected state. Rules not yet in the expected state are reported as **NOT VERIFIED** and the exit code is 1.
- If a `-Restore` has failures, the backup is not marked as restored, so you can run `-Restore` again.

## Acceptance test (test tenant)

1. `-Status` lists all Check Point rules in the tenant. Compare them with the documented list.
2. `-Disable -WhatIf` changes nothing (check with `-Status`).
3. `-Disable` sets all Check Point rules to `Disabled` and creates the backup.
4. Start `-Monitor` on the test mailboxes and send inbound and outbound test messages. Wait for **BYPASS EFFECTIVE** in every direction and compare with the message headers. **Record how long the change takes to apply** (printed by `-Monitor`).
5. `-Restore` brings back exactly the previous state, including rules that were already disabled.
6. A test message is inspected by Check Point again (`-Monitor` shows **ViaCheckPoint**).
7. The log contains every operation.

## Open points to confirm during the test

- **Time to apply:** how long Exchange Online takes before the disabled rules stop affecting mail flow.
- **Automatic re-enable:** whether Check Point re-creates or re-enables the rules while the bypass is active. Also whether the policy must be set to Detect or paused in the Check Point portal (ask Check Point Support).
- **Rule list:** whether the rules in the tenant match the documented list. The 2026 infrastructure updates (sk184699) changed the footprint.
- **Connectors:** whether any Check Point connector still routes traffic with the rules disabled. The connectors should only be used when a transport rule redirects to them; this is an assumption until the test confirms it.
