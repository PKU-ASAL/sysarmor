[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ManagerUrl,
    [Parameter(Mandatory = $true)][string]$EnrollmentToken,
    [Parameter(Mandatory = $true)][string]$ArchiveSha256,
    [Parameter(Mandatory = $false)][string]$AdditionalContentTrustKeys = ''
)

$ErrorActionPreference = 'Stop'
$contentTrustKeys = '__CONTENT_TRUST_KEYS__'
if (-not [string]::IsNullOrWhiteSpace($AdditionalContentTrustKeys)) {
    $trustedKeyMap = @{}
    foreach ($entry in $contentTrustKeys.Split(',')) {
        $parts = $entry -split '=', 2
        if ($parts.Count -ne 2 -or [string]::IsNullOrWhiteSpace($parts[0])) {
            throw 'Packaged content trust key entry is invalid'
        }
        $trustedKeyMap[$parts[0]] = $parts[1]
    }
    foreach ($entry in $AdditionalContentTrustKeys.Split(',')) {
        $entry = $entry.Trim()
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        $parts = $entry -split '=', 2
        if ($parts.Count -ne 2 -or [string]::IsNullOrWhiteSpace($parts[0]) -or $parts[0] -match '[=\s]') {
            throw 'Additional content trust key entry is invalid'
        }
        try { $publicKey = [Convert]::FromBase64String($parts[1]) }
        catch { throw 'Additional content trust key is not valid base64' }
        if ($publicKey.Length -ne 32) { throw 'Additional content trust key must be an Ed25519 public key' }
        if ($trustedKeyMap.ContainsKey($parts[0]) -and $trustedKeyMap[$parts[0]] -ne $parts[1]) {
            throw ("Content trust key ID '{0}' conflicts with the packaged key" -f $parts[0])
        }
        $trustedKeyMap[$parts[0]] = $parts[1]
    }
    $contentTrustKeys = (($trustedKeyMap.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ',')
}
$program = 'C:\Program Files\SysArmor'
$agentHome = 'C:\ProgramData\SysArmor\Agent'
$state = Join-Path $agentHome 'state'
$rawDirectory = Join-Path $agentHome 'raw-etw'
$contentDirectory = Join-Path $agentHome 'content'
$defaultContentDirectory = Join-Path $agentHome 'content-default'
$policyPath = Join-Path $agentHome 'policy.json'
$configPath = Join-Path $agentHome 'agent.yaml'
$agentExe = Join-Path $program 'sysarmor-agent.exe'
$ctlExe = Join-Path $program 'sysarmorctl.exe'
$agentTaskName = 'SysArmor-Managed-Agent'
$controlAddress = 'tcp://127.0.0.1:19443'

if ([string]::IsNullOrWhiteSpace($ManagerUrl) -or [string]::IsNullOrWhiteSpace($EnrollmentToken)) {
    throw 'Manager URL and one-time enrollment token are required'
}
if ($ArchiveSha256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'Expected a pinned SHA-256 digest for the Windows Agent bundle'
}

# Stop only the previously installed managed Agent before replacing its locked executable.
$oldTask = Get-ScheduledTask -TaskName $agentTaskName -ErrorAction SilentlyContinue
if ($oldTask) {
    if ($oldTask.State -eq 'Running') {
        Stop-ScheduledTask -TaskName $agentTaskName -ErrorAction SilentlyContinue
    }
    Unregister-ScheduledTask -TaskName $agentTaskName -Confirm:$false
}
$stopDeadline = (Get-Date).AddSeconds(20)
do {
    $oldAgentProcesses = @(
        Get-CimInstance Win32_Process -Filter "Name='sysarmor-agent.exe'" |
            Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $agentExe }
    )
    if ($oldAgentProcesses.Count -eq 0) { break }
    foreach ($oldAgentProcess in $oldAgentProcesses) {
        Stop-Process -Id $oldAgentProcess.ProcessId -Force -ErrorAction Stop
    }
    Start-Sleep -Milliseconds 250
} while ((Get-Date) -lt $stopDeadline)
$remainingAgentProcesses = @(
    Get-CimInstance Win32_Process -Filter "Name='sysarmor-agent.exe'" |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $agentExe }
)
if ($remainingAgentProcesses.Count -gt 0) {
    throw 'The previous SysArmor Agent process is still running; refusing to overwrite its executable'
}

New-Item -ItemType Directory -Force -Path $program, $agentHome, $state, $rawDirectory, $contentDirectory | Out-Null
if (Test-Path -LiteralPath $defaultContentDirectory) { Remove-Item -LiteralPath $defaultContentDirectory -Recurse -Force }
New-Item -ItemType Directory -Force -Path $defaultContentDirectory | Out-Null
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $agentHome /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' "${currentUser}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict SysArmor Agent data permissions' }

Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent\sysarmor-agent.exe') -Destination $agentExe -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent\sysarmorctl.exe') -Destination $ctlExe -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'policy.json') -Destination $policyPath -Force
$contentSource = Join-Path $PSScriptRoot 'content\default'
$contentManifest = Join-Path $contentSource 'content-manifest.json'
if (-not (Test-Path -LiteralPath $contentManifest)) { throw 'Packaged default content manifest is missing' }
Copy-Item -Path (Join-Path $contentSource '*') -Destination $defaultContentDirectory -Force

$agentConfig = @"
local:
  state_path: $state
  storage:
    max_bytes: 1GiB
    min_free_bytes: 256MiB
    segment_size: 16MiB
    signal_max_count: 100000
  export:
    retry_initial: 1s
    retry_max: 30s
    request_timeout: 10s
    max_inflight: 1
    queue_capacity_batches: 256
    wire_compression: none

control:
  socket_path: $controlAddress

runtime:
  feature_flags:
    matcher_strategy: linear

sensor:
  backend: windows-etw
  mode: external
  version: windows-etw-jsonl-v1
  etw_directory: $rawDirectory
  event_source: ""
  scope:
    type: host
  observe_only: true
  restart: always
  max_restarts: 5
  max_parse_errors: 10
  max_dropped_events: 0
  restart_window: 60s

telemetry:
  max_batch_items: 128
  max_batch_bytes: 256KiB
  flush_interval: 1s

health:
  interval: 10s

policy:
  path: $policyPath

content:
  default_path: $defaultContentDirectory
  path: $agentHome\content
  trust_keys: "$contentTrustKeys"

resource:
  max_active_cep_groups: 4096
  max_event_refs_per_signal: 128
"@
Set-Content -LiteralPath $configPath -Value $agentConfig -Encoding ASCII

$etwArchive = Join-Path $PSScriptRoot 'etw\sysarmor-windows-etw.zip'
$etwInstaller = Join-Path $PSScriptRoot 'etw\install-windows-etw.ps1'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $etwInstaller -Archive $etwArchive
if ($LASTEXITCODE -ne 0) { throw 'SysArmor Windows ETW collector installation failed' }
if (-not (Test-Path -LiteralPath $agentExe)) { throw "SysArmor Agent binary is missing: $agentExe" }
$validationOutput = @(& $agentExe run --config $configPath --dry-run 2>&1)
$validationExitCode = $LASTEXITCODE
if ($validationExitCode -ne 0) {
    throw ("SysArmor Agent config validation failed (exit {0}): {1}" -f $validationExitCode, ($validationOutput -join [Environment]::NewLine))
}
Write-Output ($validationOutput -join [Environment]::NewLine)

$agentCmd = Join-Path $agentHome 'run-agent.cmd'
$agentCommand = @"
@echo off
"$agentExe" run --config "$configPath" > NUL 2>&1
exit /b %ERRORLEVEL%
"@
[IO.File]::WriteAllText($agentCmd, $agentCommand, [Text.Encoding]::ASCII)
$commandProcessor = Join-Path $env:SystemRoot 'System32\cmd.exe'
$action = New-ScheduledTaskAction -Execute $commandProcessor -Argument ('/d /c ' + $agentCmd)
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
Register-ScheduledTask -TaskName $agentTaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $agentTaskName

$deadline = (Get-Date).AddMinutes(2)
$ready = $false
while ((Get-Date) -lt $deadline) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connect = $client.BeginConnect('127.0.0.1', 19443, $null, $null)
        if ($connect.AsyncWaitHandle.WaitOne(1000, $false) -and $client.Connected) {
            $client.EndConnect($connect)
            $ready = $true
            break
        }
    } catch {
    } finally {
        $client.Close()
    }
    Start-Sleep -Seconds 1
}
if (-not $ready) {
    $taskInfo = Get-ScheduledTaskInfo -TaskName $agentTaskName -ErrorAction SilentlyContinue
    $task = Get-ScheduledTask -TaskName $agentTaskName -ErrorAction SilentlyContinue
    $agentProcesses = @(Get-Process -Name 'sysarmor-agent' -ErrorAction SilentlyContinue)
    $eventDetails = @()
    $since = (Get-Date).AddMinutes(-10)
    foreach ($logName in @('Microsoft-Windows-TaskScheduler/Operational', 'Application')) {
        try {
            $events = Get-WinEvent -FilterHashtable @{LogName=$logName; StartTime=$since} -ErrorAction Stop |
                Where-Object { $_.Message -match [regex]::Escape($agentTaskName) -or $_.Message -match 'sysarmor-agent.exe' } |
                Select-Object -Last 5
            foreach ($event in $events) {
                $message = ($event.Message -replace '\s+', ' ').Trim()
                if ($message.Length -gt 500) { $message = $message.Substring(0, 500) }
                $eventDetails += "$($event.TimeCreated.ToString('s')) id=$($event.Id) $message"
            }
        } catch {
        }
    }
    $agentLogDetails = '<stdout/stderr redirected to NUL to keep disk use bounded>'
    $details = "task_state=$($task.State) last_result=$($taskInfo.LastTaskResult) agent_processes=$($agentProcesses.Count) agent_log=$agentLogDetails events=$($eventDetails -join ' | ')"
    throw "SysArmor Agent loopback control endpoint did not become ready; $details"
}

$tokenPath = Join-Path $agentHome ('enrollment-' + [Guid]::NewGuid().ToString('N') + '.token')
try {
    [IO.File]::WriteAllText($tokenPath, $EnrollmentToken, [Text.UTF8Encoding]::new($false))
    & icacls.exe $tokenPath /inheritance:r /grant:r 'SYSTEM:(F)' 'BUILTIN\Administrators:(F)' "${currentUser}:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the temporary enrollment token' }
    $enrollmentOutput = @(& $ctlExe --socket $controlAddress enroll --manager-url $ManagerUrl --token-file $tokenPath --timeout 120s 2>&1)
    $enrollmentExitCode = $LASTEXITCODE
    if ($enrollmentOutput.Count -gt 0) { $enrollmentOutput | ForEach-Object { Write-Output $_ } }
    if ($enrollmentExitCode -ne 0) {
        $healthDetails = '<unavailable>'
        try {
            $healthDetails = ((& $ctlExe --socket $controlAddress --json agent health 2>&1) -join ' ')
            if ($healthDetails.Length -gt 2500) { $healthDetails = $healthDetails.Substring(0, 2500) }
        } catch { $healthDetails = $_.Exception.Message }
        $agentLogDetails = '<stdout/stderr redirected to NUL to keep disk use bounded>'
        throw ("SysArmor Agent enrollment failed (exit {0}); health={1}; agent_log={2}" -f $enrollmentExitCode, $healthDetails, $agentLogDetails)
    }
    $healthJson = & $ctlExe --socket $controlAddress --json agent health
    if ($LASTEXITCODE -ne 0) { throw 'Could not read SysArmor Agent health after enrollment' }
    $health = ($healthJson -join [Environment]::NewLine) | ConvertFrom-Json
    $mode = if ($health.localStore) { $health.localStore.mode } else { $health.local_store.mode }
    if ($mode -ne 'managed') { throw 'SysArmor Agent did not reach managed mode' }
} finally {
    if (Test-Path -LiteralPath $tokenPath) { Remove-Item -LiteralPath $tokenPath -Force }
    $EnrollmentToken = ''
}

Write-Output 'SysArmor Windows ETW Agent enrolled and healthy'
