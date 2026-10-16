param([Parameter(Mandatory = $true)][string]$Archive)

$ErrorActionPreference = 'Stop'
$expectedSha256 = '__ARCHIVE_SHA256__'
$actualSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
if ($actualSha256 -ne $expectedSha256) { throw 'SysArmor Windows ETW archive SHA-256 mismatch' }
$stage = 'C:\ProgramData\SysArmor\Stage'
$unpack = Join-Path $stage 'unpacked-etw'
$program = 'C:\Program Files\SysArmor'
$agentHome = 'C:\ProgramData\SysArmor\Agent'
$rawDirectory = Join-Path $agentHome 'raw-etw'
$taskName = 'SysArmor-ETW-Agent'
$marker = Join-Path $agentHome 'installed-etw.sha256'
$collector = Join-Path $program 'sysarmor-windows-etw.exe'

New-Item -ItemType Directory -Force -Path $stage, $program, $agentHome, $rawDirectory | Out-Null
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
$installedHash = if (Test-Path -LiteralPath $marker) { (Get-Content -Raw -LiteralPath $marker).Trim() } else { '' }

if ($installedHash -ne $actualSha256 -or -not $task) {
    if ($task -and $task.State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName }
    if ($task) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
    if (Test-Path -LiteralPath $unpack) { Remove-Item -LiteralPath $unpack -Recurse -Force }
    Expand-Archive -LiteralPath $Archive -DestinationPath $unpack -Force
    Copy-Item -Path (Join-Path $unpack 'bin\*') -Destination $program -Recurse -Force

    $action = New-ScheduledTaskAction -Execute $collector -Argument ('--output-dir "' + $rawDirectory + '"')
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
}
elseif ($task.State -ne 'Running') {
    Start-ScheduledTask -TaskName $taskName
}

$ready = $false
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    $process = Get-Process -Name 'sysarmor-windows-etw' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.Equals($collector, [StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -First 1
    if ($process) { $ready = $true; break }
    Start-Sleep -Seconds 1
}
if (-not $ready) { throw 'SysArmor Windows ETW collector did not become ready' }

Set-Content -LiteralPath $marker -Value $actualSha256 -NoNewline
Remove-Item -LiteralPath $Archive -Force
if (Test-Path -LiteralPath $unpack) { Remove-Item -LiteralPath $unpack -Recurse -Force }
Write-Output 'SysArmor Windows ETW collector ready'
