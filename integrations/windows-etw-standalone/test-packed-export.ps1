param([Parameter(Mandatory = $true)][string]$Executable)

$ErrorActionPreference = 'Stop'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('sysarmor-etw-export-' + [Guid]::NewGuid().ToString('N'))
$rawDirectory = Join-Path $temp 'raw-etw'
New-Item -ItemType Directory -Path $rawDirectory -Force | Out-Null

try {
    $lines = @(
        '{"collector_id":"test-collector","data_source":"etw_windows","event_type":"etw","message":{"EventName":"ProcessStart"}}',
        '{"collector_id":"test-collector","data_source":"etw_windows","event_type":"etw","message":{"EventName":"ProcessStop"}}'
    )
    $raw = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n")
    [IO.File]::WriteAllBytes((Join-Path $rawDirectory 'events-20261016T000000000-1-0000.jsonl'), $raw)

    $output = & $Executable --export --packed --output-dir $rawDirectory --limit 10
    if ($LASTEXITCODE -ne 0) { throw "packed export exited with code $LASTEXITCODE" }
    $batch = ($output -join "`n") | ConvertFrom-Json
    if ($batch.gap -or $batch.line_count -ne $lines.Count -or -not $batch.cursor) { throw 'packed export metadata mismatch' }

    $compressed = [Convert]::FromBase64String($batch.payload)
    $input = [IO.MemoryStream]::new($compressed)
    $gzip = [IO.Compression.GZipStream]::new($input, [IO.Compression.CompressionMode]::Decompress)
    $expanded = [IO.MemoryStream]::new()
    $gzip.CopyTo($expanded)
    $gzip.Dispose(); $input.Dispose()
    $actual = $expanded.ToArray(); $expanded.Dispose()
    $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($actual)).ToLowerInvariant()
    if ($digest -ne $batch.sha256 -or [Convert]::ToBase64String($actual) -ne [Convert]::ToBase64String($raw)) { throw 'packed export content or checksum mismatch' }

    $emptyOutput = & $Executable --export --packed --output-dir $rawDirectory --cursor $batch.cursor --limit 10
    if ($LASTEXITCODE -ne 0) { throw "cursor export exited with code $LASTEXITCODE" }
    $emptyBatch = ($emptyOutput -join "`n") | ConvertFrom-Json
    if ($emptyBatch.gap -or $emptyBatch.line_count -ne 0 -or $emptyBatch.cursor -ne $batch.cursor) { throw 'empty cursor export mismatch' }
    Write-Output 'Packed ETW export contract passed'
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
