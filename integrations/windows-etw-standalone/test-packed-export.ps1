param([Parameter(Mandatory = $true)][string]$Executable)

$ErrorActionPreference = 'Continue'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('sysarmor-etw-export-' + [Guid]::NewGuid().ToString('N'))
$rawDirectory = Join-Path $temp 'raw-etw'
$optionsDirectory = Join-Path $temp 'options-etw'
New-Item -ItemType Directory -Path $rawDirectory, $optionsDirectory -Force | Out-Null

try {
    $help = & $Executable --help 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $help -notmatch '--no-registry-read-events' -or $help -notmatch '--no-registry-create-events' -or $help -notmatch '--no-alpc-events' -or $help -notmatch '--include-file-read-events' -or $help -notmatch '--include-thread-events' -or $help -notmatch '--include-syscall-events') { throw 'collector help is missing event filter options' }

    & $Executable --output-dir $optionsDirectory --self-test --include-file-read-events --include-thread-events --include-syscall-events 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Get-ChildItem -LiteralPath $optionsDirectory -Filter 'events-*.jsonl' -File)) { throw 'collector event filter options were rejected by the parser' }

    $lines = 1..2000 | ForEach-Object {
        $event = [ordered]@{
            collector_id = 'test-collector'
            data_source = 'etw_windows'
            event_type = 'etw'
            message = [ordered]@{ EventName = "Process$_"; Padding = ('x' * 2048) }
        }
        $event | ConvertTo-Json -Compress -Depth 5
    }
    $raw = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n")
    [IO.File]::WriteAllBytes((Join-Path $rawDirectory 'events-20261016T000000000-1-0000.jsonl'), $raw)

    $output = & $Executable --export --packed --output-dir $rawDirectory --limit 100000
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
    $digest = ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash($actual))).Replace('-', '').ToLowerInvariant()
    if ($digest -ne $batch.sha256 -or [Convert]::ToBase64String($actual) -ne [Convert]::ToBase64String($raw)) { throw 'packed export content or checksum mismatch' }

    $emptyOutput = & $Executable --export --packed --output-dir $rawDirectory --cursor $batch.cursor --limit 100000
    if ($LASTEXITCODE -ne 0) { throw "cursor export exited with code $LASTEXITCODE" }
    $emptyBatch = ($emptyOutput -join "`n") | ConvertFrom-Json
    if ($emptyBatch.gap -or $emptyBatch.line_count -ne 0 -or $emptyBatch.cursor -ne $batch.cursor) { throw 'empty cursor export mismatch' }

    # Match EventStore's live segment: the collector keeps this file open for
    # append and permits readers, while the export reader must share writes too.
    $livePath = Join-Path $rawDirectory 'events-20261016T000000001-1-0001.jsonl'
    $liveStream = [IO.FileStream]::new($livePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $liveWriter = [IO.StreamWriter]::new($liveStream, [Text.UTF8Encoding]::new($false))
    try {
        $liveLine = '{"collector_id":"live-test-collector","data_source":"etw_windows","event_type":"etw","message":{"EventName":"LiveProcessStart"}}'
        $liveWriter.WriteLine($liveLine)
        $liveWriter.Flush()
        $liveOutput = & $Executable --export --packed --output-dir $rawDirectory --cursor $batch.cursor --limit 100000
        if ($LASTEXITCODE -ne 0) { throw "live-segment export exited with code $LASTEXITCODE" }
        $liveBatch = ($liveOutput -join "`n") | ConvertFrom-Json
        if ($liveBatch.gap -or $liveBatch.line_count -ne 1 -or -not $liveBatch.cursor -or -not $liveBatch.cursor.StartsWith('events-20261016T000000001-1-0001.jsonl@')) { throw 'live-segment export metadata mismatch' }

        $liveCompressed = [Convert]::FromBase64String($liveBatch.payload)
        $liveInput = [IO.MemoryStream]::new($liveCompressed)
        $liveGzip = [IO.Compression.GZipStream]::new($liveInput, [IO.Compression.CompressionMode]::Decompress)
        $liveExpanded = [IO.MemoryStream]::new()
        $liveGzip.CopyTo($liveExpanded)
        $liveGzip.Dispose(); $liveInput.Dispose()
        $liveActual = [Text.Encoding]::UTF8.GetString($liveExpanded.ToArray()).TrimEnd("`n", "`r")
        $liveExpanded.Dispose()
        $liveRecord = $liveActual | ConvertFrom-Json
        if ($liveRecord.collector_id -ne 'live-test-collector' -or $liveRecord.message.EventName -ne 'LiveProcessStart') { throw 'live-segment export content mismatch' }
    }
    finally {
        $liveWriter.Dispose()
    }

    Write-Output 'Packed ETW export contract passed'
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
