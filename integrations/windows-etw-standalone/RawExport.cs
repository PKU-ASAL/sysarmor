using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.IO.Compression;
using System.Security.Cryptography;

namespace SysArmor.WindowsEtw;

internal sealed record RawExportBatch(
    [property: JsonPropertyName("cursor")] string Cursor,
    [property: JsonPropertyName("gap")] bool Gap,
    [property: JsonPropertyName("lines")] List<string> Lines);

internal sealed record PackedRawExportBatch(
    [property: JsonPropertyName("cursor")] string Cursor,
    [property: JsonPropertyName("gap")] bool Gap,
    [property: JsonPropertyName("payload")] string Payload,
    [property: JsonPropertyName("sha256")] string SHA256,
    [property: JsonPropertyName("line_count")] int LineCount);

internal static class RawExport
{
    private const int MaxPayloadBytes = 32 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    // The cursor names one collector-owned segment and the byte after its last
    // complete line. The caller persists it only after archiving all returned lines.
    public static RawExportBatch Read(string directory, string cursor, int limit)
    {
        if (limit < 1 || limit > 100_000) throw new ArgumentOutOfRangeException(nameof(limit));
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(directory);
        var files = new DirectoryInfo(directory).GetFiles("events-*.jsonl")
            .OrderBy(f => f.Name, StringComparer.Ordinal).ToArray();
        var lines = new List<string>();
        var cursorName = "";
        long cursorOffset = 0;
        var gap = false;
        if (cursor.Length > 0)
        {
            var marker = cursor.LastIndexOf('@');
            if (marker < 1 || !long.TryParse(cursor[(marker + 1)..], out cursorOffset) || cursorOffset < 0)
                throw new ArgumentException("Invalid ETW export cursor");
            cursorName = cursor[..marker];
            if (!cursorName.StartsWith("events-", StringComparison.Ordinal) ||
                !cursorName.EndsWith(".jsonl", StringComparison.Ordinal) ||
                Path.GetFileName(cursorName) != cursorName)
                throw new ArgumentException("Invalid ETW export cursor filename");
            if (!files.Any(f => f.Name == cursorName))
            {
                gap = true;
                cursorName = "";
                cursorOffset = 0;
            }
        }
        var outputCursor = cursorName.Length == 0 ? "" : $"{cursorName}@{cursorOffset}";
        var start = cursorName.Length == 0 ? 0 : Array.FindIndex(files, f => f.Name == cursorName);
        var payloadBytes = 128;
        for (var i = start; i < files.Length; i++)
        {
            var bytes = ReadAvailableSnapshot(files[i].FullName);
            var position = i == start && cursorName.Length > 0 ? cursorOffset : 0;
            if (position > bytes.LongLength)
            {
                gap = true;
                position = 0;
            }
            for (var at = (int)position; at < bytes.Length;)
            {
                var end = Array.IndexOf(bytes, (byte)'\n', at);
                if (end < 0) break; // The writer has not finished this line.
                var text = Encoding.UTF8.GetString(bytes, at, end - at).TrimEnd('\r');
                if (text.Length > 0)
                {
                    try { using var _ = JsonDocument.Parse(text); }
                    catch (JsonException) { break; }
                    var rowBytes = Encoding.UTF8.GetByteCount(JsonSerializer.Serialize(text, JsonOptions)) + 1;
                    if (payloadBytes + rowBytes > MaxPayloadBytes)
                    {
                        if (lines.Count == 0) throw new IOException("First ETW event exceeds export payload limit");
                        return new RawExportBatch(outputCursor, gap, lines);
                    }
                    lines.Add(text);
                    payloadBytes += rowBytes;
                }
                at = end + 1;
                outputCursor = $"{files[i].Name}@{at}";
                if (lines.Count == limit) return new RawExportBatch(outputCursor, gap, lines);
            }
        }
        return new RawExportBatch(outputCursor, gap, lines);
    }

    private static byte[] ReadAvailableSnapshot(string path)
    {
        // EventStore keeps its active segment open for append with FileShare.Read.
        // The reader must also share writes or Windows rejects the read even
        // though the writer permits readers. Copy only the length observed when
        // opening; Read() below discards any incomplete trailing line.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var snapshot = new MemoryStream();
        stream.CopyTo(snapshot);
        return snapshot.ToArray();
    }

    public static PackedRawExportBatch Pack(RawExportBatch batch)
    {
        if (batch.Lines.Count == 0)
            return new PackedRawExportBatch(batch.Cursor, batch.Gap, "", "", 0);

        var raw = Encoding.UTF8.GetBytes(string.Join('\n', batch.Lines) + "\n");
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
            gzip.Write(raw);

        var digest = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
        return new PackedRawExportBatch(batch.Cursor, batch.Gap, Convert.ToBase64String(output.ToArray()), digest, batch.Lines.Count);
    }
}
