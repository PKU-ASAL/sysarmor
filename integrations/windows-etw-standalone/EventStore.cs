using System.Text;

namespace SysArmor.WindowsEtw;

internal sealed class EventStore : IDisposable
{
    private readonly string directory;
    private readonly long maxFileBytes;
    private readonly long maxTotalBytes;
    private StreamWriter? writer;
    private long currentBytes;
    private int segment;
    private int pendingFlush;
    private DateTime lastFlush = DateTime.UtcNow;

    public string CurrentFile { get; private set; } = "";

    public EventStore(string directory, long maxFileBytes, long maxTotalBytes)
    {
        this.directory = directory;
        this.maxFileBytes = maxFileBytes;
        this.maxTotalBytes = maxTotalBytes;
        Directory.CreateDirectory(directory);
        OpenNextFile();
        EnforceRetention();
    }

    public string LoadOrCreateCollectorID()
    {
        var path = Path.Combine(directory, ".collector-id");
        if (File.Exists(path)) return File.ReadAllText(path).Trim();
        var id = $"etw-{Guid.NewGuid():N}";
        try { File.WriteAllText(path, id, Encoding.UTF8); }
        catch (IOException) when (File.Exists(path)) { return File.ReadAllText(path).Trim(); }
        return id;
    }

    public void Append(string json)
    {
        var rowBytes = Encoding.UTF8.GetByteCount(json) + 1;
        if (rowBytes > maxFileBytes)
            throw new IOException($"ETW event exceeds maximum segment size: {rowBytes} bytes");
        if (currentBytes + rowBytes > maxFileBytes)
        {
            writer!.Dispose();
            OpenNextFile();
            EnforceRetention();
        }
        writer!.WriteLine(json);
        currentBytes += rowBytes;
        if (++pendingFlush >= 256 || DateTime.UtcNow - lastFlush >= TimeSpan.FromSeconds(1))
        {
            writer.Flush();
            pendingFlush = 0;
            lastFlush = DateTime.UtcNow;
        }
    }

    public void Flush()
    {
        if (pendingFlush == 0) return;
        writer!.Flush();
        pendingFlush = 0;
        lastFlush = DateTime.UtcNow;
    }

    private void OpenNextFile()
    {
        while (true)
        {
            var name = $"events-{DateTime.UtcNow:yyyyMMddTHHmmssfff}-{Environment.ProcessId}-{segment++:D4}.jsonl";
            var path = Path.Combine(directory, name);
            try
            {
                var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 65536);
                writer = new StreamWriter(stream, new UTF8Encoding(false));
                CurrentFile = path;
                currentBytes = 0;
                pendingFlush = 0;
                return;
            }
            catch (IOException) when (File.Exists(path)) { }
        }
    }

    private void EnforceRetention()
    {
        var files = new DirectoryInfo(directory).GetFiles("events-*.jsonl")
            .OrderBy(file => file.CreationTimeUtc).ToList();
        var total = files.Sum(file => file.Length);
        foreach (var file in files)
        {
            if (total <= maxTotalBytes) break;
            if (string.Equals(file.FullName, CurrentFile, StringComparison.OrdinalIgnoreCase)) continue;
            var length = file.Length;
            file.Delete();
            total -= length;
            Console.Error.WriteLine($"Retention removed {file.Name}");
        }
    }

    public void Dispose() => writer?.Dispose();
}
