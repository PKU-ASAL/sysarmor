namespace SysArmor.WindowsEtw;

internal sealed class Options
{
    public const string Usage = "Usage: sysarmor-windows-etw [--output-dir ABSOLUTE_LOCAL_PATH] [--collector-id ID] [--queue-size N] [--max-file-mib N] [--max-total-mib N] [--no-registry-read-events] [--no-registry-create-events] [--no-alpc-events] [--include-file-read-events] [--include-thread-events] [--include-syscall-events] [--stdout] [--self-test] | --export [--packed] [--cursor FILE@OFFSET] [--limit N]";

    public string OutputDirectory { get; private set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "SysArmor", "Agent", "events");
    public string? CollectorID { get; private set; }
    public int QueueSize { get; private set; } = 50_000;
    public long MaxFileBytes { get; private set; } = 16L << 20;
    public long MaxTotalBytes { get; private set; } = 512L << 20;
    public bool IncludeRegistryReadEvents { get; private set; } = true;
    public bool IncludeRegistryCreateEvents { get; private set; } = true;
    public bool IncludeAlpcEvents { get; private set; } = true;
    public bool IncludeFileReadEvents { get; private set; }
    public bool IncludeThreadEvents { get; private set; }
    public bool IncludeSyscallEvents { get; private set; }
    public bool SelfTest { get; private set; }
    public bool Export { get; private set; }
    public bool PackedExport { get; private set; }
    public string Cursor { get; private set; } = "";
    public int ExportLimit { get; private set; } = 100_000;
    public bool Stdout { get; private set; }
    public bool Help { get; private set; }

    public static Options Parse(string[] args)
    {
        var options = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] is "--help" or "-h") { options.Help = true; return options; }
            if (args[i] == "--self-test") { options.SelfTest = true; continue; }
            if (args[i] == "--export") { options.Export = true; continue; }
            if (args[i] == "--packed") { options.PackedExport = true; continue; }
            if (args[i] == "--stdout") { options.Stdout = true; continue; }
            if (args[i] == "--no-registry-read-events") { options.IncludeRegistryReadEvents = false; continue; }
            if (args[i] == "--no-registry-create-events") { options.IncludeRegistryCreateEvents = false; continue; }
            if (args[i] == "--no-alpc-events") { options.IncludeAlpcEvents = false; continue; }
            if (args[i] == "--include-file-read-events") { options.IncludeFileReadEvents = true; continue; }
            if (args[i] == "--include-thread-events") { options.IncludeThreadEvents = true; continue; }
            if (args[i] == "--include-syscall-events") { options.IncludeSyscallEvents = true; continue; }
            if (i + 1 >= args.Length) throw new ArgumentException($"Missing value for {args[i]}. {Usage}");
            var value = args[++i];
            switch (args[i - 1])
            {
                case "--output-dir": options.OutputDirectory = value; break;
                case "--collector-id": options.CollectorID = value; break;
                case "--queue-size": options.QueueSize = ParseInt(value, 1, 1_000_000); break;
                case "--max-file-mib": options.MaxFileBytes = ParseInt(value, 1, 1024) * 1048576L; break;
                case "--max-total-mib": options.MaxTotalBytes = ParseInt(value, 1, 10240) * 1048576L; break;
                case "--cursor": options.Cursor = value; break;
                case "--limit": options.ExportLimit = ParseInt(value, 1, 100_000); break;
                default: throw new ArgumentException($"Unknown option {args[i - 1]}. {Usage}");
            }
        }
        if (!Path.IsPathFullyQualified(options.OutputDirectory) || options.OutputDirectory.StartsWith(@"\\"))
            throw new ArgumentException("--output-dir must be an absolute local path");
        if (options.MaxTotalBytes < options.MaxFileBytes)
            throw new ArgumentException("--max-total-mib must be at least --max-file-mib");
        if (options.Export && (options.SelfTest || options.Stdout))
            throw new ArgumentException("--export cannot be combined with --self-test or --stdout");
        if (options.PackedExport && !options.Export)
            throw new ArgumentException("--packed requires --export");
        if (options.CollectorID != null &&
            (options.CollectorID.Length == 0 || options.CollectorID.Length > 128 ||
             options.CollectorID.Any(char.IsControl)))
            throw new ArgumentException("--collector-id must have 1 to 128 printable characters");
        return options;
    }

    private static int ParseInt(string value, int min, int max)
    {
        if (!int.TryParse(value, out var parsed) || parsed < min || parsed > max)
            throw new ArgumentException($"Expected integer between {min} and {max}, got {value}");
        return parsed;
    }
}
