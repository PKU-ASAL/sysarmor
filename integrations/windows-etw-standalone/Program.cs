using System.Collections.Concurrent;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace SysArmor.WindowsEtw;

internal static partial class Program
{
    private static readonly Dictionary<string, int> EventTypeMap = new()
    {
        ["Process/Start"] = 1001, ["Process/Stop"] = 1002,
        ["Image/Load"] = 2001,
        ["FileIO/Read"] = 3001, ["FileIO/Write"] = 3002,
        ["TcpIp/Send"] = 4001, ["TcpIp/Recv"] = 4002,
        ["TcpIp/Connect"] = 4003, ["TcpIp/Accept"] = 4004,
        ["Thread/Start"] = 5001, ["Thread/Stop"] = 5002,
        ["Registry/Create"] = 6001, ["Registry/Open"] = 6002,
        ["Registry/SetValue"] = 6003, ["Registry/QueryValue"] = 6004,
        ["Registry/Delete"] = 6005, ["PerfInfo/SysClEnter"] = 7001,
        ["ALPC/Send"] = 8001, ["ALPC/Receive"] = 8002,
    };

    private static readonly Dictionary<string, string> BehaviorMap = new()
    {
        ["Process/Start"] = "process.exec",
        ["Process/Stop"] = "process.exit",
        ["FileIO/Read"] = "file.read",
        ["FileIO/Write"] = "file.write",
        ["TcpIp/Connect"] = "network.connect",
    };

    private static BlockingCollection<string>? eventQueue;
    private static TraceEventSession? kernelSession;
    private static string collectorID = "";
    private static long totalEvents;
    private static long writtenEvents;
    private static long droppedEvents;
    private static Exception? writerError;
    private static string collectorRawEventDirectory = "";

    private static int Main(string[] args)
    {
        try
        {
            var options = Options.Parse(args);
            if (options.Help)
            {
                Console.Error.WriteLine(Options.Usage);
                return 0;
            }
            if (!OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException("Windows ETW requires Windows.");

            if (options.Export)
            {
                var batch = RawExport.Read(options.OutputDirectory, options.Cursor, options.ExportLimit);
                object result = options.PackedExport ? RawExport.Pack(batch) : batch;
                Console.Out.WriteLine(JsonSerializer.Serialize(result,
                    new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
                return 0;
            }

            collectorRawEventDirectory = Path.GetFullPath(options.OutputDirectory).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            using var store = new EventStore(options.OutputDirectory, options.MaxFileBytes, options.MaxTotalBytes);
            collectorID = options.CollectorID ?? store.LoadOrCreateCollectorID();
            eventQueue = new BlockingCollection<string>(options.QueueSize);

            if (options.SelfTest)
            {
                var sample = JsonSerializer.Serialize(new
                {
                    collector_id = collectorID, event_type = "etw", data_source = "etw_windows",
                    timestamp = DateTimeOffset.UtcNow, message = new { EventName = "SelfTest" }
                });
                store.Append(sample);
                if (options.Stdout)
                {
                    store.Flush();
                    Console.Out.WriteLine(sample);
                }
                Console.Error.WriteLine($"Self-test event written to {store.CurrentFile}");
                return 0;
            }

            var writer = new Thread(() => WriteEvents(store, options.Stdout)) { IsBackground = true, Name = "SysArmorEtwLocalWriter" };
            writer.Start();
            try
            {
                using var session = new TraceEventSession(KernelTraceEventParser.KernelSessionName);
                kernelSession = session;
                session.StopOnDispose = true;
                Console.CancelKeyPress += (_, e) => { e.Cancel = true; session.Stop(); };
                Subscribe(session, options.IncludeRegistryReadEvents, options.IncludeRegistryCreateEvents, options.IncludeAlpcEvents,
                    options.IncludeFileReadEvents, options.IncludeThreadEvents, options.IncludeSyscallEvents);
                Console.Error.WriteLine($"SysArmor ETW standalone: collecting to {options.OutputDirectory}");
                session.Source.Process();
            }
            finally
            {
                kernelSession = null;
                eventQueue.CompleteAdding();
                writer.Join();
            }
            if (writerError != null)
                throw new IOException("Local ETW storage failed", writerError);
            Console.Error.WriteLine($"Collected={Interlocked.Read(ref totalEvents)} Written={Interlocked.Read(ref writtenEvents)} Dropped={Interlocked.Read(ref droppedEvents)}");
            return droppedEvents == 0 ? 0 : 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"SysArmor ETW standalone: {ex.Message}");
            return 1;
        }
    }

    private static void Subscribe(
        TraceEventSession session,
        bool includeRegistryReadEvents,
        bool includeRegistryCreateEvents,
        bool includeAlpcEvents,
        bool includeFileReadEvents,
        bool includeThreadEvents,
        bool includeSyscallEvents)
    {
        var keywords =
            KernelTraceEventParser.Keywords.ImageLoad |
            KernelTraceEventParser.Keywords.Process |
            KernelTraceEventParser.Keywords.FileIOInit |
            KernelTraceEventParser.Keywords.NetworkTCPIP |
            KernelTraceEventParser.Keywords.Registry;
        if (includeThreadEvents)
            keywords |= KernelTraceEventParser.Keywords.Thread;
        if (includeSyscallEvents)
            keywords |= KernelTraceEventParser.Keywords.SystemCall;
        if (includeAlpcEvents)
            keywords |= KernelTraceEventParser.Keywords.AdvancedLocalProcedureCalls;
        session.EnableKernelProvider(keywords);

        var kernel = session.Source.Kernel;
        kernel.ProcessStart += OnProcessStart;
        kernel.ProcessStop += OnProcessStop;
        kernel.ImageLoad += OnImageLoad;
        if (includeFileReadEvents)
            kernel.FileIORead += OnFileIORead;
        kernel.FileIOWrite += OnFileIOWrite;
        kernel.TcpIpSend += OnTcpIpSend;
        kernel.TcpIpRecv += OnTcpIpRecv;
        kernel.TcpIpConnect += OnTcpIpConnect;
        kernel.TcpIpAccept += OnTcpIpAccept;
        if (includeRegistryCreateEvents)
            kernel.RegistryCreate += OnRegistryCreate;
        if (includeRegistryReadEvents)
            kernel.RegistryOpen += OnRegistryOpen;
        kernel.RegistrySetValue += OnRegistrySetValue;
        if (includeRegistryReadEvents)
            kernel.RegistryQueryValue += OnRegistryQueryValue;
        kernel.RegistryDelete += OnRegistryDelete;
        if (includeThreadEvents)
        {
            kernel.ThreadStart += OnThreadStart;
            kernel.ThreadStop += OnThreadStop;
        }
        if (includeSyscallEvents)
            kernel.PerfInfoSysClEnter += OnSyscallEnter;
        if (includeAlpcEvents)
        {
            kernel.ALPCSendMessage += OnALPCSend;
            kernel.ALPCReceiveMessage += OnALPCReceive;
        }
    }

    // Avoid recursive events from writing this collector's own raw segments.
    // Other processes and other files retain normal FileIO visibility.
    private static bool IsOwnRawEventFile(int processId, string fileName) =>
        processId == Environment.ProcessId &&
        fileName.StartsWith(collectorRawEventDirectory, StringComparison.OrdinalIgnoreCase) &&
        Path.GetFileName(fileName).StartsWith("events-", StringComparison.OrdinalIgnoreCase) &&
        fileName.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase);

    private static string BuildJson(string eventName, TraceEvent data, Dictionary<string, object> fields)
    {
        var message = new Dictionary<string, object>(fields)
        {
            ["EventName"] = eventName,
            ["EventID"] = EventTypeMap.TryGetValue(eventName, out var id) ? id : 9999,
            ["Task"] = (int)data.Task,
            ["TaskName"] = data.TaskName,
            ["Opcode"] = (int)data.Opcode,
            ["OpcodeName"] = data.OpcodeName,
            ["EventSignature"] = $"{(int)data.Task}_{(int)data.Opcode}",
            ["TimeStampRelativeMSec"] = data.TimeStampRelativeMSec,
            ["ProviderName"] = data.ProviderName,
            ["ProviderGuid"] = data.ProviderGuid.ToString(),
            ["Version"] = data.Version,
            ["PointerSize"] = data.PointerSize,
        };
        return JsonSerializer.Serialize(new
        {
            collector_id = collectorID,
            event_type = "etw",
            data_source = "etw_windows",
            timestamp = data.TimeStamp.ToUniversalTime(),
            behavior = BehaviorMap.GetValueOrDefault(eventName),
            message,
        });
    }

    private static void EnqueueEvent(string json)
    {
        Interlocked.Increment(ref totalEvents);
        try
        {
            if (eventQueue?.TryAdd(json) != true)
                Interlocked.Increment(ref droppedEvents);
        }
        catch (InvalidOperationException)
        {
            Interlocked.Increment(ref droppedEvents);
        }
    }

    private static void WriteEvents(EventStore store, bool forwardToStdout)
    {
        try
        {
            while (!eventQueue!.IsCompleted)
            {
                if (eventQueue.TryTake(out var row, 1000))
                {
                    store.Append(row);
                    if (forwardToStdout)
                    {
                        store.Flush();
                        Console.Out.WriteLine(row);
                    }
                    Interlocked.Increment(ref writtenEvents);
                }
                else
                {
                    store.Flush();
                }
            }
            store.Flush();
        }
        catch (Exception ex)
        {
            writerError = ex;
            Console.Error.WriteLine($"Local ETW storage error: {ex.Message}");
            try { kernelSession?.Stop(); } catch (Exception stopError) { Console.Error.WriteLine(stopError.Message); }
        }
    }

    private static string EscapeString(string? value) => value ?? "";

    private static string FormatPointer(object? value) => value switch
    {
        ulong n => $"0x{n:X16}", long n => $"0x{n:X16}",
        uint n => $"0x{n:X8}", int n => $"0x{n:X8}",
        IntPtr n => $"0x{n.ToInt64():X16}",
        _ => value?.ToString() ?? "0x0",
    };

    private static object GetPayloadValue(TraceEvent data, string fieldName, object? defaultValue)
    {
        try { return data.PayloadByName(fieldName) ?? defaultValue ?? ""; }
        catch (ArgumentException) { return defaultValue ?? ""; }
    }
}
