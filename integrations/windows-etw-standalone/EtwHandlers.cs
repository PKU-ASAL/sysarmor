using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;

namespace SysArmor.WindowsEtw;

internal static partial class Program
{
        // 进程启动
        private static void OnProcessStart(ProcessTraceData data)
        {
            

            var json = BuildJson("Process/Start", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ImageFileName", EscapeString(data.ImageFileName) },
                { "CommandLine", EscapeString(data.CommandLine) },
                { "ParentID", data.ParentID },
                { "SessionID", data.SessionID },
                { "ExitStatus", data.ExitStatus },
                { "UniqueProcessKey", data.UniqueProcessKey.ToString("X") },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 进程停止
        private static void OnProcessStop(ProcessTraceData data)
        {
            

            var json = BuildJson("Process/Stop", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ImageFileName", EscapeString(data.ImageFileName) },
                { "ParentID", data.ParentID },
                { "ExitStatus", data.ExitStatus },
                { "SessionID", data.SessionID },
                { "UniqueProcessKey", data.UniqueProcessKey.ToString("X") },
                // 新增字段：进程注入和Rootkit检测关键
                { "DirectoryTableBase", FormatPointer(GetPayloadValue(data, "DirectoryTableBase", null)) },
                { "Flags", GetPayloadValue(data, "Flags", "None")?.ToString() ?? "None" }
            });

            EnqueueEvent(json);
        }

        // 镜像加载
        private static void OnImageLoad(ImageLoadTraceData data)
        {
            

            var json = BuildJson("Image/Load", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "FileName", EscapeString(data.FileName) },
                { "ImageBase", data.ImageBase.ToString("X") },
                { "ImageSize", data.ImageSize },
                { "ImageChecksum", data.ImageChecksum },
                { "TimeDateStamp", data.TimeDateStamp },
                { "DefaultBase", data.DefaultBase.ToString("X") },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 文件读取
        private static void OnFileIORead(FileIOReadWriteTraceData data)
        {
            if (string.IsNullOrEmpty(data.FileName) || data.FileName.Contains("EtwRTNT") ||
                IsOwnRawEventFile(data.ProcessID, data.FileName)) return;

            var json = BuildJson("FileIO/Read", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "FileName", EscapeString(data.FileName) },
                { "IoSize", data.IoSize },
                { "Offset", data.Offset },
                { "FileObject", data.FileObject.ToString("X") },
                { "FileKey", data.FileKey.ToString("X") },
                { "ThreadID", data.ThreadID },
                { "IrpPtr", FormatPointer(GetPayloadValue(data, "IrpPtr", null)) },
                { "IoFlags", GetPayloadValue(data, "IoFlags", 0) }
            });

            EnqueueEvent(json);
        }

        // 文件写入
        private static void OnFileIOWrite(FileIOReadWriteTraceData data)
        {
            if (string.IsNullOrEmpty(data.FileName) || data.FileName.Contains("EtwRTNT") ||
                IsOwnRawEventFile(data.ProcessID, data.FileName)) return;

            var json = BuildJson("FileIO/Write", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "FileName", EscapeString(data.FileName) },
                { "IoSize", data.IoSize },
                { "Offset", data.Offset },
                { "FileObject", data.FileObject.ToString("X") },
                { "FileKey", data.FileKey.ToString("X") },
                { "ThreadID", data.ThreadID },
                { "IrpPtr", FormatPointer(GetPayloadValue(data, "IrpPtr", null)) },
                { "IoFlags", GetPayloadValue(data, "IoFlags", 0) }
            });

            EnqueueEvent(json);
        }

        // TCP 发送
        private static void OnTcpIpSend(TcpIpSendTraceData data)
        {
            

            var json = BuildJson("TcpIp/Send", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "saddr", data.saddr.ToString() },
                { "daddr", data.daddr.ToString() },
                { "sport", data.sport },
                { "dport", data.dport },
                { "size", data.size },
                { "seqnum", data.seqnum },
                { "connid", data.connid.ToString("X") },
                { "ThreadID", data.ThreadID },
                // 新增字段：C2通信检测关键
                { "startime", GetPayloadValue(data, "startime", 0) },
                { "endtime", GetPayloadValue(data, "endtime", 0) }
            });

            EnqueueEvent(json);
        }

        // TCP 接收
        private static void OnTcpIpRecv(TcpIpTraceData data)
        {
            

            var json = BuildJson("TcpIp/Recv", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "saddr", data.saddr.ToString() },
                { "daddr", data.daddr.ToString() },
                { "sport", data.sport },
                { "dport", data.dport },
                { "size", data.size },
                { "seqnum", data.seqnum },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // TCP 连接
        private static void OnTcpIpConnect(TcpIpConnectTraceData data)
        {
            

            var json = BuildJson("TcpIp/Connect", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "saddr", data.saddr.ToString() },
                { "daddr", data.daddr.ToString() },
                { "sport", data.sport },
                { "dport", data.dport },
                { "mss", data.mss },
                { "sackopt", data.sackopt },
                { "tsopt", data.tsopt },
                { "wsopt", data.wsopt },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // TCP 接受
        private static void OnTcpIpAccept(TcpIpConnectTraceData data)
        {
            

            var json = BuildJson("TcpIp/Accept", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "saddr", data.saddr.ToString() },
                { "daddr", data.daddr.ToString() },
                { "sport", data.sport },
                { "dport", data.dport },
                { "mss", data.mss },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 注册表创建
        private static void OnRegistryCreate(RegistryTraceData data)
        {
            

            var json = BuildJson("Registry/Create", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "KeyName", EscapeString(data.KeyName) },
                { "KeyHandle", data.KeyHandle.ToString("X") },
                { "Status", data.Status },
                { "Index", data.Index },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 注册表打开
        private static void OnRegistryOpen(RegistryTraceData data)
        {
            

            var json = BuildJson("Registry/Open", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "KeyName", EscapeString(data.KeyName) },
                { "KeyHandle", data.KeyHandle.ToString("X") },
                { "Status", data.Status },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 注册表设置值
        private static void OnRegistrySetValue(RegistryTraceData data)
        {
            

            var json = BuildJson("Registry/SetValue", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "KeyName", EscapeString(data.KeyName) },
                { "ValueName", EscapeString(data.ValueName) },
                { "KeyHandle", data.KeyHandle.ToString("X") },
                { "Status", data.Status },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 注册表查询值
        private static void OnRegistryQueryValue(RegistryTraceData data)
        {
            

            var json = BuildJson("Registry/QueryValue", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "KeyName", EscapeString(data.KeyName) },
                { "ValueName", EscapeString(data.ValueName) },
                { "KeyHandle", data.KeyHandle.ToString("X") },
                { "Status", data.Status },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 注册表删除
        private static void OnRegistryDelete(RegistryTraceData data)
        {
            

            var json = BuildJson("Registry/Delete", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "KeyName", EscapeString(data.KeyName) },
                { "KeyHandle", data.KeyHandle.ToString("X") },
                { "Status", data.Status },
                { "ThreadID", data.ThreadID }
            });

            EnqueueEvent(json);
        }

        // 线程创建
        private static void OnThreadStart(ThreadTraceData data)
        {
            

            var json = BuildJson("Thread/Start", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ThreadID", data.ThreadID },
                { "StackBase", data.StackBase.ToString("X") },
                { "StackLimit", data.StackLimit.ToString("X") },
                { "UserStackBase", data.UserStackBase.ToString("X") },
                { "UserStackLimit", data.UserStackLimit.ToString("X") },
                { "StartAddr", data.StartAddr.ToString("X") },
                { "Win32StartAddr", data.Win32StartAddr.ToString("X") },
                { "TebBase", data.TebBase.ToString("X") }
            });

            EnqueueEvent(json);
        }

        // 线程停止
        private static void OnThreadStop(ThreadTraceData data)
        {
            

            var json = BuildJson("Thread/Stop", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ThreadID", data.ThreadID },
            });

            EnqueueEvent(json);
        }

        // 系统调用进入（增强版：添加 ROP 检测、调用栈、参数信息）
        private static void OnSyscallEnter(SysCallEnterTraceData data)
        {
            // 过滤无效事件（ProcessID 或 ThreadID 为 -1）
            if (data.ProcessID == -1 || data.ThreadID == -1)
            {
                return;  // 跳过无效的系统调用事件
            }
            
            

            var json = BuildJson("PerfInfo/SysClEnter", data, new Dictionary<string, object>
            {
                // 基础字段
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ThreadID", data.ThreadID },
                { "SysCallAddress", data.SysCallAddress.ToString("X") },
                
                // 关键字段：系统调用号（威胁检测核心）
                { "SysCallNr", GetPayloadValue(data, "SysCallNr", -1) },
                
                // ROP 攻击检测：返回地址
                { "ReturnAddress", FormatPointer(GetPayloadValue(data, "ReturnAddress", null)) },
                
                // 栈异常检测：用户模式调用栈
                { "UserStackBase", FormatPointer(GetPayloadValue(data, "UserStackBase", null)) },
                { "UserStackLimit", FormatPointer(GetPayloadValue(data, "UserStackLimit", null)) },
                
                // 栈异常检测：内核模式调用栈
                { "KernelStackBase", FormatPointer(GetPayloadValue(data, "KernelStackBase", null)) },
                { "KernelStackLimit", FormatPointer(GetPayloadValue(data, "KernelStackLimit", null)) },
                
                // 深度分析：系统调用参数
                { "Arg0", FormatPointer(GetPayloadValue(data, "Arg0", null)) },
                { "Arg1", FormatPointer(GetPayloadValue(data, "Arg1", null)) },
                { "Arg2", FormatPointer(GetPayloadValue(data, "Arg2", null)) },
                { "Arg3", FormatPointer(GetPayloadValue(data, "Arg3", null)) }
            });

            EnqueueEvent(json);
        }

        // ALPC 发送
        private static void OnALPCSend(ALPCSendMessageTraceData data)
        {
            

            var json = BuildJson("ALPC/Send", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ThreadID", data.ThreadID },
                { "MessageID", data.MessageID }
            });

            EnqueueEvent(json);
        }

        // ALPC 接收
        private static void OnALPCReceive(ALPCReceiveMessageTraceData data)
        {
            

            var json = BuildJson("ALPC/Receive", data, new Dictionary<string, object>
            {
                { "ProcessID", data.ProcessID },
                { "ProcessName", EscapeString(data.ProcessName) },
                { "ThreadID", data.ThreadID },
                { "MessageID", data.MessageID }
            });

            EnqueueEvent(json);
        }

}
