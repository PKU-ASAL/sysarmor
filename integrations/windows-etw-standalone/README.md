# Windows ETW standalone collector

This integration is the Windows-side ETW collector used by Sysbox libvirt guests. It runs inside Windows, records bounded raw ETW JSONL segments, and exports batches for CyberField's authenticated Windows ETW archive endpoint.

```text
Windows kernel ETW → sysarmor-windows-etw.exe → bounded raw JSONL files
CyberField observer → --export --packed → gzip + SHA-256 → observation archive
```

The collector remains an offline sensor and has no outbound network connection. This checkout also contains an optional, separate SysArmor Windows Agent backend that tails the collector's JSONL and forwards normalized events through the existing Manager protocols; see `../windows-managed/`. The managed Agent does not add network behavior to the collector.

## Optional managed Agent path

```text
Windows kernel ETW → collector JSONL → SysArmor Agent windows-etw backend
                                      → normalized telemetry → SysArmor Manager
```

The standalone CyberField archive path remains available: CyberField retrieves packed JSONL exports through guest execution. Both paths can read the same bounded local segments. The managed Agent is a separate Windows service and uses Manager enrollment, control, health, and telemetry protocols.

## Build and package

On a Windows build host with the .NET 8 SDK:

```powershell
./build.ps1
```

The script publishes a self-contained `win-x64` collector and writes `artifacts/sysarmor-windows-etw.zip`, with the executable under `bin/`. It also writes `artifacts/install-windows-etw.ps1` with the archive SHA-256 pinned into the installer. Copy those two generated artifacts to Sysbox's configured Windows ETW artifact directory.

Run the export contract check against the published executable:

```powershell
./test-packed-export.ps1 -Executable ./artifacts/publish/sysarmor-windows-etw.exe
```

## Runtime behavior

- The Windows ETW kernel session requires an elevated account. The Sysbox installer registers the collector as a `SYSTEM` startup task.
- Raw JSONL segments are bounded by file and total-size limits. Retention can remove old segments; an export cursor that has fallen behind reports `gap=true` so CyberField can reject incomplete evidence.
- Sysbox installs the collector with `--no-registry-read-events --no-registry-create-events --no-alpc-events`. High-volume file-read, thread start/stop, and system-call events are also disabled by default; Windows AD validation produced roughly 0.5 GiB of raw ETW data per VM in about 2.5 hours with those sources enabled. The default feed keeps process start/stop, image load, file writes, TCP/IP, and registry set-value/delete events. Enable `--include-file-read-events`, `--include-thread-events`, or `--include-syscall-events` only for a short lab capture when those signals are specifically needed.
- `--export --packed` returns `cursor`, `gap`, base64-encoded gzip `payload`, `sha256`, and `line_count`. SHA-256 covers the uncompressed UTF-8 JSONL bytes, including the final newline. This is the exact contract consumed by `cmd/cyberfield-vm-obs`.
- The collector has no outbound network connection. CyberField retrieves batches through Sysbox guest execution and submits them to the authenticated archive endpoint.
- Raw ETW records can contain process command lines, paths, and registry names; restrict access to the guest data directory and archive.

For a local export, run:

```powershell
& 'C:\Program Files\SysArmor\sysarmor-windows-etw.exe' --export --packed --output-dir 'C:\ProgramData\SysArmor\Agent\raw-etw' --limit 100
```
