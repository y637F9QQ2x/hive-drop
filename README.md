# HiveDrop

Process-private application hive staging primitive for local file transfer.
Writes arbitrary data to disk through a registry hive that is invisible to all
other processes (including EDR user-mode components), with file I/O attributed
to the System process (PID 4) rather than the calling process.

No administrative privileges required. No SeRestorePrivilege. No SeBackupPrivilege.

## How It Works

HiveDrop chains three undocumented or under-documented behaviors in the Windows
Configuration Manager (CM) to stage data on disk without direct file writes
attributable to the operator process.

### Step 1 - Process-Private Invisible Hive Namespace

`NtLoadKeyEx` is called with the flag combination
`REG_APP_HIVE (0x10) | REG_PROCESS_PRIVATE (0x20) | REG_HIVE_NO_RM (0x100)`.

- **REG_APP_HIVE** routes through `CmLoadDifferencingKey` ->
  `CmLoadAppKey`, which explicitly skips the `SeRestorePrivilege` check
  (the kernel tests bit 0x10 in the flags and bypasses the privilege gate).
  The hive mounts under `\Registry\A\{GUID}`, not under `HKLM` or `HKU`.
- **REG_PROCESS_PRIVATE** attaches the hive to the calling process's
  private hive list (`_EPROCESS.CmHiveListHead`). The namespace is visible
  *only* to the loading process. No other process, including EDR agents
  running in-process or as services, can enumerate or open these keys
  through `NtEnumerateKey`, `NtOpenKeyEx`, or `RegEnumKeyEx`.
- **REG_HIVE_NO_RM** disables the Resource Manager (transaction support),
  eliminating TxF-related telemetry.

The combined flag value `0x130` has no documented MSDN entry and is derived
from reverse engineering of `CmpCmdHiveOpen` and `CmLoadDifferencingKey` in
ntoskrnl.

### Step 2 - Big-Data Cell Format (Forensic Parser Evasion)

Payload data is written as a `REG_BINARY` value via `NtSetValueKey`. When the
value data size is >= 16,345 bytes (0x3FD9), the kernel's
`CmpSetValueDataNew` allocates big-data "db" cells instead of inline value
data. This threshold is checked against `HHIVE.StorageTypeCount` (offset
0xE0) >= 4 AND value size >= 0x3FD9.

Big-data cells split the value across multiple 16 KB data segments referenced
by an indirection table (the "db" cell). This is a hive format v1.5 feature
that most forensic hive parsers, including yarp, python-registry, and
several commercial forensic suites, do not fully implement. Parsers that
encounter big-data cells either skip the value, truncate it, or raise
errors, reducing post-incident forensic recovery of the staged payload.

The hive is constructed in memory as a minimal v1.5 hive (8192 bytes: 4096-byte
base block + one 4096-byte hbin containing a root key cell, security cell, and
free space) with `MajorVersion=1, MinorVersion=5` to enable big-data support.

### Step 3 - System-Attributed File Flush

After writing the value, `NtFlushKey` persists the dirty hive pages to the
backing file on disk. The kernel flush path executes:

```
NtFlushKey
  -> CmpFlushHive
    -> CmpAttachToRegistryProcess(&var)
      -> KeStackAttachProcess(CmpRegistryMachine, ...)
    -> [file I/O in System context]
    -> CmpDetachFromRegistryProcess(&var)
```

`CmpAttachToRegistryProcess` calls `KeStackAttachProcess` with
`CmpRegistryMachine` (the System process EPROCESS), context-switching the
I/O thread into PID 4. All resulting `IRP_MJ_WRITE` operations are
attributed to the System process, not the operator process.

Critically, the existing file handle (opened during `NtLoadKeyEx`) is
reused. **No new `IRP_MJ_CREATE` fires** for the output file at flush
time. Minifilter callbacks see a write from System to an already-open
handle, which is indistinguishable from normal registry flush activity.

## Usage

### Arguments

| Position | Type     | Description                                      |
|----------|----------|--------------------------------------------------|
| 1        | short    | Mode: `0` = stage, `1` = retrieve, `2` = cleanup |
| 2        | z-string | Backing file path (DOS path, e.g. `C:\Users\Public\cache.dat`) |
| 3        | binary   | Payload data (mode 0 only)                        |

### Cobalt Strike (inline-execute)

Stage a file:

```
# Read payload from local file, pack as: short(0) + string(path) + binary(data)
inline-execute /path/to/hive_drop.x64.o 0 C:\Users\Public\cache.dat <payload>
```

With a CNA aggressor script, the argument buffer is built as:

```cna
$handle = openf("/path/to/hive_drop.x64.o");
$data   = readb($handle, -1);
closef($handle);

$args = bof_pack($1, "zsb", 0, "C:\\Users\\Public\\cache.dat", $payload);
beacon_inline_execute($1, $data, "go", $args);
```

Retrieve:

```cna
$args = bof_pack($1, "zs", 1, "C:\\Users\\Public\\cache.dat");
beacon_inline_execute($1, $data, "go", $args);
```

Cleanup (delete backing file):

```cna
$args = bof_pack($1, "zs", 2, "C:\\Users\\Public\\cache.dat");
beacon_inline_execute($1, $data, "go", $args);
```

### COFFLoader64

```
COFFLoader64.exe go hive_drop.x64.o short:0 z:C:\Users\Public\cache.dat b:<payload_hex>
```

### cli4bofs

```
cli4bofs exec hive_drop.x64.o short:0 z:C:\Users\Public\cache.dat b:<payload_hex>
```

### Output

- Mode 0 (stage): prints `S <bytes_written>` on success.
- Mode 1 (retrieve): outputs the raw payload bytes, then prints `R <bytes_read>`.
- Mode 2 (cleanup): prints `C` on success.
- All errors print `eN: 0x<NTSTATUS>` with a numeric error code.

## OPSEC Profile

### ETW-TI Kernel Events Generated

**None.** The entire chain (NtLoadKeyEx, NtSetValueKey, NtFlushKey, NtUnloadKey2)
generates zero ETW-TI events. These registry operations do not have
corresponding `EtwTiLog*` instrumentation points in ntoskrnl. The initial
file creation via NtCreateFile/NtWriteFile also does not trigger ETW-TI
(file I/O is not instrumented by ETW-TI; it is covered by minifilters).

### Minifilter IRPs Generated

| IRP                | When                      | Context / Attribution       |
|--------------------|---------------------------|-----------------------------|
| `IRP_MJ_CREATE`    | Backing file creation     | Operator process            |
| `IRP_MJ_WRITE`     | Initial hive write        | Operator process            |
| `IRP_MJ_CLEANUP`   | File handle close         | Operator process            |
| `IRP_MJ_CREATE`    | Hive load (kernel reopen) | System (PID 4)              |
| `IRP_MJ_WRITE`     | NtFlushKey hive flush     | System (PID 4)              |
| `IRP_MJ_CREATE`    | Cleanup / NtDeleteFile    | Operator process (mode 2)   |

The initial file creation is visible to minifilters, but the file is created
as a normal file with `FILE_ATTRIBUTE_NORMAL`. The payload flush write is
attributed to System (PID 4). No `IRP_MJ_CREATE` fires at flush time
because the kernel reuses the existing hive file handle.

### Kernel Callbacks Triggered

- **CmRegisterCallbackEx**: Registry callbacks fire for `NtLoadKeyEx`,
  `NtSetValueKey`, `NtFlushKey`, `NtUnloadKey2`. However, the key path
  is under `\Registry\A\{GUID}` (application hive namespace), and the hive
  is process-private, so callback consumers in other processes cannot
  observe or enumerate the key operations.
- **PsSetCreateProcessNotifyRoutine**: Not triggered (no process creation).
- **ObRegisterCallbacks**: Fires for handle creation during `NtLoadKeyEx`
  (KEY_SET_VALUE or KEY_QUERY_VALUE access). Minimal access masks used.

### Handle Access Masks

| Handle Target   | Access Mask     | Purpose              |
|-----------------|-----------------|----------------------|
| File (create)   | GENERIC_WRITE \| SYNCHRONIZE | Write hive template |
| Registry key    | KEY_SET_VALUE (0x0002)  | Mode 0 (stage)      |
| Registry key    | KEY_QUERY_VALUE (0x0001) | Mode 1 (retrieve)  |

No process handles opened. No thread handles opened. Registry key handles
use minimum required access per mode.

### User-Mode Hook Evasion

All NT API calls are made via **indirect syscalls** with SSN resolution using
the Hell's Hall method (Tartarus Gate fallback). The `syscall; ret` gadget
is located within ntdll's `.text` section. **Return address spoofing** via
a trampoline in `spoof.h` ensures the call stack contains only legitimate
ntdll frames.

No DFR symbols (`NTDLL$Nt*`) in the COFF object. All module and export
resolution uses PEB walk with DJB2 hashing (zero string residue). The
`make verify` target confirms no sensitive strings remain in `.rdata` and
no CRT helper relocations are present.

### Known Detection Surface

- **Registry callback correlation**: An EDR with a kernel-mode registry
  callback could observe `NtLoadKeyEx` to `\Registry\A\*` followed by
  value writes and flush. However, app hive loads are routine (used by
  Windows Settings, UWP apps, etc.), and the PROCESS_PRIVATE flag prevents
  cross-process enumeration of the key path.
- **File creation timing**: The initial `IRP_MJ_CREATE` + `IRP_MJ_WRITE`
  of the 8192-byte hive template is visible. An analytic correlating small
  file creation immediately followed by `NtLoadKeyEx` on the same path
  could flag this. Mitigate by writing the hive template well in advance
  of the staging operation.
- **System-context writes to user-writable paths**: Minifilter analytics
  that flag System (PID 4) writing to user-profile directories could
  detect the flush. This is a low-fidelity signal due to legitimate
  registry flush activity.

### Known Sigma Rule Mappings

No known Sigma rules specifically target the `REG_APP_HIVE | REG_PROCESS_PRIVATE`
flag combination as of December 2026. The following adjacent rules may
produce low-confidence signals:

- `sysmon_registry_key_load` (Sysmon Event ID 12/13): Sysmon does
  **not** observe process-private hive operations from other processes.
  Only the loading process's own Sysmon instance (if present in-process)
  would see the event, which is not a standard deployment.
- File creation Sigma rules are generic and would require path-specific
  tuning to be actionable.

## Compatibility

Tested on:

- Windows 11 23H2 (Build 22631)
- Windows 11 24H2 (Build 26100)
- Windows 10 22H2 (Build 19045)
- Windows 11 Insider Preview (Build 29728)

Requires x64. The hive v1.5 big-data cell format is supported on all
Windows versions from Windows 8.1 / Server 2012 R2 onward. Application
hive support (`REG_APP_HIVE`) is available from Windows 8 onward.
`REG_PROCESS_PRIVATE` is available from Windows 10 1703 onward.

## Build

Requires MinGW-w64 (x86\_64-w64-mingw32-gcc).

```
cd src/hive-drop
make
```

Output: `hive_drop.x64.o`

OPSEC verification:

```
make verify
```

This checks for:
- CRT helper relocations (`__chkstk_ms`, division helpers)
- DFR symbols (`NTDLL$`, `KERNEL32$`, etc.)
- Sensitive plaintext strings in `.rdata`

Clean:

```
make clean
```

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
