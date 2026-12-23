# HiveDrop

Process-private application hive staging primitive for local file transfer.
Writes arbitrary data to disk through an application-hive namespace that other
processes cannot open by name (including EDR user-mode components). The flush
write runs with the calling thread attached to the Registry process rather than
through a file API call by the operator process.

No administrative privileges required. No SeRestorePrivilege. No SeBackupPrivilege.

## How It Works

HiveDrop chains three behaviors in the Windows Configuration Manager (CM) to
stage data on disk without a direct file write by the operator process at flush
time.

### Step 1 - Process-Private Invisible Hive Namespace

`NtLoadKeyEx` is called with the flag combination
`REG_APP_HIVE (0x10) | REG_PROCESS_PRIVATE (0x20) | REG_HIVE_NO_RM (0x100)`.

- **REG_APP_HIVE** routes through `CmLoadDifferencingKey` ->
  `CmLoadAppKey`, which explicitly skips the `SeRestorePrivilege` check
  (the kernel tests bit 0x10 in the flags and bypasses the privilege gate).
  The hive mounts under `\Registry\A\{GUID}`, not under `HKLM` or `HKU`.
- **REG_PROCESS_PRIVATE** means the hive cannot be mounted by any other
  process while it is in use (winnt.h). Name-based access is blocked by the
  `REG_APP_HIVE` namespace, not by this flag: no other process, including
  EDR agents running as services, can enumerate or open these keys through
  `NtEnumerateKey`, `NtOpenKeyEx`, or `RegEnumKeyEx`. The kernel still links
  the hive into the global active-hive list (`nt!CmpHiveListHead`), and
  kernel registry callbacks still receive every operation on it.
- **REG_HIVE_NO_RM** requests no KTM Resource Manager for the hive. For an
  application hive this has no effect: registry transactions are always
  disabled for app hives, so no `.blf` or `.regtrans-ms` files are created
  with or without the flag.

The three flags are public constants in the Windows SDK header `winnt.h`
(`REG_APP_HIVE`, `REG_PROCESS_PRIVATE`, `REG_HIVE_NO_RM`), each with a
Microsoft comment. The kernel path that handles the combined value `0x130`
was read in `CmLoadDifferencingKey` / `CmLoadAppKey` in ntoskrnl (build
26100).

### Step 2 - Big-Data Cell Format (Triage-Parser Gap)

Payload data is written as a `REG_BINARY` value via `NtSetValueKey`. When the
value data size is >= 16,345 bytes (0x3FD9), the kernel's
`CmpSetValueDataNew` allocates big-data "db" cells instead of a single data
cell. The function checks `HHIVE.Version` (the hive's minor format version,
read at offset 0xE0 in the build 26100 listings) >= 4 AND value size >=
0x3FD9.

Big-data cells split the value across 16,344-byte (0x3FD8) data segments
referenced by an indirection table (the "db" cell). This is a feature of hive
format v1.4 and later. Established hive parsers read it: regedit, Registry
Explorer, yarp and python-registry all detect the db signature and walk the
segment list. The gap is limited to triage parsers without db support (naive
or custom tools), which follow the vk cell's reference and read bytes that
begin with the db header instead of the payload.

The hive is constructed in memory as a minimal v1.5 hive (8192 bytes: 4096-byte
base block + one 4096-byte hbin containing a root key cell, security cell, and
free space) with `MajorVersion=1, MinorVersion=5` to enable big-data support.

### Step 3 - Registry-Process-Attributed File Flush

After writing the value, `NtFlushKey` persists the dirty hive data to the
hive's `.LOG1` and `.LOG2` logs and to the backing file on disk. The kernel
flush path executes:

```
NtFlushKey
  -> CmpAttachToRegistryProcess(&var)
    -> KeStackAttachProcess(CmpRegistryProcess+0x8, ...)
  -> CmpFlushHive(hive, 0)
  -> CmpDetachFromRegistryProcess(&var)
```

`CmpAttachToRegistryProcess` calls `KeStackAttachProcess` with the Registry
process EPROCESS (the pointer at `CmpRegistryProcess+0x8`), attaching the
calling thread to the address space of the Registry process. The Registry
process is a separate minimal process, not System and not PID 4. The thread
still belongs to the calling process, so the process an EDR reports for the
resulting `IRP_MJ_WRITE` operations depends on how the product resolves the
requestor of the I/O.

Critically, the existing file handle (opened during `NtLoadKeyEx`) is
reused. **No new `IRP_MJ_CREATE` fires** for the output file at flush
time. A minifilter sees kernel-mode writes to the already-open hive and log
files, the same path a normal registry flush takes.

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
| `IRP_MJ_CREATE`    | Hive load (kernel opens hive + `.LOG1`/`.LOG2`) | Kernel, during `NtLoadKeyEx` |
| `IRP_MJ_WRITE`     | NtFlushKey log/hive write | Kernel, thread attached to the Registry process |
| `IRP_MJ_CREATE`    | Cleanup / NtDeleteFile    | Operator process (mode 2)   |

The initial file creation is visible to minifilters, but the file is created
as a normal file with `FILE_ATTRIBUTE_NORMAL`. The payload flush write is a
kernel-mode write issued while the calling thread is attached to the Registry
process. No `IRP_MJ_CREATE` fires at flush time because the kernel reuses the
existing hive file handle.

### Kernel Callbacks Triggered

- **CmRegisterCallbackEx**: Kernel-mode registry callbacks receive every
  operation on the hive in full, application hives included (`NtLoadKeyEx`,
  `NtSetValueKey`, `NtFlushKey`, `NtUnloadKey2`). The process-private
  namespace does not hide these operations from a kernel registry callback;
  it only stops other processes from opening the keys by name.
  `RegNtPreSetValueKey` carries the value name, type, data and size.
- **PsSetCreateProcessNotifyRoutine**: Not triggered (no process creation).
- **ObRegisterCallbacks**: Not triggered. The object-manager callback API
  covers process, thread and desktop handle types, not registry key handles,
  and the chain opens no process or thread handle.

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
  callback can observe `NtLoadKeyEx` to `\Registry\A\*` followed by value
  writes and a flush; the process-private namespace does not hide this from a
  kernel callback. The signal is weak only because app hive loads are routine
  (Windows Settings, UWP apps), so it needs correlation with the write
  pattern against a baseline.
- **File creation timing**: The initial `IRP_MJ_CREATE` + `IRP_MJ_WRITE`
  of the 8192-byte hive template is visible. An analytic correlating small
  file creation immediately followed by `NtLoadKeyEx` on the same path
  could flag this. Mitigate by writing the hive template well in advance
  of the staging operation.
- **Kernel-mode writes to `regf` files in user-writable paths**: Minifilter
  analytics that flag kernel-mode writes to `regf` files and their `.LOG1`
  and `.LOG2` logs outside the usual hive locations could detect the flush.
  This is a low-fidelity signal, because legitimate application hives (the
  `settings.dat` files under `%LOCALAPPDATA%\Packages`) are flushed the same
  way.

### Known Sigma Rule Mappings

No known Sigma rules specifically target the `REG_APP_HIVE | REG_PROCESS_PRIVATE`
flag combination as of December 2026. The following adjacent rules may
produce low-confidence signals:

- `sysmon_registry_key_load` (Sysmon Event ID 12/13): Sysmon's registry
  events come from a kernel-mode callback (EID 12 key create/delete, EID 13
  value set, EID 14 key/value rename), so the process-private namespace does
  not hide the operations from it the way it hides them from a user-mode
  enumerator. Sysmon has no event type for security-descriptor writes.
- File creation Sigma rules are generic and would require path-specific
  tuning to be actionable.

## Compatibility

The kernel behavior described here was read statically on ntoskrnl build
26100, with a second static check against ntoskrnl 10.0.26100.10248 and its
public symbols. Absolute addresses and in-memory structure offsets differ
between servicing revisions of the same build; only the on-disk hive format
is fixed.

Requires x64. Big-data cells are a hive format v1.4 and later feature.
Application hives and the `\Registry\A` namespace (`REG_APP_HIVE`) have
existed since Windows Vista.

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
