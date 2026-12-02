# 02 — Ring-0 Callbacks, Detection Checks, DMA/HWID & EAC-EOS Comparison

## 1. Complete Detection Surface & Check Mechanics

BattlEye's detection architecture distributes checks across **`BE.dll`** (in-game usermode), **`BEService.exe`** (privileged usermode service), and **`BEDaisy.sys`** (ring-0 driver).

```mermaid
flowchart TB
    subgraph User["BE.dll (In-Game, Direct Syscalls)"]
        U_MEM["TEB/PEB & Stack Bounds (0x180008b57, int 0x29)"]
        U_DBG["NtGlobalFlag & Heap Flags (0x18000a9dc/f8)"]
        U_SYS["Direct Syscalls (0x180001c5f, 0x1800209a9)"]
        U_WIN["Window / Overlay / Process / Module Scans"]
    end

    subgraph Svc["BEService.exe (SYSTEM)"]
        S_PRE["Test-Signing & Kernel Debug Gate"]
        S_SIP["WinTrust / CryptSIP Binary Verification"]
        S_PIPE["\\.\pipe\BattlEye <-> BE.dll Framing"]
    end

    subgraph Ring0["BEDaisy.sys (Ring-0, 39.9 MB XMM VM)"]
        K_OB["ObRegisterCallbacks (Handle Strip)"]
        K_PS["Ps* Process / Thread / Image Notifies"]
        K_STK["ZwSuspendThread + ZwGetContextThread Stack Walk"]
        K_MEM["NtReadVirtualMemory / ZwProtectVirtualMemory / VAD"]
        K_FLT["FltRegisterFilter (File & Image Monitoring)"]
        K_HV["355x VMCALL, 367x VMREAD, 729x RDTSC/P, 604x RDMSR"]
    end

    User --> S_PIPE --> Svc --> Ring0
    Svc -->|"SHA-512 / LibTomMath Reports"| Cloud["%S1.battleye.com"]
```

---

## 2. Usermode Checks (`BE.dll` + `BEService.exe`)

| Check | Location / Mechanism | What It Inspects & Evasion Surface |
| :--- | :--- | :--- |
| **Test-Signing & KD Pre-Flight** | `BEService.exe` (`0x14003d448`, `0x14003d470`) | Queries `SystemCodeIntegrityInformation` (`0x67`) and `SystemKernelDebuggerInformation` (`0x23`); refuses launch with `Windows Test-Signing Mode not supported` or `Kernel Debugging enabled`. |
| **Authenticode / Catalog Verify** | `BEService.exe` (`0x14004dbf0`) | Uses `WINTRUST.DLL` (`CryptSIPVerifyIndirectData`, `CryptSIPDllVerifyIndirectData`) to validate `BE.dll` (`BE.dll.sig`, RSA-4096) and loaded modules. |
| **Stack Pivot / Thread Hijack Guard** | `BE.dll` (`0x180008b57`) | Reads `gs:[0x30]` (`TEB.StackBase` / `TEB.StackLimit`) and verifies `[rcx+0x98]` falls within stack bounds; triggers `__fastfail(0xd)` (`int 0x29`) on mismatch. |
| **PEB Anti-Debug** | `BE.dll` (`0x18000a9dc`, `0x18000a9f8`) | Checks `PEB->NtGlobalFlag` (`+0xBC`, bit 8) and `PEB->ProcessHeap->Flags` (`+0x08 >> 31`). |
| **Direct Syscall Memory/Process Queries** | `BE.dll` (`0x180001c5f`, `0x1800209a9`) | Executes `syscall` directly inside obfuscated stubs, bypassing usermode `ntdll.dll` hooks for virtual memory, thread, and handle enumeration. |
| **CPU Vendor & Stepping** | `BE.dll` (`0x180004340`) | Executes `CPUID` leaf `0` (`GenuineIntel`) and leaf `1` (`eax & 0xfff3ff0`) to fingerprint CPU topology and detect spoofed/virtualized environments. |
| **Dynamic Module Streaming** | `BE.dll` (`BEClient2.dll`) | Receives server-pushed scan modules (`cdn.battleye.com`) over `\\.\pipe\BattlEye` to run signature, window, and overlay checks without updating `BE.dll` on disk. |

---

## 3. Ring-0 Checks (`BEDaisy.sys`)

### 3.1 Handle, Process, Thread & Stack-Walk Checks
- **`ObRegisterCallbacks`:** Strips `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`, `PROCESS_DUP_HANDLE`, and `THREAD_SET_CONTEXT` / `THREAD_GET_CONTEXT` on protected game handles; logs unauthorized openers.
- **Process / Thread / Image Notifies:** Monitors `PsSetCreateProcessNotifyRoutineEx`, `PsSetCreateThreadNotifyRoutine`, and `PsSetLoadImageNotifyRoutine` for unbacked thread start addresses and blacklisted drivers.
- **Active Thread Stack Walking (`0x14167e9d8`):** Uses dynamically resolved `ZwSuspendThread` (`0x140027120`) and `ZwGetContextThread` (plus `RtlPcToFileHeader`, its sole static import) to freeze threads, unwind `RIP`/return addresses, and flag frames executing outside `PsLoadedModuleList` / `PEB->Ldr`.
- **NMI / APC Thread Probing:** Issues kernel NMIs / APCs across cores to capture executing `RIP` values of hidden system threads (e.g., manual-mapped cheat driver worker threads).

### 3.2 Memory, VAD & Pool Scanning
- **Virtual Memory & Protection:** `.rdata` exposes `NtReadVirtualMemory`, `NtWriteVirtualMemory`, and `ZwProtectVirtualMemory` for kernel-side reads of protected/remote processes and detection of `PAGE_EXECUTE_READWRITE` (`RWX`) or unbacked `RX` VAD allocations.
- **BigPool & Kernel Driver Enumeration:** Scans `SystemBigPoolInformation`, `MmUnloadedDrivers`, and `PiDDBCacheTable` for leftover `kdmapper` / BYOVD allocations and unlinked driver images.

### 3.3 File-System Minifilter (`FltRegisterFilter`)
- `.rdata` contains `FltRegisterFilter`, `FltUnregisterFilter`, `FltStartFiltering`, `FltGetFileNameInformation`, `FltReleaseFileNameInformation`, `FltQueryInformationFile`, and `FltGetRequestorProcess`.
- Monitors file/image opens and renames targeting protected game directories and driver paths, attributing requests via `FltGetRequestorProcess`.

### 3.4 Hypervisor, MSR, Cache & Timing Probes (`.text` / `0x31000` Census)
Static opcode scan of `BEDaisy.sys` (`40.0` MB) confirms an extraordinarily dense hardware/hypervisor probe surface inside the `0x31000` VM section:

| Instruction | Count | Detection Purpose |
| :--- | ---: | :--- |
| `VMCALL` (`0F 01 C1`) | **355** | Probes hypervisor presence / known HV backdoor magic values. |
| `VMREAD` (`0F 78`) | **367** | Tests VMCS read behavior / privilege-fault handling. |
| `RDTSC` / `RDTSCP` | **390** + **339** | Measures `CPUID`/`VMEXIT` cycle latency against baseline thresholds. |
| `RDMSR` / `WRMSR` | **604** / **29** | Audits debug, syscall (`LSTAR`), and hypervisor synthetic MSRs. |
| `CPUID` (`0F A2`) | **389** | Checks hypervisor present bit (`ECX[31]`), leaf `0x40000000`, and brand strings. |
| `INVD` (`0F 08`) / `WBINVD` | **340** / **27** | Probes cache-invalidation behavior under EPT/hypervisor trapping. |
| `MOV CR0/3/4` | **352** | Inspects SMEP/SMAP/VMXE/paging control bits. |
| `0xCF8` / `0xCFC` I/O | **0** | No legacy PCI I/O port CF8/CFC probing; uses OS/PCIe & ACPI tables. |

---

## 4. DMA, PCIe & Report Pipeline

- **DMA & Hardware:** Like `EAC-EOS`, `BEDaisy.sys` avoids raw `0xCF8/0xCFC` port I/O, auditing PCIe configuration space, Bus Master Enable (`BME`) bits, IOMMU/VT-d/AMD-Vi state, and USB/HID anomalies through OS-provided abstractions and ACPI tables.
- **Cryptography & Reporting:** `BEDaisy.sys` embeds `SHA-512` (`0x140027170`) and `LibTomMath` (`0x140027638`, table `0x140027620`) for signing/hashing telemetry packets sent over `NtDeviceIoControlFile` -> `BEService.exe` -> `%S1.battleye.com`.

---

## 5. `BEDaisy.sys` vs. `EasyAntiCheat_EOS.sys`

| Dimension | BattlEye (`BEDaisy.sys`) | `EAC-EOS` (`EasyAntiCheat_EOS.sys`) |
| :--- | :--- | :--- |
| **Binary Size & Toolchain** | `40.06` MB (`BEDaisy.pdb`) | `39.93` MB (`Core.pdb`, Clang/LLD) |
| **Static IAT** | `1` (`ntoskrnl.exe!RtlPcToFileHeader`) | `1` (`FLTMGR.SYS!FltRegisterFilter`, unused) |
| **Entry & Obfuscation** | 65,536-hop JMP sled -> XMM-mixed VM (`39.9` MB) | `r12` context cage (`11,772` bridges, `34` MB plain VM stream) |
| **Dynamic APIs** | XMM-decoded `.rdata` strings | SplitMix64 (`0x1401bf566`) + per-site `mul`/`xor` |
| **Usermode Agent** | `BE.dll` (`.packer1`, 0 IAT, direct `syscall`) + `BEClient2.dll` | `a.dll` wrapper + manual-mapped `eac_usermode_<Random>.dll` |
| **Service / Pipe** | `BEService.exe` (`\\.\pipe\BattlEye`, `%S1.battleye.com`) | `EasyAntiCheat_EOS.exe` (`\\.\pipe\EasyAntiCheat_<guid>`, `EOS_AntiCheat*`) |
| **Hardware / HV Probes** | `355` `VMCALL`, `729` `RDTSC/P`, `604` `RDMSR`, `0` `CF8/CFC` | `93` reachable platform sites (`CPUID`/`RDTSC`/`RDMSR`/`VMREAD`/`INVD`), `0` `CF8/CFC` |
