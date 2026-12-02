# 01 — Boot, Packing (`.packer1` vs `.be0`), `BEService.exe`, `BE.dll` & `BEDaisy.sys` Obfuscation

## 1. End-to-End Boot & IPC Architecture

BattlEye splits its stack across a game-specific launcher (`BELauncherNew.exe`), an elevated Windows service (`BEService.exe` / `BEService_fn.exe`), an RSA-4096-signed client DLL (`BE.dll` + `BE.dll.sig`), and a virtualized kernel driver (`BEDaisy.sys`).

```mermaid
sequenceDiagram
    autonumber
    participant Launch as BELauncherNew.exe
    participant Svc as BEService.exe (SYSTEM)
    participant Drv as BEDaisy.sys (Ring-0)
    participant Game as Protected Game
    participant DLL as BE.dll (Run Export)
    participant Cloud as %S1.battleye.com / cdn.battleye.com

    Launch->>Svc: StartServiceW("BEService")
    Svc->>Svc: Check Test-Signing & Kernel Debugging
    Svc->>Svc: Verify CryptSIPVerifyIndirectData (WinTrust)
    Svc->>Drv: Load BEDaisy.sys -> 65,536-hop JMP sled -> 0x1400066bf
    Drv->>Drv: XMM VM (0x1425b950e) + RtlPcToFileHeader + Dynamic APIs
    Launch->>Game: Spawn protected game + inject/load BE.dll (verified via BE.dll.sig)
    Game->>DLL: Call BE.dll!Run(version, BEClientInit*, BEClientRun*)
    DLL->>DLL: PEB/TEB anti-debug + CPUID + direct syscalls (no IAT)
    DLL<-->Svc: Named Pipe \\.\pipe\BattlEye (scan commands & reports)
    Svc<-->Drv: DeviceIoControl (kernel memory/handle/VAD/driver checks)
    Svc<-->Cloud: Encrypted heartbeats, detections & BEClient2.dll updates
```

---

## 2. Usermode Packing Generations

### 2.1 2026 `.packer0` / `.packer1` (`BE.dll` & `BEService.exe`)
- **On-disk layout:** `.text`, `.rdata`, `.data`, `.pdata` all have `SizeOfRawData = 0` and **zero static IAT imports**. The entire payload resides in `.packer1` (entropy `8.00`), with `AddressOfEntryPoint` at `0x3112dd` (`BE.dll`) / `0x42b12dd` (`BEService.exe`).
- **Unpacking stub behavior** (confirmed via Unicorn `scripts/unpack_packer1.py`):
  1. Walks `PEB->Ldr->InMemoryOrderModuleList` (`gs:[0x60]->[0x18]->[0x20]`) to locate `ntdll.dll` and `KERNEL32.dll` and resolve `VirtualProtect`, `VirtualAlloc`, `NtProtectVirtualMemory`, `NtAllocateVirtualMemory`.
  2. Iterates each target section (`.text`, `.rdata`, `.data`, `.fptable`, `.reloc`, etc.): calls `VirtualProtect(..., PAGE_READWRITE)`, allocates a `0x6ec8`-byte scratch buffer via `VirtualAlloc`, decompresses/decrypts the section bytes into place, and restores original protection (`VirtualProtect(..., 0x0)` / final flags).
  3. Unpacked outputs (`BE.dll.unpacked.bin`, `BEService.exe.unpacked.bin`) reveal full `.text` and `.rdata` without any static IAT—all runtime Win32/NT calls remain either PEB-resolved or direct `syscall` stubs.

### 2.2 2024 `.be0` / `.be1` / `.be2` (`BEService_fn.exe`, `BELauncherNew.exe`)
- Legacy packer layout with `SizeOfRawData = 0` for `.text`/`.rdata`/`.data`/`.be0` and a compressed `.be2` (`0xf01800` bytes).
- Retains a minimal 5-to-10-DLL **dummy IAT** (e.g., `WINTRUST.dll!CryptCATAdminAcquireContext`, `CRYPT32.dll!CryptQueryObject`, `WS2_32.dll!htons`, `KERNEL32.dll!Thread32First`, `ADVAPI32.dll!DeleteService`) to preserve loader/service hints.

---

## 3. `BEService.exe` Unpacked Internals

Unpacking `BEService.exe` (`0x140034000..0x140050b68`) recovered the service's exact IPC, driver management, and verification strings:

| Offset (VA) | String / Artifact | Role |
| :--- | :--- | :--- |
| `0x14004dcc4` | `\\.\pipe\BattlEye` | Named pipe server between `BEService.exe` and `BE.dll` inside the game process. |
| `0x14004dc60` | `SYSTEM\CurrentControlSet\Services\BEDaisy` | Registry path for `BEDaisy.sys` driver installation/start. |
| `0x14003d448` | `Windows Test-Signing Mode not supported` | Pre-flight `NtQuerySystemInformation(SystemCodeIntegrityInformation)` check. |
| `0x14003d470` | `Kernel Debugging enabled` | Pre-flight `SystemKernelDebuggerInformation` check. |
| `0x14003d490` | `Driver Init Error (%u)` / `Driver Load Error (%u)` | Driver handshake / `StartService` failure reporting. |
| `0x14003d3f0` | `cmd.exe /c net stop BEService&ping 127.0.0.1 -n 2&copy /y "%S" "%S"&net start BEService` | Self-update restart trampoline. |
| `0x14003d4d0` | `%S1.battleye.com` | Per-game backend reporting host (paired with `https://cdn.battleye.com/%S/%s/%s/%s`). |
| `0x14004dbf0` | `CryptSIPVerifyIndirectData`, `CryptSIPDllVerifyIndirectData`, `{C689AAB8-...}`, `{DE351A43-...}` | Authenticode / catalog signature verification via `WINTRUST.DLL` (`@d32\WINTRUST.DLL`). |
| `0x14003c960` | `SeBackupPrivilege` | Privilege acquired for protected file/registry/hive inspection. |
| `0x14003d3c8` | `arma2oa`, `arma3`, `winsta0\default` | Legacy game identifiers & desktop station check. |

---

## 4. `BE.dll` Unpacked Internals & `Run` ABI

- **Single Export:** `ord=1`, `Run` at RVA `0x1970` (`0x180001970`), which jumps to `0x18000186c`:
  ```c
  // x64 fastcall entry at 0x18000186c:
  //   ecx = protocol/init version
  //   rdx = BEClientInit* init   (game callbacks, window handle, etc.)
  //   r8  = BEClientRun*  out    (populated vtable: Exit, RunTick, Command, ...)
  ```
  Saves all non-volatile GPRs (`rbp, rbx, rsi, rdi, r12..r15`), allocates a `0x2488`-byte stack frame via `0x180011a20`, and enters obfuscated dispatch at `0x180031762` (`call`/`jmp reg` indirect control flow).
- **Zero Static IAT:** `BE.dll` has no `IMAGE_DIRECTORY_ENTRY_IMPORT`; `.rdata` references `BEClient2.dll` (dynamically streamed client module).
- **Direct Syscalls & Low-Level Checks in `.text`:**
  - `0x180001c5f` & `0x1800209a9`: Direct `syscall` (`0F 05`) dispatchers jumping into obfuscated stubs (`0x180052c07`, `0x1800719a3`).
  - `0x180004340`: `CPUID` leaf `0` (`GenuineIntel` check: `ebx^0x756e6547 | edx^0x49656e69 | ecx^0x6c65746e`) and leaf `1` stepping/model check (`eax & 0xfff3ff0`).
  - `0x180008b57`: TEB stack-bounds validator (`gs:[0x30]+0x08` / `+0x10`, fires `__fastfail(0xd)` via `int 0x29` on stack-pivot tampering).
  - `0x18000a9dc`: Reads `PEB->NtGlobalFlag` (`gs:[0x30]->[0x60]+0xBC`, bit `8` / `0x70` heap-debug flags).
  - `0x18000a9f8`: Reads `PEB->ProcessHeap->Flags` (`[rcx+0x20]+0x08 >> 31`).

---

## 5. `BEDaisy.sys` Kernel Obfuscation (`40,060,656` B, `BEDaisy.pdb`)

- **Entry Point (`0x1425ccea8`):** Executes a **65,536-instruction backward `JMP` sled** (`0x1425ccea8 -> 0x14261cead -> 0x1400066bf`) designed to exhaust instruction-counting emulators.
- **XMM-Mixed VM (`0x31000..0x261d000`, `3,683` `.pdata` functions):**
  - `0x1400066bf` saves `r15..rbx`, calls VM dispatcher `0x1425b950e`, and routes through register-indirect `jmp rbx/r9/r8/rcx/rax`.
  - Arithmetic & pointer decoding mixes GPRs with XMM registers (`movq xmm7, rax`, `punpckhdq`, `paddb`, `pinsrw`, `pshuflw`, `movlhps`) — e.g. `0x14000bed9`, `0x140007a02`, `0x1425b4188`.
- **Single Static Import & Encrypted `.rdata` APIs:**
  - Only `ntoskrnl.exe!RtlPcToFileHeader` is in the IAT; all other kernel/fltmgr routines are resolved dynamically.
  - `.rdata` (`0x26000..0x29adc`) holds obfuscated/XMM-loaded API names (`FltRegisterFilter`, `FltUnregisterFilter`, `FltStartFiltering`, `FltGetFileNameInformation`, `FltReleaseFileNameInformation`, `FltQueryInformationFile`, `FltGetRequestorProcess`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtDeviceIoControlFile`, `ZwProtectVirtualMemory`, `ZwSuspendThread`, `ZwGetContextThread`), plus `sha512` (`0x140027170`) and `LibTomMath` (`0x140027638`, dispatched via `0x140019c40`).
