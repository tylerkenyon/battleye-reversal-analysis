# 01. BattlEye Boot Sequence, Service & Packer Architecture

> **Scope:** End-to-end startup flow of BattlEye (`BELauncherNew.exe` → `BEService.exe` → `BEDaisy.sys` → `BE.dll`), including CDN updates, `.packer1` / `.be0..be2` runtime unpacking, and user-kernel IPC.

---

## 1. End-to-End Boot & Update Flow

```mermaid
sequenceDiagram
    autonumber
    participant L as "BELauncherNew.exe (x86)"
    participant CDN as "cdn.battleye.com"
    participant S as "BEService.exe (Service)"
    participant K as "BEDaisy.sys (Ring-0)"
    participant G as "Game Process + BE.dll"
    participant B as "BattlEye Master / Game Server"

    L->>L: "Read BELauncher.ini (CachedVersion / Consent)"
    L->>CDN: "GET https://cdn.battleye.com/... (Download BE.dll + BE.dll.sig)"
    L->>S: "StartServiceW('BEService') -> Unpack .packer1 in memory"
    S->>K: "CreateServiceW / LoadDriver('BEDaisy') -> BEDaisy.sys"
    K->>K: "DriverEntry (0x1425ccea8): 65,536-hop JMP sled -> 0x1400066bf"
    K->>K: "Resolve ntoskrnl/hal/ci APIs dynamically & register callbacks"
    L->>G: "Spawn Game Process (Suspended/Protected)"
    G->>G: "Load BE.dll -> Verify BE.dll.sig -> Call Export 'Run'"
    G<-->S: "Named Pipe / Shared Section IPC (\\\\.\\pipe\\BattlEye)"
    S<-->K: "DeviceIoControl (\\\\.\\BattlEye) & Shared Telemetry"
    G<-->B: "Encrypted Heartbeat & Packet Challenge-Response"
```

---

## 2. Packer Evolution: `.be0/.be1/.be2` (2024) vs `.packer0/.packer1` (2026)

Inspecting both generations on disk (`BEService_fn.exe` from 2024 vs `BEService.exe` / `BE.dll` from 2026) reveals a clear shift in BattlEye's usermode protection:

| Feature | 2024 Generation (`BEService_fn.exe`, `BELauncherNew.exe`) | 2026 Generation (`BEService.exe`, `BE.dll`) |
| :--- | :--- | :--- |
| **Packer Sections** | `.be0`, `.be1`, `.be2` (`Entropy ~7.95`) | `.packer0` (`0x1d` B), `.packer1` (`Entropy 8.00`, `RWX`) |
| **Original Sections on Disk** | Zeroed (`RawSize=0`) for `.text`, `.rdata`, `.data`, `.pdata` | Zeroed (`RawSize=0`) for `.text`, `.rdata`, `.data`, `.reloc`, `.pdata` |
| **IAT on Disk** | 5–10 dummy 1-import DLLs (`WINTRUST`, `CRYPT32`, `WS2_32`, `ADVAPI32`) | **Completely empty (`Imports: NONE`)** |
| **Entry Stub** | Custom `.be*` unpacker | Identical `.packer1` stub (`0x...12dd`): allocates `0xa88` stack, checks flag `[rip - 0x12e6]`, computes image-base-relative OEP (`lea rax, [rip - RVA]; add rax, rcx; jmp rax`). |

---

## 3. `BEDaisy.sys` Entry & Obfuscation Architecture

Unlike `BEService.exe`, [BEDaisy.sys](file:///T:/BattlEye%20Reversal/samples/01_Driver_and_Services/BEDaisy.sys) (`40,060,656` B, `BEDaisy.pdb`) is **not** `.packer1`-packed; its `.text` and 39.9 MB VM section (`0x31000..0x261d000`) are mapped directly:

1. **65,536-Instruction Anti-Emulation JMP Sled (`0x1425ccea8` → `0x1400066bf`):**
   - Verified via Unicorn emulation ([trace_bedaisy.py](file:///T:/BattlEye%20Reversal/scripts/trace_bedaisy.py)): `AddressOfEntryPoint` (`0x1425ccea8`) jumps to `0x14261cead` and walks **backwards** through ~65,535 consecutive `jmp` instructions (`0x14261cead -> 0x14261cea8 -> ... -> 0x1400066bf`), exhausting naive instruction-limit emulators before reaching the real prologue.
2. **XMM-Mixed VM Dispatcher (`0x1425b950e`):**
   - Instead of EAC's `r12` context cage (`0x1c0` stack frame + SplitMix64), `BEDaisy.sys` saves `xmm6..xmm8`, uses `movmskps`, `psrlw`, `por`, `psubq`, `movq`, `rol`, and `cmov*` obfuscated arithmetic to compute handler targets, alongside **648** `pushfq; pop reg` VM handler prologues in section `0x31000`.
3. **Minimal IAT (`1` Import):**
   - Only `ntoskrnl.exe!RtlPcToFileHeader` is imported statically; every other kernel API (`ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutineEx`, `MmCopyMemory`, `HalGetBusDataByOffset`, etc.) is resolved dynamically at runtime.
