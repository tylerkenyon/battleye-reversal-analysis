# BattlEye (`BEDaisy.sys` / `BEService` / `BE.dll`) — Reverse Engineering & Architecture Analysis

> **Comprehensive technical analysis** of BattlEye's multi-layered anti-cheat stack (`BEDaisy.sys`, `BEService.exe`, `BEService_fn.exe`, `BELauncherNew.exe`, and `BE.dll`), including `.packer1` vs `.be0/.be1/.be2` packing, the 65,536-hop JMP sled, XMM-mixed VM handlers, ring-0 callbacks, and direct comparison with `EAC-EOS`.

---

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph Usermode["Usermode Stack"]
        L["BELauncherNew.exe (.be0/.be1 packed, cdn.battleye.com)"]
        SVC["BEService.exe / BEService_fn.exe (.packer1, zero IAT)"]
        DLL["BE.dll + BE.dll.sig (RSA-4096, Export: Run)"]
    end

    subgraph IPC["Kernel-Usermode IPC"]
        PIPE["Named Pipe / Shared Memory (BEService <-> BE.dll)"]
        IOCTL["DeviceIoControl (BEService <-> \\\\.\\BattlEye)"]
    end

    subgraph Kernel["Ring-0: BEDaisy.sys (40.0 MB, BEDaisy.pdb)"]
        SLED["65,536-Hop Anti-Emulation JMP Sled (0x1425ccea8 -> 0x1400066bf)"]
        VM["39.9 MB XMM-Mixed VM Section (0x31000, 648 pushfq;pop handlers)"]
        MON["Ring-0 Monitors: ObRegisterCallbacks, Ps* Notifies, NMI Stack Walk, VAD/Pool"]
        HV["Hypervisor & DMA Probes: 355x VMCALL, 726x RDTSC/P, 595x RDMSR, PCIe/IOMMU"]
    end

    L -->|"StartServiceW"| SVC
    L -->|"Spawn + Inject"| DLL
    SVC <--> PIPE <--> DLL
    SVC <--> IOCTL <--> Kernel
    SLED --> VM --> MON & HV
```

---

## Key Technical Findings

| Component | Binary / Section | Key Findings |
| :--- | :--- | :--- |
| **Kernel Driver** | `BEDaisy.sys` (`40,060,656` B, `BEDaisy.pdb`) | Only **1 IAT import** (`ntoskrnl.exe!RtlPcToFileHeader`). Entry (`0x1425ccea8`) executes a **65,536-instruction backward JMP sled** (`0x14261cead -> 0x1400066bf`) before entering XMM-mixed VM dispatch (`0x1425b950e`). |
| **VM & Hardware Probes** | Section `0x31000` (`39.9` MB) | Contains **3,683** `.pdata` functions, **648** `pushfq; pop` handlers, **355** `VMCALL`, **726** `RDTSC`/`RDTSCP`, **595** `RDMSR`, **388** `CPUID`, **354** `INVD`/`WBINVD`, **352** `MOV CR0/3/4`, and **0** legacy `0xCF8/0xCFC` I/O port scans. |
| **2026 Usermode Packer** | `BEService.exe` (`29.0` MB) & `BE.dll` (`1.35` MB) | Uses `.packer0`/`.packer1` (`Entropy 8.00`): `.text`/`.rdata`/`.data`/`.pdata` have `RawSize=0` on disk and **zero IAT imports**, unpacked dynamically in memory at `0x...12dd`. |
| **2024 Usermode Packer** | `BEService_fn.exe` (`15.7` MB) & `BELauncherNew.exe` | Earlier `.be0`/`.be1`/`.be2` packer generation with 5–10 dummy 1-import DLLs on disk. |
| **Client Integrity** | `BE.dll` + `BE.dll.sig` (`512` B) | Signed with a 4096-bit RSA signature (`BE.dll.sig`) and updated dynamically from `https://cdn.battleye.com/%S/%s/%s/%s`. |

---

## Repository Structure

```text
.
├── README.md                                       # This overview
├── docs/
│   ├── SAMPLE_INDEX.md                             # Sample hashes, timestamps & origins
│   ├── 01_Boot_IPC_and_Obfuscation.md              # Boot flow, .packer1 vs .be0..2, 65k JMP sled & XMM VM
│   └── 02_Ring0_Callbacks_DMA_and_Comparison.md    # Callbacks, VAD/NMI/DMA/HWID & EAC-EOS comparison
├── scripts/
│   ├── analyze_be_pe.py                            # PE headers, sections, entropy, IAT/EAT analyzer
│   ├── inspect_be_internals.py                     # Entry stubs, strings & hardware/VM opcode scanner
│   ├── analyze_bedaisy_deep.py                     # .pdata function census & VM pattern scanner
│   ├── trace_bedaisy.py                            # Unicorn Engine DriverEntry emulator (65k-hop trace)
│   └── inspect_beservice_fn.py                     # BEService_fn strings & BEDaisy 0x1425b950e VM entry
└── samples/                                        # Configs & INIs (proprietary binaries gitignored)
    ├── 01_Driver_and_Services/                     # Local BEDaisy.sys, BEService*.exe (gitignored)
    ├── 02_Fortnite_BattlEye/                       # BELauncher.ini (+ local BEService_x64.exe)
    └── 03_R6S_BattlEye/                            # BELauncher.ini (+ local BE.dll, .sig, BELauncherNew.exe)
```

---

## Reproducing the Analysis

```bash
pip install pefile capstone unicorn
python scripts/analyze_be_pe.py
python scripts/inspect_be_internals.py
python scripts/analyze_bedaisy_deep.py
python scripts/trace_bedaisy.py
```

---

## Related Work
- **[eac-eos-fortnite-analysis](https://github.com/tylerkenyon/eac-eos-fortnite-analysis)** — Companion reverse-engineering repository for Fortnite's **Easy Anti-Cheat (EOS)** stack.

## Disclaimer
Strictly for **security research and educational analysis**. No proprietary binaries are redistributed in this repository.
