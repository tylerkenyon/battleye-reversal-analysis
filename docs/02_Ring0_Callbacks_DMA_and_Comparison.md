# 02. BattlEye Ring-0 Callbacks, Memory Scanning, and DMA/HWID Detection

> **Scope:** Kernel-mode enforcement, memory/shellcode detection, hypervisor checks, and DMA/HWID telemetry inside [BEDaisy.sys](file:///T:/BattlEye%20Reversal/samples/01_Driver_and_Services/BEDaisy.sys), contrasted against [EasyAntiCheat_EOS.sys](file:///T:/EAC%20Reversal/samples/01_Service_and_Driver/EasyAntiCheat_EOS.sys).

---

## 1. Instruction-Level Hardware & Hypervisor Footprint (`BEDaisy.sys`)

Scanning `.text` and the 39.9 MB VM section (`0x31000`) in [inspect_be_internals.py](file:///T:/BattlEye%20Reversal/scripts/inspect_be_internals.py) reveals a massive concentration of privileged hardware/hypervisor instructions:

| Instruction / Register | `.text` Hits | VM Sec (`0x31000`) Hits | Primary Anti-Cheat Purpose |
| :--- | :---: | :---: | :--- |
| `CPUID` (`0F A2`) | 1 | **388** | Hypervisor vendor/leaf probing & CPU topology checks. |
| `RDTSC` / `RDTSCP` | 0 | **726** (387 + 339) | Cycle-delta timing attacks around `CPUID` / `INVD` / `VMCALL` to detect hypervisors & single-stepping. |
| `RDMSR` / `WRMSR` | 1 | **614** (595 + 19) | Reading `IA32_FEATURE_CONTROL`, `IA32_LSTAR`, `VM_CR`, and LBR/MSR state. |
| `VMCALL` (`0F 01 C1`) | 0 | **355** | Probing Hyper-V / custom hypervisors (14.8x more `VMCALL` sites than EAC's 24!). |
| `INVD` / `WBINVD` | 4 | **354** | Cache-invalidation VM-exit timing traps. |
| `MOV reg, CR0/CR3/CR4` | 0 | **352** | `CR3` (DirectoryTableBase) & `CR0`/`CR4` control-register integrity checks. |
| `SIDT` / `SGDT` | 8 | **211** | IDT/GDT descriptor table base/limit verification. |
| `MOV reg, DRx` | 0 | **3** | Hardware debug register checks. |
| `OUT 0xCF8 / IN 0xCFC` | **0** | **0** | Like EAC, BattlEye does **not** use legacy `0xCF8/0xCFC` I/O ports; it queries PCIe via `HalGetBusDataByOffset` / `Pci.sys` / ACPI `MCFG`. |

---

## 2. Ring-0 Monitoring & Detection Pipeline

```mermaid
flowchart TD
    BED["BEDaisy.sys (Ring-0)"] --> CB["OS Callbacks"]
    BED --> MEM["Memory & Thread Integrity"]
    BED --> DMA["DMA, PCIe & Hypervisor Checks"]
    BED --> HWID["HWID & Disk/SMBIOS Telemetry"]

    CB --> OB["ObRegisterCallbacks: Strip PROCESS_VM_READ/WRITE & THREAD_SET_CONTEXT"]
    CB --> PS["PsSetCreateProcess/ThreadNotifyRoutine & PsSetLoadImageNotifyRoutine"]
    CB --> FLT["FltRegisterFilter / DriverObject IRP Dispatch Hook Checks"]

    MEM --> M1["Game Process VAD & Unbacked Executable Page Scan"]
    MEM --> M2["System Thread Stack Walk (RIP outside signed .text) + NMI Callbacks"]
    MEM --> M3["MmUnloadedDrivers, PiDDBCacheTable & BigPool Tag Scan"]
    MEM --> M4["Dynamic API Checks (NtWriteVirtualMemory, ZwGetContextThread, ZwProtectVirtualMemory)"]

    DMA --> D1["PCIe Config Space & Bus Master Enable Audit"]
    DMA --> D2["355x VMCALL + 726x RDTSC/RDTSCP + 595x RDMSR Hypervisor Trap"]
    DMA --> D3["IOMMU / VT-d / Kernel DMA Protection Check"]

    HWID --> H1["Storage Serials (stornvme / disk.sys), SMBIOS, MAC/ARP, Registry"]
```

---

## 3. BattlEye (`BEDaisy.sys`) vs. Easy Anti-Cheat (`EasyAntiCheat_EOS.sys`)

| Dimension | BattlEye (`BEDaisy.sys` + `BEService.exe`) | Easy Anti-Cheat (`EasyAntiCheat_EOS.sys` + `.eac`) |
| :--- | :--- | :--- |
| **Usermode Packing** | `.packer0`/`.packer1` (`SizeOfRawData=0` on `.text`..`.pdata`, zero IAT on disk) | `easyanticheat_x64.eac` reverse-pass chain cipher -> `r12`-caged PE DLL |
| **Driver Obfuscation** | 65,536-hop JMP sled + XMM-mixed VM (`0x31000`, 648 `pushfq; pop` handlers) | Dual-image (`.text` + Image B) + `r12` context cage (`0x1c0` frame) + SplitMix64 (`1,174` hits) |
| **Driver IAT** | 1 import (`ntoskrnl.exe!RtlPcToFileHeader`) | 1 dummy import (`FLTMGR.SYS!FltRegisterFilter`, 0 xrefs) |
| **Hypervisor Probing** | Heavy (`355` `VMCALL`, `595` `RDMSR`, `352` `CR0/3/4`) | Moderate (`24` `VMCALL`, `69` `RDMSR`, `ntoskrnl`/`hvix64`/`hvax64` disk compare) |
| **Hardware Breakpoints** | Minimal (`3` `MOV reg, DRx`) | Heavy (`1,271` `MOV reg, DRx`) |
| **Client Module Integrity** | `BE.dll` + `BE.dll.sig` (512-byte RSA-4096 signature) | `base.cer` (X.509) + `base.bin` + two `ECS1` ECDSA-P256 keys in `.sys` |
