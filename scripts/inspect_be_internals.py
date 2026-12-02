import os
import re
import struct
import pefile
import capstone

BASE = r"T:\BattlEye Reversal\samples"
BED = os.path.join(BASE, "01_Driver_and_Services", "BEDaisy.sys")
BES = os.path.join(BASE, "01_Driver_and_Services", "BEService.exe")
BEL = os.path.join(BASE, "03_R6S_BattlEye", "BELauncherNew.exe")
BEDLL = os.path.join(BASE, "03_R6S_BattlEye", "BE.dll")

pe_bed = pefile.PE(BED, fast_load=False)
with open(BED, "rb") as f:
    raw_bed = f.read()
IB = pe_bed.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def disasm_va(pe, raw, va, count=40):
    ib = pe.OPTIONAL_HEADER.ImageBase
    off = pe.get_offset_from_rva(va - ib)
    out = []
    for i, insn in enumerate(md.disasm(raw[off:off + count * 15], va)):
        out.append(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if i + 1 >= count:
            break
    return "\n".join(out)

print("=== 1. BEDaisy.sys EntryPoint (0x1425ccea8) ===")
print(disasm_va(pe_bed, raw_bed, IB + pe_bed.OPTIONAL_HEADER.AddressOfEntryPoint, 35))

print("\n=== 2. BEDaisy.sys .rdata & Unnamed Sections Strings ===")
for sec in pe_bed.sections:
    sname = sec.Name.rstrip(b"\x00").decode("latin1", errors="replace")
    sdata = sec.get_data()
    if len(sdata) == 0:
        continue
    strs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", sdata)]
    u16s = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", sdata)]
    interesting = [s for s in strs + u16s if any(k in s.lower() for k in ("battleye", "bedaisy", "beservice", "device", "dosdevices", "pdb", "ntoskrnl", "hal", "pci", "usb", "tpm", "acpi", "smbios", "disk", "nvme", "pipe", "vmx", "svm", "hyper", "dse", "ci.dll", "fltmgr", "win32k", "ndis"))]
    print(f"Section {sname:10s} (VA=0x{sec.VirtualAddress:08x}, raw=0x{len(sdata):x}): {len(strs)} ascii, {len(u16s)} u16, {len(interesting)} interesting")
    for s in sorted(set(interesting))[:20]:
        print(f"    {s[:120]}")

print("\n=== 3. BEDaisy.sys Hardware / Obfuscation Opcodes ===")
sec_text = pe_bed.sections[0].get_data()
sec_vm = pe_bed.sections[6].get_data()  # VA 0x31000 (39.9 MB)
patterns = {
    "CPUID (0F A2)": rb"\x0f\xa2",
    "RDTSC (0F 31)": rb"\x0f\x31",
    "RDTSCP (0F 01 F9)": rb"\x0f\x01\xf9",
    "RDMSR (0F 32)": rb"\x0f\x32",
    "WRMSR (0F 30)": rb"\x0f\x30",
    "MOV reg, CR0/3/4": rb"\x0f\x20[\xc0-\xff]",
    "MOV reg, DRx": rb"\x0f\x21[\xc0-\xff]",
    "SIDT / SGDT": rb"\x0f\x01[\x00-\x0f\x40-\x4f\x80-\x8f]",
    "VMCALL (0F 01 C1)": rb"\x0f\x01\xc1",
    "INVD / WBINVD": rb"\x0f[\x08\x09]",
    "OUT 0xCF8 / IN 0xCFC": rb"\xba\xf8\x0c\x00\x00|\xba\xfc\x0c\x00\x00",
    "SplitMix64 (0xbf58476d1ce4e5b9)": b"\xb9\xe5\xe4\x1c\x6d\x47\x58\xbf",
    "VMProtect/Handler Pushfq+Pop": rb"\x9c[\x58-\x5f]",
}
for name, pat in patterns.items():
    print(f"  {name:35s}: .text={len(re.findall(pat, sec_text)):5d}, sec6(0x31000)={len(re.findall(pat, sec_vm)):6d}")

print("\n=== 4. BEService.exe & BE.dll .packer1 Entry Stubs ===")
pe_bes = pefile.PE(BES, fast_load=False)
with open(BES, "rb") as f:
    raw_bes = f.read()
print("BEService.exe EntryPoint:")
print(disasm_va(pe_bes, raw_bes, pe_bes.OPTIONAL_HEADER.ImageBase + pe_bes.OPTIONAL_HEADER.AddressOfEntryPoint, 25))

pe_dll = pefile.PE(BEDLL, fast_load=False)
with open(BEDLL, "rb") as f:
    raw_dll = f.read()
print("\nBE.dll EntryPoint:")
print(disasm_va(pe_dll, raw_dll, pe_dll.OPTIONAL_HEADER.ImageBase + pe_dll.OPTIONAL_HEADER.AddressOfEntryPoint, 25))

print("\n=== 5. BELauncherNew.exe Key Strings ===")
with open(BEL, "rb") as f:
    raw_bel = f.read()
bel_strs = sorted(set(
    [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", raw_bel)] +
    [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", raw_bel)]
))
for s in bel_strs:
    sl = s.lower()
    if any(k in sl for k in ("battleye", "beservice", "bedaisy", "pipe", "\\\\.\\", "https://", "http://", "blocked", "driver", "belauncher", "telemetry", "report")):
        if len(s) < 150:
            print(f"  {s}")
