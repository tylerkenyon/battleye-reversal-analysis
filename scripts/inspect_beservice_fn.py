import os
import re
import pefile
import capstone

BASE = r"T:\BattlEye Reversal\samples"
BES_FN = os.path.join(BASE, "01_Driver_and_Services", "BEService_fn.exe")
BED = os.path.join(BASE, "01_Driver_and_Services", "BEDaisy.sys")

with open(BES_FN, "rb") as f:
    raw_fn = f.read()

print("=== BEService_fn.exe Strings (Pipes, Devices, URLs, Drivers) ===")
fn_strs = sorted(set(
    [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", raw_fn)] +
    [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", raw_fn)]
))
for s in fn_strs:
    sl = s.lower()
    if any(k in sl for k in ("battleye", "bedaisy", "beservice", "\\\\.\\", "\\device\\", "pipe", "https://", "http://", "sys", "driver", "cdn", "blocked")):
        if len(s) < 150:
            print(f"  {s}")

pe_bed = pefile.PE(BED, fast_load=False)
with open(BED, "rb") as f:
    raw_bed = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

print("\n=== BEDaisy.sys 0x1425b950e (Called from 0x1400066cd) ===")
off = pe_bed.get_offset_from_rva(0x25b950e)
for i, insn in enumerate(md.disasm(raw_bed[off:off+256], 0x1425b950e)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if i >= 25:
        break
