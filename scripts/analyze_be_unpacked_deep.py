import os, re, pefile, capstone

BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

print("=== BE.dll Export 'Run' -> 0x18000186c -> 0x18004d296 ===")
for va in [0x18000186c, 0x18004d296]:
    rva = va - 0x180000000
    print(f"\n@ 0x{va:x}:")
    for i, insn in enumerate(md.disasm(raw[rva:rva+128], va)):
        print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if i >= 22:
            break

# Scan all strings across the entire unpacked BE.dll (including sec6 0x24000..)
all_strs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", raw)]
all_u16 = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", raw)]
print(f"\nTotal strings in BE.dll.unpacked.bin: {len(all_strs)} ASCII, {len(all_u16)} UTF-16")
for s in sorted(set(all_strs + all_u16)):
    sl = s.lower()
    if any(k in sl for k in ("battleye", "bedaisy", "beservice", "beclient", "pipe", "ioctl", "kernel", "virtual", "driver", "cheat", "hack", "scan", "thread", "process", "window")):
        if len(s) < 120:
            print(f"  {s}")
