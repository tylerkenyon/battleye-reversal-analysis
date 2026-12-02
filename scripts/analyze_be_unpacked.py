import os, re, struct, pefile, capstone

BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
pe = pefile.PE(data=raw, fast_load=True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Extract all strings in .rdata (0x13000..0x1da00) and .text (0x1000..0x13000)
rdata = raw[0x13000:0x13000+0xa5ea]
ascii_strs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{5,}", rdata)]
u16_strs = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", rdata)]
print(f"=== BE.dll.unpacked.bin .rdata Strings ({len(ascii_strs)} ASCII, {len(u16_strs)} UTF-16) ===")
for s in ascii_strs + u16_strs:
    if any(k in s.lower() for k in ("pipe", "be", "battleye", "http", "dll", "exe", "sys", "kernel", "nt", "virtual", "thread", "process", "module", "scan", "cheat", "hack", "memory", "window", "driver", "hook", "debug", "error", "init", "run", "send", "recv", "packet", "version")):
        print(f"  {s[:140]}")

# Check all ASCII strings >= 8 chars
print("\n=== BE.dll.unpacked.bin Interesting >=8 char strings ===")
for s in ascii_strs:
    if len(s) >= 8 and not s.startswith(("?", ".", "AV", "AU", "__", "`")):
        print(f"  {s[:120]}")

# Check exports & functions in .text
print("\n=== BE.dll.unpacked.bin First 40 insns of .text (0x180001000) ===")
for i, insn in enumerate(md.disasm(raw[0x1000:0x1100], 0x180001000)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if i >= 25:
        break
