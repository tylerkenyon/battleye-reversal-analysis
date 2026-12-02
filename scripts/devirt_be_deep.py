import os, struct, pefile, capstone

BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
pe = pefile.PE(data=raw, fast_load=True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Find all gs:[0x60] (PEB) or gs:[0x30] (TEB) accesses in unpacked BE.dll!
for name, pat in [
    ("gs:[0x60] PEB", b"\x65\x48\x8b"),
    ("cpuid", b"\x0f\xa2"),
    ("rdtsc", b"\x0f\x31"),
    ("syscall", b"\x0f\x05"),
]:
    hits = []
    start = 0
    while True:
        idx = raw.find(pat, start)
        if idx == -1:
            break
        hits.append(0x180000000 + idx)
        start = idx + 1
    print(f"{name:15s}: {len(hits)} hits -> {[hex(x) for x in hits[:12]]}")

# Check .text function boundaries via call targets
calls = set()
text = raw[0x1000:0x1000+0x11dc0]
for insn in md.disasm(text, 0x180001000):
    if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
        calls.add(int(insn.op_str, 16))
print(f"\nUnique direct call targets from .text: {len(calls)}")
for c in sorted(calls)[:25]:
    print(f"  0x{c:x}")
