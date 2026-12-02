import os, struct, pefile, capstone

# Check what BE.dll's syscall sites (0x180001c5f, 0x1800209a9, 0x18022e1f6, 0x1802442ff) do!
BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Find all `syscall` (0F 05) and dump 24 bytes before each
hits = []
start = 0
while True:
    idx = raw.find(b"\x0f\x05", start)
    if idx == -1:
        break
    hits.append(idx)
    start = idx + 1

print(f"Total syscalls in BE.dll.unpacked.bin: {len(hits)}")
for rva in hits[:10]:
    print(f"\nSyscall @ 0x{0x180000000+rva:x}:")
    for insn in md.disasm(raw[max(0, rva-24):rva+8], 0x180000000 + max(0, rva-24)):
        print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
