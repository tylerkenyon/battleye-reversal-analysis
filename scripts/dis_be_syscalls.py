import os, struct, pefile, capstone

BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

for va in [0x180001c40, 0x180020980]:
    rva = va - 0x180000000
    print(f"\n=== BE.dll around syscall 0x{va:x} ===")
    for insn in md.disasm(raw[rva:rva+96], va):
        print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
