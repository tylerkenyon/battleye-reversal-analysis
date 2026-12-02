import os, struct, pefile, capstone

# Inspect BE.dll.unpacked.bin:
# 1. Where are the 22 syscalls? Which ones are real `mov r10, rcx; mov eax, SSN; syscall` vs encrypted/VM data?
# 2. Disassemble 0x18000186c (Run) -> follow jumps to see what args (ecx, rdx, r8) it checks!
BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

# Follow unconditional jumps from Run (0x180001970)
print("=== BE.dll!Run (0x180001970) ===")
for va in [0x18000186c, 0x180031762, 0x18000151e]:
    rva = va - 0x180000000
    print(f"\n@ 0x{va:x}:")
    for i, insn in enumerate(md.disasm(raw[rva:rva+140], va)):
        print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if insn.mnemonic in ("jmp", "ret") and i > 3:
            break

# Check BEService.exe.unpacked.bin: why was .rdata empty? Let's check VirtualAlloc / VirtualProtect in unpack_packer1.py
# In task-42, BEService.exe stopped at 0x1442b475b after 50M steps, and in task-60+ we didn't see its output because task-47 failed!
# Let's check what BEService.exe.unpacked.bin has right now
BES_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BEService.exe.unpacked.bin"
if os.path.exists(BES_UNP):
    with open(BES_UNP, "rb") as f:
        braw = f.read()
    pe_b = pefile.PE(data=braw, fast_load=True)
    print(f"\n=== BEService.exe.unpacked.bin ({len(braw):,} B) ===")
    for i, s in enumerate(pe_b.sections[:6]):
        sn = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
        sd = braw[s.VirtualAddress:s.VirtualAddress+min(s.Misc_VirtualSize, 0x20000)]
        print(f"  Sec[{i}] {sn:10s} VA=0x{s.VirtualAddress:08x} nz={sum(1 for x in sd if x!=0)}/{len(sd)}")
