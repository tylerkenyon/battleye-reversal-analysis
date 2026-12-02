import os, struct, pefile, capstone

BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
pe = pefile.PE(data=raw, fast_load=False)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        name = exp.name.decode("latin1") if exp.name else f"ord_{exp.ordinal}"
        print(f"Export {name} @ RVA 0x{exp.address:x}")
        for i, insn in enumerate(md.disasm(raw[exp.address:exp.address+128], 0x180000000 + exp.address)):
            print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
            if i >= 20:
                break

if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    print(f"\nImports ({len(pe.DIRECTORY_ENTRY_IMPORT)}):")
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        print(f"  {e.dll.decode()}: {[i.name.decode() if i.name else i.ordinal for i in e.imports[:10]]}")
else:
    print("\nImports: NONE (resolved dynamically)")

# Check .text functions
print("\n=== BE.dll.unpacked.bin .text (0x180001805) ===")
for i, insn in enumerate(md.disasm(raw[0x1805:0x1880], 0x180001805)):
    print(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    if i >= 20:
        break
