import os, re, pefile, capstone

for label, path in [
    ("BE.dll.unpacked.bin", r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"),
    ("BEService.exe.unpacked.bin", r"T:\BattlEye Reversal\samples\Unpacked_BE\BEService.exe.unpacked.bin"),
]:
    pe = pefile.PE(path, fast_load=True)
    with open(path, "rb") as f:
        raw = f.read()
    print(f"=== {label} ===")
    for i, s in enumerate(pe.sections[:8]):
        sname = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
        sdata = raw[s.VirtualAddress:s.VirtualAddress+min(s.Misc_VirtualSize, 0x100000)]
        nz = sum(1 for b in sdata if b != 0)
        print(f"  Sec[{i}] {sname:10s} VA=0x{s.VirtualAddress:08x} VSize=0x{s.Misc_VirtualSize:08x} non-zero={nz}/{len(sdata)}")
    # Check strings in .rdata (Sec[1])
    s1 = pe.sections[1]
    rdata = raw[s1.VirtualAddress:s1.VirtualAddress+s1.Misc_VirtualSize]
    strs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{5,}", rdata)]
    print(f"  .rdata ASCII strings: {len(strs)}")
    for st in strs[:25]:
        print(f"    {st[:100]}")
