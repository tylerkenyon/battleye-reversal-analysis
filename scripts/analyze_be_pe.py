import os
import re
import hashlib
import datetime
import pefile

BASE = r"T:\BattlEye Reversal\samples"

FILES = [
    ("BEDaisy.sys", os.path.join(BASE, "01_Driver_and_Services", "BEDaisy.sys")),
    ("BEService.exe", os.path.join(BASE, "01_Driver_and_Services", "BEService.exe")),
    ("BEService_fn.exe", os.path.join(BASE, "01_Driver_and_Services", "BEService_fn.exe")),
    ("BE.dll (r6s)", os.path.join(BASE, "03_R6S_BattlEye", "BE.dll")),
    ("BELauncherNew.exe (r6s)", os.path.join(BASE, "03_R6S_BattlEye", "BELauncherNew.exe")),
]

for label, path in FILES:
    with open(path, "rb") as f:
        raw = f.read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(path, fast_load=False)
    ts = datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, datetime.timezone.utc)
    print(f"\n=== {label} ({len(raw):,} B) ===")
    print(f"SHA256: {sha}")
    print(f"Machine: 0x{pe.FILE_HEADER.Machine:04x}, TimeDateStamp: {pe.FILE_HEADER.TimeDateStamp} ({ts})")
    print(f"EntryPoint: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x}, ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:x}, SizeOfImage: 0x{pe.OPTIONAL_HEADER.SizeOfImage:x}")
    print("Sections:")
    for s in pe.sections:
        sname = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
        print(f"  {sname:10s} VA=0x{s.VirtualAddress:08x} VSize=0x{s.Misc_VirtualSize:08x} Raw=0x{s.SizeOfRawData:08x} Ent={s.get_entropy():.2f} Chars=0x{s.Characteristics:08x}")
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print(f"Imports ({len(pe.DIRECTORY_ENTRY_IMPORT)} DLLs):")
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin1", errors="replace")
            funcs = [imp.name.decode("latin1", errors="replace") if imp.name else f"ord_{imp.ordinal}" for imp in entry.imports]
            print(f"  {dll} ({len(funcs)}): {', '.join(funcs[:10])}{' ...' if len(funcs) > 10 else ''}")
    else:
        print("Imports: NONE")
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exps = [e.name.decode("latin1", errors="replace") if e.name else f"ord_{e.ordinal}" for e in pe.DIRECTORY_ENTRY_EXPORT.symbols]
        print(f"Exports ({len(exps)}): {', '.join(exps[:15])}")
    else:
        print("Exports: NONE")
