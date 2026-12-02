import os
import struct
import pefile
import unicorn
from unicorn.x86_const import *

OUT_DIR = r"T:\BattlEye Reversal\samples\Unpacked_BE"
os.makedirs(OUT_DIR, exist_ok=True)

TARGETS = [
    ("BE.dll", r"T:\BattlEye Reversal\samples\03_R6S_BattlEye\BE.dll", 0x2b884b),
    ("BEService.exe", r"T:\BattlEye Reversal\samples\01_Driver_and_Services\BEService.exe", 0x4245a11),
]

def build_fake_sys_dll(mu, base, name_str, exports):
    # Minimal PE header + Export Directory in Unicorn memory so PEB/LDR walkers find GetProcAddress/VirtualAlloc/etc.
    # Layout:
    # +0x000: DOS/PE headers (0x400 bytes)
    # +0x400: Export Directory (40 bytes) + AddressOfFunctions + AddressOfNames + AddressOfNameOrdinals + strings
    # +0x1000: Stubs (each 16 bytes: ret / trap)
    buf = bytearray(0x2000)
    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # PE signature
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)  # Machine
    struct.pack_into("<H", buf, 0x86, 1)       # NumberOfSections
    struct.pack_into("<H", buf, 0x94, 0xF0)    # SizeOfOptionalHeader
    struct.pack_into("<H", buf, 0x98, 0x20B)   # PE32+ Magic
    struct.pack_into("<Q", buf, 0xB0, base)    # ImageBase
    struct.pack_into("<I", buf, 0xD0, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, 0x104, 16)     # NumberOfRvaAndSizes
    # Export DataDirectory (OptionalHeader + 0x70 = 0x98 + 0x70 = 0x108)
    struct.pack_into("<II", buf, 0x108, 0x400, 0x600)

    n = len(exports)
    exp_dir = 0x400
    addr_funcs = 0x430
    addr_names = addr_funcs + n * 4
    addr_ords = addr_names + n * 4
    str_cursor = addr_ords + n * 2

    dll_name_rva = str_cursor
    bname = name_str.encode("ascii") + b"\x00"
    buf[str_cursor:str_cursor + len(bname)] = bname
    str_cursor += len(bname)

    # Sort exports alphabetically for binary search compatibility
    sorted_exps = sorted(exports.items(), key=lambda kv: kv[0])
    stub_map = {}
    for idx, (ename, _) in enumerate(sorted_exps):
        stub_rva = 0x1000 + idx * 16
        struct.pack_into("<I", buf, addr_funcs + idx * 4, stub_rva)
        struct.pack_into("<I", buf, addr_names + idx * 4, str_cursor)
        struct.pack_into("<H", buf, addr_ords + idx * 2, idx)
        eb = ename.encode("ascii") + b"\x00"
        buf[str_cursor:str_cursor + len(eb)] = eb
        str_cursor += len(eb)
        # Put INT3 (0xCC) at stub so UC_HOOK_INTR or code hook catches it
        buf[stub_rva] = 0xC3  # ret (we hook address in UC_HOOK_CODE)
        stub_map[base + stub_rva] = ename

    struct.pack_into("<IIHHIIIIIII", buf, exp_dir,
                     0, 0, 0, 0, dll_name_rva, 1, n, n,
                     addr_funcs, addr_names, addr_ords)

    mu.mem_map(base, 0x10000)
    mu.mem_write(base, bytes(buf))
    return stub_map

def unpack_target(label, path, expected_oep_rva):
    print(f"\n==================== Unpacking {label} ====================")
    pe = pefile.PE(path, fast_load=False)
    with open(path, "rb") as f:
        raw = f.read()

    ib = pe.OPTIONAL_HEADER.ImageBase
    img_size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

    mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    mu.mem_map(ib, img_size)
    mu.mem_write(ib, raw[:pe.OPTIONAL_HEADER.SizeOfHeaders])
    for s in pe.sections:
        data = s.get_data()
        if data:
            mu.mem_write(ib + s.VirtualAddress, data)

    # Stack
    STACK = 0x0000000000200000
    mu.mem_map(STACK - 0x40000, 0x80000)
    mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)

    # TEB / PEB / LDR setup at GS base
    TEB = 0x0000000000400000
    PEB = 0x0000000000410000
    LDR = 0x0000000000420000
    mu.mem_map(TEB, 0x30000)
    mu.reg_write(UC_X86_REG_GS_BASE, TEB)
    mu.mem_write(TEB + 0x30, struct.pack("<Q", TEB))
    mu.mem_write(TEB + 0x60, struct.pack("<Q", PEB))
    mu.mem_write(PEB + 0x10, struct.pack("<Q", ib))   # ImageBaseAddress
    mu.mem_write(PEB + 0x18, struct.pack("<Q", LDR))  # Ldr

    NTDLL_BASE = 0x00007FF800000000
    K32_BASE = 0x00007FF810000000
    nt_stubs = build_fake_sys_dll(mu, NTDLL_BASE, "ntdll.dll", {
        "NtAllocateVirtualMemory": 1, "NtProtectVirtualMemory": 1, "NtFreeVirtualMemory": 1,
        "NtQueryInformationProcess": 1, "NtQuerySystemInformation": 1, "RtlAddFunctionTable": 1,
        "RtlLookupFunctionEntry": 1, "LdrLoadDll": 1, "LdrGetProcedureAddress": 1,
    })
    k32_stubs = build_fake_sys_dll(mu, K32_BASE, "KERNEL32.dll", {
        "VirtualAlloc": 1, "VirtualProtect": 1, "VirtualFree": 1, "LoadLibraryA": 1,
        "LoadLibraryW": 1, "GetProcAddress": 1, "GetModuleHandleA": 1, "GetModuleHandleW": 1,
        "ExitProcess": 1,
    })
    all_stubs = {}
    all_stubs.update({k: ("ntdll.dll", v) for k, v in nt_stubs.items()})
    all_stubs.update({k: ("KERNEL32.dll", v) for k, v in k32_stubs.items()})

    # Build LDR_DATA_TABLE_ENTRY linked list (target -> ntdll -> kernel32)
    # InLoadOrderLinks at +0x00, DllBase at +0x30, SizeOfImage at +0x40, FullDllName at +0x48, BaseDllName at +0x58
    E0, E1, E2 = LDR + 0x100, LDR + 0x200, LDR + 0x300
    STR_BASE = LDR + 0x500

    def write_ustr(off, s):
        enc = s.encode("utf-16le")
        mu.mem_write(STR_BASE + off, enc + b"\x00\x00")
        return struct.pack("<HHIQ", len(enc), len(enc) + 2, 0, STR_BASE + off)

    # Head at LDR+0x10 (InLoadOrderModuleList) AND LDR+0x20 (InMemoryOrderModuleList)
    mu.mem_write(LDR + 0x10, struct.pack("<QQ", E0, E2))
    mu.mem_write(LDR + 0x20, struct.pack("<QQ", E0 + 0x10, E2 + 0x10))
    # E0: target
    mu.mem_write(E0 + 0x00, struct.pack("<QQ", E1, LDR + 0x10))
    mu.mem_write(E0 + 0x10, struct.pack("<QQ", E1 + 0x10, LDR + 0x20))
    mu.mem_write(E0 + 0x30, struct.pack("<Q", ib))
    mu.mem_write(E0 + 0x40, struct.pack("<I", img_size))
    mu.mem_write(E0 + 0x48, write_ustr(0x000, f"C:\\{label}"))
    mu.mem_write(E0 + 0x58, write_ustr(0x100, label))
    # E1: ntdll
    mu.mem_write(E1 + 0x00, struct.pack("<QQ", E2, E0))
    mu.mem_write(E1 + 0x10, struct.pack("<QQ", E2 + 0x10, E0 + 0x10))
    mu.mem_write(E1 + 0x30, struct.pack("<Q", NTDLL_BASE))
    mu.mem_write(E1 + 0x40, struct.pack("<I", 0x2000))
    mu.mem_write(E1 + 0x48, write_ustr(0x200, "C:\\Windows\\System32\\ntdll.dll"))
    mu.mem_write(E1 + 0x58, write_ustr(0x300, "ntdll.dll"))
    # E2: kernel32
    mu.mem_write(E2 + 0x00, struct.pack("<QQ", LDR + 0x10, E1))
    mu.mem_write(E2 + 0x10, struct.pack("<QQ", LDR + 0x20, E1 + 0x10))
    mu.mem_write(E2 + 0x30, struct.pack("<Q", K32_BASE))
    mu.mem_write(E2 + 0x40, struct.pack("<I", 0x2000))
    mu.mem_write(E2 + 0x48, write_ustr(0x400, "C:\\Windows\\System32\\KERNEL32.dll"))
    mu.mem_write(E2 + 0x58, write_ustr(0x500, "KERNEL32.dll"))

    RET_ADDR = 0x00000000001FF000
    mu.mem_write(RET_ADDR, b"\xc3")
    mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))

    # Parameters for DllMain/WinMain
    mu.reg_write(UC_X86_REG_RCX, ib)
    mu.reg_write(UC_X86_REG_RDX, 1)  # DLL_PROCESS_ATTACH
    mu.reg_write(UC_X86_REG_R8, 0)

    HEAP_NEXT = [0x0000000010000000]
    api_log = []
    oep_hit = [False]
    oep_va = ib + expected_oep_rva

    def read_cstr(addr):
        out = bytearray()
        for i in range(128):
            b = mu.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("latin1", errors="replace")

    def hook_code(uc, addr, size, user_data):
        if addr == oep_va:
            print(f"[+] Reached OEP 0x{addr:x}!")
            oep_hit[0] = True
            uc.emu_stop()
            return
        if addr == RET_ADDR:
            print(f"[*] Returned to sentinel! RAX=0x{uc.reg_read(UC_X86_REG_RAX):x}")
            uc.emu_stop()
            return
        if addr in all_stubs:
            dll, fn = all_stubs[addr]
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            r8 = uc.reg_read(UC_X86_REG_R8)
            r9 = uc.reg_read(UC_X86_REG_R9)
            rsp = uc.reg_read(UC_X86_REG_RSP)
            ret = 0
            if fn == "VirtualAlloc":
                sz = (rdx + 0xFFF) & ~0xFFF
                base = rcx if rcx else HEAP_NEXT[0]
                if not rcx:
                    HEAP_NEXT[0] += sz + 0x10000
                try:
                    uc.mem_map(base, sz)
                except Exception:
                    pass
                ret = base
                api_log.append(f"VirtualAlloc(0x{rcx:x}, 0x{rdx:x}, 0x{r8:x}, 0x{r9:x}) -> 0x{ret:x}")
            elif fn == "VirtualProtect":
                old_p_ptr = struct.unpack("<Q", uc.mem_read(rsp + 0x28, 8))[0]
                if old_p_ptr:
                    uc.mem_write(old_p_ptr, struct.pack("<I", 0x40))
                ret = 1
                api_log.append(f"VirtualProtect(0x{rcx:x}, 0x{rdx:x}, 0x{r8:x}) -> 1")
            elif fn == "VirtualFree":
                ret = 1
            elif fn == "NtProtectVirtualMemory":
                ret = 0
            elif fn == "NtAllocateVirtualMemory":
                base_ptr = rdx
                sz_ptr = r9
                req_sz = struct.unpack("<Q", uc.mem_read(sz_ptr, 8))[0]
                sz = (req_sz + 0xFFF) & ~0xFFF
                base = HEAP_NEXT[0]
                HEAP_NEXT[0] += sz + 0x10000
                uc.mem_map(base, sz)
                uc.mem_write(base_ptr, struct.pack("<Q", base))
                uc.mem_write(sz_ptr, struct.pack("<Q", sz))
                ret = 0
                api_log.append(f"NtAllocateVirtualMemory(0x{sz:x}) -> 0x{base:x}")
            elif fn in ("LoadLibraryA", "GetModuleHandleA"):
                name = read_cstr(rcx)
                api_log.append(f"{fn}({name})")
                ret = K32_BASE if "kernel" in name.lower() else (NTDLL_BASE if "ntdll" in name.lower() else 0x00007FF820000000)
            elif fn == "GetProcAddress":
                proc = read_cstr(rdx) if rdx > 0x10000 else f"ord_{rdx}"
                api_log.append(f"GetProcAddress(0x{rcx:x}, {proc})")
                ret = 0x00007FF830000000 + len(api_log) * 16
            else:
                api_log.append(f"{dll}!{fn}(0x{rcx:x}, 0x{rdx:x})")
            uc.reg_write(UC_X86_REG_RAX, ret)

    def hook_mem(uc, access, addr, size, val, user_data):
        print(f"[MEM_ERR] access={access} addr=0x{addr:x} size={size} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
        return False

    mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=NTDLL_BASE, end=NTDLL_BASE + 0x2000)
    mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=K32_BASE, end=K32_BASE + 0x2000)
    mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=oep_va, end=oep_va + 4)
    mu.hook_add(unicorn.UC_HOOK_CODE, hook_code, begin=RET_ADDR, end=RET_ADDR + 4)
    mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

    entry = ib + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    print(f"[*] Emulating from 0x{entry:x} (target OEP=0x{oep_va:x})...")
    try:
        mu.emu_start(entry, RET_ADDR, count=0)
    except Exception as e:
        print(f"[!] Stopped: {e}, RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")
    if not oep_hit[0]:
        print(f"[*] Stopped at RIP=0x{mu.reg_read(UC_X86_REG_RIP):x} (oep_hit={oep_hit[0]})")

    print(f"[*] API calls logged ({len(api_log)}):")
    for a in api_log[:40]:
        print(f"  {a}")

    # Check if .text in memory was populated
    text_data = bytes(mu.mem_read(ib + 0x1000, min(0x10000, pe.sections[0].Misc_VirtualSize)))
    nz = sum(1 for b in text_data if b != 0)
    print(f"[*] .text non-zero bytes in first 64KB: {nz}/{len(text_data)}")
    if nz > 100:
        # Dump full image from memory
        dump = bytearray(mu.mem_read(ib, img_size))
        # Fix section raw pointers/sizes to match virtual layout for static analysis
        pe_dump = pefile.PE(data=bytes(dump), fast_load=True)
        for s in pe_dump.sections:
            s.PointerToRawData = s.VirtualAddress
            s.SizeOfRawData = ((s.Misc_VirtualSize + 0xFFF) & ~0xFFF)
        pe_dump.OPTIONAL_HEADER.AddressOfEntryPoint = expected_oep_rva
        out_path = os.path.join(OUT_DIR, f"{label}.unpacked.bin")
        pe_dump.write(out_path)
        print(f"[+] Wrote unpacked image to {out_path} ({os.path.getsize(out_path):,} B)")

if __name__ == "__main__":
    for label, path, oep in TARGETS:
        unpack_target(label, path, oep)
