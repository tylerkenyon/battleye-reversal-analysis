import os, struct, pefile, capstone, unicorn
from unicorn.x86_const import *

BE_UNP = r"T:\BattlEye Reversal\samples\Unpacked_BE\BE.dll.unpacked.bin"
with open(BE_UNP, "rb") as f:
    raw = f.read()
pe = pefile.PE(data=raw, fast_load=True)
IB = 0x180000000
IMG_SIZE = len(raw)

mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
mu.mem_map(IB, (IMG_SIZE + 0xFFF) & ~0xFFF)
mu.mem_write(IB, raw)

STACK = 0x0000000000300000
mu.mem_map(STACK - 0x40000, 0x80000)
mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)

TEB = 0x0000000000500000
PEB = 0x0000000000510000
LDR = 0x0000000000520000
mu.mem_map(TEB, 0x40000)
mu.reg_write(UC_X86_REG_GS_BASE, TEB)
mu.mem_write(TEB + 0x30, struct.pack("<Q", TEB))
mu.mem_write(TEB + 0x40, struct.pack("<Q", 0x1000))
mu.mem_write(TEB + 0x48, struct.pack("<Q", 0x1004))
mu.mem_write(TEB + 0x60, struct.pack("<Q", PEB))
mu.mem_write(PEB + 0x10, struct.pack("<Q", IB))
mu.mem_write(PEB + 0x18, struct.pack("<Q", LDR))

# Map ntdll and kernel32
sys_dlls = [
    ("ntdll.dll", r"C:\Windows\System32\ntdll.dll", 0x7FF800000000),
    ("KERNEL32.dll", r"C:\Windows\System32\kernel32.dll", 0x7FF810000000),
    ("KERNELBASE.dll", r"C:\Windows\System32\kernelbase.dll", 0x7FF820000000),
]
export_map = {}
ldr_info = [(IB, IMG_SIZE, "C:\\BE.dll", "BE.dll")]
for name, path, base_addr in sys_dlls:
    spe = pefile.PE(path, fast_load=False)
    simg = spe.get_memory_mapped_image(ImageBase=base_addr)
    msz = (len(simg) + 0xFFF) & ~0xFFF
    mu.mem_map(base_addr, msz)
    mu.mem_write(base_addr, simg)
    ldr_info.append((base_addr, msz, path, name))
    if hasattr(spe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in spe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                export_map[base_addr + exp.address] = f"{name}!{exp.name.decode('latin1')}"

STR_BASE = LDR + 0x800
def write_ustr(off, s):
    enc = s.encode("utf-16le")
    mu.mem_write(STR_BASE + off, enc + b"\x00\x00")
    return struct.pack("<HHIQ", len(enc), len(enc)+2, 0, STR_BASE + off)

n_ent = len(ldr_info)
ent_addrs = [LDR + 0x100 * (i + 1) for i in range(n_ent)]
mu.mem_write(LDR + 0x10, struct.pack("<QQ", ent_addrs[0], ent_addrs[-1]))
mu.mem_write(LDR + 0x20, struct.pack("<QQ", ent_addrs[0] + 0x10, ent_addrs[-1] + 0x10))
for i, (baddr, msz, full, bname) in enumerate(ldr_info):
    e = ent_addrs[i]
    nxt = ent_addrs[i + 1] if i + 1 < n_ent else LDR + 0x10
    prv = ent_addrs[i - 1] if i > 0 else LDR + 0x10
    mu.mem_write(e + 0x00, struct.pack("<QQ", nxt, prv))
    nxt_m = (ent_addrs[i + 1] + 0x10) if i + 1 < n_ent else LDR + 0x20
    prv_m = (ent_addrs[i - 1] + 0x10) if i > 0 else LDR + 0x20
    mu.mem_write(e + 0x10, struct.pack("<QQ", nxt_m, prv_m))
    mu.mem_write(e + 0x30, struct.pack("<Q", baddr))
    mu.mem_write(e + 0x40, struct.pack("<I", msz))
    mu.mem_write(e + 0x48, write_ustr(i * 0x200, full))
    mu.mem_write(e + 0x58, write_ustr(i * 0x200 + 0x100, bname))

# Also inspect what ntdll syscall numbers correspond to on this Windows machine!
nt_pe = pefile.PE(r"C:\Windows\System32\ntdll.dll", fast_load=False)
ssn_to_name = {}
for exp in nt_pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if exp.name:
        nm = exp.name.decode("latin1")
        if nm.startswith("Nt") or nm.startswith("Zw"):
            code = nt_pe.get_data(exp.address, 12)
            # mov r10, rcx; mov eax, SSN (4c 8b d1 b8 xx xx 00 00)
            if code[:4] == b"\x4c\x8b\xd1\xb8":
                ssn = struct.unpack_from("<I", code, 4)[0]
                ssn_to_name[ssn] = nm
print(f"[*] Indexed {len(ssn_to_name)} Windows ntdll SSNs")

mu.mem_map(0x7FFE0000, 0x1000)
mu.mem_write(0x7FFE0014, struct.pack("<Q", 0x01DB000000000000))

RET_ADDR = 0x00000000002FF000
mu.mem_write(RET_ADDR, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))

# Run Export 'Run' (RVA 0x1970) with fake BEClient struct
BE_CTX = 0x0000000000600000
mu.mem_map(BE_CTX, 0x10000)
mu.reg_write(UC_X86_REG_RCX, 1)
mu.reg_write(UC_X86_REG_RDX, BE_CTX)
mu.reg_write(UC_X86_REG_R8, BE_CTX + 0x1000)

HEAP = [0x0000000020000000]
syscalls_hit = []
apis_hit = []

def hook_syscall(uc, ud):
    rax = uc.reg_read(UC_X86_REG_RAX)
    rip = uc.reg_read(UC_X86_REG_RIP)
    nm = ssn_to_name.get(rax, f"SSN_0x{rax:x}")
    syscalls_hit.append((rip, rax, nm))
    print(f"  [SYSCALL] @ 0x{rip:x}: eax=0x{rax:x} ({nm})")
    uc.reg_write(UC_X86_REG_RAX, 0)

def hook_exp(uc, addr, sz, ud):
    nm = export_map.get(addr, f"0x{addr:x}")
    apis_hit.append(nm)
    print(f"  [API] {nm}")
    ret = 0
    if "GetProcessHeap" in nm:
        ret = 0x11110000
    elif "HeapAlloc" in nm:
        r8 = uc.reg_read(UC_X86_REG_R8)
        sz_a = max((r8 + 0xFFF) & ~0xFFF, 0x1000)
        b = HEAP[0]
        HEAP[0] += sz_a + 0x1000
        uc.mem_map(b, sz_a)
        ret = b
    elif "VirtualAlloc" in nm:
        rdx = uc.reg_read(UC_X86_REG_RDX)
        sz_a = max((rdx + 0xFFF) & ~0xFFF, 0x1000)
        b = HEAP[0]
        HEAP[0] += sz_a + 0x1000
        uc.mem_map(b, sz_a)
        ret = b
    rsp = uc.reg_read(UC_X86_REG_RSP)
    ret_ip = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
    uc.reg_write(UC_X86_REG_RSP, rsp + 8)
    uc.reg_write(UC_X86_REG_RIP, ret_ip)
    uc.reg_write(UC_X86_REG_RAX, ret)

def hook_mem(uc, acc, addr, sz, val, ud):
    print(f"  [MEM_ERR] acc={acc} addr=0x{addr:x} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
mu.hook_add(unicorn.UC_HOOK_CODE, hook_exp, begin=0x7FF800000000, end=0x7FF830000000)
mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

print("[*] Emulating BE.dll!Run (0x180001970)...")
try:
    mu.emu_start(IB + 0x1970, RET_ADDR, count=10000000)
except Exception as e:
    print(f"[!] Stopped: {e} @ RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}")
print(f"[*] Syscalls hit: {len(syscalls_hit)}, APIs hit: {len(apis_hit)}")
