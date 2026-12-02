import os
import struct
import pefile
import unicorn
from unicorn.x86_const import *

BED = r"T:\BattlEye Reversal\samples\01_Driver_and_Services\BEDaisy.sys"
pe = pefile.PE(BED, fast_load=False)
with open(BED, "rb") as f:
    raw = f.read()

IB = pe.OPTIONAL_HEADER.ImageBase
IMG_SIZE = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
mu.mem_map(IB, IMG_SIZE)
mu.mem_write(IB, raw[:min(len(raw), pe.OPTIONAL_HEADER.SizeOfHeaders)])
for s in pe.sections:
    va = IB + s.VirtualAddress
    data = s.get_data()
    if data:
        mu.mem_write(va, data)

STACK = 0xFFFFF80001000000
mu.mem_map(STACK - 0x40000, 0x80000)
mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)

# Fake DriverObject & RegistryPath
DRV_OBJ = 0xFFFFF80002000000
REG_PATH = 0xFFFFF80002002000
mu.mem_map(DRV_OBJ, 0x10000)
mu.reg_write(UC_X86_REG_RCX, DRV_OBJ)
mu.reg_write(UC_X86_REG_RDX, REG_PATH)

# Return sentinel
RET_ADDR = 0xFFFFF80001FFF000
mu.mem_map(RET_ADDR, 0x1000)
mu.mem_write(RET_ADDR, b"\xc3")
mu.mem_write(STACK - 0x1000, struct.pack("<Q", RET_ADDR))

# Patch RtlPcToFileHeader IAT slot to a stub returning IB
iat_rva = None
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        if imp.name == b"RtlPcToFileHeader":
            iat_rva = imp.address
STUB_ADDR = 0xFFFFF80001FFE000
mu.mem_map(STUB_ADDR, 0x1000)
# mov [rdx], rcx; mov rax, IB; ret  (simplified stub)
stub_code = b"\x48\xb8" + struct.pack("<Q", IB) + b"\x48\x89\x02\xc3"
mu.mem_write(STUB_ADDR, stub_code)
if iat_rva:
    mu.mem_write(iat_rva, struct.pack("<Q", STUB_ADDR))

steps = 0
last_pcs = []
def hook_code(uc, address, size, user_data):
    global steps
    steps += 1
    if len(last_pcs) < 30:
        last_pcs.append(address)
    if address == RET_ADDR or steps >= 200000:
        uc.emu_stop()

def hook_mem(uc, access, address, size, value, user_data):
    print(f"[MEM_UNMAPPED] access={access} addr=0x{address:x} size={size} rip=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    return False

mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
mu.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, hook_mem)

entry = IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint
print(f"[*] Starting Unicorn trace at 0x{entry:x} ...")
try:
    mu.emu_start(entry, RET_ADDR, count=200000)
except Exception as e:
    print(f"[!] Emulation stopped: {e}")

print(f"[*] Executed {steps} instructions. Final RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}, RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}")
print("[*] First 25 PCs:", [hex(p) for p in last_pcs[:25]])
