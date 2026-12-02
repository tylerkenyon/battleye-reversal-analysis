import os
import struct
import pefile
import capstone

BED = r"T:\BattlEye Reversal\samples\01_Driver_and_Services\BEDaisy.sys"
pe = pefile.PE(BED, fast_load=False)
with open(BED, "rb") as f:
    raw = f.read()
IB = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def disasm_va(va, count=40):
    off = pe.get_offset_from_rva(va - IB)
    out = []
    for i, insn in enumerate(md.disasm(raw[off:off + count * 15], va)):
        out.append(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        if i + 1 >= count:
            break
    return "\n".join(out)

print("=== 1. BEDaisy.sys Real Entry Target (0x1400066bf) ===")
print(disasm_va(0x1400066bf, 35))

print("\n=== 2. BEDaisy.sys .pdata Function Count ===")
pdata = [s for s in pe.sections if s.Name.startswith(b".pdata")][0].get_data()
funcs = []
for off in range(0, len(pdata) - 11, 12):
    b, e, u = struct.unpack_from("<III", pdata, off)
    if b and e > b:
        funcs.append((b, e))
print(f"Total .pdata functions: {len(funcs)}, min RVA=0x{min(f[0] for f in funcs):x}, max RVA=0x{max(f[1] for f in funcs):x}")
in_text = sum(1 for b, e in funcs if b < 0x31000)
in_sec6 = sum(1 for b, e in funcs if 0x31000 <= b < 0x261d000)
print(f"  In .text/INIT (<0x31000): {in_text}, in sec6 (0x31000..0x261d000): {in_sec6}")
largest = sorted(funcs, key=lambda x: x[1] - x[0], reverse=True)[:10]
print("  Top 10 largest .pdata functions:")
for b, e in largest:
    print(f"    VA 0x{IB+b:x} .. 0x{IB+e:x} (size=0x{e-b:x})")

print("\n=== 3. BEDaisy.sys VM/Context Register Patterns ===")
sec6 = pe.sections[6].get_data()
for reg_pat, label in [
    (b"\x48\x8d\xa4\x24\x40\xfe\xff\xff", "lea rsp, [rsp-0x1c0]"),
    (b"\x4c\x8d\x9c\x24", "lea r11, [rsp+...]"),
    (b"\x48\x8b\xe5", "mov rsp, rbp"),
    (b"\x9c\x50", "pushfq; push rax"),
    (b"\x9c\x53", "pushfq; push rbx"),
    (b"\xff\x25", "jmp qword ptr [rip+...]"),
]:
    print(f"  {label:28s}: .text={pe.sections[0].get_data().count(reg_pat):4d}, sec6={sec6.count(reg_pat):6d}")
