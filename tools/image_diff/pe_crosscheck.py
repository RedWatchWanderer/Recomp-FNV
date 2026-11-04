#!/usr/bin/env python3
"""Cross-check of tools/image_diff/pe.py (W7 "pe") with two independent, widely used readers.

Needs: pefile (tested 2024.8.26) and capstone (tested 5.0.7), in a virtual environment of the same Python 3.8:

    python -m venv <dir>          # any folder outside the repository
    <dir>/Scripts/python -m pip install pefile==2024.8.26 capstone==5.0.7
    <dir>/Scripts/python tools/image_diff/pe_crosscheck.py

pe.py itself needs neither (it reads the PE with tools/pe_info.py and decodes with tools/x86_len.py). This script
re-reads what pe.py's stage 1 rests on with pefile (sections, imports with their IAT slots and hints, the TLS
directory, every resource leaf, the data directories, the base relocation sites, the entry point), and re-decodes
with capstone what its results rest on: every TLS access pe.py found (the operand's displacement or immediate must
be the TLS offset pe.py read, in both images), and the instruction boundaries of every start-up function it walked.
Prints agreement counts and every disagreement; writes nothing.
"""
import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pefile                   # noqa: E402
import capstone                 # noqa: E402
from capstone import x86        # noqa: E402
import pe                       # noqa: E402


def pefile_view(path):
    p = pefile.PE(path, fast_load=False)
    base = p.OPTIONAL_HEADER.ImageBase
    v = {'entry': base + p.OPTIONAL_HEADER.AddressOfEntryPoint,
         'sections': [(s.Name.rstrip(b'\0').decode(), base + s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData,
                       s.Characteristics) for s in p.sections],
         # by index: pefile names entry 7 COPYRIGHT where tools/pe_info.py says ARCHITECTURE (both empty here)
         'directories': [(d.VirtualAddress, d.Size) for d in p.OPTIONAL_HEADER.DATA_DIRECTORY]}
    # an import by ordinal as '#n', as pe.py has it (pefile also names wsock32's ordinals from a table of its own)
    v['imports'] = [(e.dll.decode(), [(('#%d' % i.ordinal if i.import_by_ordinal else i.name.decode()),
                                       None if i.import_by_ordinal else i.hint, i.address) for i in e.imports])
                    for e in getattr(p, 'DIRECTORY_ENTRY_IMPORT', [])]
    t = p.DIRECTORY_ENTRY_TLS.struct if hasattr(p, 'DIRECTORY_ENTRY_TLS') else None
    v['tls'] = (t.StartAddressOfRawData, t.EndAddressOfRawData, t.AddressOfIndex, t.AddressOfCallBacks,
                t.SizeOfZeroFill, t.Characteristics) if t else None
    leaves = {}

    def walk(entry, path):
        for e in entry.entries:
            ident = str(e.name) if e.name is not None else e.id
            if hasattr(e, 'directory'):
                walk(e.directory, path + (ident,))
            else:
                leaves[path + (ident,)] = (base + e.data.struct.OffsetToData, e.data.struct.Size, e.data.struct.CodePage)
    if hasattr(p, 'DIRECTORY_ENTRY_RESOURCE'):
        walk(p.DIRECTORY_ENTRY_RESOURCE, ())
    v['resources'] = leaves
    sites = []
    for block in getattr(p, 'DIRECTORY_ENTRY_BASERELOC', []):
        sites += [base + e.rva for e in block.entries if e.type == 3]
    v['relocs'] = sorted(sites)
    v['load_config'] = hasattr(p, 'DIRECTORY_ENTRY_LOAD_CONFIG')
    v['debug'] = len(getattr(p, 'DIRECTORY_ENTRY_DEBUG', []))
    return v


def pe_view(side):
    img = side.img
    base = side.base
    v = {'entry': int(img.optional_header['entry_point'], 16),
         'sections': [(s['name'], base + s['rva'], s['vsize'], s['rawsize'], s['characteristics']) for s in img.sections],
         'directories': [(rva, size) for n, rva, size in img.directories]}
    v['imports'] = [(dll, [(n, h, slot) for n, h, slot in fns]) for dll, dva, fns in pe.import_table(side)]
    t = pe.tls_directory(side)
    v['tls'] = (t['start'], t['end'], t['index'], t['callbacks_table'], t['zero_fill'], t['characteristics'])
    v['resources'] = {k: (va, size, cp) for k, (va, size, cp, sha) in pe.resource_leaves(side).items()}
    v['relocs'] = side.reloc_list
    v['load_config'] = bool(img.dir('LOAD_CONFIG')[0])
    v['debug'] = img.dir('DEBUG')[1] // 28
    return v


def compare_views(name, a, b):
    """pefile's view a against pe.py's view b of one file: the keys that disagree."""
    bad = [key for key in ('entry', 'sections', 'directories', 'imports', 'tls', 'relocs', 'load_config', 'debug')
           if a[key] != b[key]]
    if sorted(a['resources'].values()) != sorted(b['resources'].values()):
        bad.append('resources')
    print('%-9s pefile and pe.py: %s; %d sections, %d DLLs / %d imports (names, hints, IAT slots), TLS directory, '
          '%d resource leaves, %d base relocation sites, load config %s, %d debug entries' % (
              name, 'DISAGREE on %s' % ', '.join(bad) if bad else 'agree on everything', len(a['sections']),
              len(a['imports']), sum(len(f) for d, f in a['imports']), len(a['resources']), len(a['relocs']),
              'present' if a['load_config'] else 'absent', a['debug']))
    return bad


def main():
    rel, org = pe.Side(pe.RELINK), pe.Side(pe.ORIGINAL)
    bad = compare_views('relink', pefile_view(pe.RELINK), pe_view(rel))
    bad += compare_views('original', pefile_view(pe.ORIGINAL), pe_view(org))

    T = pe.Translation(rel, org)
    pe.startup(rel, org, T)
    to, tr = pe.tls_directory(org), pe.tls_directory(rel)
    pe.tls_uses(rel, org, T, to['end'] - to['start'], tr['end'] - tr['start'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    def operand_value(side, va, field, how):
        ins = next(md.disasm(side.bytes(va, 16), va, 1), None)
        if ins is None:
            return None, None
        for op in ins.operands:
            if how == 'disp' and op.type == x86.X86_OP_MEM and op.mem.base != 0 and ins.disp_offset == field:
                return op.mem.disp & 0xffffffff, ins.mnemonic
            if how == 'imm' and op.type == x86.X86_OP_IMM and ins.imm_offset == field:
                return op.imm & 0xffffffff, ins.mnemonic
        return None, ins.mnemonic

    tls = collections.Counter()
    shown = 0
    for so, sr, field, vo, vr, how in T.tls_sites:
        go, mo = operand_value(org, so, field, how)
        gr, mr = operand_value(rel, sr, field, how)
        ok = go == vo and gr == vr and mo == mr
        tls['agree' if ok else 'disagree'] += 1
        if not ok and shown < 10:
            shown += 1
            print('  TLS disagreement at original 0x%08x: pe.py 0x%x/0x%x (%s), capstone %s/%s (%s/%s)' % (
                so, vo, vr, how, go, gr, mo, mr))
    print('TLS accesses re-decoded by capstone: %d agree, %d disagree (%d accesses, %d original offsets)' % (
        tls['agree'], tls['disagree'], len(T.tls_sites), len(set(s[3] for s in T.tls_sites))))

    lengths = collections.Counter()
    for r, o, eq, why, size, judged in T.walk[0]:
        if not eq:
            continue
        for i, n in x86_len_decode(rel, r, size):
            ins = next(md.disasm(rel.bytes(r + i, 16), r + i, 1), None)
            lengths['agree' if ins is not None and ins.size == n else 'disagree'] += 1
    print('instructions of the %d start-up functions, lengths by tools/x86_len.py and capstone: %d agree, %d disagree'
          % (sum(1 for w in T.walk[0] if w[2]), lengths['agree'], lengths['disagree']))
    return 1 if bad or tls['disagree'] or lengths['disagree'] else 0


def x86_len_decode(side, a, size):
    """[(offset, length)] by tools/x86_len.py, skipping relocated dwords where an instruction would start (the jump
    tables inside memcpy's code), as pe.compare_code does."""
    out, i = [], 0
    code = side.bytes(a, size + 16)
    while i < size:
        if a + i in side.relocs:
            i += 4
            continue
        n, br = pe.x86_len.decode_one(code, i)
        out.append((i, n))
        i += n
    return out


if __name__ == '__main__':
    sys.exit(main())
