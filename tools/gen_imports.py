#!/usr/bin/env python3
"""Milestone 3, stage 3b2: the import table as an object of our own, imports.obj, written from facts.

link.exe makes an import thunk (`jmp dword ptr [slot]`, 6 bytes) for every member of an import library it pulls,
and under /OPT:NOREF keeps them all: 280 thunks in plain .text, before every keyed section, where the original has
none but the ones its code calls by name. And it lays the IAT out by its own rules (by DLL name, then in the order
it pulled the members). Measured at gate G1 of the stage (docs/link.md): link.exe 9.0 builds the import directory
and the IAT directory entry from .idata sections an object supplies, keeps the input order of same-named sections,
places .idata$5 at the head of .rdata and the rest after every other .rdata contribution, and makes no thunk when no
import library is on the line. So this object holds what the import libraries' members would make link.exe write,
laid out as the original has it, and link.py puts no import library on the line:

  .idata$5   the IAT, one block per DLL (its slots in the original's order, then a null entry), the blocks in the
             order of the original's IAT (ASCII order of the DLL names), a public __imp_<name> at every slot;
  .idata$4   the lookup table, the same entries, the blocks in the order of the original's lookup tables;
  .idata$6   the hint-name entries and the DLL names, each item where the original's order puts it (packed, each
             item padded to an even length);
  .idata$2   one descriptor per DLL in the original's directory order (lookup table, name and IAT as RVAs);
  .idata$3   the terminating null descriptor.

Facts, not copies: the DLL names, the imported names and ordinals and their orders, read from your image's import
directory (a list of names, like a recipe's), and the hints. A hint is a number of the build environment: the index of
the name in the DLL's export name pointer table that the import library carried when the original was linked. It
changes nothing at run time: the loader tries that index first and, on a miss, searches the names, so any hint binds
the same function. The 256 hints of the original's named imports come, in this order (milestone 3, stage 3c2, the
manager's G1; tools/link.py writes them):
  1. your toolchain's import library where it has one: 204 (kernel32 138, user32 37, winmm 8, ole32 7, advapi32 6,
     comctl32 3, shell32 3, gdi32 1, d3d9 1; wsock32's are by ordinal);
  2. else the DLL's own export name table (export_name_index; the DLLs are only read): 44, steam_api 11, libvorbisfile
     6 and binkw32 1 from your game folder, d3dx9_38 25 and dinput8 1 from Windows' 32-bit system folder;
  3. else your image's own hint, a number of the list of names like the rest: binkw32's other 8. The Bink import
     library the original was linked with was newer than the binkw32.dll the game ships (version 1.7d, 86 names), so
     no library or DLL on your machine gives them.
The 24 imports by ordinal (wsock32 21, xinput1_3 2, dsound 1) have no hint. The __imp_ names are the ones the objects
use (link.py's survey: the import library's own name where your toolchain has the library).
"""
import collections
import struct

import coff_lib
from gen_globals import CoffWriter, align_flag
from pe_info import Image

DATA = 0xC0000040               # IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE, as import libraries write
DIR32NB = coff_lib.DIR32NB


def original_imports(img):
    """Your image's import directory as facts: [dict(dll, name_rva, ilt_rva, iat_rva, entries=[(ordinal or None,
    name or None, hint-name rva or None)])] in the directory's order, and the hint-name and DLL-name items in address
    order [(rva, kind, text, dll index, entry index)]."""
    rva, size = img.dir('IMPORT')
    out, items = [], []
    i = 0
    while True:
        oft, stamp, chain, name, ft = struct.unpack_from('<IIIII', img.data, img.off(rva + 20 * i))
        if not ft:
            break
        if stamp or chain:
            raise SystemExit('gen_imports: descriptor %d is bound (time stamp or forwarder chain): not a plain table' % i)
        dll = img.cstr(name)
        entries = []
        n = 0
        while True:
            v = img.u32(oft + 4 * n)
            if not v:
                break
            if v & 0x80000000:
                entries.append((v & 0xffff, None, None))
            else:
                entries.append((None, img.cstr(v + 2), v))
                items.append((v, 'hint', img.cstr(v + 2), i, n))
            n += 1
        items.append((name, 'dll', dll, i, None))
        out.append(dict(dll=dll, name_rva=name, ilt_rva=oft, iat_rva=ft, entries=entries))
        i += 1
    items.sort()
    return out, items


def export_name_index(path):
    """{exported name: its index in the export name pointer table} of the DLL at path, the hint an import library
    made from that DLL records. The DLL is only read."""
    img = Image(path)
    rva, size = img.dir('EXPORT')
    if not rva:
        return {}
    nnames, names = struct.unpack_from('<I4xI', img.data, img.off(rva) + 24)   # NumberOfNames, AddressOfNames
    out = {}
    for i in range(nnames):
        out.setdefault(img.cstr(img.u32(names + 4 * i)), i)
    return out


def write_imports(img, imp_name, hint, path):
    """imports.obj at path. imp_name(dll, slot index, slot va) -> the __imp_ name of that slot; hint(dll, name) ->
    (the hint, its source), or (None, None) where nothing gives one (0 is written). Returns (stats, {slot va: __imp_
    name}): the layout is checked against your image's: every slot, lookup entry and name at the original's offset
    from the start of its table, the hints aside."""
    dlls, items = original_imports(img)
    base = img.base
    w = CoffWriter()
    w.symbol('@feat.00', 1, -1, 0, 3)
    # .idata$6: the items in the original's address order, packed, each padded to an even length
    names6 = bytearray()
    at6 = {}
    for rva, kind, text, di, ei in items:
        at6[(kind, di, ei)] = len(names6)
        if kind == 'hint':
            names6 += struct.pack('<H', (hint(dlls[di]['dll'], text)[0] or 0) & 0xffff)
        names6 += text.encode('latin-1') + b'\0'
        if len(names6) % 2:
            names6 += b'\0'
    n6, s6 = w.section('.idata$6', DATA | align_flag(2), bytes(names6), len(names6))

    def table(order):
        data, at, relocs = bytearray(), {}, []
        for di in order:
            at[di] = len(data)
            for ei, (ordinal, name, hn) in enumerate(dlls[di]['entries']):
                if name is None:
                    data += struct.pack('<I', 0x80000000 | ordinal)
                else:
                    relocs.append((len(data), at6[('hint', di, ei)]))
                    data += struct.pack('<I', at6[('hint', di, ei)])
            data += bytes(4)
        return data, at, relocs
    iat_order = sorted(range(len(dlls)), key=lambda di: dlls[di]['iat_rva'])
    ilt_order = sorted(range(len(dlls)), key=lambda di: dlls[di]['ilt_rva'])
    d5, at5, r5 = table(iat_order)
    d4, at4, r4 = table(ilt_order)
    n4, s4 = w.section('.idata$4', DATA | align_flag(4), bytes(d4), len(d4))
    n5, s5 = w.section('.idata$5', DATA | align_flag(4), bytes(d5), len(d5))
    for off, target in r4:
        w.reloc(n4, off, s6, DIR32NB)
    for off, target in r5:
        w.reloc(n5, off, s6, DIR32NB)
    names = {}
    for di in iat_order:
        d = dlls[di]
        for ei in range(len(d['entries'])):
            slot = base + d['iat_rva'] + 4 * ei
            name = imp_name(d['dll'], ei, slot)
            if name in names.values():
                raise SystemExit('gen_imports: %s names two slots' % name)
            names[slot] = name
            w.symbol(name, at5[di] + 4 * ei, n5, 0, 2)
    # .idata$2: the descriptors in the original's directory order, then .idata$3's terminator
    desc = bytearray()
    n2, s2 = w.section('.idata$2', DATA | align_flag(4), bytes(20 * len(dlls)), 20 * len(dlls))
    for di, d in enumerate(dlls):
        desc += struct.pack('<IIIII', at4[di], 0, 0, at6[('dll', di, None)], at5[di])
        w.reloc(n2, 20 * di, s4, DIR32NB)
        w.reloc(n2, 20 * di + 12, s6, DIR32NB)
        w.reloc(n2, 20 * di + 16, s5, DIR32NB)
    w.sections[n2 - 1][2] = bytes(desc)
    n3, s3 = w.section('.idata$3', DATA | align_flag(4), bytes(20), 20)
    w.symbol('__NULL_IMPORT_DESCRIPTOR', 0, n3, 0, 2)
    w.write(path)
    # the layout against your image's: every table at the original's offsets from its start (the order is the fact
    # this object reproduces; where the tables land is link.exe's, measured by tools/layout_diff.py)
    bad = collections.Counter()
    iat0 = min(d['iat_rva'] for d in dlls)
    ilt0 = min(d['ilt_rva'] for d in dlls)
    six0 = items[0][0]
    for di, d in enumerate(dlls):
        bad['iat block'] += at5[di] != d['iat_rva'] - iat0
        bad['lookup block'] += at4[di] != d['ilt_rva'] - ilt0
        bad['dll name'] += at6[('dll', di, None)] != d['name_rva'] - six0
        for ei, (ordinal, name, hn) in enumerate(d['entries']):
            if hn is not None:
                bad['hint-name entry'] += at6[('hint', di, ei)] != hn - six0
    by_dll = collections.defaultdict(collections.Counter)
    for d in dlls:
        for o, n, h in d['entries']:
            if n:
                by_dll[d['dll']][hint(d['dll'], n)[1] or 'none (0 written)'] += 1
    sources = sum(by_dll.values(), collections.Counter())
    stats = dict(dlls=len(dlls), imports=sum(len(d['entries']) for d in dlls),
                 by_ordinal=sum(1 for d in dlls for e in d['entries'] if e[1] is None),
                 iat_bytes=len(d5), lookup_bytes=len(d4), names_bytes=len(names6), descriptors_bytes=len(desc) + 20,
                 hints_by_source=dict(sources), hints_without_a_source=sources['none (0 written)'],
                 hints_by_dll={dll: dict(c) for dll, c in by_dll.items()},
                 offsets_not_the_originals=sum(bad.values()))
    if sum(bad.values()):
        raise SystemExit('gen_imports: the layout differs from your image\'s import table: %s' % dict(bad))
    return stats, names
