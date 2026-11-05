#!/usr/bin/env python3
"""Plan A1.4, step 3: provide every data symbol the decomp's objects reference and nothing defines (plan option b).

tools/undefined_symbols.py classifies each referenced-but-undefined name. This tool provides the data ones in one
hand-built COFF object, globals.obj, generated from your own image every time it runs:

  storage      Names whose original address nothing defines. Their bytes are copied from the image into sections that
               keep the original layout: every storage address starts a range that runs to the next address something
               else is known to own (a variable an object defines, runtime data, the IAT, another name), touching
               ranges merge into one island, and each island becomes one section (.rdata$G<address>, .data$G...,
               .bss$G... for the zero-filled tail of .data, .tls$G... for the TLS template). An island starts on a
               16-byte boundary (zero padding before the first byte), so everything in it keeps its original
               alignment modulo 16. Each name is a public symbol at its offset; one address may carry several names
               (the decomp declares one variable under several types and namespaces).
  pointers     Every dword in an island that the image's base relocations mark as an address becomes a DIR32
               relocation, so the generated data stays correct wherever the linker puts things: a pointer to a
               recipe function names that function's symbol; to runtime code, its library symbol; to an import
               thunk or IAT slot, the import; to a variable an object defines, that variable (+ offset); to another
               island, that island. A pointer to data nobody defines makes a new island (followed until nothing new
               turns up). A pointer to code nobody defines names the function by a name the recipe binds there, or
               `_fnv_code_<address>`: those stay unresolved for A2, like every function.
  aliases      Names whose address an object or a library already defines under another name: a
               /ALTERNATENAME:<name>=<definition> directive in the object's .drectve (the linker uses the definition
               when nothing defines the name itself). One variable stays one variable.
  absolutes    Names that stand for constants (no reference to them from a listed function is relocated in the
               original, or the "address" is outside the image): absolute symbols with that value.
  placeholders Names only code the recipe does not place references, with no address: zero storage (64 bytes, or the
               mangled type's size), nothing from the image.

The object holds bytes of the game, so it is written outside the repository (C:/fnv-toolchain/link/globals.obj by
default) and never shared. tools/out/globals_map.json (addresses, sizes and names only; gitignored) maps every
generated symbol to its original address, size and section, for A2's layout work.

usage: python tools/gen_globals.py [--objs C:/fnv-toolchain/obj] [--image <plain exe>]
           [--obj-out C:/fnv-toolchain/link/globals.obj] [--map tools/out/globals_map.json]
"""
import argparse
import bisect
import collections
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import coff_lib                                                                         # noqa: E402
from out_of_scope import hx                                                             # noqa: E402
from undefined_symbols import Survey, TOOLCHAIN, IMAGE, DATA_REGIONS, effective_spans    # noqa: E402

ISLAND_ALIGN = 16
# ('text': DirectInput's data formats, dinput8.lib's tables the original holds in its .text, a code contribution keyed
# at their address like code.obj's islands: milestone 3, stage 3b2)
SECTION_PREFIX = {'rdata': '.rdata$G', 'data': '.data$G', 'const': '.rdata$G', 'bss': '.bss$G', 'tls': '.tls$G',
                  'text': '.text$'}
# IMAGE_SCN_* characteristics per island kind (alignment is added per section)
SECTION_FLAGS = {'rdata': 0x40000040, 'const': 0x40000040, 'data': 0xC0000040, 'bss': 0xC0000080, 'tls': 0xC0000040,
                 'text': 0x60000020}
DRECTVE_FLAGS = 0x00100A00   # LNK_INFO | LNK_REMOVE | ALIGN_1BYTES
SYM_ABSOLUTE = 0xFFFF        # section number -1


def align_flag(n):
    return (n.bit_length()) << 20    # IMAGE_SCN_ALIGN_<n>BYTES for n a power of two (1 -> 0x00100000)


class CoffWriter:
    """A minimal i386 COFF object writer: sections with relocations, symbols, a string table."""

    def __init__(self):
        self.sections = []          # [name, flags, data or None (uninitialised), size, relocs [(offset, symbol, type)]]
        self.symbols = []           # [name, value, section, type, storage, aux bytes]
        self.count = 0              # symbol table slots used (aux records included)
        self.strings = bytearray()
        self.string_at = {}
        self.externals = {}         # undefined external name -> symbol index
        self.comdat = {}            # section number -> COMDAT selection

    def _string(self, s):
        if s not in self.string_at:
            self.string_at[s] = 4 + len(self.strings)
            self.strings += s.encode('latin-1') + b'\0'
        return self.string_at[s]

    def symbol(self, name, value, section, typ, storage, aux=b''):
        index = self.count
        self.symbols.append((name, value, section, typ, storage, aux))
        self.count += 1 + len(aux) // 18
        return index

    def section(self, name, flags, data, size, comdat=None):
        """Add a section (data None for uninitialised) and its section symbol; returns (number, symbol index).
        comdat: a COMDAT selection (2 = any); the next symbol defined in the section must be its COMDAT symbol."""
        if comdat:
            flags |= coff_lib.IMAGE_SCN_LNK_COMDAT
            self.comdat[len(self.sections) + 1] = comdat
        self.sections.append([name, flags, data, size, []])
        number = len(self.sections)
        index = self.symbol(name, 0, number, 0, 3, bytes(18))   # aux filled in at write time
        self.sections[-1].append(index)
        return number, index

    def external(self, name):
        if name not in self.externals:
            self.externals[name] = self.symbol(name, 0, 0, 0, 2)
        return self.externals[name]

    def reloc(self, number, offset, symbol, typ=coff_lib.DIR32):
        self.sections[number - 1][4].append((offset, symbol, typ))

    def _name8(self, name, section=False):
        raw = name.encode('latin-1')
        if len(raw) <= 8:
            return raw.ljust(8, b'\0')
        off = self._string(name)
        return ('/%d' % off).encode('ascii').ljust(8, b'\0') if section else struct.pack('<II', 0, off)

    def write(self, path):
        n = len(self.sections)
        headers = []
        body = bytearray()
        offset = 20 + 40 * n
        aux_for = {}
        for number, (name, flags, data, size, relocs, symindex) in enumerate(self.sections, 1):
            relocs.sort()
            raw_ptr = 0
            if data is not None and size:
                raw_ptr = offset + len(body)
                body += data
                while len(body) % 4:
                    body += b'\0'
            rel_ptr = 0
            nrel = len(relocs)
            if relocs:
                rel_ptr = offset + len(body)
                if nrel > 0xffff:    # IMAGE_SCN_LNK_NRELOC_OVFL: the first entry carries the real count
                    flags |= 0x01000000
                    body += struct.pack('<IIH', nrel + 1, 0, 0)
                for off, sym, typ in relocs:
                    body += struct.pack('<IIH', off, sym, typ)
            headers.append(struct.pack('<8sIIIIIIHHI', self._name8(name, section=True), 0, 0, size, raw_ptr, rel_ptr, 0,
                                       min(nrel, 0xffff) if nrel <= 0xffff else 0xffff, 0, flags))
            aux_for[symindex] = struct.pack('<IHHIHBBH', size, min(nrel, 0xffff), 0, 0, 0, self.comdat.get(number, 0), 0, 0)
        symtab = bytearray()
        index = 0
        for name, value, section, typ, storage, aux in self.symbols:
            if index in aux_for:
                aux = aux_for[index]
            symtab += struct.pack('<8sIHHBB', self._name8(name), value & 0xffffffff, section & 0xffff, typ, storage,
                                  len(aux) // 18)
            symtab += aux
            index += 1 + len(aux) // 18
        header = struct.pack('<HHIIIHH', 0x14c, n, 0, offset + len(body), index, 0, 0)
        with open(path, 'wb') as f:
            f.write(header)
            for h in headers:
                f.write(h)
            f.write(body)
            f.write(symtab)
            f.write(struct.pack('<I', 4 + len(self.strings)))
            f.write(self.strings)


class Generator:
    def __init__(self, sv, rows, log=print):
        self.sv, self.prog, self.log = sv, sv.prog, log
        self.rows = rows
        data = [r for r in rows if r['kind'] == 'data']
        self.storage = [r for r in data if r['resolution'] == 'storage']
        # (an __imp_ name that is its slot's own import symbol needs no alias: the import library defines it)
        self.aliases = {r['name']: r['target'] for r in data
                        if r['resolution'] in ('alias', 'import-slot', 'library-data', 'library', 'import-thunk')
                        and r.get('target') and r['target'] != r['name']}
        self.unaliased = [r for r in data if r['resolution'] in ('alias', 'import-slot', 'library-data', 'library',
                                                                'import-thunk') and not r.get('target')]
        self.absolutes = {r['name']: int(r['address'], 16) for r in data if r['resolution'] == 'absolute'}
        self.placeholders = {r['name']: r['size'] for r in data if r['resolution'] == 'placeholder'}
        self.placements = sv.data_placements()
        self._boundaries()
        self._attribution()
        # code addresses the recipe binds a name to, for pointers to code that nothing defines
        self.bound_at = collections.defaultdict(list)
        for n, at in sv.raddr.items():
            if len(at) == 1:
                self.bound_at[next(iter(at))].append(n)

    # -- what owns which original addresses ----------------------------------------------------------------------
    def _boundaries(self):
        sv = self.sv
        b = set()
        for lo, hi, kind in sv.regions:
            b.update((lo, hi))
        # (milestone 3, stage 3c2: a section's data ends at its virtual size; past it the file holds only the raw
        # section's padding, so no island runs on into it: CONST's is NVAPI's 31 bytes, not the 512 of its raw size)
        img = self.prog.img
        for s in img.sections:
            if s['vsize'] < s['rawsize']:
                b.add(img.base + s['rva'] + s['vsize'])
        for a, size, name, external, where in self.placements:
            b.add(a)
            if size:
                b.add(a + size)
        for r in self.rows:
            if 'address' in r:
                b.add(int(r['address'], 16))
        b.update(sv.iat)
        if sv.iat:
            b.add(max(sv.iat) + 4)
        for d in ('IMPORT', 'DEBUG', 'TLS', 'LOAD_CONFIG', 'EXCEPTION', 'IAT'):
            rva, size = img.dir(d)
            if rva:
                b.update((img.base + rva, img.base + rva + size))
        for s, e, it in sv.scope_items:
            if it.get('funcinfo'):
                b.add(int(it['funcinfo'], 16))
        for lo, hi, _ in sv.scope_summary.get('init_tables', {}).values():   # the CRT's initialiser tables
            b.update((int(lo, 16), int(hi, 16) + 4))
        self.bounds = sorted(b)
        # Data reached only through pointers has no name and no known size. Every address a pointer stored in data
        # points at starts something, so a copy made for a pointer runs only to the next such address. (Named
        # variables keep the coarser bound: code indexes into them with offsets no pointer reveals.)
        fine = set(b)
        for s in self.prog.sites:
            if sv.region(s) in DATA_REGIONS:
                v = self.prog.u32(s)
                if v is not None and sv.region(v) in DATA_REGIONS:
                    fine.add(v)
        self.fine_bounds = sorted(fine)

    def next_boundary(self, a, fine=False):
        bounds = self.fine_bounds if fine else self.bounds
        i = bisect.bisect_right(bounds, a)
        return bounds[i] if i < len(bounds) else a + 4

    def _attribution(self):
        """Spans of data an object or a library defines under a public name, for pointers into them."""
        cuts = list(self.placements)
        for r in self.storage:
            if not r.get('hazard'):    # a separate variable: a span before it ends there
                cuts.append((int(r['address'], 16), 0, None, False, ''))
        spans = effective_spans(cuts)
        self.public_spans = [(s, e, name) for s, e, name, external in spans if external and name]
        self.public_starts = [s[0] for s in self.public_spans]
        self.public_at = {}
        for a, size, name, external, where in self.placements:
            if external and name and a not in self.public_at:
                self.public_at[a] = name
        self.static_at = {a: name for a, size, name, external, where in self.placements if not external}

    def public_containing(self, v):
        i = bisect.bisect_right(self.public_starts, v) - 1
        for j in range(i, max(-1, i - 16), -1):
            s, e, name = self.public_spans[j]
            if s <= v < e:
                return name, v - s
        return None

    # -- islands -----------------------------------------------------------------------------------------------------
    def build(self):
        sv, prog = self.sv, self.prog
        ranges = {}                 # start -> [end, kind, origin]
        covered = []                # sorted starts, for lookups while the closure runs
        # (tools/link.py, milestone 3 stage 3c1: pieces an object or the runtime owns at their original address hold
        # the original's bytes there already; no island copies them, and an island before one ends at its start)
        for s, e in getattr(self, 'owned', ()):
            ranges[s] = [e, 'owned', 'owned']
            covered.append(s)
        covered.sort()
        # every named address first: a pointer reaching one must not claim it with the tighter pointer bound (a row
        # marked pointer_root is an address only a pointer reaches, named for another object: the pointer bound)
        named = [(a, 'name') for a in sorted({int(r['address'], 16) for r in self.storage if not r.get('pointer_root')},
                                             reverse=True)]
        pointed = [(int(r['address'], 16), 'pointer') for r in self.storage if r.get('pointer_root')]
        dinput = [(s, e, it) for s, e, it in sv.scope_items if it['cls'] == 'third-party' and 'nvapi' not in it['provider']]
        self.code_targets = {}      # placeholder code name -> address
        self.raw_pointers = []      # sites left unrelocated (target outside every section)

        def kind_of(a):
            k = sv.region(a)
            if k == 'text':
                for s, e, it in dinput:
                    if s <= a < e:
                        return 'text', e
                return None, None
            return (k, None) if k in DATA_REGIONS else (None, None)

        def find(a):
            i = bisect.bisect_right(covered, a) - 1
            if i >= 0 and a < ranges[covered[i]][0]:
                return covered[i]
            return None

        while named or pointed:
            a, origin = named.pop() if named else pointed.pop()
            if find(a) is not None:
                continue
            kind, end = kind_of(a)
            if kind is None:
                continue
            end = end or self.next_boundary(a, fine=origin != 'name')
            for s in prog.sites_in(end - 3, end):    # never end inside a pointer: an object's extent can be off by its padding
                end = max(end, s + 4)
            nxt = bisect.bisect_right(covered, a)
            if nxt < len(covered):
                end = min(end, covered[nxt])
            ranges[a] = [end, kind, origin]
            bisect.insort(covered, a)
            for s in prog.sites_in(a, end - 3):
                v = prog.u32(s)
                if v is None or find(v) is not None:
                    continue
                if self.data_target(v) is None and kind_of(v)[0] is not None:
                    pointed.append((v, 'pointer to a static' if v in self.static_at else 'pointer'))
        # merge touching ranges of one kind into islands
        islands = []
        for a in covered:
            end, kind, origin = ranges[a]
            if kind == 'owned':
                continue
            if islands and islands[-1]['end'] == a and islands[-1]['kind'] == kind:
                islands[-1]['end'] = end
                islands[-1]['origins'].add(origin)
            else:
                islands.append(dict(start=a, end=end, kind=kind, origins={origin}))
        self.islands = islands
        self.island_starts = [x['start'] for x in islands]
        self.straddling = [hx(s) for x in islands for s in prog.sites_in(x['end'] - 3, x['end'])]
        return islands

    def island_containing(self, v):
        i = bisect.bisect_right(self.island_starts, v) - 1
        if i >= 0 and v < self.islands[i]['end']:
            return i
        return None

    def data_target(self, v):
        """A pointer into data: (name, addend) when something public already provides it, else None."""
        sv = self.sv
        if v in sv.iat:
            return sv.import_symbols()[v], 0
        if v in self.public_at:
            return self.public_at[v], 0
        return self.public_containing(v)

    def code_target(self, v):
        sv = self.sv
        name = sv.function_at(v)
        if name:
            return name, 0
        if v in sv.lib_code_at:
            return sv.lib_code_at[v], 0
        if v in sv.thunk_at:
            dll, imp = sv.thunk_at[v]
            rec = sv.imp_by_slot_name.get((dll.lower(), imp))
            if rec:
                return rec.symbol, 0
        inner = sv.recipe_function_containing(v, bindable=True)
        if inner and inner[1] in sv.defs:
            return inner[1], v - inner[0]
        bound = sorted(n for n in self.bound_at.get(v, []) if n in sv.refs and n not in sv.defs and not n.startswith('__imp_'))
        if bound:
            return bound[0], 0
        name = '_fnv_code_%08x' % v
        self.code_targets[name] = v
        return name, 0

    # -- the object --------------------------------------------------------------------------------------------------
    def island_name(self, isl):
        """The island's section name: its kind's prefix and its original address (tools/link.py gives the read-only
        ones the prefix of the group of .rdata the original has them in, milestone 3, stage 3c1)."""
        return SECTION_PREFIX[isl['kind']] + '%08x' % isl['start']

    def island_frame(self, isl):
        """(original address of the island section's first byte, its alignment): an island starts on a 16-byte
        boundary, zero padding before its first byte, so everything in it keeps its original alignment modulo 16."""
        return isl['start'] & ~(ISLAND_ALIGN - 1), ISLAND_ALIGN

    def island_flags(self, isl):
        """The IMAGE_SCN_* characteristics of the island's section: its kind's (the alignment is added per section)."""
        return SECTION_FLAGS[isl['kind']]

    def emit(self, path):
        sv, prog = self.sv, self.prog
        w = CoffWriter()
        w.symbol('@feat.00', 1, SYM_ABSOLUTE, 0, 3)      # SafeSEH-compatible: the object registers no handlers
        directives = ' '.join('/ALTERNATENAME:%s=%s' % kv for kv in sorted(self.aliases.items())) + ' '
        w.section('.drectve', DRECTVE_FLAGS, directives.encode('latin-1'), len(directives))
        names_at = collections.defaultdict(list)
        for r in self.storage:
            names_at[int(r['address'], 16)].append(r)
        stats = collections.Counter()
        island_sym = []
        layout = []
        self.section_base = {}      # island section name -> original address of its first byte (padding included)
        self.target_address = {}    # external a relocation names -> the original address it stands for
        for isl in self.islands:
            base, align = self.island_frame(isl)
            size = isl['end'] - base
            kind = isl['kind']
            name = self.island_name(isl)
            if kind == 'bss':
                data = None
            else:
                data = bytearray(isl['start'] - base) + bytearray(prog.read(isl['start'], isl['end'] - isl['start']))
            number, symindex = w.section(name, self.island_flags(isl) | align_flag(align), data, size)
            island_sym.append((number, symindex, base))
            self.section_base[name] = base
            layout.append((isl, number, name, base, data))
            stats['bytes_' + kind] += isl['end'] - isl['start']
        self.symbols = {}
        for a in sorted(names_at):
            isl, number, name, base, data = layout[self.island_containing(a)]
            for r in names_at[a]:
                w.symbol(r['name'], a - base, number, 0, 2)
                self.symbols[r['name']] = dict(address=hx(a), size=min(self.next_boundary(a), isl['end']) - a,
                                               section=name, kind=isl['kind'])
                if r.get('hazard'):
                    self.symbols[r['name']]['hazard'] = r['hazard']
        for isl, number, name, base, data in layout:
            if data is None:
                continue
            for s in prog.sites_in(isl['start'], isl['end'] - 3):
                v = prog.u32(s)
                off = s - base
                if v is None:
                    continue
                i = self.island_containing(v)
                target = self.data_target(v) if sv.region(v) in DATA_REGIONS else None
                if target is None and i is None and sv.region(v) == 'text':
                    target = self.code_target(v)
                    stats['to_code_placeholder' if target[0].startswith('_fnv_code_') else 'to_code'] += 1
                elif target is not None:
                    stats['to_defined_data'] += 1
                if target is not None:
                    sym, addend = w.external(target[0]), target[1]
                    if self.target_address.setdefault(target[0], v - addend) != v - addend:
                        raise SystemExit('%s stands for two original addresses (%s and %s, pointer at %s)' % (
                            target[0], hx(self.target_address[target[0]]), hx(v - addend), hx(s)))
                elif i is not None:
                    tnum, tsym, tbase = island_sym[i]
                    sym, addend = tsym, v - tbase
                    stats['to_island'] += 1
                else:
                    self.raw_pointers.append(hx(s))
                    stats['left_raw'] += 1
                    continue
                struct.pack_into('<I', data, off, addend & 0xffffffff)
                w.reloc(number, off, sym)
        for name, value in sorted(self.absolutes.items()):
            w.symbol(name, value, SYM_ABSOLUTE, 0, 2)
        if self.placeholders:
            offs, cur = {}, 0
            for name, size in sorted(self.placeholders.items()):
                cur = (cur + 15) & ~15
                offs[name] = cur
                cur += size
            number, _ = w.section('.bss$Gplaceholders', SECTION_FLAGS['bss'] | align_flag(16), None, cur)
            for name, off in offs.items():
                w.symbol(name, off, number, 0, 2)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        w.write(path)
        stats['sections'] = len(w.sections)
        stats['relocations'] = sum(len(s[4]) for s in w.sections)
        stats['undefined_externals'] = len(w.externals)
        return stats

    def verify(self, path):
        """Re-read the object and lay it out at the original addresses: every island byte must equal the image, every
        relocation must resolve to the dword the image holds there, every named symbol must sit at its own address.
        Returns (bytes compared, relocations checked, symbols checked, differences)."""
        with open(path, 'rb') as f:
            o = coff_lib.CoffObject(f.read(), path)
        base_of = {sec.index: self.section_base[sec.name] for sec in o.sections[1:] if sec.name in self.section_base}
        start_of = {self.island_name(i): i['start'] for i in self.islands}
        compared = relocs = symbols = bad = 0
        for sec in o.sections[1:]:
            if sec.index not in base_of or sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
                continue
            base = base_of[sec.index]
            first = start_of[sec.name] - base
            orig = self.prog.read(base + first, len(sec.data) - first)
            patched = set()
            for off, si, typ in sec.relocs:
                t = o.symbols[si]
                addend = struct.unpack_from('<I', sec.data, off)[0]
                at = base_of[t.section] if t.section > 0 else self.target_address[t.name]
                bad += (at + addend) & 0xffffffff != struct.unpack_from('<I', orig, off - first)[0]
                patched.update(range(off, off + 4))
                relocs += 1
            for i in range(first, len(sec.data)):
                if i not in patched:
                    bad += sec.data[i] != orig[i - first]
                    compared += 1
        for sym in o.symbols.values():
            if sym.storage == 2 and sym.section in base_of and sym.name in self.symbols:
                bad += base_of[sym.section] + sym.value != int(self.symbols[sym.name]['address'], 16)
                symbols += 1
        return compared, relocs, symbols, bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objs', default=TOOLCHAIN + '/obj')
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--msvc-root', default=os.environ.get('FNV_MSVC9_ROOT', TOOLCHAIN + '/sp1'))
    ap.add_argument('--obj-out', default=TOOLCHAIN + '/link/globals.obj')
    ap.add_argument('--map', default=os.path.join(ROOT, 'tools', 'out', 'globals_map.json'))
    args = ap.parse_args()
    if os.path.normcase(os.path.abspath(args.obj_out)).startswith(os.path.normcase(ROOT)):
        raise SystemExit('gen_globals.py: globals.obj holds bytes of your game; write it outside the repository')
    t0 = time.time()
    sv = Survey(args.objs, args.image, args.msvc_root)
    rows = sv.classify()
    g = Generator(sv, rows)
    islands = g.build()
    stats = g.emit(args.obj_out)
    compared, relocs, symbols, bad = g.verify(args.obj_out)
    print('check: laid out at the original addresses, %d bytes equal the image, %d relocations resolve to the '
          'original pointer, %d symbols sit at their address; %d differences' % (compared - bad if bad else compared,
                                                                                relocs, symbols, bad))
    if bad:
        raise SystemExit('gen_globals.py: globals.obj does not reproduce the image (%d differences)' % bad)
    stats['verified_bytes'], stats['verified_relocations'], stats['verified_symbols'] = compared, relocs, symbols
    kinds = collections.Counter(i['kind'] for i in islands)
    print('%d storage names at %d addresses -> %d islands (%s); %d aliases, %d absolutes, %d placeholders [%.0fs]' % (
        len(g.storage), len({r['address'] for r in g.storage}), len(islands),
        ', '.join('%s %d' % kv for kv in sorted(kinds.items())), len(g.aliases), len(g.absolutes), len(g.placeholders),
        time.time() - t0))
    print('bytes: %s' % ', '.join('%s %d' % (k[6:], v) for k, v in sorted(stats.items()) if k.startswith('bytes_')))
    print('pointers: %d to defined data, %d to islands, %d to defined code, %d to code nothing defines (%d names), '
          '%d left raw; %d relocations, %d sections, %d externals referenced' % (
              stats['to_defined_data'], stats['to_island'], stats['to_code'], stats['to_code_placeholder'],
              len(g.code_targets), stats['left_raw'], stats['relocations'], stats['sections'], stats['undefined_externals']))
    print('islands added by following pointers: %d; pointers cut by an island end (left as copied bytes): %d' % (
        sum(1 for i in islands if 'name' not in i['origins']), len(g.straddling)))
    if g.unaliased:
        print('%d data names have no alias target: %s' % (len(g.unaliased), ', '.join(r['name'] for r in g.unaliased[:5])))
    out = dict(note='tools/gen_globals.py: every symbol of globals.obj and the original address it stands for. Addresses, '
                    'sizes and names only (no bytes); derived from the owner\'s image, gitignored, never commit.',
               object=os.path.abspath(args.obj_out),
               islands=[dict(section=g.island_name(i), start=hx(i['start']), end=hx(i['end']),
                             kind=i['kind'], origin=sorted(i['origins'])) for i in islands],
               symbols=g.symbols, aliases=g.aliases, absolutes={k: hx(v) for k, v in g.absolutes.items()},
               placeholders=g.placeholders, code_targets={k: hx(v) for k, v in g.code_targets.items()},
               unaliased=[r['name'] for r in g.unaliased], raw_pointer_sites=g.raw_pointers,
               straddling_pointer_sites=g.straddling,
               stats=dict(stats))
    os.makedirs(os.path.dirname(args.map), exist_ok=True)
    with open(args.map, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=0)
    print('wrote', args.obj_out, 'and', args.map)
    return 0


if __name__ == '__main__':
    sys.exit(main())
