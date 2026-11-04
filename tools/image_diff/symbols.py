#!/usr/bin/env python3
"""Static check W2 "symbols" (docs/image_diff/spec.md): what the decomp declares against what the original has.

The method is the declared sizes. Every data symbol every built object defines has a declared extent (its COFF
symbol and section: the bytes up to the next symbol of its section, a string up to its terminator, a fundamental
type at its size). The recipe binds most of them to an original address (the unit's `symbols` map in
fnv_decomp/build/units.json, else the one address every unit agrees on, else a DAT_ name that spells it). The
original's item at that address runs to the next address the original is known to start something at: an address
any unit names, a target of the original's own base relocations, a complete-object locator slot before a vftable, a
section or directory edge; a vftable runs as far as its code pointers, a string to its terminator, a type
descriptor over its class name. A declaration shorter than that is what the brief calls class A.

Stage 1 (the gate) measures and lists:
  - one row per (object, defined data symbol): unit, name, storage, section kind, COMDAT, declared extent, the
    original address and where it comes from, the original's region and extent there;
  - coverage counts: rows with an address (by source), without one (by reason), names the objects only reference
    (declared size unknown: a COFF reference carries no size);
  - the four cases milestone 2 found by launches, read off the raw table with their numbers.

Stage 2 collapses the rows per original address and asks what the relink gives that address. The map names every
public symbol, globals.obj's islands keep the original's layout, but the map lists no static data and a name can
stand for several addresses, so the storage is read where the relink's references actually point: for each of the
original's relocations that holds the address, the same field in the relink's copy of the listed function (the
whole function compared with the original's first, outside the fields either image or the function's own object
relocates and the relative branches) or of globals.obj's copy of the original's data. Each storage reached gets its
size (an island to its end, an object's symbol to the end of what its object declares) and, for the class, the
evidence of the original's code at those sites (operand width, indexing, stores, address taken; tools/x86_len.py
finds the instructions). Classes, in this order: nothing in the relink reaches it while the original does (F), the
slot of another import (C), a reference that reaches another item (C: the bytes of another address, past an
island's end, a type descriptor of another class), a used storage whose bytes are not the original's over what the
code reads (B), a storage shorter than the original's item (A), several storages written (C), a vftable whose slots
trap or that has no locator (D), else OK (debt when globals.obj provides it).

The 82 interior slots are items too, each with where the relink's references to it land. A second column measures
every item with W3's Ghidra analysis of the original as well (its data items and references as more boundaries:
--ghidra, `orig_size_ghidra`); W2's own boundaries stay primary.

Inputs, all read-only: the recipe (through the fnv_decomp junction), the objects tools/build_objs.py built
(C:/fnv-toolchain/obj, objs.json says which unit each is), the original image, the snapshot of the link
(C:/fnv-toolchain/image_diff/snapshot), W3's Ghidra export of the original when present. Outputs:
tools/out/image_diff_symbols_table.json (stage 1's table) and tools/out/image_diff_symbols.json (the spec's format,
with three more keys: declared_size, relink_storage, orig_size_ghidra; --records also writes stage 2's per-address
records). Addresses, sizes and names only: nothing of the game's bytes is written. Python 3.8, standard library.

usage: python tools/image_diff/symbols.py [--stage 1|2] [--records FILE] [--units ...] [--objs ...] [--image ...]
           [--snapshot ...] [--ghidra DIR|""] [--table ...] [--out ...]
"""
import argparse
import bisect
import collections
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import coff_lib                     # noqa: E402  (the COFF parser the other tools use)
import x86_len                      # noqa: E402  (instruction lengths, to find the instruction holding an address)
from out_of_scope import Program    # noqa: E402  (the PE reader: sections, base relocations, IAT)

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
OBJS = TOOLCHAIN + '/obj'
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT = os.path.join(ROOT, 'tools', 'out')

MEM_WRITE = 0x80000000
DATA_REGIONS = ('rdata', 'data', 'bss', 'tls', 'const')
# A Ghidra-style name spells its own address (DAT_xxxxxxxx), also inside a namespace (?DAT_01183fec@fnv_00434620@@3DA)
DAT_NAME = re.compile(r'^(?:__imp_)?[?_]?DAT_([0-9a-f]{8})(?:@|$)')
STRING = re.compile(r'^(\$SG\d+$|\?\?_C@)')
# sizeof a fundamental type from a mangled variable name (?name@scope@@3<type>...); MSVC mangles a global array as a
# pointer to its element, so pointers say nothing about the extent and are left out
FUNDAMENTAL = {'C': 1, 'D': 1, 'E': 1, 'F': 2, 'G': 2, 'H': 4, 'I': 4, 'J': 4, 'K': 4, 'M': 4, 'N': 8, 'O': 8,
               '_N': 1, '_J': 8, '_K': 8, '_W': 2, 'W4': 4}
MANGLED_VARIABLE = re.compile(r'@@[0-3](_[NJKW]|W4|[C-O])')
LOCAL_STATIC = re.compile(r'@\?[0-9A-P]+@?\?\?')     # ?name@?1??Function@@...: a function-local static
EH_RECORD = re.compile(r'^(__ehfuncinfo\$|__unwindtable\$|__tryblocktable\$|__catchsym\$|__TI\d|__CTA\d|__CT\?\?|'
                       r'__ehhandler\$|__unwindfunclet\$)')


def hx(a):
    return None if a is None else '0x%08x' % a


def mangled_size(name):
    m = MANGLED_VARIABLE.search(name) if name.startswith('?') else None
    return FUNDAMENTAL.get(m.group(1)) if m else None


def section_kind(sec):
    if sec.flags & (coff_lib.IMAGE_SCN_LNK_INFO | coff_lib.IMAGE_SCN_LNK_REMOVE) or sec.name.startswith('.debug'):
        return 'other'
    if sec.name.startswith('.tls'):
        return 'tls'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_CODE:
        return 'code'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
        return 'bss'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_INITIALIZED_DATA:
        return 'data' if sec.flags & MEM_WRITE else 'rdata'
    return 'other'


def what_kind(name, storage, comdat):
    """What a declaration is, from its name: (the spec's kind, a finer word for the tables)."""
    if name.startswith('??_7'):
        return 'vftable', 'vftable'
    if name.startswith('??_R0'):
        return 'descriptor', 'type descriptor'
    if name.startswith('??_R'):
        return 'rtti', 'RTTI record'
    if STRING.match(name):
        return 'string', 'string literal'
    if name.startswith(('__real@', '__xmm@', '__mask@')):
        return 'data', 'constant'
    if EH_RECORD.match(name):
        return 'table', 'EH record'
    if name.startswith('??_B'):
        return 'static', 'guard flag'
    if LOCAL_STATIC.search(name):
        return 'static', 'static of an inline function' if storage == 2 else 'function-local static'
    if storage == 2 and comdat and '?$' in name:
        return 'static', 'template static member'
    if storage == 3:
        return 'static', 'static variable'
    return 'data', 'variable'


def cstring(b, wide=False):
    """'narrow' or 'wide' when b holds one C string of printable text, its terminator and nothing but zeros after
    (a char array the decomp declares longer than its text), else None."""
    def text(chars):
        return all(c >= 32 or c in (9, 10, 13) for c in chars)
    if wide or (len(b) >= 4 and not any(b[1::2])):
        n = next((i for i in range(0, len(b) - 1, 2) if b[i] == 0 and b[i + 1] == 0), None)
        if n and not any(b[n:]) and text(b[0:n:2]):
            return 'wide'
        if wide:
            return None
    n = b.find(b'\0')
    if n >= 1 and not any(b[n:]) and text(b[:n]):
        return 'narrow'
    return None


# -- the recipe ------------------------------------------------------------------------------------------------------
class Recipe:
    """Every unit's names-to-addresses map: which original address each name stands for."""

    def __init__(self, path):
        with open(path, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        self.raddr = collections.defaultdict(collections.Counter)    # name -> {address: units binding it}
        self.names_at = collections.defaultdict(set)                 # address -> every name any unit binds there
        for u in self.units:
            for k, v in u['symbols'].items():
                a = int(v, 16)
                self.raddr[k][a] += 1
                self.names_at[a].add(k)
            for fn in u['functions']:
                a = int(fn['address'], 16)
                self.raddr[fn['symbol']][a] += 1
                self.names_at[a].add(fn['symbol'])

    def address(self, umap, name, storage):
        """(address, source) of a name one unit defines: its own map, else (an external) the address every unit
        agrees on, else the address a DAT_ name spells. A static is private to its object: only its unit's map."""
        v = umap.get(name)
        if v is not None:
            return int(v, 16), 'unit'
        if storage == 2:
            at = self.raddr.get(name)
            if at and len(at) == 1:
                return next(iter(at)), 'consensus'
            if at:
                return None, 'conflict'
        m = DAT_NAME.match(name)
        if m:
            return int(m.group(1), 16), 'name'
        return None, 'none'


# -- the original ----------------------------------------------------------------------------------------------------
class Original:
    """The plain image: regions, base relocations and the boundaries of its items."""

    def __init__(self, path, recipe, defined_at):
        self.prog = prog = Program(path)
        self.recipe = recipe
        img = prog.img
        self.regions = []
        for s in img.sections:
            lo = img.base + s['rva']
            hi = lo + max(s['vsize'], s['rawsize'])
            name = s['name']
            if name == '.data':         # the zero-filled tail of .data is the original's .bss
                raw_end = lo + min(s['rawsize'], s['vsize'])
                self.regions += [(lo, raw_end, 'data'), (raw_end, hi, 'bss')]
            else:
                self.regions.append((lo, hi, {'.text': 'text', '.rdata': 'rdata', '.tls': 'tls',
                                              'CONST': 'const'}.get(name, 'other:' + name)))
        self.regions.sort()
        self.region_starts = [r[0] for r in self.regions]
        sites = prog.site_set
        text_lo, text_hi = prog.lo, prog.hi

        def is_code(v):
            return v is not None and text_lo <= v < text_hi

        # Runs of code pointers: consecutive relocated dwords in data, each pointing into .text. A vftable is one
        # (a class compiled with RTTI has its complete-object locator pointer, into .rdata, before slot 0, so the
        # run stops there); so is a table of function pointers, and adjacent vftables of classes without RTTI.
        self.runs = []
        prev = None
        for s in prog.sites:
            if self.region(s) not in DATA_REGIONS or not is_code(prog.u32(s)):
                continue
            if prev is not None and s == prev[1]:
                prev[1] = s + 4
            else:
                if prev is not None:
                    self.runs.append(tuple(prev))
                prev = [s, s + 4]
        if prev is not None:
            self.runs.append(tuple(prev))
        self.run_starts = [r[0] for r in self.runs]
        # complete-object locator slots: V-4 before a vftable V, a relocated pointer into .rdata
        vft_starts = set(self.run_starts) | {a for a, ns in recipe.names_at.items()
                                             if any(n.startswith('??_7') for n in ns)}
        self.col_slots = {v - 4 for v in vft_starts if v - 4 in sites and self.region(prog.u32(v - 4)) == 'rdata'}

        # A slot inside a run is no item of its own when the original's code points at it (`call [0x010c4660]`:
        # slot 37 of a vftable of 49, launch 63) or a unit names it without any object defining it (an extern
        # `DAT_010c4cec` the decomp calls through): the run is one item. A slot that starts a vftable (a `??_7` name)
        # or that an object defines (a placement) stays a boundary, and so does an address data points at.
        named = {a for a in recipe.names_at if self.region(a) in DATA_REGIONS}
        vft_named = {a for a, ns in recipe.names_at.items() if any(n.startswith('??_7') for n in ns)}
        self.interior = {}               # address inside a run -> (run start, 'code', 'name' or 'code+name')
        candidates = {t for t, srcs in prog.refs.items() if all(is_code(s) for s in srcs)} | named
        for t in candidates:
            run = self.run_at(t)
            if run is None or run[0] == t or t in defined_at or t in vft_named:
                continue
            srcs = prog.refs.get(t, ())
            if srcs and not all(is_code(s) for s in srcs):
                continue
            how = '+'.join(w for w, ok in (('code', bool(srcs)), ('name', t in named)) if ok)
            self.interior[t] = (run[0], how)

        # Boundaries. Coarse: what names say (any unit's map, in a data region) and what the image's structure says
        # (section edges, the IAT and the directories, locator slots). Fine: coarse plus every relocation target in a
        # data region. Neither has the interior slots of a run.
        coarse = set()
        for lo, hi, kind in self.regions:
            coarse.update((lo, hi))
        coarse |= named
        coarse |= self.col_slots
        coarse.update(prog.iat)
        if prog.iat:
            coarse.add(max(prog.iat) + 4)
        for d in ('IMPORT', 'DEBUG', 'TLS', 'LOAD_CONFIG', 'EXCEPTION', 'IAT'):
            rva, size = img.dir(d)
            if rva:
                coarse.update((img.base + rva, img.base + rva + size))
        fine = coarse | {t for t in prog.refs if self.region(t) in DATA_REGIONS}
        self.coarse = sorted(coarse - set(self.interior))
        self.fine = sorted(fine - set(self.interior))
        self.named = named
        # vftables as the image shows them: a run that a locator pointer precedes, or that a `??_7` name starts
        self.vftable_starts = {r0 for r0, r1 in self.runs if r0 - 4 in self.col_slots} | \
            {a for a in vft_named if self.run_at(a)}

    def region(self, a):
        i = bisect.bisect_right(self.region_starts, a) - 1
        if i >= 0 and self.regions[i][0] <= a < self.regions[i][1]:
            return self.regions[i][2]
        return 'outside'

    def run_at(self, a):
        i = bisect.bisect_right(self.run_starts, a) - 1
        if i >= 0 and self.runs[i][0] <= a < self.runs[i][1]:
            return self.runs[i]
        return None

    def use_ghidra(self, export):
        """A third boundary set: the fine one plus what a Ghidra analysis of the original types or references."""
        self.ghidra = sorted((set(self.fine) | export.boundaries) - set(self.interior))
        self.ghidra_export = export

    def next_boundary(self, a, fine=True):
        """fine: True (names, relocation targets, structure), False (names and structure), 'ghidra' (fine plus a
        Ghidra export's data items and references)."""
        b = self.ghidra if fine == 'ghidra' else self.fine if fine else self.coarse
        i = bisect.bisect_right(b, a)
        return b[i] if i < len(b) else None

    def extent(self, a, fine=True):
        """(bytes from a to the next boundary, the vftable run's bytes from a when a starts or sits in one)."""
        nb = self.next_boundary(a, fine)
        gap = nb - a if nb is not None else None
        run = self.run_at(a)
        return gap, (min(run[1], nb) - a if run is not None and nb is not None else None)

    def item_extent(self, a, fine=True):
        """The original's item at a: a vftable runs as far as its slots do, anything else to the next boundary."""
        gap, run = self.extent(a, fine)
        if a in self.vftable_starts and run is not None:
            return run
        return gap

    def item(self, a, text=None, descriptor=False, fine=True):
        """(the original's item at a, what measured it). A vftable is its run of slots; a string the decomp declares
        is the original's string there, to its terminator; a type descriptor is its 8 bytes and its class name. What
        follows those up to the next boundary is another item nothing points at, not part of this one. Anything
        else runs to the next boundary."""
        gap, run = self.extent(a, fine)
        if gap is None:
            return None, None
        if a in self.vftable_starts and run is not None:
            return run, 'vftable run'
        if descriptor and gap > 8:
            b = self.prog.read(a + 8, min(gap - 8, 1024)) or b''
            n = b.find(b'\0')
            if n > 0 and b[:1] == b'.':
                return min(gap, 8 + n + 1), 'type descriptor'
        if text:
            # the original's bytes must be a string too (printable, empty only where the decomp's is empty): a
            # unit may declare a literal where the original has a table
            kind, empty = text if isinstance(text, tuple) else (text, False)
            b = self.prog.read(a, min(gap, 1 << 16)) or b''
            if kind == 'wide':
                n = next((i for i in range(0, len(b) - 1, 2) if b[i] == 0 and b[i + 1] == 0), None)
                ok = n is not None and (n > 0 or empty) and all(c >= 32 or c in (9, 10, 13) for c in b[0:n:2])
                if ok:
                    return min(gap, n + 2), 'string'
            else:
                n = b.find(b'\0')
                if n >= 0 and (n > 0 or empty) and all(c >= 32 or c in (9, 10, 13) for c in b[:n]):
                    return min(gap, n + 1), 'string'
        return gap, 'gap'

    def recipe_addresses(self, name):
        """Every address any unit binds name to."""
        return set(self.recipe.raddr.get(name, ()))

    def code_sites(self, a):
        """The original's relocation sites in .text that hold a."""
        return [s for s in self.prog.refs.get(a, ()) if self.prog.lo <= s < self.prog.hi]

    def zero(self, start, end):
        """The original's bytes [start, end) are all zero (the .bss tail reads as zeros)."""
        if end <= start:
            return True
        b = self.prog.read(start, end - start)
        return b is not None and not any(b)


# -- a Ghidra analysis of the original -------------------------------------------------------------------------------
GHIDRA = TOOLCHAIN + '/ghidra_relink/export/original'
POINTER_TYPES = ('undefined *', 'pointer', 'pointer32', 'addr')


class GhidraExport:
    """W3's analysis of the original with Ghidra's Microsoft analyzers on (tools/image_diff/ghidra_export.java of the
    W3 branch): its data items and memory references, as a second source of the original's item boundaries, and its
    references for the severity of a short item. A data item starts an item unless it is a bare pointer (Ghidra types
    every pointer it finds as an item of its own: the fields of a structure, the slots of a vftable), the class name
    that follows a type descriptor, or a slot inside a run of code pointers that Ghidra does not label a vftable."""

    def __init__(self, path, orig):
        self.path = path
        items = []
        with open(os.path.join(path, 'data.tsv'), encoding='utf-8', errors='replace') as f:
            for line in f:
                p = line.rstrip('\n').split('\t')
                a = int(p[0], 16)
                if orig.region(a) in DATA_REGIONS:
                    items.append((a, int(p[1]), p[2]))
        vftables = set()
        with open(os.path.join(path, 'vftables.tsv'), encoding='utf-8', errors='replace') as f:
            for line in f:
                vftables.add(int(line.split('\t', 1)[0], 16))
        names = {a + 8 for a, n, ty in items if ty == 'TypeDescriptor'}
        self.items = len(items)
        self.skipped = collections.Counter()
        starts = set()
        for a, n, ty in items:
            if ty in POINTER_TYPES or (ty.endswith('*') and '[' not in ty):
                self.skipped['a bare pointer'] += 1
            elif a in names:
                self.skipped['the class name of a type descriptor'] += 1
            elif orig.run_at(a) is not None and orig.run_at(a)[0] < a and a not in vftables:
                self.skipped['a slot inside a run of code pointers'] += 1
            else:
                starts.add(a)
        self.refs_to = collections.defaultdict(list)     # target in a data region -> [(from, type)]
        with open(os.path.join(path, 'refs.tsv'), encoding='utf-8', errors='replace') as f:
            for line in f:
                p = line.split('\t', 3)
                to = int(p[1], 16)
                if orig.region(to) in DATA_REGIONS:
                    self.refs_to[to].append((int(p[0], 16), p[2]))
        self.targets = sorted(self.refs_to)
        targets = set(self.refs_to) - set(orig.interior)
        fine = set(orig.fine)
        self.boundaries = starts | targets
        self.counts = {'data items in data regions': self.items, 'boundaries from data items': len(starts),
                       'skipped': dict(self.skipped), 'reference targets in data regions': len(self.refs_to),
                       'data item starts not already a W2 boundary': len(starts - fine),
                       'reference targets not already a W2 boundary': len(targets - fine)}

    def refs_into(self, lo, hi):
        """How many of Ghidra's references of the original land in [lo, hi)."""
        i = bisect.bisect_left(self.targets, lo)
        j = bisect.bisect_left(self.targets, hi)
        return sum(len(self.refs_to[t]) for t in self.targets[i:j])


# -- the objects -----------------------------------------------------------------------------------------------------
class Objects:
    """One row per (object, defined data symbol) with its declared extent; the names objects only reference."""

    def __init__(self, objdir, recipe, log):
        self.objdir = objdir
        with open(os.path.join(objdir, 'objs.json'), encoding='utf-8') as f:
            self.manifest = json.load(f)['units']
        bad = [e['object'] for e in self.manifest if e['status'] != 'ok']
        if bad:
            raise SystemExit('%d objects missing or failed (first: %s); run tools/build_objs.py' % (len(bad), bad[0]))
        self.rows = []
        self.fn_relocs = {}         # listed function's address -> offsets of the fields its object relocates (any type)
        self.referenced = collections.defaultdict(set)   # name -> oids that reference it without defining it
        self.defined = set()                             # every name an object defines (any section)
        self.commons = []
        self.sections_seen = collections.Counter()
        t0 = time.time()
        for oid, e in enumerate(self.manifest):
            unit = recipe.units[e['unit']]
            with open(os.path.join(objdir, e['object']), 'rb') as f:
                o = coff_lib.CoffObject(f.read(), e['object'])
            self.scan(oid, e, unit, o, recipe)
            if oid and oid % 500 == 0:
                log('  %d objects [%.0fs]' % (oid, time.time() - t0))
        # names some object defines are no "referenced only" names
        for n in list(self.referenced):
            if n in self.defined:
                del self.referenced[n]

    def scan(self, oid, e, unit, o, recipe):
        umap = unit['symbols']
        # the fields each listed function's object relocates (DIR32, REL32, SECREL for TLS offsets ...): stage 2
        # compares the relink's copy of a function with the original's everywhere else
        for fn in unit['functions']:
            d = next((s for s in o.by_name.get(fn['symbol'], ()) if s.section > 0), None)
            if d is None:
                continue
            sec = o.sections[d.section]
            self.fn_relocs.setdefault(int(fn['address'], 16), tuple(
                (off - d.value, coff_lib.RELOC_WIDTH.get(typ, 4)) for off, _, typ in sec.relocs
                if d.value <= off < d.value + fn['size']))
        for s in o.symbols.values():
            if s.storage == 2 and s.section == 0:
                if s.value:                     # a COMMON symbol: the linker allocates value bytes in .bss
                    self.commons.append((oid, s.name, s.value))
                    self.defined.add(s.name)
                elif not s.type & 0x20:
                    self.referenced[s.name].add(oid)
            elif s.section > 0 and s.storage == 2:
                self.defined.add(s.name)
        for sec in o.sections[1:]:
            kind = section_kind(sec)
            if kind not in ('data', 'rdata', 'bss', 'tls'):
                continue
            syms = [s for s in sec.symbols if s.storage in (2, 3) and s.name != sec.name]
            if not syms:
                continue
            self.sections_seen[kind] += 1
            for i, s in enumerate(syms):
                nxt = next((t.value for t in syms[i + 1:] if t.value > s.value), len(sec.data))
                raw = nxt - s.value
                size = raw
                if STRING.match(s.name) and kind != 'bss':
                    body = bytes(sec.data[s.value:nxt]).rstrip(b'\0')
                    wide = s.name.startswith('??_C@_1') or (len(body) >= 2 and not any(body[1::2]))
                    size = min(raw, len(body) + ((len(body) & 1) + 2 if wide else 1))
                exact = mangled_size(s.name)
                if exact:
                    size = min(size, exact)
                a, source = recipe.address(umap, s.name, s.storage)
                spec_kind, what = what_kind(s.name, s.storage, sec.is_comdat)
                text = None
                if kind != 'bss':
                    b = bytes(sec.data[s.value:s.value + size])
                    text = cstring(b, s.name.startswith('??_C@_1'))
                    if text is None and STRING.match(s.name) and b and not any(b):
                        text = 'wide' if s.name.startswith('??_C@_1') else 'narrow'     # an empty string
                self.rows.append({
                    'oid': oid, 'name': s.name, 'storage': 'external' if s.storage == 2 else 'static',
                    'section': kind, 'comdat': sec.comdat_selection if sec.is_comdat else None,
                    'raw': raw, 'declared': size, 'orig': a, 'source': source, 'kind': spec_kind, 'what': what,
                    'relocated': sum(1 for off, _, _ in sec.relocs if s.value <= off < nxt), 'cstring': text})


# -- how the original's code uses an address -------------------------------------------------------------------------
X87 = {0xd8: 4, 0xda: 4, 0xdc: 8, 0xde: 2}
X87_REG = {0xd9: {0: 4, 2: 4, 3: 4, 4: 28, 5: 2, 6: 28, 7: 2}, 0xdb: {0: 4, 1: 4, 2: 4, 3: 4, 5: 10, 7: 10},
           0xdd: {0: 8, 1: 8, 2: 8, 3: 8, 4: 108, 6: 108, 7: 2},
           0xdf: {0: 2, 1: 2, 2: 2, 3: 2, 4: 10, 5: 8, 6: 10, 7: 8}}


def mem_width(op, op2, reg, pfx):
    """Bytes a memory operand covers, from the opcode (the subset a 2008 compiler emits); 'lea' for an address
    computation, 'hint' for a prefetch, None when not known."""
    w = 2 if 0x66 in pfx else 4
    if op2 is None:
        if op == 0x8d:
            return 'lea'
        if op < 0x40 and (op & 7) < 4:                  # add, or, adc, sbb, and, sub, xor, cmp
            return 1 if op & 1 == 0 else w
        if op in (0x84, 0x86, 0x88, 0x8a, 0xc6, 0x80, 0xc0, 0xd0, 0xd2, 0xf6, 0xfe, 0xa0, 0xa2):
            return 1
        if op in (0x85, 0x87, 0x89, 0x8b, 0xc7, 0x81, 0x83, 0xc1, 0xd1, 0xd3, 0xf7, 0xff, 0x8f, 0x69, 0x6b, 0xa1, 0xa3):
            return w
        if op in X87:
            return X87[op]
        if op in X87_REG:
            return X87_REG[op].get(reg)
        return None
    if op2 in (0xb6, 0xbe) or 0x90 <= op2 <= 0x9f or op2 in (0xb0, 0xc0):
        return 1
    if op2 in (0xb7, 0xbf):
        return 2
    if 0x40 <= op2 <= 0x4f or op2 in (0xaf, 0xa3, 0xab, 0xb3, 0xbb, 0xbc, 0xbd, 0xb1, 0xc1):
        return w
    if op2 in (0x18, 0x0d):
        return 'hint'
    sse = 4 if 0xf3 in pfx else 8 if 0xf2 in pfx else 16
    if op2 in (0x10, 0x11, 0xc2) or 0x51 <= op2 <= 0x5f:
        return sse
    if op2 in (0x28, 0x29, 0x14, 0x15, 0x2b, 0xc6):
        return 16
    if op2 in (0x12, 0x13, 0x16, 0x17, 0xd6):
        return 8
    if op2 in (0x2e, 0x2f):
        return 8 if 0x66 in pfx else 4
    if op2 == 0x2a:
        return 4 if pfx & {0xf3, 0xf2} else 8
    if op2 in (0x2c, 0x2d):
        return 4 if 0xf3 in pfx else 8
    if op2 in (0x6e, 0x7e):
        return 8 if op2 == 0x7e and 0xf3 in pfx else 4
    if 0x60 <= op2 <= 0x7f or 0xd0 <= op2 <= 0xff:
        return 16 if pfx & {0x66, 0xf3} else 8
    return None


def writes(op, op2, reg, pfx):
    """The instruction stores to its memory operand (mov to memory, arithmetic into it, x87 and SSE stores)."""
    if op2 is None:
        if op < 0x40 and (op & 7) < 2:                  # add/or/adc/sbb/and/sub/xor/cmp r/m, r: all but cmp
            return (op & 0x38) != 0x38
        if op in (0x88, 0x89, 0xc6, 0xc7, 0x8f, 0x86, 0x87, 0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3):
            return True
        if op in (0x80, 0x81, 0x83):
            return reg != 7
        if op in (0xfe, 0xff):
            return reg in (0, 1)
        if op in (0xf6, 0xf7):
            return reg in (2, 3)
        return (op in (0xd9, 0xdd, 0xdb, 0xdf) and reg in (2, 3)) or (op == 0xdb and reg == 7) or \
            (op == 0xdf and reg in (6, 7)) or (op in (0xd9, 0xdd) and reg in (6, 7))
    return op2 in (0x11, 0x13, 0x17, 0x29, 0x2b, 0x7e, 0x7f, 0xd6, 0xe7, 0xc3, 0xb0, 0xb1, 0xc0, 0xc1, 0xab, 0xb3,
                   0xbb) or 0x90 <= op2 <= 0x9f


def operand(code, start, field):
    """How the instruction at code[start:] uses the address in its 4-byte field at offset `field` from start:
    ('mem', width, indexed, write) when it is a memory operand (width bytes read or written there; indexed when a
    register is added to it, so the code reaches into the item at offsets the field does not show), ('imm', None,
    indexed, False) when the address itself is the value (lea, push, a store of the address)."""
    i = start
    pfx = set()
    while code[i] in x86_len.PREFIXES:
        pfx.add(code[i])
        i += 1
    op = code[i]
    i += 1
    op2 = None
    if op == 0x0f:
        op2 = code[i]
        i += 1
    if op2 is None and op in (0xa0, 0xa1, 0xa2, 0xa3):     # mov al/eax, [moffs32] and the reverse
        if field == i - start:
            return 'mem', mem_width(op, None, 0, pfx), False, op in (0xa2, 0xa3)
        return 'imm', None, False, False
    spec = x86_len.TWO.get(op2) if op2 is not None else x86_len.ONE.get(op)
    if not spec or not any(c in spec for c in 'mgG'):
        return 'imm', None, False, False
    m = code[i]
    mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
    j = i + 1
    disp_at, indexed = None, False
    if mod != 3:
        if rm == 4:
            sib = code[j]
            j += 1
            indexed = (sib >> 3) & 7 != 4
            if mod == 0 and sib & 7 == 5:
                disp_at = j
            elif mod == 2:
                disp_at, indexed = j, True
        elif mod == 0 and rm == 5:
            disp_at = j
        elif mod == 2:
            disp_at, indexed = j, True
    if disp_at is not None and field == disp_at - start:
        w = mem_width(op, op2, reg, pfx)
        if w == 'lea':
            return 'imm', None, indexed, False
        return 'mem', w, indexed, writes(op, op2, reg, pfx)
    return 'imm', None, False, False


class Access:
    """For a relocation site in the original's .text: the listed function holding it and how its instruction uses
    the address (the function is decoded from its start with tools/x86_len.py; cached)."""

    def __init__(self, prog, recipe, relink, unit_objects, fn_relocs=None):
        self.prog = prog
        self.fn_relocs = fn_relocs or {}
        spans = []
        for ui, u in enumerate(recipe.units):
            for fn in u['functions']:
                a = int(fn['address'], 16)
                spans.append((a, a + fn['size'], fn['symbol'], unit_objects.get(ui)))
        spans.sort()
        self.spans = spans
        self.starts = [s[0] for s in spans]
        self.relink = relink
        self.cache = {}
        self.where = {}

    def function(self, site):
        i = bisect.bisect_right(self.starts, site) - 1
        for j in range(i, max(-1, i - 4), -1):
            s, e, n, o = self.spans[j]
            if s <= site < e:
                return s, e, n, o
        return None

    def relink_va(self, site):
        """Where the relink has the listed function holding site, and site's place in it (the function's bytes
        are the original's, so the offset is the same), or None when the relink does not have it."""
        f = self.function(site)
        if f is None:
            return None
        s, e, n, o = f
        if s not in self.where:
            self.where[s] = self.relink.function_va(n, s, o)
        va = self.where[s]
        return None if va is None else va + site - s

    def decoded(self, s, e):
        if s not in self.cache:
            code = self.prog.text[s - self.prog.lo:e - self.prog.lo]
            starts, branches, i = [], [], 0
            try:
                while i < len(code):
                    ln, br = x86_len.decode_one(code, i)
                    starts.append(i)
                    if br:
                        branches.append((i + br[0], br[1]))
                    i += ln
            except x86_len.DecodeError:
                pass
            starts.append(i)            # the end of the last instruction decoded
            self.cache[s] = (code, starts, branches)
        return self.cache[s][:2]

    def function_ok(self, s, e):
        """The relink's copy of the listed function at s is the original's, byte for byte, except where either image
        has a relocation (the relink's mapped back by the same offset: a field the link gave a relocation) and the
        relative branches' fields; over what decodes. Cached."""
        key = ('ok', s)
        if key not in self.cache:
            va = self.where.get(s)
            code, starts = self.decoded(s, e)
            branches = self.cache[s][2]
            n = starts[-1]
            mine = self.relink.read(va, n) if va is not None else None
            ok = mine is not None and len(mine) == n
            if ok:
                masked = bytearray(n)
                for site in self.prog.sites_in(s - 3, s + n):
                    for k in range(max(0, site - s), min(n, site - s + 4)):
                        masked[k] = 1
                for site in self.relink.relink_prog.sites_in(va - 3, va + n):
                    for k in range(max(0, site - va), min(n, site - va + 4)):
                        masked[k] = 1
                for off, size in branches + list(self.fn_relocs.get(s, ())):
                    for k in range(max(0, off), min(n, off + size)):
                        masked[k] = 1
                ok = all(masked[k] or code[k] == mine[k] for k in range(n))
            self.cache[key] = ok
        return self.cache[key]

    def verified(self, site):
        """The relink has the listed function holding site, and its copy is the original's (function_ok)."""
        f = self.function(site)
        if f is None or self.relink_va(site) is None:
            return False
        return self.function_ok(f[0], f[1])

    def instruction(self, site):
        """(start, length) of the original's instruction holding site, or None."""
        f = self.function(site)
        if f is None:
            return None
        s, e, n, o = f
        code, starts = self.decoded(s, e)
        k = bisect.bisect_right(starts, site - s) - 1
        if k < 0 or k + 1 >= len(starts) or not starts[k] <= site - s < starts[k + 1]:
            return None
        return s + starts[k], starts[k + 1] - starts[k]

    def at(self, site):
        """(function symbol or None, reached in the relink, ('mem'|'imm', width, indexed, write) or None)."""
        f = self.function(site)
        if f is None:
            return None, False, None
        s, e, n, o = f
        ins = self.instruction(site)
        if ins is None:
            return n, self.relink_va(site) is not None, None
        code, starts = self.decoded(s, e)
        try:
            how = operand(code, ins[0] - s, site - ins[0])
        except IndexError:
            how = None
        return n, self.relink_va(site) is not None, how


# -- the relink ------------------------------------------------------------------------------------------------------
class Relink:
    """The snapshot's link as its map tells it: every public and static symbol with its address and object, the
    section pieces with a name of their own (globals.obj's islands, .rdata$G<start>), and the original address each
    name globals.obj provides stands for (tools_out/link_globals_map.json). The linker neither grows nor shrinks a
    section, so a definition an object keeps has the storage it declares; an island has the original's layout from
    its start to its end."""

    def __init__(self, snapshot):
        from pe_info import Image
        exe = Image(os.path.join(snapshot, 'FalloutNV_relink.exe'))
        self.sections = [(exe.base + s['rva'], exe.base + s['rva'] + max(s['vsize'], s['rawsize']), s['name'])
                         for s in exe.sections]
        sec_va = {i + 1: lo for i, (lo, hi, name) in enumerate(self.sections)}
        self.pieces = {}                                  # piece name -> (address, length), None when not unique
        self.publics = collections.defaultdict(list)      # name -> [(address, object)]
        self.statics = collections.defaultdict(list)      # (the map lists static functions only, no static data)
        self.functions = set()                            # names the map flags as functions
        mode = 'pieces'
        with open(os.path.join(snapshot, 'FalloutNV_relink.map'), encoding='latin-1') as f:
            for line in f:
                if 'Publics by Value' in line:
                    mode = 'publics'
                    continue
                if line.startswith(' Static symbols'):
                    mode = 'statics'
                    continue
                parts = line.split()
                if len(parts) < 3 or len(parts[0]) != 13 or parts[0][4] != ':':
                    continue
                sec, off = int(parts[0][:4], 16), int(parts[0][5:], 16)
                if mode == 'pieces':
                    if parts[1].endswith('H') and sec in sec_va:
                        name = parts[2]
                        self.pieces[name] = None if name in self.pieces else (sec_va[sec] + off, int(parts[1][:-1], 16))
                    continue
                (self.publics if mode == 'publics' else self.statics)[parts[1]].append((int(parts[2], 16), parts[-1]))
                if 'f' in parts[3:-1]:
                    self.functions.add(parts[1])
        vas = {va for d in (self.publics, self.statics) for lst in d.values() for va, obj in lst if obj != '<absolute>'}
        self.vas = sorted(vas)
        self.exe = exe
        at = collections.defaultdict(list)                # address -> public data names there (not functions)
        for name, lst in self.publics.items():
            if name in self.functions:
                continue
            for va, obj in lst:
                if obj != '<absolute>':
                    at[va].append((name, obj))
        self.data_at = at
        self.data_vas = sorted(at)
        with open(os.path.join(snapshot, 'tools_out', 'link_globals_map.json'), encoding='utf-8') as f:
            g = json.load(f)
        self.islands = sorted((int(i['start'], 16), int(i['end'], 16), i['kind']) for i in g['islands'])
        self.island_starts = [i[0] for i in self.islands]
        self.g_at = collections.defaultdict(list)         # original address -> names globals.obj provides there
        for name, s in g['symbols'].items():
            self.g_at[int(s['address'], 16)].append(name)
        self.island_va = {}
        for start, end, kind in self.islands:
            p = self.pieces.get('%s%08x' % ({'rdata': '.rdata$G', 'const': '.rdata$G', 'data': '.data$G',
                                              'bss': '.bss$G', 'tls': '.tls$G'}[kind], start))
            if p:       # an island's section starts at its 16-byte boundary: it keeps its alignment modulo 16
                self.island_va[start] = p[0] + (start & 15)

    def u32(self, va):
        try:
            return self.exe.u32(va - self.exe.base)
        except (ValueError, Exception):
            return None

    def read(self, va, n):
        try:
            off = self.exe.off(va - self.exe.base)
        except ValueError:
            return None
        return self.exe.data[off:off + n]

    def function_va(self, symbol, a, objbase):
        """The relink's address of a listed function: its own name, or `<name>$fnv<address>` where the link renamed
        the second of two units' functions of one name; an entry of the function's own object first."""
        for name in ('%s$fnv%08x' % (symbol, a), symbol):
            cands = [(va, o) for d in (self.publics, self.statics) for va, o in d.get(name, ())
                     if name in self.functions and o != '<absolute>']
            if cands:
                mine = [va for va, o in cands if objbase and o.split(':')[-1] == objbase]
                return (mine or [cands[0][0]])[0]
        return None

    def data_containing(self, va):
        """(names, object, start) of the public data symbol at or before va, or None."""
        i = bisect.bisect_right(self.data_vas, va) - 1
        if i < 0:
            return None
        start = self.data_vas[i]
        names = self.data_at[start]
        return [n for n, o in names], names[0][1], start

    def declared_size(self, names, objfile):
        """The bytes an object declares under one of names (its section's layout, kept by the linker), else None."""
        base = objfile.split(':')[-1]
        sizes = [self.declared.get((n, base)) for n in names] or []
        sizes = [x for x in sizes if x] or [self.declared_any.get(n) for n in names if self.declared_any.get(n)]
        return max(sizes) if sizes else None

    def section_end(self, va):
        for lo, hi, name in self.sections:
            if lo <= va < hi:
                return hi
        return None

    def storage(self, va):
        """Bytes from a symbol's address to the next symbol's (or its section's end)."""
        i = bisect.bisect_right(self.vas, va)
        nxt = self.vas[i] if i < len(self.vas) else None
        end = self.section_end(va)
        if nxt is None or (end is not None and nxt > end):
            nxt = end
        return None if nxt is None else nxt - va

    def island(self, a):
        i = bisect.bisect_right(self.island_starts, a) - 1
        if i >= 0 and self.islands[i][0] <= a < self.islands[i][1]:
            return self.islands[i]
        return None

    def island_at_va(self, va):
        """(the original address a relink address inside an island stands for, that island's original end)."""
        if not hasattr(self, '_va_ranges'):
            self._va_ranges = sorted((self.island_va[s], self.island_va[s] + e - s, s, e)
                                     for s, e, k in self.islands if s in self.island_va)
            self._va_starts = [r[0] for r in self._va_ranges]
        i = bisect.bisect_right(self._va_starts, va) - 1
        if i >= 0 and self._va_ranges[i][0] <= va < self._va_ranges[i][1]:
            lo, hi, s, e = self._va_ranges[i]
            return s + va - lo, e
        return None

    def island_address(self, a):
        isl = self.island(a)
        if isl is None or isl[0] not in self.island_va:
            return None
        return self.island_va[isl[0]] + a - isl[0]

    def kept(self, name, objfile, storage):
        """Relink addresses of an object's own definition of name (not globals.obj's), if the link kept it."""
        base = coff_lib.basename(objfile)
        if storage == 'static':
            return [va for va, o in self.statics.get(name, ()) if o.split(':')[-1] == base]
        return [va for va, o in self.publics.get(name, ()) if o != 'globals.obj' and o.split(':')[-1] == base] or \
            [va for va, o in self.publics.get(name, ()) if o not in ('globals.obj', '<absolute>')]


# -- stage 1 ---------------------------------------------------------------------------------------------------------
def stage1(args, log):
    t0 = time.time()
    recipe = Recipe(args.units)
    log('recipe: %d units, %d names, %d addresses [%.0fs]' % (len(recipe.units), len(recipe.raddr),
                                                               len(recipe.names_at), time.time() - t0))
    objs = Objects(args.objs, recipe, log)
    log('objects: %d, %d data symbols defined, %d COMMON, %d names referenced and defined nowhere [%.0fs]' % (
        len(objs.manifest), len(objs.rows), len(objs.commons), len(objs.referenced), time.time() - t0))
    defined_at = {r['orig'] for r in objs.rows if r['orig'] is not None}
    orig = Original(args.image, recipe, defined_at)
    log('original: %d relocation sites, %d targets, %d code-pointer runs (%d vftables), %d locator slots, %d coarse '
        'and %d fine boundaries, %d interior slots [%.0fs]' % (
            len(orig.prog.sites), len(orig.prog.refs), len(orig.runs), len(orig.vftable_starts), len(orig.col_slots),
            len(orig.coarse), len(orig.fine), len(orig.interior), time.time() - t0))
    ghidra = None
    if args.ghidra and os.path.exists(os.path.join(args.ghidra, 'data.tsv')):
        ghidra = GhidraExport(args.ghidra, orig)
        orig.use_ghidra(ghidra)
        log('ghidra export %s: %s [%.0fs]' % (args.ghidra, ghidra.counts, time.time() - t0))

    units = recipe.units
    manifest = objs.manifest
    for r in objs.rows:
        a = r['orig']
        if a is None:
            r['region'] = None
            continue
        r['region'] = orig.region(a)
        if r['region'] in DATA_REGIONS:
            gap, run = orig.extent(a)
            r['orig_gap'] = gap
            r['orig_gap_coarse'] = orig.extent(a, fine=False)[0]
            r['orig_run'] = run
            r['orig_size'] = orig.item_extent(a)
            r['orig_size_coarse'] = orig.item_extent(a, fine=False)
            if ghidra:
                r['orig_size_ghidra'] = orig.item_extent(a, 'ghidra')

    # declared against original, once per (name, address): shorter (beyond alignment padding), padding, equal, longer
    def compare(declared, size, a):
        if size is None:
            return 'unknown'
        if declared == size:
            return 'equal'
        if declared > size:
            return 'longer'
        if size - declared < 4 and (a + size) % 4 == 0 and orig.zero(a + declared, a + size):
            return 'padding'
        return 'shorter'

    cmp_fine, cmp_coarse, cmp_ghidra = collections.Counter(), collections.Counter(), collections.Counter()
    disagree, disagree_g, moves = collections.Counter(), collections.Counter(), collections.Counter()
    seen = {}
    for r in objs.rows:
        if r.get('orig_size') is None and r.get('orig_size_coarse') is None:
            continue
        key = (r['name'], r['orig'])
        if key in seen:
            continue
        seen[key] = r
        f = compare(r['declared'], r['orig_size'], r['orig'])
        c = compare(r['declared'], r['orig_size_coarse'], r['orig'])
        r['cmp'], r['cmp_coarse'] = f, c
        cmp_fine['%s: %s' % (r['what'], f)] += 1
        cmp_fine['all: %s' % f] += 1
        cmp_coarse['all: %s' % c] += 1
        if (f == 'shorter') != (c == 'shorter'):
            disagree['shorter by %s only' % ('the coarse bound' if c == 'shorter' else 'the fine bound')] += 1
        if ghidra:
            g = r['cmp_ghidra'] = compare(r['declared'], r.get('orig_size_ghidra'), r['orig'])
            cmp_ghidra['all: %s' % g] += 1
            moves['extent changes'] += r.get('orig_size_ghidra') != r['orig_size']
            if g != f:
                moves['%s -> %s' % (f, g)] += 1
            if (g == 'shorter') != (c == 'shorter'):
                disagree_g['shorter by %s only' % ('the coarse bound' if c == 'shorter' else 'the ghidra bound')] += 1

    # coverage
    cov = collections.Counter()
    for r in objs.rows:
        cov['rows'] += 1
        cov['with an address: %s' % r['source']] += r['orig'] is not None
        if r['orig'] is None:
            why = 'conflict (bound to several addresses)' if r['source'] == 'conflict' else \
                'compiler record (RTTI, vftable, EH)' if r['kind'] in ('rtti', 'descriptor', 'vftable', 'table') else \
                'string literal' if r['kind'] == 'string' else 'constant' if r['what'] == 'constant' else 'other'
            cov['without an address: %s' % why] += 1
        else:
            cov['address in region: %s' % r['region']] += 1
    names_with_addr = {(r['name'], r['orig']) for r in objs.rows if r['orig'] is not None}
    ref_only = collections.Counter()
    for n in objs.referenced:
        at = recipe.raddr.get(n)
        m = DAT_NAME.match(n)
        if at and len(at) == 1:
            ref_only['with an address'] += 1
            ref_only['with an address, size from the mangled type'] += bool(mangled_size(n))
        elif at:
            ref_only['bound to several addresses'] += 1
        elif m:
            ref_only['address from a DAT_ name'] += 1
        else:
            ref_only['no address'] += 1
    per_unit = collections.defaultdict(lambda: collections.Counter())
    for r in objs.rows:
        u = manifest[r['oid']]['unit']
        per_unit[u]['data symbols'] += 1
        per_unit[u]['with an address'] += r['orig'] is not None
        per_unit[u]['in a data region'] += r.get('region') in DATA_REGIONS
        per_unit[u]['declared shorter than the original\'s gap'] += bool(
            r.get('orig_gap') is not None and r['declared'] < r['orig_gap'])

    known = known_cases(objs, orig, recipe, manifest)
    table = {
        'note': 'tools/image_diff/symbols.py stage 1: declared extents of every data symbol the built objects define, '
                'at the original address the recipe binds; addresses, sizes and names only (gitignored).',
        'inputs': inputs(args),
        'coverage': dict(sorted(cov.items())),
        'names_referenced_only': dict(sorted(ref_only.items())),
        'unique (name, address)': len(names_with_addr),
        'common_symbols': len(objs.commons),
        'original': {'relocation sites': len(orig.prog.sites), 'targets': len(orig.prog.refs),
                     'code-pointer runs': len(orig.runs), 'vftables (locator before the run, or a ??_7 name)':
                     len(orig.vftable_starts), 'locator slots': len(orig.col_slots),
                     'coarse boundaries': len(orig.coarse), 'fine boundaries': len(orig.fine),
                     'interior slots of runs': dict(collections.Counter(h for _, h in orig.interior.values()))},
        'known_cases': known,
        'declared against original (once per name and address; fine bound)': dict(sorted(cmp_fine.items())),
        'declared against original (coarse bound)': dict(sorted(cmp_coarse.items())),
        'fine and coarse disagree on shorter': dict(disagree),
        'ghidra': ghidra and {'export': ghidra.path, **ghidra.counts,
                              'declared against original (ghidra bound)': dict(sorted(cmp_ghidra.items())),
                              'changes from the fine bound': dict(sorted(moves.items())),
                              'ghidra and coarse disagree on shorter': dict(disagree_g),
                              'the cases': {hx(a): [orig.item_extent(a), orig.item_extent(a, 'ghidra')] for a in
                                            (0x011f8270, 0x010ce838, 0x01183fd0, 0x010c45cc)}},
        'units': [{'unit': units[u]['source'], **dict(c)} for u, c in sorted(per_unit.items())],
        'columns': ['unit', 'name', 'storage', 'section', 'comdat', 'raw', 'declared', 'orig', 'source', 'kind',
                    'what', 'relocated', 'region', 'orig_gap', 'orig_gap_coarse', 'orig_run', 'orig_size',
                    'orig_size_coarse', 'cmp', 'cmp_coarse', 'orig_size_ghidra', 'cmp_ghidra'],
        'rows': [[units[manifest[r['oid']]['unit']]['source'], r['name'], r['storage'], r['section'], r['comdat'],
                  r['raw'], r['declared'], hx(r['orig']), r['source'], r['kind'], r['what'], r['relocated'],
                  r.get('region'), r.get('orig_gap'), r.get('orig_gap_coarse'), r.get('orig_run'),
                  r.get('orig_size'), r.get('orig_size_coarse'), r.get('cmp'), r.get('cmp_coarse'),
                  r.get('orig_size_ghidra'), r.get('cmp_ghidra')]
                 for r in objs.rows],
    }
    os.makedirs(os.path.dirname(args.table), exist_ok=True)
    with open(args.table, 'w', encoding='utf-8') as f:
        json.dump(table, f, separators=(',', ':'))
    log('wrote %s (%d rows) [%.0fs]' % (args.table, len(table['rows']), time.time() - t0))
    return {'table': table, 'recipe': recipe, 'objs': objs, 'orig': orig, 'compare': compare, 'ghidra': ghidra}


# -- stage 2 ---------------------------------------------------------------------------------------------------------
def stage2(args, ctx, log):
    """Per original address: the declarations there, the original's item, and the storage the relink gives it."""
    t0 = time.time()
    recipe, objs, orig = ctx['recipe'], ctx['objs'], ctx['orig']
    rl = Relink(args.snapshot)
    # check the island arithmetic against every name the map shows in globals.obj
    bad = checked = 0
    for a, names in rl.g_at.items():
        for n in names:
            for va, o in rl.publics.get(n, ()):
                if o == 'globals.obj':
                    checked += 1
                    bad += rl.island_address(a) != va
    log('relink: %d publics, %d statics, %d islands; island addresses checked against the map: %d, %d differ [%.0fs]'
        % (len(rl.publics), len(rl.statics), len(rl.islands), checked, bad, time.time() - t0))
    manifest, units = objs.manifest, recipe.units
    access = Access(orig.prog, recipe, rl, {e['unit']: coff_lib.basename(e['object']) for e in manifest},
                    objs.fn_relocs)
    # what each object declares under each name: the bytes up to the next symbol of its section (the linker keeps a
    # section's layout, so that is the storage the name has in the relink; what follows belongs to another symbol,
    # a static the map does not list among them)
    rl.declared = {}
    rl.declared_any = {}
    for r in objs.rows:
        ob = coff_lib.basename(manifest[r['oid']]['object'])
        rl.declared[(r['name'], ob)] = max(rl.declared.get((r['name'], ob), 0), r['raw'])
        rl.declared_any[r['name']] = max(rl.declared_any.get(r['name'], 0), r['raw'])
    rl.relink_prog = Program(os.path.join(args.snapshot, 'FalloutNV_relink.exe'))
    rl.relink_iat = rl.relink_prog.iat
    rl.relink_rdata = next(((lo, hi) for lo, hi, name in rl.sections if name == '.rdata'), (0, 0))
    rl.unreachable = next((va for va, o in rl.publics.get('_fnv_unreachable', ())), None)
    by_addr = collections.defaultdict(list)
    for r in objs.rows:
        if r['orig'] is not None and r.get('region') in DATA_REGIONS:
            by_addr[r['orig']].append(r)
    recs = []
    for a in sorted(by_addr):
        rec = record(a, by_addr[a], orig, rl, access, manifest, units)
        rec['verdict'] = classify(rec, orig)
        sg = rec.get('orig_size_ghidra')
        if sg is not None and sg != rec['orig_size']:
            # the same address measured with the Ghidra export's boundaries: which verdicts would change
            alt = dict(rec, orig_size=sg, pointer_offsets=[o for o in rec['pointer_offsets'] if o < sg])
            v = classify(alt, orig)
            rec['verdict_ghidra'] = [v['cls'], v['severity'], v['category']]
        recs.append(rec)
    interior = interior_items(orig, rl, access)
    checked = [v for k, v in access.cache.items() if isinstance(k, tuple) and k[0] == 'ok']
    log('stage 2: %d original addresses with a declaration; %d listed functions compared with the relink\'s copy, '
        '%d differ; %d references not followed for that [%.0fs]' % (
            len(recs), len(checked), checked.count(False), sum(r['unverified'] for r in recs), time.time() - t0))
    summary = collections.Counter()
    for rec in recs:
        v = rec['verdict']
        summary['%s %s: %s' % (v['cls'], v['severity'], v['category'])] += 1
    for k, n in sorted(summary.items()):
        log('  %6d  %s' % (n, k))
    changed = collections.Counter('%s %s -> %s %s' % (r['verdict']['cls'], r['verdict']['severity'],
                                                        r['verdict_ghidra'][0], r['verdict_ghidra'][1])
                                  for r in recs if 'verdict_ghidra' in r and
                                  r['verdict_ghidra'][:2] != [r['verdict']['cls'], r['verdict']['severity']])
    log('  with the Ghidra export\'s boundaries: %d addresses measure otherwise, verdicts that change: %s' % (
        sum(1 for r in recs if 'verdict_ghidra' in r), dict(changed) or 'none'))
    log('  interior slots: %s' % dict(collections.Counter('%s %s' % (i['class'], i['severity']) for i in interior)))
    return {'relink': rl, 'records': recs, 'summary': dict(summary), 'interior': interior,
            'ghidra_changes': dict(changed)}


def interior_items(orig, rl, access):
    """Each interior slot as an item of its own (a slot inside a run of code pointers that the original's code
    points at, or that a unit names without defining it), with where the relink's references to it land: the
    original's bytes of that very slot (an island), or the same slot of an object's copy of the vftable."""
    prog = orig.prog
    items = []
    for t in sorted(orig.interior):
        r0, how = orig.interior[t]
        run = orig.run_at(t)
        n, k = (run[1] - run[0]) // 4, (t - run[0]) // 4
        used, sites = collections.Counter(), 0
        for s in prog.refs.get(t, ()):
            if prog.lo <= s < prog.hi:
                sites += 1
                p = access.relink_va(s)
                ins = access.instruction(s) if p is not None else None
                if p is None or ins is None or not access.verified(s) or \
                        not same_code(prog, rl, ins[0], ins[1], p - s):
                    continue
            else:
                p = rl.island_address(s)
            v = rl.u32(p) if p is not None else None
            if v is not None:
                used[v] += 1
        lands, ok = [], True
        for v, c in sorted(used.items()):
            back = rl.island_at_va(v)
            if back is not None:
                good = back[0] == t
                lands.append(('the original\'s bytes of 0x%08x' % back[0], v, c, good, 'copy'))
            else:
                pub = rl.data_containing(v)
                good = False
                if pub is not None and pub[1] != 'globals.obj':
                    off = v - pub[2]
                    size = rl.declared_size(pub[0], pub[1]) or 0
                    bound = {b for nm in pub[0] for b in orig.recipe_addresses(nm)}
                    good = off < size and any(b <= t and t - b == off for b in bound)
                lands.append(('%s+0x%x' % (pub[0][0], v - pub[2]) if pub else '(nothing)', v, c, good, 'declared'))
            ok = ok and good
        name = sorted(orig.recipe.names_at.get(t, ())) or ['(slot)']
        head = 'interior slot %d of a run of %d (0x%08x), the original\'s code points at it from %d sites' % (
            k, n, run[0], sites)
        if not lands:
            cls, sev, detail, va, st = ('F', 'note', head + '; nothing in the relink does', None, None)
        elif ok:
            cls, sev, va = 'OK', 'note', lands[0][1]
            detail = head + '; the relink\'s references reach the same slot (%s)' % lands[0][0]
            st = lands[0][4]
        else:
            bad = [x for x in lands if not x[3]]
            cls, sev, va, st = 'C', 'stop', bad[0][1], None
            detail = head + '; %d of %d references reach %s instead' % (
                sum(x[2] for x in bad), sum(x[2] for x in lands), bad[0][0])
        items.append(collections.OrderedDict([
            ('orig', hx(t)), ('name', name[0]), ('kind', 'vftable'), ('unit', ''), ('orig_size', 4),
            ('relink_addr', hx(va)), ('relink_size', 4 if cls == 'OK' else None), ('class', cls),
            ('detail', detail), ('severity', sev), ('declared_size', None),
            ('relink_storage', st if cls == 'OK' else None), ('orig_size_ghidra', 4)]))
    return items


def unrelocated_equal(prog, a, mine, theirs):
    """mine and theirs (bytes at the original's a) are equal outside the original's relocated dwords."""
    if mine is None or theirs is None or len(mine) != len(theirs):
        return False
    masked = set()
    for s in prog.sites_in(a - 3, a + len(theirs)):
        masked.update(range(s - a, s - a + 4))
    return all(x == y for i, (x, y) in enumerate(zip(mine, theirs)) if i not in masked)


def same_code(prog, rl, start, length, delta):
    """The relink's instruction at start + delta is the original's at start but for relocated fields."""
    return unrelocated_equal(prog, start, rl.read(start + delta, length), prog.read(start, length))


def same_data(prog, rl, a, v, n):
    """The relink's n bytes at v are the original's at a but for relocated fields (a .bss storage reads as zeros)."""
    if n <= 0:
        return None
    mine = rl.read(v, n)
    if mine is None:
        mine = bytes(n)
    return unrelocated_equal(prog, a, mine, prog.read(a, n))


def padding(declared, size, a, orig):
    """The bytes past the declaration are alignment padding: zeros (or .bss) up to an aligned end, fewer than the
    alignment (4, 8 or 16) of that end."""
    tail = size - declared
    end = a + size
    if not 0 < tail < 16 or not orig.zero(a + declared, end):
        return False
    return (end % 4 == 0 and tail < 4) or (end % 8 == 0 and tail < 8) or (end % 16 == 0)


def record(a, rows, orig, rl, access, manifest, units):
    """Everything stage 2 knows about one original address: the declarations, the original's item, the storages
    the relink has for it, and the evidence of how the original's code uses it."""
    decls, seen = [], set()
    for r in rows:
        obj = manifest[r['oid']]['object']
        key = (r['name'], obj if r['storage'] == 'static' else None)
        if key in seen:
            continue
        seen.add(key)
        decls.append({'name': r['name'], 'unit': units[manifest[r['oid']]['unit']]['source'], 'object': obj,
                      'storage': r['storage'], 'section': r['section'], 'comdat': r['comdat'], 'raw': r['raw'],
                      'declared': r['declared'], 'kind': r['kind'], 'what': r['what'], 'cstring': r['cstring']})
    sdecl = next((d for d in decls if d['cstring']), None)
    text = (sdecl['cstring'], sdecl['declared'] <= (2 if sdecl['cstring'] == 'wide' else 1)) if sdecl else None
    descriptor = any(d['name'].startswith('??_R0') for d in decls)
    size, how = orig.item(a, text, descriptor)
    region = orig.region(a)
    rec = {'orig': a, 'region': region, 'orig_size': size, 'measured_by': how, 'gap': orig.extent(a)[0],
           'vftable': a in orig.vftable_starts, 'decls': decls, 'stores': [],
           'orig_size_ghidra': orig.item(a, text, descriptor, 'ghidra')[0] if hasattr(orig, 'ghidra') else None,
           'g_names': rl.g_at.get(a, [])}
    # The storage the relink's references to this address reach: the same instruction in the relink's copy of each
    # listed function that points here (a listed function has the original's bytes, so the offset is the same), and
    # the same pointer in globals.obj's copy of the original's data. The map then says what is at each target.
    used = collections.Counter()
    sites_of = collections.defaultdict(list)
    prog = orig.prog
    unverified = 0
    for s in prog.refs.get(a, ()):
        if prog.lo <= s < prog.hi:
            p = access.relink_va(s)
            ins = access.instruction(s) if p is not None else None
            if p is None:
                continue
            # the relink's copy of the function must be the original's but for relocated and branch fields, or the
            # offset says nothing (and the instruction itself, as a second check)
            if ins is None or not access.verified(s) or not same_code(prog, rl, ins[0], ins[1], p - s):
                unverified += 1
                continue
        else:
            p = rl.island_address(s)
        v = rl.u32(p) if p is not None else None
        if v is not None:
            used[v] += 1
            sites_of[v].append(s)
    rec['unverified'] = unverified
    isl = rl.island(a)
    g_va = rl.island_address(a)
    g_names = [n for n in rl.g_at.get(a, ()) if any(o == 'globals.obj' for va, o in rl.publics.get(n, ()))]
    statics = [d for d in decls if d['storage'] == 'static']
    for v, n in sorted(used.items(), key=lambda x: -x[1]):
        st = {'va': v, 'refs': n, 'writes': 0, 'init_refs': 0}
        widths, whole = [], False
        for s in sites_of[v]:
            if prog.lo <= s < prog.hi:
                fn, _, use = access.at(s)
                st['writes'] += bool(use and use[0] == 'mem' and use[3])
                # a dynamic initializer or its atexit destructor only constructs or destroys the storage
                st['init_refs'] += bool(fn and fn.startswith(('??__E', '??__F')))
                if use and use[0] == 'mem' and isinstance(use[1], int) and not use[2]:
                    widths.append(use[1])
                else:
                    whole = True    # the address passed on, indexed, or not decoded: any byte may be read
            else:
                whole = True        # a pointer in data
        # the bytes the code reads there: the widest access, unless the address goes elsewhere
        st['reads'] = None if whole or not widths else max(widths)
        if a in prog.iat:
            # an import's slot: the references must reach the relink's slot of the same import
            st.update(where='iat' if v in rl.relink_iat else 'not an IAT slot', size=4,
                      name='%s!%s' % rl.relink_iat[v] if v in rl.relink_iat else '(data)',
                      same_import=rl.relink_iat.get(v) == prog.iat[a])
        elif v == g_va:
            st.update(where='globals.obj', size=isl[1] - a, name=g_names[0] if g_names else '(island)')
        else:
            back = rl.island_at_va(v)
            pub = rl.data_containing(v)
            pub_size = rl.declared_size(pub[0], pub[1]) if pub is not None and pub[1] != 'globals.obj' else None
            if back is not None:
                # inside another island: the reference reaches the original's bytes of another address
                st.update(where='globals.obj, another address', stands_for=back[0], size=back[1] - back[0],
                          name=(rl.g_at.get(back[0]) or ['(island)'])[0])
            elif pub is not None and pub[1] == 'globals.obj':
                # a name of globals.obj plus an offset past the end of its island: what follows the island in the
                # relink (padding, the next island) is not the original's next bytes
                st.update(where='globals.obj, past an island', stands_for=None, size=0,
                          name='%s+0x%x' % (pub[0][0], v - pub[2]))
            elif pub is not None and v == pub[2] and pub[1] != 'globals.obj':
                gap = rl.storage(v)
                st.update(where='object', size=min(x for x in (gap, pub_size) if x is not None) if
                          (gap or pub_size) else None, name=pub[0][0], object=pub[1])
                # what the names there stand for: a name no unit binds to this address is another item's
                bound = {x for nm in pub[0] for x in orig.recipe_addresses(nm)}
                if bound and a not in bound:
                    st['other_item'] = sorted(bound)[:4]
            elif pub is not None and pub_size and v < pub[2] + pub_size:
                st.update(where='object, inside another item', size=pub[2] + pub_size - v,
                          name='%s+0x%x' % (pub[0][0], v - pub[2]), object=pub[1])
            else:
                # not in the map, which lists no static data: an object's static, at the size its object declares
                # (the static of the object the preceding public belongs to, when one is declared here)
                mine = [d for d in statics if pub is not None and coff_lib.basename(d['object']) == pub[1]]
                pick = mine or statics
                st.update(where='object static', size=min(d['raw'] for d in pick) if pick else None,
                          name=pick[0]['name'] if pick else '(unnamed)')
        if descriptor and st['where'].startswith('object'):
            mine = rl.read(v + 8, 256) or b''
            theirs = prog.read(a + 8, 256) or b''
            st['same_class_name'] = mine.split(b'\0', 1)[0] == theirs.split(b'\0', 1)[0]
        if st['where'].startswith('object') and size and st['size']:
            # over the bytes the storage declares (what follows belongs to another symbol), and of those only the
            # bytes the code reads when every reference reads in place
            st['same_bytes'] = same_data(prog, rl, a, v, min(size, st['size'], st['reads'] or size))
        rec['stores'].append(st)
    if rec['vftable'] and rec['stores'] and size:
        # the relink's vftable at the storage the references reach: its locator slot (RTTI reads vftable[-1]) and
        # slots that trap (_fnv_unreachable) within the original's extent
        for st in rec['stores']:
            v = st['va']
            col = rl.u32(v - 4) if (v - 4) in rl.relink_prog.site_set else None
            st['locator'] = col is not None and rl.relink_rdata[0] <= col < rl.relink_rdata[1]
            n = min(size, st['size'] or 0) // 4
            st['trapped'] = sum(1 for i in range(n) if rl.u32(v + 4 * i) == rl.unreachable)
        rec['original_locator'] = (a - 4) in orig.col_slots
    if not used:
        # nothing the relink has points here: what the map shows, for the record
        if g_names:
            rec['unreferenced'] = 'globals.obj'
        elif any(rl.kept(d['name'], d['object'], d['storage']) for d in decls if d['storage'] != 'static'):
            rec['unreferenced'] = 'object'
        elif isl:
            rec['unreferenced'] = 'island'
    # how the original's code uses it
    sites = orig.code_sites(a)
    ev = collections.Counter()
    widths = []
    for s in sites:
        fn, reached, use = access.at(s)
        ev['code sites'] += 1
        if fn is None:
            ev['outside listed functions'] += 1
            continue
        if not reached:
            ev['in functions the relink does not have'] += 1
            continue
        ev['in reached functions'] += 1
        if use is None:
            ev['not decoded'] += 1
        elif use[0] == 'mem':
            ev['memory operand'] += 1
            ev['indexed'] += use[2]
            if isinstance(use[1], int):
                widths.append(use[1])
        else:
            ev['address taken'] += 1
            ev['indexed'] += use[2]
    rec['evidence'] = dict(ev)
    rec['max_width'] = max(widths) if widths else None
    rec['data_refs'] = len(orig.prog.refs.get(a, ())) - len(sites)
    rec['pointer_offsets'] = [s - a for s in orig.prog.sites_in(a, a + size)][:64] if size else []
    return rec


def classify(rec, orig):
    """The spec's class and severity for one original address, with the declaration that leads and a sentence."""
    a, size, region = rec['orig'], rec['orig_size'], rec['region']
    decls, stores = rec['decls'], rec['stores']
    writable = region in ('data', 'bss', 'tls')
    lead = stores[0] if stores else None        # the storage most references reach
    d0 = next((d for d in decls if lead and d['name'] == lead.get('name')), None) or \
        max(decls, key=lambda d: (d['declared'], d['name']))
    declared = d0['declared']
    kind, what = d0['kind'], d0['what']
    if rec['vftable']:
        if not d0['name'].startswith('??_7'):
            what = 'vftable declared as plain data'
        kind = 'vftable'
    elif kind == 'data' and rec['pointer_offsets'] and size and size > 4:
        kind = 'table'
    out = {'name': d0['name'], 'unit': d0['unit'], 'kind': kind, 'what': what, 'declared': declared,
           'declared_cmp': None, 'relink_addr': None, 'relink_size': None, 'relink_storage': None}
    if size is None:
        out.update(cls='OK', severity='note', category='no extent', detail='the original has no item extent here')
        return out
    cmp = 'equal' if declared == size else 'longer' if declared > size else \
        'padding' if padding(declared, size, a, orig) else 'shorter'
    out['declared_cmp'] = cmp
    head = '%s declares the %s at %d bytes' % (d0['unit'].rsplit('/', 1)[-1], what, declared)
    if not stores:
        where = {'globals.obj': 'globals.obj provides it anyway', 'object': 'an object\'s copy is linked',
                 'island': 'its bytes are in a globals.obj island'}.get(rec.get('unreferenced'), 'no storage')
        ev = rec['evidence']
        reach = ev.get('code sites', 0) + rec['data_refs']
        if reach:
            # the original reaches it and nothing in the relink does: the code that reached it is not there (W8's)
            out.update(cls='F', severity='note', category='not reached',
                       detail='the original points here from %d places (%d in listed functions the relink does not '
                              'have, %d in code no unit lists, %d in data), nothing in the relink does (%s); %s' % (
                                  reach, ev.get('in functions the relink does not have', 0),
                                  ev.get('outside listed functions', 0), rec['data_refs'], where, head))
        else:
            out.update(cls='OK', severity='note', category='unreferenced',
                       detail='nothing in either image refers to this address (%s); %s' % (where, head))
        return out
    out['relink_addr'] = lead['va']
    total = sum(s['refs'] for s in stores)

    def listing(ss):
        text = ', '.join('%s %s: %d refs' % (s['where'], s['name'][:60], s['refs']) for s in ss[:3])
        return text + (', and %d more' % (len(ss) - 3) if len(ss) > 3 else '')

    # 0. an import's slot: the same import, through the relink's IAT
    if a in orig.prog.iat:
        out['kind'] = 'iat'
        bad = [s for s in stores if not s.get('same_import')]
        out.update(cls='C' if bad else 'OK', severity='stop' if bad else 'note',
                   category='another import' if bad else 'iat', relink_size=4,
                   relink_storage=None if bad else 'declared',
                   detail=('%d of %d references reach %s instead of the relink\'s slot of %s!%s' % (
                       sum(s['refs'] for s in bad), total, bad[0]['name'], *orig.prog.iat[a])) if bad else
                   'every reference reaches the relink\'s IAT slot of %s!%s; %s' % (*orig.prog.iat[a], head))
        return out
    # 1. references that reach another item: the original's bytes of another address, a storage no unit binds
    #    here, a type descriptor of another class name (RTTI matches by address, then by name)
    other = [s for s in stores if s['where'] in ('globals.obj, another address', 'globals.obj, past an island') or
             s.get('other_item') or s.get('same_class_name') is False]
    if other:
        what_else = []
        for s in other:
            if s['where'] == 'globals.obj, another address':
                what_else.append('the original\'s bytes of 0x%08x' % s['stands_for'])
            elif s['where'] == 'globals.obj, past an island':
                what_else.append('%s, past the end of its globals.obj island' % s['name'])
            elif s.get('same_class_name') is False:
                what_else.append('the type descriptor %s' % s['name'])
            else:
                what_else.append('%s (bound to %s)' % (s['name'], ', '.join('0x%08x' % x for x in s['other_item'])))
        # a read-only copy of the same bytes elsewhere (a string, a constant) reads the same; anything else is the
        # wrong item: another class for RTTI, other values, another storage to write
        same = all(s.get('same_bytes') and not s['where'].startswith('globals.obj') and
                   s.get('same_class_name') is not False for s in other) and not writable and \
            kind not in ('vftable', 'descriptor', 'rtti')
        out.update(cls='C', severity='note' if same else 'stop', category='reaches another item',
                   relink_addr=other[0]['va'], relink_size=other[0]['size'],
                   detail='%d of %d references reach %s%s; %s' % (
                       sum(s['refs'] for s in other), total, '; '.join(what_else),
                       ' (the same bytes, read-only)' if same else '', head))
        return out
    # 2. a used storage whose bytes (as far as it declares them) are not the original's: the code reads another
    #    value (a constant of other bytes, a literal where the original has a table)
    live = [s for s in stores if s['refs'] > s['init_refs']]
    differ = [s for s in live if s.get('same_bytes') is False]
    if differ:
        s = differ[0]
        out.update(cls='B', severity='stop', category='other bytes', relink_addr=s['va'],
                   relink_size=min(s['size'] or 0, size),
                   detail='%d of %d references reach %s %s, whose bytes are not the original\'s%s; %s' % (
                       sum(x['refs'] for x in differ), total, s['where'], s['name'][:60],
                       ' (and %d of the original\'s %d bytes)' % (s['size'], size) if s['size'] and s['size'] < size
                       else '', head))
        return out
    # 3. a storage shorter than the original's item
    short = [s for s in stores if s['size'] is not None and s['size'] < size and not padding(s['size'], size, a, orig)]
    # 4. several storages of the whole item; one that only a dynamic initializer constructs (or its atexit
    #    destructor destroys) is not used
    if not short and len(stores) > 1:
        writes = sum(s['writes'] for s in live)
        stop = bool(len(live) > 1 and writable and writes)
        out.update(cls='C', relink_size=min(s['size'] or 0 for s in stores), category='several storages',
                   severity='stop' if stop else 'note',
                   detail='%d storages in the relink for one original item (%s), %d used%s; %s' % (
                       len(stores), listing(stores), len(live),
                       ', written %d times' % writes if writes else ', of the same bytes', head))
        return out
    # 5. a vftable whose slots the original fills trap in the relink, or with no locator before it
    if not short and rec['vftable']:
        trapped = sum(s.get('trapped', 0) for s in live)
        if trapped:
            out.update(cls='D', severity='stop', category='trapped slots', relink_size=min(lead['size'] or 0, size),
                       detail='%d slots the original fills are _fnv_unreachable in the relink; %s' % (trapped, head))
            return out
        if any(s.get('locator') is False for s in live):
            known = not rec.get('original_locator')
            out.update(cls='D', severity='debt' if known else 'stop', category='no locator',
                       relink_size=min(lead['size'] or 0, size),
                       detail='the relink\'s vftable has no RTTI locator at slot -1%s; %s' % (
                           ' (the original compiled the class without RTTI)' if known else
                           ' where the original has one (dynamic_cast and typeid read it)', head))
            return out
    s = short[0] if short else lead
    st = s['size']
    out['relink_addr'] = s['va']
    out['relink_size'] = min(st, size) if st is not None else None
    out['relink_storage'] = storage_kind(s, rec)
    relayed = s['where'] == 'globals.obj'
    if st is None or st >= size or padding(st, size, a, orig):
        if relayed:
            relaid = out['relink_storage'] == 'relaid'
            out.update(cls='OK', severity='debt', category='relayed' if cmp == 'shorter' else 'globals',
                       detail='%s, the original\'s item %d; %s (%s)' % (
                           head, size, 'the link relays the declaration to the original\'s layout in globals.obj'
                           if relaid else 'the references reach globals.obj\'s copy of the original\'s bytes',
                           relay_rule(d0, rec, region)))
        else:
            out.update(cls='OK', severity='note', category='kept',
                       detail='%s; the references reach the %s (%s), which covers the original\'s %d bytes' % (
                           head, s['where'], s['name'], size))
        return out
    # still short in the relink: the storage references reach ends before the original's item does
    ev = rec['evidence']
    reached = ev.get('in reached functions', 0)
    past_pointers = sum(1 for off in rec['pointer_offsets'] if off >= st)
    reads_past = rec['max_width'] is not None and rec['max_width'] > st
    indexed = ev.get('indexed', 0)
    taken = ev.get('address taken', 0)
    # references of the original into the part the relink lacks: its relocation targets (only interior slots of a
    # run can be there: every other target is a boundary) and Ghidra's references
    into = sum(1 for t in orig.interior if a + st <= t < a + size)
    g = getattr(orig, 'ghidra_export', None)
    into_g = g.refs_into(a + st, a + size) if g else 0
    # a scalar (a literal, or a fundamental type by its mangled name) that code indexes is an array in the original;
    # an array the decomp declares bounds the index itself, and what follows it may be another item nothing points at
    scalar = d0['name'].startswith(('__real@', '__xmm@')) or mangled_size(d0['name']) is not None
    why = []
    if writable:
        why.append('writable')
    if into or into_g:
        why.append('the original refers into the missing part (%d relocation targets, %d Ghidra references)' % (
            into, into_g))
    if reads_past:
        why.append('code reads %d bytes there' % rec['max_width'])
    if indexed:
        why.append('code indexes it' + (' as an array' if scalar else ' within its declared array'))
    if taken and (writable or past_pointers or rec['vftable']):
        why.append('code stores or passes its address' + (' (a vptr)' if rec['vftable'] else ''))
    if past_pointers:
        why.append('the original has %d pointers past the relink\'s end' % past_pointers)
    if region == 'tls':
        why.append('TLS: laid out by the objects, bounds from names only')
    no_col = sum(1 for x in live if x.get('locator') is False) if rec.get('original_locator') else 0
    if no_col:
        why.append('%d of its storages have no RTTI locator at slot -1' % no_col)
    # the manager's rule: writable, or the original refers into the missing part; and the evidence of the code: a
    # short vftable stored as a vptr (virtual calls index past it with no reference into the missing part: launch 57),
    # a read wider than the storage, a scalar indexed as an array
    stop = bool(writable or into or into_g or (reached and region != 'tls' and (
        reads_past or (indexed and scalar) or (taken and (writable or past_pointers or rec['vftable'])))))
    out.update(cls='A', severity='stop' if stop else 'note', category='still short',
               detail='%s; %d of %d references reach a storage of %d of the original\'s %d bytes (%s %s)%s' % (
                   head, s['refs'], total, st, size, s['where'], s['name'][:60],
                   (' (' + ', '.join(why) + ')') if why else ''))
    return out


def storage_kind(s, rec):
    """relaid (globals.obj provides a name the objects declare: the link moved the declaration to the original's
    layout), copy (globals.obj's copy of the original's bytes under another name), declared (an object's own
    storage, an import library's IAT slot)."""
    if s['where'] != 'globals.obj':
        return 'declared'
    declared = {d['name'] for d in rec['decls']}
    for n in rec.get('g_names', ()):
        if n in declared or n.split('$fnv', 1)[0] in declared:
            return 'relaid'
    return 'copy'


def relay_rule(d0, rec, region):
    """The rule of tools/link.py (docs/link.md, What link.py does) that gives this item the original's layout."""
    w, storage, sec = d0['what'], d0['storage'], d0['section']
    if rec['vftable']:
        return 'short vftables are the original\'s; vftables declared as plain data too (launch 57)'
    if d0['kind'] in ('descriptor', 'rtti'):
        return 'every placed class gets the original\'s RTTI; descriptors at their address (launches 35, 47)'
    if storage == 'external' and d0['comdat'] and w in ('static of an inline function', 'guard flag',
                                                        'template static member'):
        return 'external COMDAT variables get the original\'s layout (launch 54)'
    if storage == 'static' and sec in ('data', 'bss'):
        return 'statics get the original\'s layout (launch 29)'
    if w in ('string literal', 'constant'):
        return 'a literal is kept only with the original\'s bytes; its padded end ends no item'
    if region in ('data', 'bss') and sec in ('data', 'bss'):
        return 'writable variables get the original\'s layout'
    if region in ('data', 'bss'):
        return 'variables the decomp declares const but the original writes get its layout'
    if region in ('rdata', 'const'):
        return 'read-only data keeps a definition only with the original\'s bytes'
    return 'globals.obj provides the original\'s bytes'


SPEC_KINDS = ('function', 'island', 'vftable', 'descriptor', 'rtti', 'static', 'data', 'table', 'string', 'iat',
              'inittab', 'tls')


def write_json(args, s2, log):
    """tools/out/image_diff_symbols.json in the spec's format: one item per original address a unit declares."""
    snap = inputs(args)['snapshot']
    counts = collections.OrderedDict((k, 0) for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK'))
    items = []
    for rec in s2['records']:
        v = rec['verdict']
        kind = 'tls' if rec['region'] == 'tls' else v['kind']
        assert kind in SPEC_KINDS, kind
        unit = v['unit'][4:] if v['unit'].startswith('src/') else v['unit']
        items.append(collections.OrderedDict([
            ('orig', hx(rec['orig'])), ('name', v['name']), ('kind', kind), ('unit', unit),
            ('orig_size', rec['orig_size']), ('relink_addr', hx(v['relink_addr'])), ('relink_size', v['relink_size']),
            ('class', v['cls']), ('detail', v['detail']), ('severity', v['severity']),
            # extra keys (the spec allows them): what the decomp declares, which storage the relink uses (relaid,
            # declared, copy) for A and OK, and the item measured with the Ghidra export's boundaries
            ('declared_size', v['declared']),
            ('relink_storage', v['relink_storage'] if v['cls'] in ('A', 'OK') else None),
            ('orig_size_ghidra', rec.get('orig_size_ghidra'))]))
        counts[v['cls']] += 1
    for item in s2.get('interior', ()):
        items.append(item)
        counts[item['class']] += 1
    out = collections.OrderedDict([
        ('method', 'symbols'),
        ('snapshot', collections.OrderedDict([('commit', snap.get('commit')),
                                              ('relink_sha256', snap.get('relink_sha256')),
                                              ('image_sha256', snap.get('image_sha256'))])),
        ('counts', counts), ('items', items)])
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(out, f, indent=0, separators=(',', ':'))
    log('wrote %s: %d items, %s' % (args.out, len(items), ', '.join('%s %d' % kv for kv in counts.items())))
    return out


def known_cases(objs, orig, recipe, manifest):
    """The four stops of milestone 2, as the raw table shows them."""
    units = recipe.units

    def rows_named(pred):
        out = []
        for r in objs.rows:
            if pred(r['name']):
                out.append({'unit': units[manifest[r['oid']]['unit']]['source'], 'name': r['name'],
                            'storage': r['storage'], 'section': r['section'], 'comdat': r['comdat'],
                            'declared': r['declared'], 'raw': r['raw'], 'orig': hx(r['orig']), 'source': r['source'],
                            'orig_gap': r.get('orig_gap'), 'orig_run': r.get('orig_run')})
        return out

    tm = rows_named(lambda n: n.startswith('?s_TaskletManager@?1??GetTaskletManager@@'))
    agent = rows_named(lambda n: 'g_vtblAgent' in n)
    world = rows_named(lambda n: n.startswith(('??_R0?AVTESWorldSpace@@', '??_R0?AUTESWorldSpace@@')))
    names_0x01183fd0 = sorted(recipe.names_at.get(0x01183fd0, ()))
    interior = sorted(a for a, (r0, how) in orig.interior.items() if 'code' in how)
    in_vft = [a for a in interior if orig.interior[a][0] in orig.vftable_starts]
    return {
        's_TaskletManager': {'rows': tm, 'original gap at 0x011f8270': orig.extent(0x011f8270)[0]},
        'g_vtblAgent': {'rows': agent, 'original gap at 0x010ce838': orig.extent(0x010ce838)[0],
                        'original run at 0x010ce838': orig.extent(0x010ce838)[1]},
        'TESWorldSpace descriptor': {'rows': world, 'names any unit binds to 0x01183fd0': names_0x01183fd0,
                                     'original gap at 0x01183fd0': orig.extent(0x01183fd0)[0]},
        'vftable slots the original\'s code points at': {
            'inside a code-pointer run': len(interior), 'of them inside a vftable': len(in_vft),
            'runs': len({orig.interior[a][0] for a in interior}),
            'interior slots a unit names without defining': sum(1 for h in orig.interior.values() if 'name' in h[1]),
            'example 0x010c4660': {'interior': 0x010c4660 in orig.interior,
                                   'run': [hx(x) for x in (orig.run_at(0x010c4660) or ())],
                                   'original extent of the vftable at 0x010c45cc': orig.extent(0x010c45cc)},
            'first': [hx(a) for a in interior[:5]]},
    }


def inputs(args):
    snap = {}
    p = os.path.join(args.snapshot, 'SNAPSHOT.txt')
    if os.path.exists(p):
        for line in open(p, encoding='utf-8'):
            if line.startswith('tools/link.py last changed in commit:'):
                snap['commit'] = line.split(':', 1)[1].split()[0]
            elif line.startswith('sha256 relink:'):
                snap['relink_sha256'] = line.split(':', 1)[1].strip()
            elif line.startswith('sha256 original'):
                snap['image_sha256'] = line.rsplit(':', 1)[1].strip()
    return {'snapshot': snap, 'units_json': args.units, 'objs': args.objs,
            'objs_json_mtime': time.strftime('%Y-%m-%d %H:%M:%S',
                                             time.localtime(os.path.getmtime(os.path.join(args.objs, 'objs.json'))))}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--stage', type=int, default=2, choices=(1, 2))
    ap.add_argument('--records', default=None, help='stage 2: also write the per-address records here (JSON)')
    ap.add_argument('--units', default=UNITS)
    ap.add_argument('--objs', default=OBJS)
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--snapshot', default=SNAPSHOT)
    ap.add_argument('--table', default=os.path.join(OUT, 'image_diff_symbols_table.json'))
    ap.add_argument('--out', default=os.path.join(OUT, 'image_diff_symbols.json'))
    ap.add_argument('--ghidra', default=GHIDRA, help='a Ghidra export of the original (W3\'s data.tsv, refs.tsv, '
                    'vftables.tsv) for a second column of extents; empty to leave it out')
    args = ap.parse_args()
    ctx = stage1(args, print)
    t = ctx['table']
    if args.stage == 1:
        print(json.dumps({k: t[k] for k in ('coverage', 'names_referenced_only', 'unique (name, address)',
                                            'common_symbols', 'original',
                                            'declared against original (once per name and address; fine bound)',
                                            'declared against original (coarse bound)',
                                            'fine and coarse disagree on shorter')}, indent=1))
        print(json.dumps(t['known_cases'], indent=1))
        return
    s2 = stage2(args, ctx, print)
    if args.records:
        with open(args.records, 'w', encoding='utf-8') as f:
            json.dump(s2['records'], f, separators=(',', ':'), default=str)
    write_json(args, s2, print)


if __name__ == '__main__':
    main()
