#!/usr/bin/env python3
"""Static check W4 "linkrecords": the link's own bookkeeping audited against the original image.

docs/image_diff/spec.md is the common spec of eight independent checks of the relink against your plain image; this
is the one whose primary source of truth is what the link itself wrote down. tools/link.py records what it believes
in a handful of files: where every globals.obj island and code.obj island came from (tools/out/link_globals_map.json,
tools/out/code_islands.json), which names stand for which original address (the same files, the units' symbol maps,
aliases.obj's weak externals, globals.obj's /ALTERNATENAME directives), how each pointer of a copy is bound
(globals.obj's and code.obj's own relocations), the C++ initialiser table it reproduced (code.obj's .CRT$XC*
sections), the counts of every rule (tools/out/link.json) and, through link.exe, where everything landed (the map).
Each belief is checked here against the original image, read with a small parser of its own, invariant by invariant:

  storage     one storage per original address: two names the records place at one address are one storage
  extent      every copy covers the original item it stands for, to the next original symbol or relocation target
              (a vftable run is one item); a kept object item is not shorter than the original's
  aliases     every alias reaches the storage that owns its original address, not one that moved
  pointers    every relocated field of a placed item reaches, in the relink, the storage that owns the original's
              target (not a neighbour, not a trap where the original has code, not a number where it has an address)
  tables      the initialiser table slot for slot, the IAT against the original's import directory, the TLS
              template and callbacks, the RTTI locator at slot -1 of every placed vftable the original gives one
  descriptors every type descriptor address the original's code uses has one storage with the original's class name

The method never runs tools/link.py and never imports it or tools/undefined_symbols.py (that is the link's own model,
and checking the link with it would be circular): the translation between the two images is rebuilt from the records
alone. Inputs are the read-only snapshot every worker analyses (C:/fnv-toolchain/image_diff/snapshot: the relink, its
map, globals.obj, code.obj, aliases.obj and the four tools_out records), the original image and the decomp clone's
build/units.json (through the fnv_decomp junction). Output: tools/out/image_diff_linkrecords.json in the spec's format
(addresses, sizes and names only; gitignored) and a short summary on the terminal. Nothing of the game is written.

usage: python tools/image_diff/linkrecords.py [--stage 1|2] [--snapshot DIR] [--image EXE] [--units JSON] [--out JSON]
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import coff_lib                                                                         # noqa: E402

SNAPSHOT = 'C:/fnv-toolchain/image_diff/snapshot'
IMAGE = 'C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_linkrecords.json')
METHOD = 'linkrecords'

ISLAND = re.compile(r'^\.(rdata|data|bss|tls)\$G([0-9a-f]{8})$')
CODE_ISLAND = re.compile(r'^\.text\$fnv([0-9a-f]{8})$')
GENERATED = re.compile(r'^_fnv_(code|data)_([0-9a-f]{8})$')
SUFFIX = re.compile(r'\$fnv([0-9a-f]{8})$')
MAP_SECTION = re.compile(r'^ ([0-9a-f]{4}):([0-9a-f]{8}) ([0-9a-f]{8})H (\S+)\s+(CODE|DATA)\s*$', re.I)
MAP_SYMBOL = re.compile(r'^ ([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(i\s+)?(\S+)\s*$', re.I)
LIBRARY_OBJECT = re.compile(r'^(libcmt|libcpmt|oldnames|[A-Za-z0-9_]+\.lib|[A-Za-z0-9_]+):', re.I)
GENERATED_OBJECTS = ('globals.obj', 'code.obj', 'aliases.obj')
HIGHLOW = 3


def hx(a):
    return None if a is None else '0x%08x' % a


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


# -- the two images ------------------------------------------------------------------------------------------------
class Img:
    """A PE32 image: sections, bytes by virtual address, the base relocation sites, imports and TLS."""

    def __init__(self, path):
        self.path = path
        with open(path, 'rb') as f:
            self.data = d = f.read()
        pe, = struct.unpack_from('<I', d, 0x3c)
        nsec, = struct.unpack_from('<H', d, pe + 6)
        optsize, = struct.unpack_from('<H', d, pe + 20)
        o = pe + 24
        self.base, = struct.unpack_from('<I', d, o + 28)
        self.entry = self.base + struct.unpack_from('<I', d, o + 16)[0]
        ndirs, = struct.unpack_from('<I', d, o + 92)
        self.dirs = [struct.unpack_from('<II', d, o + 96 + 8 * i) for i in range(ndirs)]
        self.sections = []
        for i in range(nsec):
            name, vsize, rva, rawsize, rawptr = struct.unpack_from('<8sIIII', d, o + optsize + 40 * i)
            ch, = struct.unpack_from('<I', d, o + optsize + 40 * i + 36)
            self.sections.append(dict(name=name.rstrip(b'\0').decode('latin-1'), lo=self.base + rva,
                                      hi=self.base + rva + max(vsize, rawsize), vsize=vsize, rawsize=rawsize,
                                      rawptr=rawptr, ch=ch))
        self.sec_lo = [s['lo'] for s in self.sections]
        self._sites()

    def section(self, va):
        i = bisect.bisect_right(self.sec_lo, va) - 1
        if i >= 0 and va < self.sections[i]['hi']:
            return self.sections[i]
        return None

    def region(self, va):
        s = self.section(va) if va is not None else None
        return s['name'] if s else None

    def read(self, va, n):
        s = self.section(va)
        if s is None:
            return None
        o = va - s['lo']
        if o + n > max(s['vsize'], s['rawsize']):
            return None
        raw = self.data[s['rawptr'] + o:s['rawptr'] + min(o + n, s['rawsize'])] if o < s['rawsize'] else b''
        return raw + bytes(n - len(raw))

    def u32(self, va):
        raw = self.read(va, 4)
        return struct.unpack('<I', raw)[0] if raw else None

    def directory(self, index):
        rva, size = self.dirs[index]
        return (self.base + rva, size) if rva else (None, 0)

    def _sites(self):
        va, size = self.directory(5)        # BASERELOC
        out = []
        if va:
            raw = self.read(va, size)
            i = 0
            while i + 8 <= len(raw):
                page, block = struct.unpack_from('<II', raw, i)
                if block < 8:
                    break
                for j in range(i + 8, i + block, 2):
                    e, = struct.unpack_from('<H', raw, j)
                    if e >> 12 == HIGHLOW:
                        out.append(self.base + page + (e & 0xfff))
                i += block
        self.sites = sorted(out)
        self.site_set = set(out)

    def sites_in(self, lo, hi):
        return self.sites[bisect.bisect_left(self.sites, lo):bisect.bisect_left(self.sites, hi)]

    def imports(self):
        """[(dll lowercased, name or #ordinal, IAT slot address)] from the import directory."""
        va, size = self.directory(1)
        out = []
        while va:
            ilt, stamp, fwd, name_rva, iat = struct.unpack('<IIIII', self.read(va, 20))
            if not (ilt or name_rva or iat):
                break
            dll = self.cstr(self.base + name_rva).lower()
            thunk, slot = self.base + (ilt or iat), self.base + iat
            while True:
                v = self.u32(thunk)
                if not v:
                    break
                fn = '#%d' % (v & 0xffff) if v & 0x80000000 else self.cstr(self.base + v + 2)
                out.append((dll, fn, slot))
                thunk += 4
                slot += 4
            va += 20
        return out

    def tls(self):
        va, size = self.directory(9)
        if not va:
            return None
        start, end, index, callbacks, zero_fill, ch = struct.unpack('<IIIIII', self.read(va, 24))
        cbs = []
        p = callbacks
        while p and self.u32(p):
            cbs.append(self.u32(p))
            p += 4
        return dict(directory=va, start=start, end=end, index=index, callbacks_table=callbacks, callbacks=cbs)

    def cstr(self, va, limit=512):
        s = self.section(va)
        if s is None:
            return ''
        raw = self.read(va, min(limit, max(s['vsize'], s['rawsize']) - (va - s['lo']))) or b''
        return raw.split(b'\0')[0].decode('latin-1')


# -- the link map --------------------------------------------------------------------------------------------------
class LinkMap:
    """link.exe's /MAP output: section contributions by name, public and static symbols with their addresses."""

    def __init__(self, path, image_sections):
        self.sections = []          # (va, length, name)
        self.publics = []           # (va, name, object, is_function)
        self.statics = []
        raw_sections = []
        mode = 'head'
        seg_base = {i + 1: s['lo'] for i, s in enumerate(image_sections)}     # segment n = the image's section n
        with open(path, encoding='latin-1') as f:
            for line in f:
                if 'Publics by Value' in line:
                    mode = 'publics'
                    continue
                if line.startswith(' Static symbols'):
                    mode = 'statics'
                    continue
                if line.startswith(' entry point at'):
                    self.entry = line.split()[-1]
                    continue
                if mode == 'head':
                    m = MAP_SECTION.match(line)
                    if m:
                        raw_sections.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16),
                                             m.group(4)))
                    continue
                m = MAP_SYMBOL.match(line)
                if not m:
                    continue
                seg, off, va = int(m.group(1), 16), int(m.group(2), 16), int(m.group(4), 16)
                if seg and seg_base.get(seg) != va - off:
                    raise SystemExit('%s: symbol %s is not at its section offset' % (path, m.group(3)))
                row = (va, m.group(3), m.group(7), bool(m.group(5)), seg)
                (self.publics if mode == 'publics' else self.statics).append(row)
        self.seg_base = seg_base
        for seg, off, length, name in raw_sections:
            self.sections.append((seg_base[seg] + off, length, name))
        self.by_name = {}
        for va, name, obj, fn, seg in self.publics:
            self.by_name.setdefault(name, (va, obj, fn, seg))
        self.static_by_name = collections.defaultdict(list)    # statics repeat across objects: (name) -> rows
        for va, name, obj, fn, seg in self.statics:
            self.static_by_name[name].append((va, obj, fn, seg))
        rows = sorted({(va, name) for va, name, obj, fn, seg in self.publics + self.statics if seg})
        self.sym_va = [r[0] for r in rows]
        self.sym_name = [r[1] for r in rows]
        self.section_by_name = collections.defaultdict(list)
        for va, length, name in self.sections:
            self.section_by_name[name].append((va, length))

    def next_symbol(self, va):
        """The address of the first symbol after va (publics and function statics; data statics are not listed)."""
        i = bisect.bisect_right(self.sym_va, va)
        return self.sym_va[i] if i < len(self.sym_va) else None

    def symbol_at_or_before(self, va):
        i = bisect.bisect_right(self.sym_va, va) - 1
        return (self.sym_va[i], self.sym_name[i]) if i >= 0 else (None, None)


# -- the records -----------------------------------------------------------------------------------------------------
class Records:
    def __init__(self, snapshot, units_path, relink, log):
        t0 = time.time()
        self.snapshot = snapshot
        out = os.path.join(snapshot, 'tools_out')
        with open(os.path.join(out, 'link.json'), encoding='utf-8') as f:
            link = json.load(f)
        self.final, self.details = link['final'], link['final (details)']
        with open(os.path.join(out, 'link_globals_map.json'), encoding='utf-8') as f:
            self.gmap = json.load(f)
        with open(os.path.join(out, 'code_islands.json'), encoding='utf-8') as f:
            self.cmap = json.load(f)
        with open(os.path.join(out, 'rtti_worklist.json'), encoding='utf-8') as f:
            self.worklist = json.load(f)
        self.map = LinkMap(os.path.join(snapshot, 'FalloutNV_relink.map'), relink.sections)
        self.globals_obj = self._coff('globals.obj')
        self.code_obj = self._coff('code.obj')
        self.aliases_obj = self._coff('aliases.obj')
        with open(units_path, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        log('records loaded [%.0fs]' % (time.time() - t0))
        self._index()

    def _coff(self, name):
        with open(os.path.join(self.snapshot, name), 'rb') as f:
            return coff_lib.CoffObject(f.read(), name)

    def _index(self):
        # globals.obj islands and names, as the link recorded them
        self.g_islands = sorted((int(i['start'], 16), int(i['end'], 16), i['kind'], tuple(i['origin']))
                                for i in self.gmap['islands'])
        self.g_symbols = {n: (int(v['address'], 16), v['size'], v['section'], v['kind'], v.get('hazard'))
                          for n, v in self.gmap['symbols'].items()}
        self.g_names_at = collections.defaultdict(list)
        for n, (a, size, sec, kind, hazard) in self.g_symbols.items():
            self.g_names_at[a].append(n)
        # code.obj islands: items (one per out-of-scope item), grouped by island start
        self.c_items = sorted((int(i['start'], 16), int(i['end'], 16), i) for i in self.cmap['islands'])
        self.c_island_end = {}
        for s, e, it in self.c_items:
            isl = int(it['island'], 16)
            self.c_island_end[isl] = max(self.c_island_end.get(isl, 0), e)
        # aliases.obj: weak externals name -> target; globals.obj: /ALTERNATENAME name=target
        o = self.aliases_obj
        self.weak = {}
        for s in o.symbols.values():
            if s.storage == 105 and len(s.aux) >= 4:
                self.weak[s.name] = o.symbols[struct.unpack_from('<I', s.aux)[0]].name
        drectve = next(s for s in self.globals_obj.sections[1:] if s.name == '.drectve')
        self.alternate = {}
        for tok in drectve.data.decode('latin-1').split():
            if tok.upper().startswith('/ALTERNATENAME:'):
                k, v = tok[len('/ALTERNATENAME:'):].split('=', 1)
                self.alternate[k] = v
        # the units: listed functions and every name -> address binding
        self.listed = []                    # (address, size, symbol, unit source)
        self.unit_addr = collections.defaultdict(set)      # name -> {addresses the units bind it to}
        self.unit_of_name = {}
        for u in self.units:
            for fn in u['functions']:
                self.listed.append((int(fn['address'], 16), fn['size'], fn['symbol'], u['source']))
            for name, a in u['symbols'].items():
                self.unit_addr[name].add(int(a, 16))
                self.unit_of_name.setdefault(name, u['source'])
        self.listed.sort()

    def bindings(self, orig):
        """What globals.obj's and code.obj's own relocations say each external name stands for: a pointer of the
        original at an island's site, read back from the original, minus the relocation's addend, is the original
        address of the name it binds. [(name, original address, site, object, relocation type)]"""
        out = []
        for obj, pattern in ((self.globals_obj, ISLAND), (self.code_obj, CODE_ISLAND)):
            for sec in obj.sections[1:]:
                m = pattern.match(sec.name)
                if not m or not sec.relocs:
                    continue
                base = int(m.groups()[-1], 16) & ~15
                for off, si, typ in sec.relocs:
                    s = obj.symbols[si]
                    if s.section > 0:           # the island's own section symbol, or another island of the object
                        continue
                    site = base + off
                    if typ == coff_lib.DIR32:
                        k, = struct.unpack_from('<I', sec.data, off)
                        v = orig.u32(site)
                    elif typ == coff_lib.REL32:
                        k, = struct.unpack_from('<i', sec.data, off)
                        d = orig.u32(site)
                        v = None if d is None else (site + 4 + d - (1 << 32 if d & 0x80000000 else 0))
                    else:
                        continue
                    if v is not None:
                        out.append((s.name, (v - k) & 0xffffffff, site, obj.name, typ))
        return out


# -- the translation between the two images, from the records alone ------------------------------------------------------
class Translation:
    """Spans (original lo, hi) <-> relink lo, each with its provenance in the records.

    rel_of(a)   every relink address the records give original address a (several: the one-storage check)
    orig_of(r)  the original address relink address r stands for (relink storages do not overlap)"""

    def __init__(self, rec, orig, relink, log):
        self.rec, self.orig, self.relink, self.log = rec, orig, relink, log
        self.spans = []             # [orig lo, orig hi, relink lo, kind, label]
        self.unplaced = collections.Counter()
        self._islands()
        self._code_islands()
        self._listed()
        self._named()
        self._imports()
        self._finish()

    def add(self, lo, hi, rlo, kind, label):
        if hi > lo:
            self.spans.append((lo, hi, rlo, kind, label))

    def _islands(self):
        rec = self.rec
        ends = {s: (e, kind) for s, e, kind, origin in rec.g_islands}
        self.island_rel = {}
        for va, length, name in rec.map.sections:
            m = ISLAND.match(name)
            if not m:
                continue
            start = int(m.group(2), 16)
            if start not in ends:
                self.unplaced['island section with no record'] += 1
                continue
            end, kind = ends[start]
            base = start & ~15
            self.island_rel[start] = (va, length, base)
            self.add(start, end, va + start - base, 'island', name)

    def _code_islands(self):
        rec = self.rec
        self.code_island_rel = {}
        for va, length, name in rec.map.sections:
            m = CODE_ISLAND.match(name)
            if not m:
                continue
            start = int(m.group(1), 16)
            base = start & ~15
            end = rec.c_island_end.get(start)
            if end is None:
                self.unplaced['code island section with no record'] += 1
                continue
            self.code_island_rel[start] = (va, length, base)
            self.add(start, end, va + start - base, 'code-island', name)

    def _listed(self):
        """Listed functions: units.json's address and size, the map's address of the owner's name."""
        rec = self.rec
        self.listed_rel = {}            # original address -> (relink address, name, object)
        self.listed_static = 0
        for a, size, sym, src in rec.listed:
            if a in self.listed_rel:
                continue
            hit = rec.map.by_name.get('%s$fnv%08x' % (sym, a)) or rec.map.by_name.get(sym)
            if hit is None:
                # a static function the link never had to promote: the map lists it under its object
                obj = os.path.splitext(os.path.basename(src))[0].lower() + '.obj'
                rows = [r for r in rec.map.static_by_name.get(sym, ()) if r[1].lower() == obj]
                if len({r[0] for r in rows}) != 1:
                    continue
                hit = rows[0]
                self.listed_static += 1
            va, obj, fn, seg = hit
            self.listed_rel[a] = (va, sym, obj)
        # one span per address (several units list one inline function), as long as the longest listing
        size_at = {}
        for a, size, sym, src in rec.listed:
            size_at[a] = max(size_at.get(a, 0), size)
        for a, (va, name, obj) in sorted(self.listed_rel.items()):
            self.add(a, a + size_at[a], va, 'listed', name)

    def _named(self):
        """Every other map symbol whose original address a record gives: globals.obj names (the globals map),
        code.obj exports (_fnv_code_<address>), $fnv<address> renames, and names all units bind to one address."""
        rec = self.rec
        self.point = []                 # (original address, relink address, name, object, provenance)
        for va, name, obj, fn, seg in rec.map.publics:
            if not seg:
                continue
            a, how = None, None
            if obj == 'globals.obj' and name in rec.g_symbols:
                a, how = rec.g_symbols[name][0], 'globals map'
            else:
                m = GENERATED.match(name) or SUFFIX.search(name)
                if m:
                    a, how = int(m.groups()[-1], 16), 'name'
                else:
                    at = rec.unit_addr.get(name)
                    if at and len(at) == 1:
                        a, how = next(iter(at)), 'units'
            if a is not None:
                self.point.append((a, va, name, obj, how))
        # names whose original address only the copies' own relocations give (an object's type descriptor that
        # option A's copies point at, a runtime function an island calls): weaker, since the binding under check
        # is then its own witness; a name bound to two addresses is kept out (and reported by the storage check)
        known = {name for a, va, name, obj, how in self.point}
        self.binding_addr = collections.defaultdict(set)
        for name, a, site, obj, typ in rec.bindings(self.orig):
            self.binding_addr[name].add(a)
        for name, at in self.binding_addr.items():
            hit = rec.map.by_name.get(name)
            if name in known or hit is None or len(at) != 1:
                continue
            self.point.append((next(iter(at)), hit[0], name, hit[1], 'binding'))
        # code.obj's runtime-name thunks (jmp to the game's function): the thunk stands for the game function
        listed_by_name = {name: a for a, (va, name, obj) in self.listed_rel.items()}
        o = rec.code_obj
        for sec in o.sections[1:]:
            if sec.name != '.text$fnvthunk' or not sec.relocs:
                continue
            defined = [s for s in sec.symbols if s.storage == 2]
            target = o.symbols[sec.relocs[0][1]].name
            if defined and target in listed_by_name and defined[0].name in rec.map.by_name:
                self.point.append((listed_by_name[target], rec.map.by_name[defined[0].name][0], defined[0].name,
                                   'code.obj', 'thunk'))

    def _imports(self):
        o = {(dll, fn): slot for dll, fn, slot in self.orig.imports()}
        r = {(dll, fn): slot for dll, fn, slot in self.relink.imports()}
        self.iat_orig, self.iat_relink = o, r
        for key, slot in o.items():
            if key in r:
                self.add(slot, slot + 4, r[key], 'iat', '%s!%s' % key)

    def _finish(self):
        # relink storages, for orig_of: spans first, then the named points with their relink extent (to the next
        # map symbol) where no span covers them
        rs = sorted((rlo, rlo + hi - lo, lo, kind, label) for lo, hi, rlo, kind, label in self.spans)
        self.r_lo = [x[0] for x in rs]
        self.r_spans = rs
        extra = []
        for a, va, name, obj, how in self.point:
            if self._rspan(va) is not None:
                continue
            nxt = self.rec.map.next_symbol(va)
            extra.append((va, (nxt or va + 4), a, 'named', name))
        extra.sort()
        merged = []
        for x in extra:
            if merged and merged[-1][0] == x[0]:
                continue                # several names at one relink address: one storage
            if merged and merged[-1][1] > x[0]:
                merged[-1] = (merged[-1][0], x[0]) + merged[-1][2:]
            merged.append(x)
        rs = sorted(rs + merged)
        self.r_lo = [x[0] for x in rs]
        self.r_spans = rs
        # original side: every span and point, several per address allowed
        os_ = [(lo, hi, rlo, kind, label) for lo, hi, rlo, kind, label in self.spans]
        os_ += [(a, a + (rhi - rlo), rlo, kind, label) for rlo, rhi, a, kind, label in merged]
        os_.sort()
        self.o_spans = os_
        self.o_lo = [x[0] for x in os_]
        self.max_span = max((hi - lo for lo, hi, rlo, kind, label in os_), default=0)
        self.points_by_orig = collections.defaultdict(set)
        for a, va, name, obj, how in self.point:
            self.points_by_orig[a].add(va)

    def _rspan(self, r):
        i = bisect.bisect_right(self.r_lo, r) - 1
        if i >= 0 and r < self.r_spans[i][1]:
            return self.r_spans[i]
        return None

    def orig_of(self, r):
        s = self._rspan(r)
        return None if s is None else s[2] + r - s[0]

    def span_of_relink(self, r):
        return self._rspan(r)

    def rel_of(self, a):
        """Every relink address the records give original address a: [(relink address, kind, label)]."""
        out = []
        i = bisect.bisect_right(self.o_lo, a) - 1
        while i >= 0 and a - self.o_spans[i][0] < self.max_span:
            lo, hi, rlo, kind, label = self.o_spans[i]
            if lo <= a < hi:
                out.append((rlo + a - lo, kind, label))
            i -= 1
        return out


# -- stage 1: the records parsed, their counts reproduced ------------------------------------------------------------------
def original_vftables(rec, orig):
    """The original vftables the link places: the work list's 2,328 classes, plus the vftables the decomp declares as
    plain data (link.py index_owners, launch 57: a placement of another name where the original has a longer run of
    code pointers), which the work list predates. Returned with the original's locator, or None (no RTTI)."""
    out = {}
    for c in rec.worklist['classes']:
        out[int(c['vftable'], 16)] = c.get('original')
    return out


def locator(img, v):
    """The complete-object locator at vftable v's slot -1, when it is one: (col, offset, td, chd)."""
    col = img.u32(v - 4)
    if col is None or img.region(col) not in ('.rdata', '.data') or img.u32(col) != 0:
        return None
    td, chd = img.u32(col + 12), img.u32(col + 16)
    if img.region(td) not in ('.rdata', '.data') or img.region(chd) not in ('.rdata', '.data'):
        return None
    if (img.read(td + 8, 3) or b'') != b'.?A':
        return None
    return col, img.u32(col + 4), td, chd


def rtti_walk(img, cols):
    """link.py's plan_original_rtti walk, redone on the original: the locator of every vftable, its hierarchy, base
    class arrays and base descriptors (the hierarchies of bases too). {address: kind}, {descriptor addresses}."""
    def data(a):
        return a is not None and img.region(a) in ('.rdata', '.data')
    copy, tds = {}, set()

    def take(a, kind):
        if a in copy:
            return False
        copy[a] = kind
        return True
    for col in cols:
        take(col, 'locator')
        tds.add(img.u32(col + 12))
        todo = [img.u32(col + 16)]
        while todo:
            chd = todo.pop()
            if not data(chd) or not take(chd, 'hierarchy'):
                continue
            n, bca = img.u32(chd + 8), img.u32(chd + 12)
            if not n or n > 256 or not data(bca):
                continue
            take(bca, 'base class array')
            for i in range(n):
                bcd = img.u32(bca + 4 * i)
                if data(bcd) and take(bcd, 'base descriptor'):
                    tds.add(img.u32(bcd))
                    attr = img.u32(bcd + 20)
                    if attr is not None and attr & 0x40:
                        todo.append(img.u32(bcd + 24))
    tds.discard(None)
    return copy, tds


def original_descriptors(img, tiv):
    """Every type descriptor of the original: a dword-aligned record in .data or .rdata whose first field is the
    runtime's type_info vftable (a base-relocated pointer) and whose name starts with '.?A'."""
    out = []
    for s in img.sites:
        if img.region(s) in ('.data', '.rdata') and img.u32(s) == tiv and (img.read(s + 8, 3) or b'') == b'.?A':
            out.append(s)
    return out


def vftable_runs(orig, starts):
    """The original's vftable runs from each start: slots run while they hold base-relocated pointers into .text and no
    other vftable's locator pointer intervenes (a run of classes without RTTI can hold several vftables)."""
    runs = {}
    for v in starts:
        n = 0
        while True:
            p = v + n
            if p not in orig.site_set or orig.region(orig.u32(p)) != '.text':
                break
            n += 4
        runs[v] = n
    return runs


def stage1(rec, orig, relink, tr, log):
    """The gate: every record parsed, the counts of docs/link.md (and of the snapshot's own link.json) reproduced from
    the raw records, the four known stops visible in them. Returns (lines, facts)."""
    F = rec.final
    out, facts = [], {}

    def row(what, mine, link_json=None, doc=None, how=''):
        out.append(dict(what=what, records=mine, link_json=link_json, docs=doc, how=how))

    # -- vftables placed, with locators; the RTTI records copied ---------------------------------------------------
    work = original_vftables(rec, orig)
    plain = [0x0101ca98, 0x01075794, 0x010cb864, 0x010ce838, 0x010e33dc]   # docs/link.md, launch 57
    vfts = dict(work)
    for v in plain:
        vfts.setdefault(v, None)
    placed = {v for v in vfts if tr.rel_of(v)}
    with_col = {v: locator(orig, v) for v in vfts}
    cols = sorted({c[0] for c in with_col.values() if c})
    row('vftables in the RTTI work list (tools/rtti_classes.py, before option A)', len(work), None, 2328)
    row('... plus the 5 the decomp declares as plain data (launch 57)', len(vfts), None, None,
        'work list + docs/link.md table')
    row('vftables placed in the snapshot (a relink storage at the original address)', len(placed))
    row('placed vftables whose original has a locator at slot -1', sum(1 for v in placed if with_col[v]),
        F["placed classes given the original's RTTI hierarchy"]['vftables'], 2182)
    row('placed vftables without RTTI in the original', sum(1 for v in placed if not with_col[v]), None, 146)
    copy, tds = rtti_walk(orig, cols)
    kinds = collections.Counter(copy.values())
    lj = F["placed classes given the original's RTTI hierarchy"]['records']
    for k in ('locator', 'hierarchy', 'base class array', 'base descriptor'):
        row('RTTI records walked from those locators: %s' % k, kinds[k], lj.get(k),
            {'locator': 2182, 'hierarchy': 2015, 'base class array': 2015, 'base descriptor': 2389}[k])
    row('RTTI records in all', len(copy), sum(lj.values()), 8601)
    in_island = sum(1 for a in copy if any(k == 'island' for r, k, l in tr.rel_of(a)))
    row('... of them in a globals.obj island (the original\'s copy)', in_island, None, None,
        'globals map islands at the record address')
    # descriptors: one storage per descriptor address; the original's copy or an object's owner
    td_store = collections.Counter()
    for td in tds:
        kinds_here = {k for r, k, l in tr.rel_of(td)}
        td_store['copy' if 'island' in kinds_here else 'object' if kinds_here else 'none'] += 1
    lj_td = F["placed classes given the original's RTTI hierarchy"]['type_descriptors']
    row('type descriptors the RTTI walk reaches', len(tds), None, 2011)
    row('... in a globals.obj island (the original\'s copy)', td_store['copy'], sum(lj_td.values()), 1850,
        'link.json: owner of another name + no owner')
    row('... owned by an object (a placement with the original\'s class name)', td_store['object'],
        F['descriptors'].get("descriptor addresses: the owner, with the original's class name"), 191)
    row('... with no storage', td_store['none'])
    # every original type descriptor some relink storage stands for (link.py's invariant counts the 1,970 that
    # references reach: 191 owners and 1,779 copies; the copies also hold descriptors only EH tables reach)
    tiv = collections.Counter(orig.u32(td) for td in tds).most_common(1)[0][0]
    all_td = collections.Counter()
    descriptors = original_descriptors(orig, tiv)
    for a in descriptors:
        kinds_here = {k for r, k, l in tr.rel_of(a)}
        all_td['copy' if 'island' in kinds_here else 'object' if kinds_here else 'none'] += 1
    row('type descriptors in the original (type_info vftable, ".?A" name)', len(descriptors))
    row('... with no relink storage', all_td['none'])
    row('type descriptors with a relink storage (any record)', all_td['copy'] + all_td['object'], 1970, 1970,
        "link.json: descriptor addresses, the owner's + the original's copy")
    row('... the original\'s copy in a globals.obj island', all_td['copy'],
        F['descriptors'].get("descriptor addresses: the original's copy"), 1779)
    row('... an object\'s descriptor', all_td['object'],
        F['descriptors'].get("descriptor addresses: the owner, with the original's class name"), 191)
    facts.update(vftables=vfts, placed_vftables=placed, locators=with_col, rtti_copy=copy, rtti_tds=tds,
                 type_info_vftable=tiv)

    # -- statics and COMDAT variables relaid; aliases moved ----------------------------------------------------------
    suffixed = [n for n in rec.g_symbols if SUFFIX.search(n)]
    cats = collections.Counter()
    for n in suffixed:
        base = SUFFIX.sub('', n)
        cats['guard flags (??_B)' if base.startswith('??_B') else 'function-local statics (@?N??)'
             if re.search(r'@\?[0-9A-P]+@?\?\?', base) else 'template static members (?$)' if '?$' in base
             else 'other renamed statics'] += 1
    row('globals.obj names renamed <name>$fnv<address> (statics and COMDAT variables relaid)', len(suffixed),
        None, None, 'approximation: a static keeps its own name when it is free')
    for k, v in sorted(cats.items()):
        row('... %s' % k, v)
    lay = F['layout']
    row('static variables given the original layout (link.json)', None,
        lay.get('static bss variables given the original layout', 0) + lay.get(
            'static data variables given the original layout', 0), 486)
    comdat = sum(v for k, v in lay.items() if k.startswith('external COMDAT variables'))
    row('external COMDAT variables given the original layout (link.json)', None, comdat, 37)
    row('A1.4 aliases at a copied RTTI record, given the copy (link.json)', None,
        F["placed classes given the original's RTTI hierarchy"]['aliases_given_the_copy'], 361)
    row("A1.4 aliases at a short vftable or a copy, given the original's bytes (link.json)", None,
        F["A1.4 aliases at a short vftable, given the original's bytes"], 1081,
        'docs: the baseline step\'s 1,081; final adds the 361 and the 5 plain-data vftables\' aliases')

    # -- islands -------------------------------------------------------------------------------------------------------
    g_secs = [n for va, l, n in rec.map.sections if ISLAND.match(n)]
    row('globals.obj islands in the globals map', len(rec.g_islands), F['globals']['islands'], None)
    row('... island sections in the link map', len(g_secs), None, None)
    row('... island sections in globals.obj', sum(1 for s in rec.globals_obj.sections[1:] if ISLAND.match(s.name)))
    row('globals.obj names in the globals map', len(rec.g_symbols), F['globals']['storage_names'], None)
    row('globals.obj relocations', sum(len(s.relocs) for s in rec.globals_obj.sections[1:]),
        F['globals']['relocations'], None)
    c_secs = [n for va, l, n in rec.map.sections if CODE_ISLAND.match(n)]
    cs = rec.cmap['summary']
    row('code.obj items (code_islands.json)', len(rec.c_items), cs['items'], 1993)
    row('code.obj islands (code_islands.json)', len(rec.c_island_end), cs['islands'], None)
    row('... code island sections in the link map', len(c_secs), None, None)
    row('code.obj bytes copied', sum(e - s for s, e, it in rec.c_items), cs['bytes'], 87977)
    by_cls = collections.Counter(it['cls'] for s, e, it in rec.c_items)
    for k, v in sorted(by_cls.items()):
        row('... items of class %s' % k, v)
    crt = {s.name: s for s in rec.code_obj.sections[1:] if s.name.startswith('.CRT$')}
    entries = sum(len(s.relocs) for s in crt.values())
    slots = sum(len(s.data) // 4 for s in crt.values())
    row('initialiser table entries in code.obj', entries, cs['init_entries'], 17725)
    row('initialiser table slots in code.obj', slots, None, 51144, 'docs say 51,144; the original holds 51,142 between __xc_a and __xc_z')
    thunks = sum(1 for s in rec.code_obj.sections[1:] if s.name == '.text$fnvthunk')
    row('runtime-name thunks in code.obj', thunks, cs['thunks'], 14)
    row('weak externals in aliases.obj', len(rec.weak), F['aliases'], None)
    row('/ALTERNATENAME directives in globals.obj', len(rec.alternate), None, None)

    # -- imports and listed functions -------------------------------------------------------------------------------
    o_imp, r_imp = set(tr.iat_orig), set(tr.iat_relink)
    row('imports of the relink', len(r_imp), F['checks']['imports_total']['relink'], 272)
    row('imports of the original', len(o_imp), F['checks']['imports_total']['original'], 280)
    row('imports the relink lacks', len(o_imp - r_imp), None, 8, 'spec says 8 (the docs\' net difference)')
    row('imports only the relink has', len(r_imp - o_imp), None, 1, 'docs: GetFullPathNameW')
    listed_addrs = {a for a, size, sym, src in rec.listed}
    row('listed functions (distinct addresses)', len(listed_addrs), F['listed_functions_in_image']['of'], 68655)
    row('... with a relink address in the map', len(tr.listed_rel), F['listed_functions_in_image']['functions'],
        65774)

    # -- the four known stops -----------------------------------------------------------------------------------------
    cases = []
    a = 0x011f8270
    names = [n for n in rec.g_names_at.get(a, []) if 'TaskletManager' in n]
    size = rec.g_symbols[names[0]][1] if names else None
    rels = tr.rel_of(a)
    nxt = rec.map.next_symbol(rels[0][0]) - rels[0][0] if rels else None
    cases.append(dict(case='s_TaskletManager', orig=hx(a), names=names, recorded_size=size,
                      relink=[hx(r) for r, k, l in rels], relink_extent=nxt,
                      ok=size == 0x878 and nxt is not None and nxt >= 0x878))
    a = 0x010ce838
    isl = next((x for x in rec.g_islands if x[0] <= a < x[1]), None)
    names = rec.g_names_at.get(a, [])
    run = vftable_runs(orig, [a])[a]
    cases.append(dict(case="hkpBvTreeStreamAgent's vftable", orig=hx(a), names=names,
                      recorded_size=rec.g_symbols[names[0]][1] if names else None,
                      island=[hx(isl[0]), hx(isl[1])] if isl else None, original_run_slots=run // 4,
                      ok=bool(isl) and isl[1] - a >= run and run == 56))
    a = 0x01183fd0
    stores = sorted({r for r, k, l in tr.rel_of(a)} | tr.points_by_orig.get(a, set()))
    cases.append(dict(case='TESWorldSpace descriptor', orig=hx(a), names=sorted(rec.g_names_at.get(a, [])),
                      storages=[hx(r) for r in stores], ok=len(stores) == 1))
    # vftable slots something points at: link.py's own measure is every boundary of its copies (a named address, a
    # pointer target) strictly inside a vftable run (244 in docs/link.md); code pointers are the case of launch 63
    runs = vftable_runs(orig, sorted(vfts))
    run_ranges = sorted((v, v + n) for v, n in runs.items() if n > 4)
    starts = [r[0] for r in run_ranges]

    def inside_run(v):
        i = bisect.bisect_right(starts, v) - 1
        return i >= 0 and run_ranges[i][0] < v < run_ranges[i][1]
    code_inner, all_inner = set(), set()
    for s in orig.sites:
        v = orig.u32(s)
        if v is not None and inside_run(v):
            all_inner.add(v)
            if orig.region(s) == '.text':
                code_inner.add(v)
    named_inner = {a for name, at in rec.unit_addr.items() for a in at if inside_run(a)}
    bounds_inner = all_inner | named_inner
    island_starts = {x[0] for x in rec.g_islands}
    for label, group in (('the original\'s code points at', code_inner),
                         ('anything points at or a unit names (link.py\'s measure)', bounds_inner)):
        cut = sorted(v for v in group if v in island_starts)
        covered = [v for v in group if tr.rel_of(v)]
        cases.append(dict(case='vftable slots %s' % label, count=len(group), with_a_storage=len(covered),
                          island_starting_there=len(cut), example=hx(0x010c4660),
                          example_inside=0x010c4660 in group, ok=not cut))
    facts.update(runs=runs, run_ranges=run_ranges, inner_slots=bounds_inner)
    return out, cases, facts


def print_stage1(rows, cases, log):
    log('%-92s %9s %9s %9s' % ('stage 1: count', 'records', 'link.json', 'docs'))
    for r in rows:
        f = lambda v: '' if v is None else str(v)
        log('%-92s %9s %9s %9s  %s' % (r['what'][:92], f(r['records']), f(r['link_json']), f(r['docs']), r['how']))
    for c in cases:
        log('case: %s' % json.dumps(c))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--stage', type=int, default=2, choices=(1, 2))
    ap.add_argument('--snapshot', default=SNAPSHOT)
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--units', default=UNITS)
    ap.add_argument('--out', default=OUT)
    args = ap.parse_args()
    t0 = time.time()

    def log(msg):
        print(msg, flush=True)
    orig = Img(args.image)
    relink = Img(os.path.join(args.snapshot, 'FalloutNV_relink.exe'))
    rec = Records(args.snapshot, args.units, relink, log)
    log('images read: original %d sites, relink %d sites [%.0fs]' % (len(orig.sites), len(relink.sites),
                                                                       time.time() - t0))
    tr = Translation(rec, orig, relink, log)
    log('translation: %d spans, %d named points [%.0fs]' % (len(tr.spans), len(tr.point), time.time() - t0))
    rows, cases, facts = stage1(rec, orig, relink, tr, log)
    print_stage1(rows, cases, log)
    if args.stage == 1:
        return 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
