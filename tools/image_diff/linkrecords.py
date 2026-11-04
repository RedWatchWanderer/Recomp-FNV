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

Requires: Python 3.8 (the 3.8.2 on PATH), standard library only; it imports the repository's tools/coff_lib.py (COFF
objects) and tools/x86_len.py (instruction lengths). No third-party library is used or needed.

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
from x86_len import decode_one, DecodeError                                             # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_linkrecords.json')
W3_EXPORT = TOOLCHAIN + '/ghidra_relink/export'         # W3's Ghidra analyses of both programs (read-only)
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
                a = int(fn['address'], 16)
                self.listed.append((a, fn['size'], fn['symbol'], u['source']))
                self.unit_addr[fn['symbol']].add(a)         # a unit's listing binds its name too
                self.unit_of_name.setdefault(fn['symbol'], u['source'])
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


# -- shapes and sizes --------------------------------------------------------------------------------------------------
SCALAR = {'C': 1, 'D': 1, 'E': 1, '_N': 1, 'F': 2, 'G': 2, 'H': 4, 'I': 4, 'J': 4, 'K': 4, 'M': 4, 'W4': 4,
          'P': 4, 'Q': 4, 'N': 8, 'O': 8, '_J': 8, '_K': 8}
MANGLED_VARIABLE = re.compile(r'@@3(_N|_J|_K|W4|[CDEFGHIJKMNOPQ])')
REAL = re.compile(r'^__(real|xmm)@([0-9a-f]+)$')


def mangled_size(name):
    """The size of a variable from its decorated name when the type is a scalar, a pointer or an SSE vector; None
    otherwise (a char may be the first of an array: the C string rule decides those)."""
    m = REAL.match(name)
    if m:
        return len(m.group(2)) // 2
    if re.search(r'@@3[TU]__m128[di]?@@', name):
        return 16
    m = MANGLED_VARIABLE.search(name)
    return SCALAR.get(m.group(1)) if m else None


def code_shape(img, a, n, code):
    """n bytes at a with every base-relocated dword and (for code) every rel32 branch field zeroed: what two copies
    of one function or table share whatever their addresses."""
    raw = img.read(a, n + 16) or img.read(a, n)     # decoding needs the whole of the last instruction
    if raw is None:
        return None
    out = bytearray(raw)
    for s in img.sites_in(a - 3, a + n):
        for i in range(max(0, s - a), min(len(out), s - a + 4)):
            out[i] = 0
    if code:
        i = 0
        try:
            while i < n:
                ln, br = decode_one(raw, i)
                if br and br[1] == 4:
                    out[i + br[0]:i + br[0] + 4] = bytes(4)
                i += ln
        except (DecodeError, IndexError):
            pass
    return bytes(out[:n])


def same_code_shape(orig, a, relink, va, n):
    code = orig.region(a) == '.text'
    if code != (relink.region(va) == '.text'):
        return False
    x, y = code_shape(orig, a, n, code), code_shape(relink, va, n, code)
    return x is not None and x == y


def c_string_length(img, a, limit=1024):
    """Bytes of the C string at a with its terminator, when the bytes there are one (printable, no pointer)."""
    raw = img.read(a, limit) or b''
    z = raw.find(b'\0')
    if z < 1 or any(not (32 <= c < 127 or c in (9, 10, 13)) for c in raw[:z]) or img.sites_in(a - 3, a + z + 1):
        return None
    return z + 1


def string_tail(img, a):
    """a points at the terminator of a C string (an empty string the compiler shares with a longer one's tail)."""
    raw = img.read(a - 1, 2) or b''
    return len(raw) == 2 and raw[1] == 0 and 32 <= raw[0] < 127 and a not in img.site_set


# -- the original's items, from the original and the units' names (not from the link's model) ----------------------------
def original_vftable_starts(rec, orig):
    """Every vftable of the original: each one a locator precedes (slot -1 points at a complete-object locator and
    slot 0 at code), every address a unit names ??_7, the RTTI work list's and the 5 plain-data ones."""
    out = set()
    for s in orig.sites:
        if orig.region(s) != '.rdata':
            continue
        col = orig.u32(s)
        if col is None or orig.region(col) != '.rdata' or orig.u32(col) != 0:
            continue
        td = orig.u32(col + 12)
        if td is None or (orig.read(td + 8, 3) or b'') != b'.?A':
            continue
        if s + 4 in orig.site_set and orig.region(orig.u32(s + 4)) == '.text':
            out.add(s + 4)
    out |= {a for n, at in rec.unit_addr.items() if n.startswith('??_7') for a in at}
    out |= {int(c['vftable'], 16) for c in rec.worklist['classes']}
    out |= set(PLAIN_DATA_VFTABLES)
    return out


PLAIN_DATA_VFTABLES = (0x0101ca98, 0x01075794, 0x010cb864, 0x010ce838, 0x010e33dc)   # docs/link.md, launch 57


class Boundaries:
    """Where the original's items start: every address a unit names, every listed function's start and end, every
    address a pointer of the original holds (its base relocations), the vftables and their locator slots, the
    sections, the directories, the TLS template and the initialiser tables. A vftable run (consecutive slots holding
    pointers into code) is one item: an address inside one ends nothing unless another vftable starts there. An
    item's extent is the gap to the next boundary (the spec's definition)."""

    def __init__(self, rec, orig, vft_starts, extra=(), pointers=True):
        self.orig = orig
        b = set()
        for name, at in rec.unit_addr.items():
            b |= at
        for a, size, sym, src in rec.listed:
            b.update((a, a + size))
        if pointers:                    # (the coarse set: named items only, as code indexes into them)
            for s in orig.sites:
                v = orig.u32(s)
                if v is not None and orig.section(v) is not None:
                    b.add(v)
        for sec in orig.sections:
            b.update((sec['lo'], sec['hi']))
        for index in (1, 6, 9, 12):             # IMPORT, DEBUG, TLS, IAT
            va, size = orig.directory(index)
            if va:
                b.update((va, va + size))
        t = orig.tls()
        if t:
            b.update((t['start'], t['end'], t['index'], t['callbacks_table']))
        b |= set(extra)
        # type descriptors are items of their own (the type_info vftable pointer, the spare field, the name), even
        # the ones nothing points at: the runtime's type_info vftable is the first field most descriptors that
        # locators name share
        tds = collections.Counter()
        for s in orig.sites:
            col = orig.u32(s)
            if orig.region(s) == '.rdata' and col and orig.region(col) == '.rdata' and orig.u32(col) == 0:
                td = orig.u32(col + 12)
                if td and (orig.read(td + 8, 3) or b'') == b'.?A':
                    tds[orig.u32(td)] += 1
        self.tiv = tds.most_common(1)[0][0] if tds else None
        self.descriptors = set(original_descriptors(orig, self.tiv)) if self.tiv else set()
        for d in self.descriptors:
            b.update((d, d + 8 + len(orig.cstr(d + 8, 512)) + 1))
        # the sizes the units' decorated names give each address (a float, a pointer, a bool...)
        self.named_size = {}
        for name, at in rec.unit_addr.items():
            n = mangled_size(name)
            if n:
                for a in at:
                    self.named_size[a] = max(self.named_size.get(a, 0), n)
        self.vft_starts = set(vft_starts)
        self.own_run = {}
        for v in vft_starts:
            b.update((v, v - 4))
        raw = []
        for v in sorted(vft_starts):
            n = 0
            while v + n in orig.site_set and orig.region(orig.u32(v + n)) == '.text':
                n += 4
            self.own_run[v] = n
            if n:
                b.add(v + n)                # a vftable ends where its code pointers end
            if n > 4:
                raw.append((v, v + n))
        runs = []
        for lo, hi in raw:
            if runs and lo < runs[-1][1]:
                runs[-1][1] = max(runs[-1][1], hi)
            else:
                runs.append([lo, hi])
        self.runs = runs
        self.run_lo = [r[0] for r in runs]
        self.inner_removed = {x for x in b if self.inside_run(x) and x not in self.vft_starts}
        self.bounds = sorted(b - self.inner_removed)

    def inside_run(self, a):
        i = bisect.bisect_right(self.run_lo, a) - 1
        return i >= 0 and self.runs[i][0] < a < self.runs[i][1]

    def run_of(self, a):
        i = bisect.bisect_right(self.run_lo, a) - 1
        return tuple(self.runs[i]) if i >= 0 and self.runs[i][0] <= a < self.runs[i][1] else None

    def next(self, a):
        i = bisect.bisect_right(self.bounds, a)
        return self.bounds[i] if i < len(self.bounds) else a + 4

    def item(self, a):
        """(start, end) of the original item holding a."""
        i = bisect.bisect_right(self.bounds, a) - 1
        lo = self.bounds[i] if i >= 0 else a
        return lo, self.next(a)

    def is_start(self, a):
        i = bisect.bisect_left(self.bounds, a)
        return i < len(self.bounds) and self.bounds[i] == a

    def natural(self, a, name=None):
        """The size the original's own content gives the item at a, when it gives one: a descriptor (header and
        name), a vftable (to the next vftable or the end of its code pointers), a scalar by its decorated name, a C
        string with its terminator. Never more than the item's extent."""
        ext = self.next(a) - a
        n = None
        size = (mangled_size(name) if name else None) or self.named_size.get(a)
        if a in self.descriptors:
            n = 8 + len(self.orig.cstr(a + 8, 512)) + 1
        elif a in self.vft_starts and self.own_run.get(a):
            n = self.own_run[a]
        elif size and size > 1:
            n = size
        elif self.orig.region(a) in ('.rdata', '.data'):
            n = c_string_length(self.orig, a, min(ext, 1024)) or size
        return min(n, ext) if n else None


# -- the translation between the two images, from the records alone ------------------------------------------------------
class Translation:
    """Spans (original lo, hi) <-> relink lo, each with its provenance in the records.

    rel_of(a)   every relink address the records give original address a (several: the one-storage check)
    orig_of(r)  the original address relink address r stands for (relink storages do not overlap)"""

    def __init__(self, rec, orig, relink, log, bounds=None):
        self.rec, self.orig, self.relink, self.log = rec, orig, relink, log
        self.bounds = bounds
        self.spans = []             # [orig lo, orig hi, relink lo, kind, label]
        self.conflicts = []         # (relink address, original addresses, names): one storage, two identities
        self.unplaced = collections.Counter()
        self._islands()
        self._code_islands()
        self._listed()
        self._imports()
        self._named()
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
        self.runtime_names = []         # (name, original address, relink address, why): recipe names kept out
        game_code = set(self.listed_rel) | {s for s, e, it in rec.c_items}
        import_of_slot = {slot: key for key, slot in self.iat_relink.items()}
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
            if a is not None and how == 'units' and obj.lower().endswith('.dll'):
                # an import: its IAT slot stands for the original's slot of the same import (the import directories
                # pair them: the 'iat' spans), its thunk (jmp [slot]) for the original's thunk through that slot; a
                # unit binding it elsewhere calls another API
                if self.relink.region(va) == '.text':
                    ro, oo = self.relink.read(va, 6), self.orig.read(a, 6)
                    key = import_of_slot.get(struct.unpack_from('<I', ro, 2)[0]) if ro and ro[:2] == b'\xff\x25' \
                        else None
                    if key and oo and oo[:2] == b'\xff\x25' and self.iat_orig.get(key) == \
                            struct.unpack_from('<I', oo, 2)[0]:
                        self.point.append((a, va, name, obj, 'import thunk'))
                    else:
                        self.runtime_names.append((name, a, va, 'the thunk of another import'))
                    continue
                key = import_of_slot.get(va)
                if key is None or self.iat_orig.get(key) != a:
                    self.runtime_names.append((name, a, va, 'the IAT slot of another import'))
                continue
            if a is not None and how == 'units' and ':' in obj:
                # a runtime library's own definition: the recipe's names for runtime code are hints (findings 11:
                # _memmove is bound to memcpy, _floor and __mbsicmp to game functions), so the library's function
                # stands for a only when a is no game code and the two have one shape (relocated fields aside)
                why = 'a game function' if a in game_code else None
                n = min(16, (rec.map.next_symbol(va) or va + 16) - va)
                if self.bounds is not None:
                    n = min(n, self.bounds.next(a) - a)
                if why is None and not same_code_shape(self.orig, a, self.relink, va, max(n, 1)):
                    why = 'other code' if self.orig.region(a) == '.text' else 'other data'
                if why:
                    self.runtime_names.append((name, a, va, why))
                    continue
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
        self.point_extent = {}
        for a, va, name, obj, how in self.point:
            sp = self._rspan(va)
            if sp is not None:
                if sp[2] + va - sp[0] != a and how != 'binding':
                    self.conflicts.append((va, (sp[2] + va - sp[0], a), (sp[4], name), 'inside a span'))
                continue
            nxt = self.rec.map.next_symbol(va) or va + 4
            hi = nxt
            if self.bounds is not None:     # a kept item stands for the original only to the original item's end
                hi = min(nxt, va + max(self.bounds.next(a) - a, 1))
                nat = self.bounds.natural(a, name) if self.orig.region(a) != '.text' else None
                if nat:                     # ... and only as far as its own content goes (the map lists no data
                    hi = min(hi, va + nat)  # statics: the next symbol can lie past an unnamed neighbour)
            if how == 'thunk':              # a jmp to the game's function: it stands for that address, nothing more
                hi = va + 1
            else:
                self.point_extent[va] = nxt - va
            extra.append((va, hi, a, 'named', name, how))
        extra.sort()
        merged = []
        for x in extra:
            if merged and merged[-1][0] == x[0]:
                if merged[-1][2] != x[2] and 'binding' not in (merged[-1][5], x[5]):
                    self.conflicts.append((x[0], (merged[-1][2], x[2]), (merged[-1][4], x[4]), 'one relink address'))
                continue                # several names at one relink address: one storage
            if merged and merged[-1][1] > x[0]:
                merged[-1] = (merged[-1][0], x[0]) + merged[-1][2:]
            merged.append(x)
        merged = [x[:5] for x in merged]
        rs = sorted(rs + merged)
        self.r_lo = [x[0] for x in rs]
        self.r_spans = rs
        # original side: every span and point, several per address allowed
        os_ = [(lo, hi, rlo, kind, label) for lo, hi, rlo, kind, label in self.spans]
        os_ += [(a, a + (rhi - rlo), rlo, kind, label) for rlo, rhi, a, kind, label in merged]
        os_.sort()
        self.o_spans = os_
        self.o_lo = [x[0] for x in os_]
        self.o_pages = collections.defaultdict(list)       # 4 KB page -> spans touching it (they may overlap)
        for i, (lo, hi, rlo, kind, label) in enumerate(os_):
            for page in range(lo >> 12, ((hi - 1) >> 12) + 1):
                self.o_pages[page].append(i)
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

    def origs_of(self, r):
        """Every original address relink address r stands for: several when link.exe's /OPT:ICF folded identical
        functions into one body (each listed function keeps its span at the shared address)."""
        i = bisect.bisect_right(self.r_lo, r) - 1
        out = []
        if i < 0:
            return out
        rlo = self.r_spans[i][0]
        while i >= 0 and self.r_spans[i][0] == rlo:
            lo, hi, olo = self.r_spans[i][:3]
            if r < hi:
                out.append(olo + r - lo)
            i -= 1
        return out

    def span_of_relink(self, r):
        return self._rspan(r)

    def rel_of(self, a):
        """Every relink address the records give original address a: [(relink address, kind, label)]."""
        out = []
        for i in self.o_pages.get(a >> 12, ()):
            lo, hi, rlo, kind, label = self.o_spans[i]
            if lo <= a < hi:
                out.append((rlo + a - lo, kind, label))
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
    facts.update(runs=runs, run_ranges=run_ranges, inner_slots=bounds_inner, code_inner=code_inner)
    return out, cases, facts


# -- stage 2: the invariants -------------------------------------------------------------------------------------------
SEVERITY_ORDER = {'stop': 0, 'debt': 1, 'note': 2}
CLASS_ORDER = {'C': 0, 'D': 1, 'A': 2, 'B': 3, 'F': 4, 'E': 5}


class Findings:
    """The universe of items (one per original address) and what each check found there."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.items = {}
        self.stats = collections.OrderedDict()

    def item(self, a, **fields):
        it = self.items.get(a)
        if it is None:
            it = self.items[a] = dict(orig=a, name=None, kind=None, unit=None, orig_size=None, relink_addr=None,
                                      relink_size=None, findings=[], checks=set())
        for k, v in fields.items():
            if v is not None and it.get(k) is None:
                it[k] = v
        return it

    def ok(self, a, check, **fields):
        self.item(a, **fields)['checks'].add(check)

    def add(self, a, cls, severity, detail, check, offset=0, **fields):
        """A finding at offset bytes into the item at a (-4: a vftable's slot -1)."""
        it = self.item(a, **fields)
        it['checks'].add(check)
        it['findings'].append((cls, severity, detail, check, offset))

    def count(self, check, key, n=1):
        self.stats.setdefault(check, collections.Counter())[key] += n


class Context:
    def __init__(self, rec, orig, relink, tr, bounds, coarse, facts, log):
        self.rec, self.orig, self.relink, self.tr, self.B, self.Bc = rec, orig, relink, tr, bounds, coarse
        self.facts, self.log = facts, log
        self.trap = rec.map.by_name['_fnv_unreachable'][0]
        self.tiv = facts['type_info_vftable']
        self.descriptors = set(original_descriptors(orig, self.tiv))
        self.relink_targets = collections.Counter(relink.u32(s) for s in relink.sites)
        self.iat_slots = {slot: key for key, slot in tr.iat_orig.items()}
        va, size = orig.directory(12)
        self.iat_lo, self.iat_hi = (va, va + size) if va else (0, 0)
        self.runtime_objects = {name for va2, name, obj, fn, seg in rec.map.publics if ':' in obj}
        self.listed_at = {}
        for a, size, sym, src in rec.listed:
            self.listed_at.setdefault(a, (size, sym, src))
        self.c_item_at = {s: (e, it) for s, e, it in rec.c_items}
        self.c_starts = [s for s, e, it in rec.c_items]
        self.memo = {}
        self._refs = None

    def refs_to(self, q):
        """The relink's base-relocated sites that hold q."""
        if self._refs is None:
            self._refs = collections.defaultdict(list)
            for s in self.relink.sites:
                self._refs[self.relink.u32(s)].append(s)
        return self._refs.get(q, ())

    def code_item(self, a):
        i = bisect.bisect_right(self.c_starts, a) - 1
        if i >= 0:
            s = self.c_starts[i]
            e, it = self.c_item_at[s]
            if s <= a < e:
                return s, e, it
        return None

    def kind(self, a):
        """The spec's kind for an original address."""
        o = self.orig
        if a in self.iat_slots:
            return 'iat'
        region = o.region(a)
        if region == '.text':
            return 'island' if self.code_item(a) and a not in self.listed_at else 'function'
        if region == '.tls':
            return 'tls'
        if a in self.B.vft_starts:
            return 'vftable'
        if a in self.descriptors:
            return 'descriptor'
        if a in self.facts['rtti_copy']:
            return 'rtti'
        it = self.facts.get('inittab')
        if it and it[0] <= a < it[1]:
            return 'inittab'
        raw = o.read(a, 64) or b''
        z = raw.find(b'\0')
        if z >= 2 and all(32 <= c < 127 or c in (9, 10, 13) for c in raw[:z]) and a not in o.site_set:
            return 'string'
        lo, hi = self.B.item(a)
        if len(o.sites_in(a, hi)) >= 2:
            return 'table'
        return 'data'

    def name_at(self, a):
        names = self.rec.g_names_at.get(a)
        if names:
            return sorted(names, key=lambda n: (n.startswith(('_fnv_', '?DAT_', '_DAT_')), len(n)))[0]
        if a in self.listed_at:
            return self.listed_at[a][1]
        if a in self.iat_slots:
            return '%s!%s' % self.iat_slots[a]
        return None

    def unit_of(self, a):
        if a in self.listed_at:
            return self.listed_at[a][2]
        return None


def same_pointer(ctx, po, pr, depth):
    """A pointer field of the original (po) and the relink's at the same place (pr) reach the same thing."""
    o, r, tr = ctx.orig, ctx.relink, ctx.tr
    us = tr.origs_of(pr)
    if po in us:
        return True
    if o.region(po) == '.text':
        if r.region(pr) != '.text':
            return False            # code in the original, data in the relink
        if us and any(code_same(ctx, po, x) for x in us):
            return True
        va, name = ctx.rec.map.symbol_at_or_before(pr)
        if name in ctx.runtime_objects and same_code_shape(o, po, r, pr, 16):
            return True
        return False if us else None
    if r.region(pr) == '.text':
        return False                # data in the original, code in the relink
    if depth <= 0:
        return None
    return same_content(ctx, po, pr, depth - 1)


def first_difference(ctx, v_o, v_r, depth=3):
    """Where the relink's bytes at v_r first differ from the original's item at v_o (to the end of the original's
    item, at most 256 bytes): (offset or None when they agree, bytes compared); (None, 0) when the content says
    nothing (zeros, code, an IAT slot the loader fills, unreadable). Pointer fields must be pointers in both and
    reach the same thing (same_pointer)."""
    key = ('diff', v_o, v_r, depth)
    if key in ctx.memo:
        return ctx.memo[key]
    ctx.memo[key] = (None, 0)           # cycles: undecided
    o, r = ctx.orig, ctx.relink
    res = (None, 0)
    if ctx.iat_lo <= v_o < ctx.iat_hi:  # an IAT slot holds what the loader writes, not its bytes on disk
        return res
    if string_tail(o, v_o) and (r.read(v_r, 1) == b'\0'):
        ctx.memo[key] = (None, 1)       # two empty strings
        return ctx.memo[key]
    if o.region(v_o) not in ('.text', None) and r.region(v_r) is not None:
        lo, hi = ctx.B.item(v_o)
        n = ctx.B.natural(v_o, ctx.name_at(v_o)) or max(4, min(hi, v_o + 256) - v_o)
        ob, rb = o.read(v_o, n), r.read(v_r, n)
        if ob and rb and any(ob):
            res = (None, n)
            i = 0
            while i < n:
                so, sr = (v_o + i) in o.site_set, (v_r + i) in r.site_set
                if so != sr:
                    res = (i, n)
                    break
                if so:
                    if same_pointer(ctx, o.u32(v_o + i), r.u32(v_r + i), depth) is False:
                        res = (i, n)
                        break
                    i += 4
                    continue
                if ob[i] != rb[i]:
                    res = (i, n)
                    break
                i += 1
    ctx.memo[key] = res
    return res


def same_content(ctx, v_o, v_r, depth=3):
    """True when the relink holds at v_r the original's item at v_o, False when it differs, None when the content
    says nothing."""
    off, n = first_difference(ctx, v_o, v_r, depth)
    if not n:
        return None
    return off is None


def normalized_code(img, a, n):
    """The bytes of the code at a, n long, with every branch that leaves [a, a + n) written as its absolute target:
    two functions with the same normalized bytes do the same thing wherever they sit (what /OPT:ICF folds)."""
    code = img.read(a, n)
    if code is None:
        return None
    out = bytearray(code)
    i = 0
    try:
        while i < n:
            ln, br = decode_one(code, i)
            if br:
                off, size = br
                disp = int.from_bytes(code[i + off:i + off + size], 'little', signed=True)
                t = a + i + ln + disp
                if not a <= t < a + n:
                    out[i + off:i + off + size] = (t & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')
            i += ln
    except (DecodeError, IndexError):
        return None
    return bytes(out)


def through_relink(ctx, code, a, n):
    """normalized_code's bytes with every absolute target (a branch out of the function, a relocated pointer) written
    as the relink address that stands for it: two functions whose callees the relink folded into one compare equal
    here (link.exe's /OPT:ICF folds in rounds, so callers of folded callees fold too)."""
    o, tr = ctx.orig, ctx.tr
    out = bytearray(code)
    raw = o.read(a, n)
    i = 0
    try:
        while i < n:
            ln, br = decode_one(raw, i)
            if br and br[1] == 4:
                off = i + br[0]
                t = struct.unpack_from('<I', code, off)[0]
                rel = tr.rel_of(t)
                if rel:
                    struct.pack_into('<I', out, off, min(x[0] for x in rel))
            i += ln
    except (DecodeError, IndexError):
        return None
    for s in o.sites_in(a, a + n - 3):
        v = o.u32(s)
        rel = tr.rel_of(v)
        if rel:
            struct.pack_into('<I', out, s - a, min(x[0] for x in rel))
    return bytes(out)


def code_same(ctx, a, b):
    """The original's functions at a and b (listed, of one size) do the same thing: what /OPT:ICF folds, directly
    or once the relink has folded what they call."""
    key = ('code', min(a, b), max(a, b))
    if key not in ctx.memo:
        n = ctx.listed_at.get(a, (None,))[0]
        m = ctx.listed_at.get(b, (None,))[0]
        same = False
        if n and n == m:
            x, y = normalized_code(ctx.orig, a, n), normalized_code(ctx.orig, b, n)
            same = x is not None and x == y
            if not same and x is not None and y is not None:
                x2, y2 = through_relink(ctx, x, a, n), through_relink(ctx, y, b, n)
                same = x2 is not None and x2 == y2
        ctx.memo[key] = same
    return ctx.memo[key]


def content_severity(ctx, v_o, v_r):
    """A content difference is a stop inside the original item's own size (a descriptor, a vftable, a scalar by its
    decorated name, a string) or in its first 4 bytes; past the first scalar of an item of unknown size it is a
    note (the code may read only that scalar)."""
    off, n = first_difference(ctx, v_o, v_r)
    if ctx.B.natural(v_o, ctx.name_at(v_o)) is not None or (off is not None and off < 4):
        return 'stop'
    return 'note'


def judge(ctx, v_o, v_r):
    """(class or None, why, severity) for a relink pointer v_r where the original's pointer is v_o."""
    if v_r == ctx.trap:
        return 'D', 'the trap', 'stop' if ctx.orig.region(v_o) == '.text' else 'note'
    us = ctx.tr.origs_of(v_r)
    if v_o in us:
        sp = ctx.tr.span_of_relink(v_r)
        if sp is not None and sp[3] == 'named' and ctx.orig.region(v_o) in ('.rdata', '.data') and \
                same_content(ctx, v_o, v_r) is False:
            # a record names this storage for the original's address, but it holds other bytes (a literal the
            # decomp spells as another value: 200.0 where the original reads 256.0)
            return 'B', 'identity by the records, other bytes', content_severity(ctx, v_o, v_r)
        return None, 'identity', None
    u = us[0] if us else None
    if u is not None and ctx.orig.region(v_o) == '.text' and any(code_same(ctx, v_o, x) for x in us):
        return None, 'identical code (folded by /OPT:ICF)', None
    if ctx.orig.region(v_o) == '.text' and ctx.relink.region(v_r) == '.text':
        va, name = ctx.rec.map.symbol_at_or_before(v_r)
        if name in ctx.runtime_objects and same_code_shape(ctx.orig, v_o, ctx.relink, v_r, 16):
            # the runtime's own function: libcmt has several with one body (memcpy and memmove), and the
            # recipe's names for them are hints; the same code, relocated fields aside, is the same function
            return None, 'the same runtime code', None
    same = same_content(ctx, v_o, v_r)
    if u is None:
        if same:
            return None, 'content (no record names the relink target)', None
        if same is None:
            return None, 'unverified (no record names the relink target)', None
        return 'B', 'other content (no record names the relink target)', content_severity(ctx, v_o, v_r)
    if same:
        return None, 'content (another original address with the same bytes)', None
    if ctx.orig.region(v_o) == '.text' and ctx.orig.region(u) == '.text':
        return 'C', 'other code', 'stop'
    return 'C', 'other storage', content_severity(ctx, v_o, v_r) if same is False else 'stop'


def describe(ctx, r):
    va, name = ctx.rec.map.symbol_at_or_before(r)
    if va is None:
        return hx(r)
    return '%s%s' % (name[:60], '' if va == r else '+0x%x' % (r - va))


def check_pointers(ctx, F):
    """Every relocated field of a translated storage (island, code island, listed function, kept item) against the
    original's field at the same place: the relink's pointer must reach the storage that stands for the original's
    target (identity by the records, else the same content), never the trap where the original points at code,
    never a number where the original has an address or the reverse."""
    o, r, tr, B = ctx.orig, ctx.relink, ctx.tr, ctx.B
    ck = 'pointers'
    for s_r in r.sites:
        sp = tr.span_of_relink(s_r)
        if sp is None:
            F.count(ck, 'relink sites outside every translated storage')
            continue
        rlo, rhi, olo, kind, label = sp
        if kind == 'named' and label in ctx.runtime_objects:
            F.count(ck, 'relink sites inside the runtime libraries\' own items (stock code and data)')
            continue
        s_o = olo + s_r - rlo
        v_r = r.u32(s_r)
        holder = B.item(s_o)[0]
        if s_o not in o.site_set:
            F.count(ck, 'B: relocated in the relink, a number in the original')
            F.add(holder, 'B', 'stop', 'the relink relocates the field at %s (%s, now %s) where the original holds the '
                  'number %s' % (hx(s_o), kind, describe(ctx, v_r), hx(o.u32(s_o))), ck, offset=s_o - holder)
            continue
        v_o = o.u32(s_o)
        cls, why, sev = judge(ctx, v_o, v_r)
        F.count(ck, why if cls is None else '%s (%s %s)' % (why, cls, sev))
        target = B.item(v_o)[0] if o.region(v_o) != '.text' else v_o
        if cls is None:
            F.ok(target, ck)
            continue
        if cls == 'D':
            F.add(target, 'D', sev, 'the field at %s (%s) points at _fnv_unreachable where the original points at %s'
                  % (hx(s_o), kind, hx(v_o)), ck, offset=v_o - target)
            continue
        if cls == 'B':
            off, n = first_difference(ctx, v_o, v_r)
            F.add(target, 'B', sev, 'the field at %s (%s %s) reaches %s, %s, which holds other bytes than the '
                  'original\'s item at %s (from byte %s of %d)' % (
                      hx(s_o), kind, label[:40], describe(ctx, v_r), 'the storage the records give that address'
                      if v_o in tr.origs_of(v_r) else 'a storage no record names', hx(v_o), off, n), ck,
                  offset=v_o - target)
            continue
        F.add(target, cls, sev, 'the field at %s (%s %s) reaches %s (original %s) where the original points at %s'
              % (hx(s_o), kind, label[:40], describe(ctx, v_r), hx(tr.orig_of(v_r)), hx(v_o)), ck,
              offset=v_o - target)
    # the reverse: a pointer of the original where the relink's storage holds a number
    for lo, hi, rlo, kind, label in tr.o_spans:
        for s in o.sites_in(lo, hi - 3):
            q = rlo + s - lo
            if q in r.site_set:
                continue
            F.count(ck, 'an address in the original, a number in the relink')
            v = r.u32(q)
            holder = B.item(s)[0]
            F.add(holder, 'D' if not v else 'B', 'stop' if kind != 'named' else 'note',
                  'the original relocates the field at %s (a pointer to %s); the relink (%s %s) holds %s, unrelocated'
                  % (hx(s), hx(o.u32(s)), kind, label[:40], hx(v)), ck, offset=s - holder)


def check_extents(ctx, F):
    """Every copy covers the original item it holds: an island (globals.obj or code.obj) must not end inside an
    original item, and a kept object item must not be shorter than the original's (to the next original boundary;
    an all-zero tail of at most 15 bytes is alignment)."""
    o, r, tr, B = ctx.orig, ctx.relink, ctx.tr, ctx.B
    ck = 'extents'
    island_starts = {s for s, e, kind, origin in ctx.rec.g_islands}

    def tail_kind(e, x):
        raw = o.read(e, x - e) or b''
        return ('zeros' if not any(raw) else 'bytes'), len(o.sites_in(e, x))
    for s, e, kind, origin in ctx.rec.g_islands:
        first = B.item(s)[0]
        if first < s and first not in island_starts:
            # the island starts inside an original item whose head is elsewhere
            heads = [x for x, k, l in tr.rel_of(first)]
            F.count(ck, 'islands starting inside an original item')
            F.add(s, 'A', 'note', 'the island %s..%s starts inside the original item at %s (its head %s)' % (
                hx(s), hx(e), hx(first), 'has a storage of its own' if heads else 'has no storage'), ck)
        last = B.item(e - 1)[0]
        x = B.next(e - 1)
        if x <= e:
            F.ok(s, ck)
            continue
        nat = B.natural(last, ctx.name_at(last))
        if nat and last + nat <= e:         # the item's own content ends inside the island (a string, a scalar)
            F.ok(s, ck)
            continue
        t, sites = tail_kind(e, x)
        va, length, base = tr.island_rel[s]
        if any(c[0] == va + e - base for c in tr.rel_of(e)):     # the relink continues the item right after
            F.ok(s, ck)
            continue
        if t == 'zeros' and x - e <= 15 and not sites:
            F.count(ck, 'islands ending in alignment padding')
            F.ok(s, ck)
            continue
        writable = kind in ('data', 'bss')
        sev = 'stop' if sites or (writable and x - e > 15) or (t == 'bytes' and kind in ('rdata', 'const')) else 'note'
        F.count(ck, 'islands ending inside an original item')
        F.add(last, 'A', sev, 'the %s island %s..%s ends inside the original item %s..%s: %d bytes (%s, %d '
              'pointers) are not copied' % (kind, hx(s), hx(e), hx(last), hx(x), x - e, t, sites), ck,
              offset=e - last, orig_size=x - last)
    for s, e, it in ctx.rec.c_items:
        x = B.next(s)
        nxt_code = x
        if nxt_code >= e:
            raw = o.read(e, max(0, nxt_code - e)) or b''
            if nxt_code > e and raw and any(c not in (0xcc, 0x90) for c in raw):
                F.count(ck, 'code items ending before the next original boundary (not padding)')
                F.add(s, 'A', 'note', 'the code.obj item %s..%s (%s) ends %d bytes before the next original boundary '
                      '%s, and those bytes are not padding' % (hx(s), hx(e), it['cls'], nxt_code - e, hx(nxt_code)), ck,
                      offset=e - s)
            else:
                F.ok(s, ck)
        else:
            F.ok(s, ck)
    for va, ext in tr.point_extent.items():
        sp = tr.span_of_relink(va)
        if sp is None or sp[3] != 'named' or o.region(sp[2]) in ('.text', None):
            continue                        # (code: a function's map symbols say nothing about its extent)
        a = sp[2]
        obj_name = sp[4]
        x = a + (B.natural(a, obj_name) or B.next(a) - a)
        if a + ext >= x:
            F.ok(a, ck)
            continue
        t, sites = tail_kind(a + ext, x)
        if t == 'zeros' and x - a - ext <= 15 and not sites:
            F.ok(a, ck)
            continue
        F.count(ck, 'kept object items shorter than the original item')
        F.add(a, 'A', 'stop' if sites else 'note', 'the relink keeps %s at %s with %d bytes before the next symbol, '
              'where the original item runs %d bytes (%s, %d pointers past the relink storage)' % (
                  obj_name[:60], hx(va), ext, x - a, t, sites), ck, offset=ext, relink_addr=va, relink_size=ext,
              orig_size=x - a)


def check_bindings(ctx, F):
    """globals.obj's and code.obj's own relocations: each binds a pointer of the original to a name + addend. The
    name's own storage must hold the original address the pointer reaches: the addend inside the relink storage of
    that name, the name standing for the item that owns the target (named boundaries, not pointer targets), and
    the name's address by the other records (units, globals map) the same as the binding's."""
    rec, o, tr, Bc = ctx.rec, ctx.orig, ctx.tr, ctx.Bc
    ck = 'bindings'
    indep = collections.defaultdict(set)
    for a, va, name, obj, how in tr.point:
        if how != 'binding':
            indep[name].add(a)
    for name, at in tr.binding_addr.items():
        if len(at) > 1:
            F.count(ck, 'names bound to several original addresses')
            for a in sorted(at):
                F.add(a, 'C', 'stop', 'globals.obj/code.obj bind %s to %d original addresses (%s)' % (
                    name[:60], len(at), ', '.join(hx(x) for x in sorted(at)[:4])), ck)
    for name, a, site, obj, typ in rec.bindings(o):
        hit = rec.map.by_name.get(name)
        v = (o.u32(site) if typ == coff_lib.DIR32 else None)
        if hit is None:
            F.count(ck, 'bound names the map lacks')
            continue
        if indep.get(name) and a not in indep[name]:
            F.count(ck, 'bound name standing for another address')
            F.add(a, 'C', 'stop', '%s binds %s at %s for %s, but the records place %s at %s' % (
                obj, name[:60], hx(site), hx(a), name[:40], ', '.join(hx(x) for x in sorted(indep[name])[:3])), ck)
            continue
        if v is None:
            F.count(ck, 'rel32 bindings, consistent')
            continue
        k = (v - a) & 0xffffffff
        if k == 0:
            F.count(ck, 'bindings at a name, consistent')
            continue
        sp = tr.span_of_relink(hit[0])
        if sp is not None and sp[3] != 'named':         # an island or a listed function: to its end
            ext = sp[1] - hit[0]
        else:
            ext = tr.point_extent.get(hit[0]) or (rec.map.next_symbol(hit[0]) or hit[0] + 4) - hit[0]
        lo_c = Bc.item(v)[0]
        if k >= ext:
            F.count(ck, 'bindings past the end of the named storage')
            F.add(v, 'C', 'stop', 'the pointer at %s is bound as %s + 0x%x, past that storage\'s %d bytes in the '
                  'relink' % (hx(site), name[:60], k, ext), ck)
        elif a < lo_c:
            F.count(ck, 'bindings into another named original item')
            F.add(v, 'C', 'note', 'the pointer at %s is bound as %s + 0x%x, but %s starts a named item of its own' % (
                hx(site), name[:60], k, hx(lo_c)), ck)
        else:
            F.count(ck, 'bindings inside a named item, consistent')


def check_locators(ctx, F):
    """The RTTI locator at slot -1 of every placed vftable the original gives one: the relink's slot -1 must point at
    the copy of the original's locator (or a locator with the original's class name and offset). The rule for every
    copy, whichever link rule made it: a vftable copy carries its slot -1 when the original has a locator there.
    Where it does not, the severity is the evidence: code of the original that names the class's type descriptor or
    locator (a dynamic_cast or typeid target) makes it a stop; none, a note of the kind of the classes without RTTI."""
    o, r, tr = ctx.orig, ctx.relink, ctx.tr
    ck = 'locators'
    code_refs = collections.Counter(o.u32(s) for s in o.sites if o.region(s) == '.text')
    ctx.locator_verdicts = []           # (original vftable, relink storage, verdict): W3's second column
    for v in sorted(ctx.facts['vftables']):
        storages = sorted({x for x, k, l in tr.rel_of(v)} | tr.points_by_orig.get(v, set()))
        col = ctx.facts['locators'].get(v)
        name = ctx.facts['vftables'].get(v)
        plain = ' (a vftable the decomp declares as plain data)' if v in PLAIN_DATA_VFTABLES else ''
        if not storages:
            F.count(ck, 'vftables with no storage in the relink')
            F.add(v, 'F', 'note', 'the vftable of %s has no storage in the relink (its references are in code the '
                  'relink does not place)' % (name or '?'), ck, kind='vftable', name=name)
            continue
        for q in storages:
            w = r.u32(q - 4)
            have = bool(w) and r.u32(w) == 0 and r.region(w) in ('.rdata', '.data') and bool(r.u32(w + 12))
            fields = dict(kind='vftable', name=name, relink_addr=q)
            if col is None:
                what = ('an object\'s locator of %s' % r.cstr(r.u32(w + 12) + 8)) if have else \
                    ('0' if not w else describe(ctx, w))
                F.count(ck, 'no RTTI in the original')
                ctx.locator_verdicts.append((v, q, 'no rtti'))
                F.add(v, 'D', 'debt', 'the original compiled this class without RTTI (no locator at slot -1); the '
                      'relink\'s slot -1 holds %s' % what, ck, offset=-4, **fields)
                continue
            u = tr.orig_of(w) if w else None
            if u == col[0]:
                F.count(ck, 'the copy of the original\'s locator%s' % (' (plain-data vftables)' if plain else ''))
                ctx.locator_verdicts.append((v, q, 'copy'))
                F.ok(v, ck, **fields)
                continue
            if not w or (q - 4) not in r.site_set:
                evidence = code_refs.get(col[2], 0) + code_refs.get(col[0], 0)
                F.count(ck, 'no locator at slot -1 (%s)' % ('code names the class' if evidence else 'no code names '
                                                            'the class'))
                ctx.locator_verdicts.append((v, q, 'missing'))
                F.add(v, 'D', 'stop' if evidence else 'note', 'slot -1 of the relink\'s vftable at %s holds %s, not '
                      'the original\'s locator %s of %s%s: typeid and dynamic_cast see no RTTI for this class; the '
                      'original\'s code names its descriptor %d times and its locator %d times' % (
                          hx(q), hx(w), hx(col[0]), o.cstr(col[2] + 8), plain, code_refs.get(col[2], 0),
                          code_refs.get(col[0], 0)), ck, offset=-4, **fields)
                continue
            if have and r.cstr(r.u32(w + 12) + 8) == o.cstr(col[2] + 8) and r.u32(w + 4) == col[1]:
                F.count(ck, 'a locator with the original\'s class and offset, another storage')
                ctx.locator_verdicts.append((v, q, 'same class'))
                F.add(v, 'C', 'note', 'slot -1 points at a locator of the original\'s class at %s, not the copy of '
                      '%s' % (describe(ctx, w), hx(col[0])), ck, offset=-4, **fields)
                continue
            F.count(ck, 'another locator')
            ctx.locator_verdicts.append((v, q, 'other'))
            F.add(v, 'C', 'stop', 'slot -1 of the relink\'s vftable at %s points at %s, not a locator of %s' % (
                hx(q), describe(ctx, w), o.cstr(col[2] + 8)), ck, offset=-4, **fields)


def find_cinit(ctx):
    """The original's __cinit, found by the relink's bytes (libcmt's, stock) with relocated fields masked; its
    pushes give the original's initialiser tables: {relink symbol: original address}."""
    rec, o, r = ctx.rec, ctx.orig, ctx.relink
    va = rec.map.by_name['__cinit'][0]
    n = min(256, (rec.map.next_symbol(va) or va + 64) - va)
    code = r.read(va, n)
    masked = [False] * n
    for s in r.sites_in(va - 3, va + n):
        for i in range(max(0, s - va), min(n, s - va + 4)):
            masked[i] = True
    i = 0
    try:                                # call/jmp rel32 fields differ between the images too
        while i < n:
            ln, br = decode_one(code, i)
            if br and br[1] == 4:
                for j in range(i + br[0], min(n, i + br[0] + 4)):
                    masked[j] = True
            i += ln
    except (DecodeError, IndexError):
        pass
    runs, cur = [], None
    for i in range(n):
        if not masked[i]:
            cur = cur or [i, i]
            cur[1] = i + 1
        else:
            if cur:
                runs.append(cur)
            cur = None
    if cur:
        runs.append(cur)
    lo, hi = max(runs, key=lambda x: x[1] - x[0])
    text = next(s for s in o.sections if s['name'] == '.text')
    blob = o.data[text['rawptr']:text['rawptr'] + text['rawsize']]
    hits = []
    pos = blob.find(code[lo:hi])
    while pos >= 0:
        start = text['lo'] + pos - lo
        cand = o.read(start, n)
        if cand and all(masked[i] or cand[i] == code[i] for i in range(n)):
            hits.append(start)
        pos = blob.find(code[lo:hi], pos + 1)
    if len(hits) != 1:
        return None, {}
    start = hits[0]
    names = {}
    by_va = collections.defaultdict(list)
    for va2, name, obj, fn, seg in rec.map.publics:
        by_va[va2].append(name)
    for s in r.sites_in(va, va + n):
        for nm in by_va.get(r.u32(s), ()):
            names[nm] = o.u32(start + s - va)
    return start, names


def check_inittab(ctx, F):
    """The C++ initialiser table, slot for slot: the original's __xc_a..__xc_z against code.obj's .CRT$XCT and
    .CRT$XCV in the relink (the runtime's own .CRT$XCU sorts between them); every entry must reach the storage that
    stands for the original's initialiser."""
    rec, o, r, tr = ctx.rec, ctx.orig, ctx.relink, ctx.tr
    ck = 'inittab'
    start, names = find_cinit(ctx)
    xa, xz = names.get('___xc_a'), names.get('___xc_z')
    F.count(ck, 'original __cinit found at %s: __xc_a %s, __xc_z %s' % (hx(start), hx(xa), hx(xz)))
    if not xa or not xz:
        return
    ctx.facts['inittab'] = (xa, xz + 4)
    secs = {}
    for va, length, name in rec.map.sections:
        if name in ('.CRT$XCT', '.CRT$XCV', '.CRT$XCU'):
            secs[name] = (va, length)
    t_va, t_len = secs['.CRT$XCT']
    v_va, v_len = secs['.CRT$XCV']
    o_slots = list(range(xa + 4, xz, 4))
    r_slots = [t_va + 4 * i for i in range(t_len // 4)] + [v_va + 4 * i for i in range(v_len // 4)]
    F.count(ck, 'original slots %d, relink slots (.CRT$XCT + .CRT$XCV) %d' % (len(o_slots), len(r_slots)))
    # the runtime's own initialisers in the relink (.CRT$XCC: init_seg(compiler); .CRT$XCU), by code shape
    runtime_init = []
    for name in ('.CRT$XCC', '.CRT$XCU'):
        for va, length, sname in rec.map.sections:
            if sname == name:
                for i in range(length // 4):
                    w = r.u32(va + 4 * i)
                    if w:
                        runtime_init.append((name, w, code_shape(r, w, 16, True)))
    lib = 0
    for i, p in enumerate(o_slots):
        v = o.u32(p)
        q = r_slots[i] if i < len(r_slots) else None
        w = r.u32(q) if q else None
        if not v:
            if w:
                F.add(p, 'B', 'stop', 'the original\'s slot is empty, the relink\'s holds %s' % describe(ctx, w), ck,
                      kind='inittab')
            continue
        if ctx.code_item(v) is None and v not in ctx.listed_at and tr.orig_of(w or 0) is None and not w:
            lib += 1        # a runtime initialiser: left to the library's own .CRT$XC* contributions
            shape = code_shape(o, v, 16, True)
            hits = [(sec, w2) for sec, w2, s2 in runtime_init if s2 == shape]
            if hits:
                F.count(ck, 'runtime initialisers left to the library, run from its own table')
                F.add(p, 'D', 'debt', 'the original\'s slot calls a runtime initialiser (%s); the relink runs the same '
                      'code as %s from %s instead, in another order' % (hx(v), describe(ctx, hits[0][1]), hits[0][0]),
                      ck, kind='inittab')
            else:
                F.count(ck, 'runtime initialisers left to the library, not found in its table')
                F.add(p, 'D', 'stop', 'the original\'s slot calls the runtime initialiser %s, and no entry of the '
                      'relink\'s .CRT$XCC/.CRT$XCU has its code' % hx(v), ck, kind='inittab')
            continue
        cls, why, sev = judge(ctx, v, w) if w else ('D', 'empty', 'stop')
        if cls is None:
            F.count(ck, 'entries reaching the original\'s initialiser (%s)' % why.split(' (')[0])
            F.ok(p, ck, kind='inittab', relink_addr=q)
        else:
            F.count(ck, 'entries that differ')
            F.add(p, cls, 'stop', 'slot %d: the relink holds %s where the original calls %s' % (
                i, describe(ctx, w) if w else 'nothing', hx(v)), ck, kind='inittab', relink_addr=q)
    u_va, u_len = secs.get('.CRT$XCU', (None, 0))
    extra = [r.u32(u_va + 4 * i) for i in range(u_len // 4)] if u_va else []
    F.count(ck, 'non-null entries of the relink\'s .CRT$XCU: %d (%s)' % (
        sum(1 for x in extra if x), ', '.join(describe(ctx, x) for x in extra if x)[:200]))


def check_iat(ctx, F):
    """The IAT against the original's import directory: every import of the original is imported by the relink."""
    tr = ctx.tr
    ck = 'iat'
    for (dll, fn), slot in sorted(tr.iat_orig.items(), key=lambda kv: kv[1]):
        if (dll, fn) in tr.iat_relink:
            F.count(ck, 'imported by both')
            F.ok(slot, ck, kind='iat', name='%s!%s' % (dll, fn), relink_addr=tr.iat_relink[(dll, fn)])
        else:
            F.count(ck, 'imports the relink lacks')
            F.add(slot, 'D', 'debt', 'the relink does not import %s!%s (its callers are among the functions the '
                  'relink does not place)' % (dll, fn), ck, kind='iat', name='%s!%s' % (dll, fn))
    for (dll, fn), slot in tr.iat_relink.items():
        if (dll, fn) not in tr.iat_orig:
            F.count(ck, 'imports only the relink has: %s!%s' % (dll, fn))


def check_tls(ctx, F):
    """The TLS directory, template and callbacks: no callbacks in either; every original TLS variable a record
    names has a storage in the relink's template with the original's initial bytes; the index variable."""
    rec, o, r, tr, B = ctx.rec, ctx.orig, ctx.relink, ctx.tr, ctx.B
    ck = 'tls'
    to, tl = o.tls(), r.tls()
    F.count(ck, 'callbacks: original %d, relink %d' % (len(to['callbacks']), len(tl['callbacks'])))
    F.count(ck, 'template bytes: original %d, relink %d' % (to['end'] - to['start'], tl['end'] - tl['start']))
    F.add(to['directory'], 'A', 'note', 'the TLS template is %d bytes where the original\'s is %d: every object that '
          'defines the decomp\'s TLS block adds a copy, and the bindings send every access to one of them' % (
              tl['end'] - tl['start'], to['end'] - to['start']), ck, kind='tls', name='TLS directory',
          relink_addr=tl['directory'])
    u = tr.orig_of(tl['index'])
    idx_name = describe(ctx, tl['index'])
    if u == to['index'] or idx_name.startswith('__tls_index'):
        F.ok(to['index'], ck, kind='tls', name='__tls_index', relink_addr=tl['index'])
    else:
        F.add(to['index'], 'C', 'stop', 'the relink\'s TLS index variable is %s' % idx_name, ck, kind='tls')
    names = collections.defaultdict(set)
    for n, at in rec.unit_addr.items():
        for a in at:
            if to['start'] <= a < to['end']:
                names[a].add(n)
    for a in sorted(names):
        storages = sorted({x for x, k, l in tr.rel_of(a)} | tr.points_by_orig.get(a, set()))
        if not storages:
            F.count(ck, 'TLS variables with no storage found in the records')
            continue
        for q in storages:
            if not tl['start'] <= q < tl['end']:
                F.add(a, 'C', 'stop', 'the TLS variable %s has a storage outside the relink\'s template (%s)' % (
                    sorted(names[a])[0][:60], hx(q)), ck, kind='tls')
                continue
            sizes = [mangled_size(x) for x in names[a] if mangled_size(x)]
            n = min(B.natural(a) or B.next(a) - a, to['end'] - a)
            least = min(sizes + [n])
            if o.read(a, n) == r.read(q, n):
                F.count(ck, 'TLS variables with the original\'s initial bytes')
                F.ok(a, ck, kind='tls', relink_addr=q, name=sorted(names[a])[0])
            elif o.read(a, least) == r.read(q, least):
                F.count(ck, 'TLS variables equal over their smallest declared type only')
                F.add(a, 'B', 'note', 'the TLS variable %s has the original\'s first %d bytes, but the original\'s '
                      'item runs %d bytes and the relink\'s template holds others after them' % (
                          sorted(names[a])[0][:60], least, n), ck, kind='tls', relink_addr=q)
            else:
                F.count(ck, 'TLS variables whose initial bytes differ')
                F.add(a, 'B', 'stop', 'the TLS variable %s starts with other bytes in the relink\'s template' % (
                    sorted(names[a])[0][:60]), ck, kind='tls', relink_addr=q)


def check_aliases(ctx, F):
    """Every alias (aliases.obj's weak externals, globals.obj's /ALTERNATENAME) the link uses resolves to the
    storage that stands for the original address all units bind the alias to."""
    rec, tr = ctx.rec, ctx.tr
    ck = 'aliases'
    for table, label in ((rec.weak, 'weak external'), (rec.alternate, '/ALTERNATENAME')):
        for name, target in table.items():
            hit = rec.map.by_name.get(name)
            if hit is None:
                F.count(ck, '%s: not used by the link' % label)
                continue
            at = rec.unit_addr.get(name)
            if not at or len(at) != 1:
                F.count(ck, '%s: no address all units agree on' % label)
                continue
            a = next(iter(at))
            us = tr.origs_of(hit[0])
            u = us[0] if us else None
            if a in us:
                F.count(ck, '%s: the owner' % label)
                F.ok(a, ck)
                continue
            if us and ctx.orig.region(a) == '.text' and any(code_same(ctx, a, x) for x in us):
                F.count(ck, '%s: identical code (folded by /OPT:ICF)' % label)
                F.ok(a, ck)
                continue
            if ctx.orig.region(a) == '.text' and target in ctx.runtime_objects and \
                    same_code_shape(ctx.orig, a, ctx.relink, hit[0], 16):
                F.count(ck, '%s: the same runtime code' % label)
                F.ok(a, ck)
                continue
            if u is None:
                same = same_content(ctx, a, hit[0]) if ctx.orig.region(a) != '.text' else None
                F.count(ck, '%s: %s' % (label, 'same content' if same else 'unverified' if same is None else 'other content'))
                if same is False:
                    F.add(a, 'C', 'stop', 'the %s %s resolves to %s, whose content is not the original\'s at %s' % (
                        label, name[:50], target[:50], hx(a)), ck)
                continue
            F.count(ck, '%s: another storage' % label)
            same = same_content(ctx, a, hit[0]) if ctx.orig.region(a) != '.text' else None
            F.add(a, 'C', 'note' if same else 'stop', 'the %s %s resolves to %s, which stands for %s, not %s%s' % (
                label, name[:50], target[:50], hx(u), hx(a), ' (same bytes)' if same else ''), ck)
    both = set(rec.alternate) & set(rec.g_symbols)
    F.count(ck, 'names that are both an /ALTERNATENAME and a globals.obj symbol: %d' % len(both))


def check_storage(ctx, F):
    """One storage per original address: two names the records place at one original address are one storage. A
    second storage nothing points at is a note; references split between two storages are a stop. And one relink
    storage the records give two original addresses."""
    rec, o, r, tr = ctx.rec, ctx.orig, ctx.relink, ctx.tr
    ck = 'storage'
    addrs = {x[0] for x in tr.o_spans} | set(tr.points_by_orig)
    for a in sorted(addrs):
        st = {x for x, k, l in tr.rel_of(a)} | tr.points_by_orig.get(a, set())
        if len(st) < 2:
            continue
        region = o.region(a)
        used = [q for q in st if ctx.relink_targets.get(q)]
        if region == '.text':
            if all(any(code_same(ctx, a, x) or x == a for x in tr.origs_of(q)) for q in st):
                F.count(ck, 'code with several storages, all the same function')
                continue
            F.count(ck, 'original addresses with a second storage (code)')
            labels = ', '.join(describe(ctx, q) for q in sorted(st))
            F.add(a, 'C', 'note', '%d storages stand for the function at %s: %s' % (len(st), hx(a), labels[:300]), ck)
            continue
        # data: each storage something points at must hold the original's bytes; a writable one must be the only one
        other = [q for q in used if same_content(ctx, a, q) is False]
        labels = ', '.join('%s%s%s' % (describe(ctx, q), ' (pointed at)' if q in used else '',
                                       ' (other bytes)' if q in other else '') for q in sorted(st))
        writable = region in ('.data', '.tls')
        if other:
            F.count(ck, 'original addresses with a storage of other bytes pointed at')
            F.add(a, 'C', 'stop', '%d storages stand for %s, %d of them pointed at, %d with other bytes than the '
                  'original\'s: %s' % (len(st), hx(a), len(used), len(other), labels[:300]), ck)
        elif len(used) >= 2 and writable:
            # the game's own verified code (a listed function, an island) reaching two copies is a stop: a write
            # through one is not seen through the other; references only from code no record places are a note
            verified = [q for q in used if any(
                (tr.span_of_relink(s) or (0, 0, 0, 'named'))[3] in ('listed', 'island', 'code-island')
                for s in ctx.refs_to(q))]
            sev = 'stop' if len(verified) >= 2 else 'note'
            F.count(ck, 'writable variables whose references are split between storages (%s)' % sev)
            F.add(a, 'C', sev, '%d storages stand for the writable %s, %d of them pointed at, %d by verified code: a '
                  'write through one is not seen through the other: %s' % (len(st), hx(a), len(used), len(verified),
                                                                           labels[:300]), ck)
        elif len(used) >= 2:
            F.count(ck, 'read-only data with several storages pointed at, all with the original\'s bytes')
            F.add(a, 'C', 'note', '%d storages with the original\'s bytes stand for %s, %d pointed at: %s' % (
                len(st), hx(a), len(used), labels[:300]), ck)
        else:
            F.count(ck, 'data with a second storage nothing points at')
            F.add(a, 'C', 'note', '%d storages stand for %s, %d pointed at: %s' % (len(st), hx(a), len(used),
                                                                                labels[:300]), ck)
    for va, (a1, a2), (n1, n2), how in tr.conflicts:
        if n2 in rec.weak or n2 in rec.alternate or n1 in rec.weak or n1 in rec.alternate:
            F.count(ck, 'relink storages given two original addresses through an alias (the aliases check)')
            continue
        if o.region(a1) == '.text' and o.region(a2) == '.text':
            if a1 in tr.origs_of(va) and a2 in tr.origs_of(va) or code_same(ctx, a1, a2):
                F.count(ck, 'relink code given two original addresses: identical code (folded by /OPT:ICF)')
                continue
            if a2 not in ctx.listed_at or a1 not in ctx.listed_at:
                F.count(ck, 'relink code given two original addresses, one of them unlisted (an alias name)')
                F.add(a2, 'C', 'note', 'the relink function at %s (%s) stands for %s; another record names it for %s '
                      '(%s)' % (hx(va), n1[:50], hx(a1), hx(a2), n2[:50]), ck)
                continue
        same = same_content(ctx, a1, va) and same_content(ctx, a2, va)
        F.count(ck, 'relink storages given two original addresses (%s)' % how)
        F.add(a2, 'C', 'note' if same else 'stop', 'the relink storage %s (%s) stands for %s by one record and for %s '
              'by another (%s)%s' % (hx(va), n1[:50], hx(a1), hx(a2), n2[:50], ' (same bytes)' if same else ''), ck)


def check_traps(ctx, F):
    """Every relocated field that points at _fnv_unreachable: where it stands in the original. A slot inside the
    original's vftable run (the original has code there) is a stop; past the original's item it is the known debt
    (a slot the decomp declares and the class lacks)."""
    rec, o, r, tr, B = ctx.rec, ctx.orig, ctx.relink, ctx.tr, ctx.B
    ck = 'traps'
    for s_r in r.sites:
        if r.u32(s_r) != ctx.trap:
            continue
        sp = tr.span_of_relink(s_r)
        if sp is not None:
            s_o = sp[2] + s_r - sp[0]
            v = o.u32(s_o) if s_o in o.site_set else None
            holder = B.item(s_o)[0]
            if v is not None and o.region(v) == '.text':
                F.count(ck, 'traps where the original has code')
                F.add(holder, 'D', 'stop', 'the slot at %s holds _fnv_unreachable where the original points at code '
                      '(%s)' % (hx(s_o), hx(v)), ck, offset=s_o - holder)
            else:
                F.count(ck, 'traps where the original has no code pointer')
                F.add(holder, 'D', 'debt', 'the slot at %s holds _fnv_unreachable; the original has %s there' % (
                    hx(s_o), 'no pointer' if v is None else 'a pointer to %s' % hx(v)), ck, offset=s_o - holder)
            continue
        va, name = rec.map.symbol_at_or_before(s_r)
        at = rec.unit_addr.get(name) if name else None
        a = next(iter(at)) if at and len(at) == 1 else None
        if a is None:
            F.count(ck, 'traps in storages no record places')
            continue
        off = s_r - va
        end = B.next(a)                 # the next vftable or the end of this one's code pointers
        inside = a + off < end
        F.count(ck, 'traps past the original item' if not inside else 'traps inside the original vftable')
        F.add(a, 'D', 'stop' if inside else 'debt', 'slot %d of %s (relink %s) holds _fnv_unreachable; the original\'s '
              'item ends at %s (slot %d)' % (off // 4, name[:60], hx(va), hx(end), (end - a) // 4), ck, offset=off,
              kind='vftable' if name.startswith('??_7') else None, name=name, relink_addr=va)


def check_interior_slots(ctx, F):
    """The slots the original's code points at inside a vftable (it calls some directly: `call [0x010c4660]`, slot 37
    of bhkCharacterProxy's 49). This method's definition: an address strictly inside the run of code pointers that
    starts at a placed vftable, which a base-relocated pointer of the original's .text holds, and which is not itself
    a vftable start. Each is an item of its own: every relink storage of its vftable must hold it at the same offset,
    in one storage (the copy not cut there), with a slot that reaches the original's, and the code's references must
    reach that slot."""
    o, r, tr, B = ctx.orig, ctx.relink, ctx.tr, ctx.B
    ck = 'interior slots'
    runs = ctx.facts['runs']
    code_refs = collections.defaultdict(list)
    for s in o.sites:
        if o.region(s) == '.text':
            code_refs[o.u32(s)].append(s)
    for s in sorted(ctx.facts['code_inner']):
        v = max((x for x, n in runs.items() if x < s < x + n), default=None)
        name = ctx.facts['vftables'].get(v) or ctx.name_at(v)
        fields = dict(kind='vftable', name='%s, slot %d' % (name, (s - v) // 4), orig_size=4, relink_size=4)
        storages = sorted({x for x, k, l in tr.rel_of(v)} | tr.points_by_orig.get(v, set()))
        bad = []
        for q in storages:
            rq = q + s - v
            sp = tr.span_of_relink(q)
            if sp is None or not sp[0] <= rq < sp[1]:
                bad.append('the storage %s ends before it' % describe(ctx, q))
            elif same_pointer(ctx, o.u32(s), r.u32(rq), 2) is False:
                bad.append('the storage %s holds another slot there' % describe(ctx, q))
            fields['relink_addr'] = fields.get('relink_addr') or rq
        refs = code_refs.get(s, ())
        reached = 0
        for site in refs:
            rr = tr.rel_of(site)
            if rr and any(r.u32(x) in {q + s - v for q in storages} for x, k, l in rr):
                reached += 1
        if bad or not storages:
            F.count(ck, 'interior slots not held in their vftable\'s copy')
            F.add(s, 'A', 'stop', 'slot %d of the vftable at %s, which the original\'s code points at %d times: %s' % (
                (s - v) // 4, hx(v), len(refs), '; '.join(bad) or 'the vftable has no storage'), ck, **fields)
        else:
            F.count(ck, 'interior slots held in their vftable\'s copy')
            F.ok(s, ck, **fields)
            F.item(s)['ok_detail'] = ('slot %d of the vftable at %s, inside the copy in each of its %d relink '
                                      'storage(s), holding the original\'s slot; the original\'s code points at it %d '
                                      'time(s), %d of those references translated and reaching it' % (
                                          (s - v) // 4, hx(v), len(storages), len(refs), reached))


def check_runtime_names(ctx, F):
    """The recipe's names for runtime code are hints (findings 11): a runtime name a unit binds to game code, or to
    another runtime function, reaches the library's own function by name in the relink. The translation keeps
    them out; each is a note at the address the recipe meant."""
    ck = 'runtime names'
    for name, a, va, why in ctx.tr.runtime_names:
        F.count(ck, 'runtime names the recipe binds to %s' % why)
        F.add(a, 'C', 'note', 'the recipe binds the runtime name %s to %s at %s; a reference by that name reaches the '
              'library\'s %s (relink %s)' % (name[:50], why, hx(a), name[:50], hx(va)), ck)


EH_MAGIC = (0x19930520, 0x19930521, 0x19930522)


def funcinfo_of(img, a, n):
    """The C++ EH FuncInfo a function uses: its prologue pushes the handler stub (`push -1; push offset handler`),
    and the stub loads the FuncInfo (`mov eax, offset FuncInfo; jmp ___CxxFrameHandler3`, after a /GS cookie check
    where there is one). None for a function without C++ EH."""
    for s in img.sites_in(a, a + min(n, 32)):
        h = img.u32(s)
        if img.region(h) != '.text' or img.read(s - 1, 1) != b'\x68':
            continue
        for x in img.sites_in(h, h + 64):
            fi = img.u32(x)
            if img.read(x - 1, 1) == b'\xb8' and img.u32(fi) in EH_MAGIC:
                return fi
    return None


def funcinfo_shape(img, fi):
    """The FuncInfo's structure without addresses: magic, states and each unwind entry's target state (and whether
    it has an action), try blocks with their states and catches (adjectives, the caught type's class name, the
    catch object's displacement), the IP-to-state entry count."""
    u = img.u32
    magic, states, unwind, ntry, tries, nip = (u(fi), u(fi + 4), u(fi + 8), u(fi + 12), u(fi + 16), u(fi + 20))
    if states is None or states > 4096 or ntry is None or ntry > 1024:
        return None
    um = tuple((u(unwind + 8 * i), bool(u(unwind + 8 * i + 4))) for i in range(states)) if states else ()
    tb = []
    for i in range(ntry):
        t = tries + 20 * i
        low, high, catch_high, ncatch, handlers = u(t), u(t + 4), u(t + 8), u(t + 12), u(t + 16)
        cs = []
        for j in range(min(ncatch or 0, 64)):
            h = handlers + 16 * j
            td = u(h + 4)
            cs.append((u(h), img.cstr(td + 8) if td else '...', u(h + 8)))
        tb.append((low, high, catch_high, tuple(cs)))
    return (magic, states, um, tuple(tb), nip)


def check_eh(ctx, F):
    """The brief's "exception tables are complete": every listed function that has C++ EH in the original must, at
    its translation, use a FuncInfo of the same structure (funcinfo_shape). Byte-identical code writes the original's
    state numbers, so a table with fewer states, other try blocks or another caught class unwinds or catches
    wrongly when an exception passes. The tables are reached from the functions' own code in both images, so the
    objects' EH tables (no record names them) are covered as well as the original's copies."""
    o, r, tr = ctx.orig, ctx.relink, ctx.tr
    ck = 'EH tables'
    ctx.eh_pairs = {}
    for a, (ra, name, obj) in sorted(tr.listed_rel.items()):
        n = ctx.listed_at[a][0]
        fo = funcinfo_of(o, a, n)
        if fo is None:
            continue
        so = funcinfo_shape(o, fo)
        fields = dict(kind='table', name='FuncInfo of %s' % name, unit=ctx.unit_of(a))
        fr = funcinfo_of(r, ra, n)
        if fr is None:
            F.count(ck, 'listed functions with EH in the original and no FuncInfo found in the relink')
            F.add(fo, 'D', 'stop' if so and so[3] else 'note', 'the listed %s (%s) uses this FuncInfo; its relink '
                  'function %s reaches none' % (hx(a), name[:50], hx(ra)), ck, **fields)
            continue
        ctx.eh_pairs[fo] = fr
        sr = funcinfo_shape(r, fr)
        if so == sr:
            F.count(ck, 'FuncInfo of the same structure')
            F.ok(fo, ck, relink_addr=fr, **fields)
            continue
        what = []
        if so and sr:
            if so[1] != sr[1]:
                what.append('states %d against %d' % (so[1], sr[1]))
            elif so[2] != sr[2]:
                what.append('another unwind map')
            if len(so[3]) != len(sr[3]):
                what.append('try blocks %d against %d' % (len(so[3]), len(sr[3])))
            elif so[3] != sr[3]:
                diff = [(x, y) for x, y in zip(so[3], sr[3]) if x != y][0]
                what.append('a try block %s against %s' % (diff[0], diff[1]))
            if so[4] != sr[4]:
                what.append('IP-to-state entries %d against %d' % (so[4], sr[4]))
            if so[0] != sr[0]:
                what.append('magic %s against %s' % (hx(so[0]), hx(sr[0])))
        fewer = not sr or (so and (sr[1] < so[1] or len(sr[3]) < len(so[3]) or so[3] != sr[3]))
        # only the caught classes differ (a unit's own `exception` where the original catches std::exception):
        # identity; anything else (states, unwind map, try blocks) is the table's extent or layout
        types_only = bool(so and sr) and so[:3] == sr[:3] and so[4] == sr[4] and len(so[3]) == len(sr[3]) and all(
            x[:3] == y[:3] and [c[1:] for c in x[3]] != [c[1:] for c in y[3]] or x == y for x, y in zip(so[3], sr[3]))
        cls = 'C' if types_only else 'A'
        F.count(ck, 'FuncInfo of another structure: %s (%s)' % (
            'another caught class' if types_only else 'another shape', 'stop' if fewer else 'note'))
        F.add(fo, cls, 'stop' if fewer else 'note', 'the listed %s (%s) uses this FuncInfo; its relink function\'s '
              '(%s) differs: %s' % (hx(a), name[:50], hx(fr), '; '.join(what) or 'unreadable'), ck, relink_addr=fr,
              **fields)


def load_eh(path):
    """W3's eh.tsv: {FuncInfo: (functions, states, unwind funclets, try blocks, handlers, catch funclets)}."""
    out = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            if line.startswith('#') or not line.strip():
                continue
            c = line.rstrip('\n').split('\t') + [''] * 8
            lst = lambda x: [int(y, 16) for y in x.split(',') if y]
            out[int(c[0], 16)] = (lst(c[1]), int(c[3] or 0), len(lst(c[4])), int(c[5] or 0), int(c[6] or 0),
                                  len(lst(c[7])))
    return out


def check_w3(ctx, F):
    """A second column from W3's Ghidra analyses of both programs (C:/fnv-toolchain/ghidra_relink/export, read-only;
    the records stay primary). EH: every FuncInfo of the original that a listed function uses must have, at that
    function's translation, a FuncInfo of the same shape (states, unwind funclets, try blocks, handlers, catch
    funclets); this is the brief's "exception tables complete", which the records alone cannot show (the objects' own
    EH tables are no record). Locators: W3's slot -1 pointers (colptrs.tsv) against this check's verdicts."""
    ck = 'W3 second column'
    base = ctx.w3
    if not base or not os.path.isdir(base):
        F.count(ck, 'W3 export not found: skipped')
        return
    tr = ctx.tr
    o_eh = load_eh(os.path.join(base, 'original', 'eh.tsv'))
    r_eh = load_eh(os.path.join(base, 'relink', 'eh.tsv'))
    # EH: W3's FuncInfo rows against this check's own walk (check_eh), which decides the findings
    pairs = getattr(ctx, 'eh_pairs', {})
    for fo, fr in pairs.items():
        ro, rr = o_eh.get(fo), r_eh.get(fr)
        if ro is None or rr is None:
            F.count(ck, 'EH: a FuncInfo pair of this check that W3 lists on %s' % (
                'neither side' if ro is None and rr is None else 'one side only'))
        else:
            F.count(ck, 'EH: a FuncInfo pair of this check that W3 lists on both sides, %s' % (
                'of the same counts' if ro[1:] == rr[1:] else 'of other counts'))
    used = {fo for fo, row in o_eh.items() if any(a in tr.listed_rel for a in row[0])}
    F.count(ck, 'EH: original FuncInfo W3 attributes to a listed function, not reached by this check\'s walk: %d'
            % len(used - set(pairs)))
    # locators: Ghidra's slot -1 pointers of the relink against this check's verdicts
    cols = set()
    with open(os.path.join(base, 'relink', 'colptrs.tsv'), encoding='utf-8') as f:
        for line in f:
            if line.strip() and not line.startswith('#'):
                cols.add(int(line.split('\t')[0], 16))
    for v, q, verdict in getattr(ctx, 'locator_verdicts', ()):
        seen = (q - 4) in cols
        F.count(ck, 'locators: this check says %s, W3 %s a locator pointer at slot -1' % (
            verdict, 'sees' if seen else 'sees no'))


def stage2(ctx, F):
    for check in (check_inittab, check_iat, check_tls, check_locators, check_traps, check_pointers, check_extents,
                  check_bindings, check_aliases, check_storage, check_runtime_names, check_interior_slots,
                  check_eh, check_w3):
        t = time.time()
        check(ctx, F)
        ctx.log('%s [%.0fs]' % (check.__name__, time.time() - t))


def finish_items(ctx, F):
    """Fill in each item's fields and pick its class: the most severe finding (stop, debt, note), then C, D, A, B, F."""
    rec, o, r, tr, B = ctx.rec, ctx.orig, ctx.relink, ctx.tr, ctx.B
    # every record item belongs to the universe, checked or not
    for lo, hi, rlo, kind, label in tr.o_spans:
        F.item(lo)
    out = []
    counts = collections.Counter({k: 0 for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')})
    for a, it in F.items.items():
        if it['kind'] is None:
            it['kind'] = ctx.kind(a)
        if it['name'] is None:
            it['name'] = ctx.name_at(a)
        if it['unit'] is None:
            it['unit'] = ctx.unit_of(a) or (rec.unit_of_name.get(it['name']) if it['name'] else None)
        if it['orig_size'] is None:
            it['orig_size'] = ctx.listed_at[a][0] if a in ctx.listed_at else B.next(a) - B.item(a)[0]
        rel = tr.rel_of(a)
        if it['relink_addr'] is None and (rel or tr.points_by_orig.get(a)):
            it['relink_addr'] = rel[0][0] if rel else sorted(tr.points_by_orig[a])[0]
        if it['relink_size'] is None and it['relink_addr'] is not None:
            # the relink's storage: to the next map symbol, within the span that translates it (the map lists no
            # data statics, so this is an upper bound for an object's item)
            q = it['relink_addr']
            sp = tr.span_of_relink(q)
            nxt = rec.map.next_symbol(q) or q
            it['relink_size'] = (min(sp[1], nxt) - q) if sp and nxt > q else (sp[1] - q) if sp else None
        fs = sorted(it['findings'], key=lambda f: (SEVERITY_ORDER[f[1]], CLASS_ORDER[f[0]]))
        if fs:
            cls, sev, detail, check, offset = fs[0]
            if len(fs) > 1:
                detail += ' (+%d more: %s)' % (len(fs) - 1, ', '.join(sorted({f[3] + ' ' + f[0] for f in fs[1:]})))
        else:
            cls, sev, detail = 'OK', 'note', it.get('ok_detail') or (
                'matches through the translation (%s)' % ', '.join(sorted(it['checks'])) if it['checks']
                else 'a record item no check reached')
        counts[cls] += 1
        # extra keys (the spec allows them): the offsets inside the item where findings sit, so slot-level findings
        # intersect across methods without parsing detail, and every finding of the item, not only the first
        out.append(dict(orig=hx(a), name=it['name'], kind=it['kind'], unit=it['unit'], orig_size=it['orig_size'],
                        relink_addr=hx(it['relink_addr']), relink_size=it['relink_size'], **{'class': cls},
                        detail=detail, severity=sev, offsets=sorted({f[4] for f in fs}),
                        findings=[{'class': f[0], 'severity': f[1], 'check': f[3], 'offset': f[4], 'detail': f[2]}
                                  for f in fs]))
    out.sort(key=lambda x: x['orig'])
    return counts, out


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
    ap.add_argument('--w3', default=W3_EXPORT, help="W3's Ghidra export, a second column (skipped when absent)")
    args = ap.parse_args()
    t0 = time.time()

    def log(msg):
        print(msg, flush=True)
    orig = Img(args.image)
    relink_path = os.path.join(args.snapshot, 'FalloutNV_relink.exe')
    relink = Img(relink_path)
    rec = Records(args.snapshot, args.units, relink, log)
    log('images read: original %d sites, relink %d sites [%.0fs]' % (len(orig.sites), len(relink.sites),
                                                                       time.time() - t0))
    starts = original_vftable_starts(rec, orig)
    bounds = Boundaries(rec, orig, starts)
    coarse = Boundaries(rec, orig, starts, pointers=False)
    log('original items: %d boundaries (%d named), %d vftable starts, %d runs, %d addresses inside a run ignored '
        '[%.0fs]' % (len(bounds.bounds), len(coarse.bounds), len(starts), len(bounds.runs), len(bounds.inner_removed),
                     time.time() - t0))
    tr = Translation(rec, orig, relink, log, bounds)
    log('translation: %d spans, %d named points, %d identity conflicts [%.0fs]' % (
        len(tr.spans), len(tr.point), len(tr.conflicts), time.time() - t0))
    rows, cases, facts = stage1(rec, orig, relink, tr, log)
    print_stage1(rows, cases, log)
    if args.stage == 1:
        return 0
    ctx = Context(rec, orig, relink, tr, bounds, coarse, facts, log)
    ctx.w3 = args.w3
    F = Findings(ctx)
    stage2(ctx, F)
    counts, items = finish_items(ctx, F)
    for check, st in F.stats.items():
        log('-- %s' % check)
        for k, v in st.most_common():
            log('   %8d  %s' % (v, k))
    by = collections.Counter((x['class'], x['severity']) for x in items)
    log('items: %d; %s' % (len(items), ', '.join('%s %s %d' % (c, s, n) for (c, s), n in sorted(by.items()))))
    snap = {}
    with open(os.path.join(args.snapshot, 'SNAPSHOT.txt'), encoding='utf-8') as f:
        for line in f:
            if line.startswith('tools/link.py last changed in commit:'):
                snap['commit'] = line.split(':', 1)[1].split()[0]
    snap['relink_sha256'] = sha256(relink_path)
    snap['image_sha256'] = sha256(args.image)
    out = dict(method=METHOD, snapshot=snap, counts=dict(counts), items=items)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8', newline='') as f:
        json.dump(out, f, indent=0)
    # the stage 1 table and every check's counters, beside the spec's file (which keeps the spec's format exactly)
    details = os.path.splitext(args.out)[0] + '_details.json'
    with open(details, 'w', encoding='utf-8', newline='') as f:
        json.dump(dict(method=METHOD, snapshot=snap, stage1=dict(rows=rows, cases=cases),
                       checks={k: dict(v) for k, v in F.stats.items()}), f, indent=1)
    log('wrote %s and %s [%.0fs]' % (args.out, details, time.time() - t0))
    return 0


if __name__ == '__main__':
    sys.exit(main())
