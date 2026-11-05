#!/usr/bin/env python3
"""Static check W5 "bytes" (docs/image_diff/spec.md): the relink against your original, item by item, from the side
of the objects the link consumed.

For every item the relink places for an original address, the relink's bytes at the item's address are compared with
the original's bytes over the original's item extent:
  - the address fields are the COFF relocations of the object piece the relink's item comes from: the link's edited
    copies (C:/fnv-toolchain/link/obj), the unedited objects (C:/fnv-toolchain/obj), globals.obj, code.obj and the
    runtime libraries' members, exactly the inputs the link's response file lists;
  - at each field the original's target X is read from the original's bytes and the relink's target Y from the
    relink's (DIR32: the dword; REL32: site + 4 + displacement; SECREL: the offset into .tls); Y must be T(X), the
    storage the relink places for X: class C when Y is another storage, D when it is 0 or a trap;
  - both images' base relocations are the second opinion on every DIR32 field: an address on one side and a number
    on the other is B, as is any byte outside the fields that differs;
  - the relink's item ending before the original's extent (the next placed symbol comes first) is A, with both lengths.

T comes from the placements the inputs make, never from the fields it checks: listed functions (build/units.json and
the map), code.obj's and globals.obj's islands (their section names carry the original address of the first item,
the section alignment and the link's island tables give offset 0 and the end), the runtime's sections (the A1.3
inventory, tools/out/out_of_scope.json, and the map), import slots and thunks (both import directories), and data a
unit's symbol map binds to one address (runtime data only where the original holds the member's bytes there).
Code is identity: a call or pointer must reach the placement for its target (C otherwise; a note when the storage
reached holds the original's code, or is another copy of the same function by name). Data is settled over every
reference: an address reached at two or more storages is C when one holds other bytes or the storage is writable
(read-only copies of equal bytes are counted, not flagged). A target no placement stands for (a literal, an EH table
or funclet, a locator) is followed: the piece the relink holds there is compared in its turn, its own relocations as
fields; one that lands in a storage placed for another original address with other bytes is C (a neighbour).

Stage 1 (--stage 1) is the calibration: every placed listed function, every code island and the code they reach.
Stage 2 adds the data, the imports, the initialiser table, slot -1 of every vftable, the identity of every address
and the original's relocation targets nothing in the relink stands for (F). Writes tools/out/image_diff_bytes.json
(addresses, sizes and names only; gitignored). W5_ROWS=<path> also writes the uncombined rows (several per address).
usage: python tools/image_diff/bytes.py [--stage 1|2] [--snapshot DIR] [--image EXE] [--out PATH]
Python 3.8, standard library and tools/coff_lib.py. Nothing of either image is printed or written beyond names,
addresses, sizes and counts.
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
from coff_lib import CoffObject, Archive       # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
LINK = TOOLCHAIN + '/link'
OBJ = TOOLCHAIN + '/obj'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_bytes.json')

DIR32, DIR32NB, SECTION, SECREL, REL32 = 0x06, 0x07, 0x0a, 0x0b, 0x14
SCN_CODE, SCN_BSS, SCN_REMOVE, SCN_INFO = 0x20, 0x80, 0x800, 0x200
SCN_WRITE = 0x80000000


def hx(a):
    return '0x%08x' % a


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def norm(path):
    return path.replace('\\', '/').lower()


# -- the two images -------------------------------------------------------------------------------------------------
class Pe:
    """A PE32 image as the loader maps it (bss zero-filled), with its base relocations (the address of every HIGHLOW
    field), its import slots and the start of its .tls section."""

    def __init__(self, path):
        with open(path, 'rb') as f:
            d = f.read()
        self.path = path
        self.sha256 = hashlib.sha256(d).hexdigest()
        pe, = struct.unpack_from('<I', d, 0x3c)
        nsec, = struct.unpack_from('<H', d, pe + 6)
        optsize, = struct.unpack_from('<H', d, pe + 20)
        o = pe + 24
        self.base, = struct.unpack_from('<I', d, o + 28)
        size_image, size_headers = struct.unpack_from('<II', d, o + 56)
        ndirs, = struct.unpack_from('<I', d, o + 92)
        self.dirs = [struct.unpack_from('<II', d, o + 96 + 8 * i) for i in range(min(ndirs, 16))]
        mem = bytearray(size_image)
        mem[:size_headers] = d[:size_headers]
        self.sections = []
        for i in range(nsec):
            h = o + optsize + 40 * i
            name, vsize, va, rawsize, rawptr = struct.unpack_from('<8sIIII', d, h)
            chars, = struct.unpack_from('<I', d, h + 36)
            n = min(rawsize, vsize or rawsize)
            mem[va:va + n] = d[rawptr:rawptr + n]
            self.sections.append((name.rstrip(b'\0').decode('latin-1'), self.base + va,
                                  self.base + va + (vsize or rawsize), chars))
        self.mem = bytes(mem)
        self.end = self.base + size_image
        self.sec_starts = [s[1] for s in self.sections]
        self.relocs = self._relocs()
        self.reloc_list = sorted(self.relocs)
        self.iat, self.iat_of = self._imports()
        self.tls = next((s[1] for s in self.sections if s[0] == '.tls'), None)

    def section(self, va):
        i = bisect.bisect_right(self.sec_starts, va) - 1
        if i >= 0 and va < self.sections[i][2]:
            return self.sections[i]
        return None

    def section_name(self, va):
        s = self.section(va)
        return s[0] if s else None

    def is_code(self, va):
        s = self.section(va)
        return bool(s and s[3] & SCN_CODE)

    def is_writable(self, va):
        s = self.section(va)
        return bool(s and s[3] & SCN_WRITE)

    def inside(self, va, n=1):
        return self.base <= va and va + n <= self.end

    def u32(self, va):
        return struct.unpack_from('<I', self.mem, va - self.base)[0]

    def s32(self, va):
        return struct.unpack_from('<i', self.mem, va - self.base)[0]

    def read(self, va, n):
        return self.mem[va - self.base:va - self.base + n]

    def relocs_in(self, lo, hi):
        i = bisect.bisect_left(self.reloc_list, lo)
        j = bisect.bisect_left(self.reloc_list, hi)
        return self.reloc_list[i:j]

    def _relocs(self):
        rva, size = self.dirs[5]
        out, i, end = set(), rva, rva + size
        while i + 8 <= end:
            page, block = struct.unpack_from('<II', self.mem, i)
            if block < 8:
                break
            for j in range(i + 8, i + block, 2):
                e, = struct.unpack_from('<H', self.mem, j)
                if e >> 12 == 3:
                    out.add(self.base + page + (e & 0xfff))
            i += block
        return out

    def _cstr(self, rva):
        end = self.mem.index(b'\0', rva)
        return self.mem[rva:end].decode('latin-1')

    def _imports(self):
        """{IAT slot: (dll, name or #ordinal)}, {(dll, name): slot}."""
        rva, _ = self.dirs[1]
        slots, of = {}, {}
        while rva:
            ilt, _, _, name_rva, iat = struct.unpack_from('<IIIII', self.mem, rva)
            if not (ilt or name_rva or iat):
                break
            dll = self._cstr(name_rva).lower()
            thunk, slot = ilt or iat, iat
            while True:
                v, = struct.unpack_from('<I', self.mem, thunk)
                if not v:
                    break
                imp = (dll, '#%d' % (v & 0xffff) if v & 0x80000000 else self._cstr(v + 2))
                slots[self.base + slot] = imp
                of.setdefault(imp, self.base + slot)
                thunk += 4
                slot += 4
            rva += 20
        return slots, of


# -- the link map -----------------------------------------------------------------------------------------------------
class LinkMap:
    """FalloutNV_relink.map: the section groups (each globals.obj and code.obj island is a group of its own, named
    with its original address), the public symbols and the static functions, with their addresses and objects."""
    GROUP = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+(\S+)\s+(?:CODE|DATA)\s*$', re.I)
    SYM = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(i\s+)?(\S+)\s*$', re.I)

    def __init__(self, path, pe):
        self.groups = {}                           # group name -> (address, length)
        self.pub = collections.defaultdict(list)   # name -> [(address, object)]
        self.stat = collections.defaultdict(list)  # name -> [(address, object)] (static functions)
        self.absolute = {}
        rows = []
        part = 'groups'
        with open(path, encoding='latin-1') as f:
            for line in f:
                if 'Publics by Value' in line:
                    part = 'publics'
                    continue
                if line.startswith(' Static symbols'):
                    part = 'statics'
                    continue
                if part == 'groups':
                    m = self.GROUP.match(line)
                    if m and int(m.group(1), 16):
                        sec = pe.sections[int(m.group(1), 16) - 1]
                        self.groups[m.group(4)] = (sec[1] + int(m.group(2), 16), int(m.group(3), 16))
                    continue
                m = self.SYM.match(line)
                if not m:
                    continue
                name, va, obj = m.group(3), int(m.group(4), 16), m.group(7)
                if obj == '<absolute>':
                    self.absolute[name] = va
                    continue
                (self.pub if part == 'publics' else self.stat)[name].append((va, obj))
                rows.append((va, name, obj))
        rows.sort()
        self.rows = rows
        self.starts = [r[0] for r in rows]

    def next_after(self, va):
        """The address of the first named symbol placed after va."""
        i = bisect.bisect_right(self.starts, va)
        return self.starts[i] if i < len(self.starts) else None

    def names_at(self, va):
        i = bisect.bisect_left(self.starts, va)
        out = []
        while i < len(self.rows) and self.rows[i][0] == va:
            out.append(self.rows[i][1])
            i += 1
        return out

    def find(self, name, storage, basename):
        """Addresses of a defined symbol of an object: a public by name, a static function by name and object."""
        if storage == 3:
            return [a for a, o in self.stat.get(name, ()) if o.lower() == basename]
        return [a for a, o in self.pub.get(name, ())]


# -- what the link consumed -------------------------------------------------------------------------------------------
class Inputs:
    """The objects the response file hands link.exe (edited copies where the link edited them), the recipe, the
    snapshot's generated objects and tables, the inventory of the runtime code."""

    def __init__(self, snapshot, image):
        self.snapshot = snapshot
        self.image = image
        self.rsp = os.path.join(LINK, 'FalloutNV_relink.rsp')
        self.consumed = {}            # relative object path (lower case) -> consumed path
        self.generated = {}
        self.libraries = []
        with open(self.rsp, encoding='latin-1') as f:
            for line in f:
                p = line.strip().strip('"')
                n = norm(p)
                if n.endswith('.lib'):
                    if '/vc/lib/lib' in n:
                        self.libraries.append(p)
                    continue
                if not n.endswith('.obj'):
                    continue
                for prefix in (norm(LINK) + '/obj/', norm(OBJ) + '/'):
                    if n.startswith(prefix):
                        self.consumed[n[len(prefix):]] = p
                        break
                else:
                    base = os.path.basename(n)
                    # the snapshot holds the copies of code.obj, globals.obj and aliases.obj this exe was linked from
                    self.generated[base] = os.path.join(snapshot, base)
        with open(UNITS, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        with open(os.path.join(OBJ, 'objs.json'), encoding='utf-8') as f:
            objs = json.load(f)['units']
        self.unit_object = {o['unit']: norm(o['object']) for o in objs}
        for i, u in enumerate(self.units):
            if objs[i]['source'] != u['source']:
                raise SystemExit('objs.json and units.json disagree at unit %d' % i)
        out = os.path.join(snapshot, 'tools_out')
        with open(os.path.join(out, 'link_globals_map.json'), encoding='utf-8') as f:
            self.globals_map = json.load(f)
        with open(os.path.join(out, 'code_islands.json'), encoding='utf-8') as f:
            self.code_islands = json.load(f)
        self.inventory_path = self._inventory()
        with open(self.inventory_path, encoding='utf-8') as f:
            self.inventory = json.load(f)
        self.snapshot_txt = open(os.path.join(snapshot, 'SNAPSHOT.txt'), encoding='utf-8').read()

    @staticmethod
    def _inventory():
        """tools/out/out_of_scope.json (A1.3): this checkout's, else the main checkout's (the one the link read)."""
        mine = os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json')
        if os.path.exists(mine):
            return mine
        main = os.path.dirname(os.path.realpath(os.path.join(ROOT, 'fnv_decomp')))
        return os.path.join(main, 'tools', 'out', 'out_of_scope.json')

    def check(self, relink_exe):
        """The edited objects must be older than the exe (they are what it was linked from), and the response file
        must name exactly the objects the recipe builds plus the three generated ones."""
        exe_mtime = os.path.getmtime(relink_exe)
        newest = max(os.path.getmtime(p) for p in self.consumed.values())
        missing = [u for u in self.unit_object.values() if u not in self.consumed]
        return dict(objects=len(self.consumed), edited=sum(1 for p in self.consumed.values()
                                                           if norm(p).startswith(norm(LINK) + '/obj/')),
                    generated=sorted(self.generated), newest_object_before_exe=newest < exe_mtime,
                    units_without_object=len(missing), rsp_sha256=sha256(self.rsp),
                    inventory=self.inventory_path.replace('\\', '/'), inventory_sha256=sha256(self.inventory_path))

    def object_path(self, rel):
        return self.consumed[rel]

    def pristine_path(self, rel):
        return os.path.join(OBJ, rel)

    def is_edited(self, rel):
        return norm(self.consumed[rel]).startswith(norm(LINK) + '/obj/')


def load_object(path):
    with open(path, 'rb') as f:
        return CoffObject(f.read(), path)


def section_relocs(sec):
    """A section's relocations sorted by offset, with the addend each field holds in the object."""
    out = []
    for off, si, typ in sorted(sec.relocs):
        if typ in (DIR32, DIR32NB, SECREL) and off + 4 <= len(sec.data):
            a, = struct.unpack_from('<I', sec.data, off)
        elif typ == REL32 and off + 4 <= len(sec.data):
            a, = struct.unpack_from('<i', sec.data, off)
        else:
            a = 0
        out.append((off, typ, si, a))
    return out


def piece_end(obj, sec_index, value):
    """Where an object's piece starting at value ends: the next symbol defined in its section, or the section end."""
    sec = obj.sections[sec_index]
    for s in sec.symbols:
        if s.value > value and s.storage in (2, 3) and not s.name.startswith(('$LN', '__catch$')):
            return s.value
    return len(sec.data)


# -- the original's items -------------------------------------------------------------------------------------------
class Known:
    """The original's known item starts: listed functions, every address a unit's symbol map names, globals.obj's
    names and islands, code islands, the inventory's items, EH tails, import slots, and every target of the
    original's base relocations. An item's extent is the gap to the next start. A run of base-relocated pointers into
    code (a vftable, a table of functions) is one item: a relocation target or a name inside it does not start a new
    one (the original's code calls some slots directly, `call [vftable + 0x94]`), only a vftable start does (a slot
    after a locator pointer, or a ??_7 name)."""

    def __init__(self, orig, inputs):
        self.orig = orig
        starts = set()
        self.functions = {}                       # listed function address -> size
        self.names = collections.defaultdict(set)  # address -> names (recipe and globals.obj)
        for u in inputs.units:
            for fn in u['functions']:
                a = int(fn['address'], 16)
                self.functions[a] = max(self.functions.get(a, 0), fn['size'])
                self.names[a].add(fn['symbol'])
            for n, a in u.get('symbols', {}).items():
                self.names[int(a, 16)].add(n)
            for t in u.get('eh_tails', []):
                starts.add(int(t['address'], 16))
        for n, v in inputs.globals_map['symbols'].items():
            self.names[int(v['address'], 16)].add(n)
        for isl in inputs.globals_map['islands']:
            starts.add(int(isl['start'], 16))
        for isl in inputs.code_islands['islands']:
            starts.add(int(isl['start'], 16))
        for it in inputs.inventory['items']:
            starts.add(int(it['start'], 16))
            for n in it.get('names', ()):
                if not n.startswith('FID:') and ' ' not in n:
                    self.names[int(it['start'], 16)].add(n)
        # game functions the original's linker also took for runtime names (std::logic_error's members, the
        # basic_string ones): the A1.3 inventory gives their library names
        for it in inputs.inventory.get('recipe_functions_with_library_names', ()):
            self.names[int(it['address'], 16)].add(it['name'])
        starts.update(orig.iat)
        starts.update(self.functions)
        starts.update(a for a in self.names if orig.inside(a))
        self.targets = set()
        for p in orig.reloc_list:
            v = orig.u32(p)
            if orig.section(v) is not None:
                self.targets.add(v)
        starts.update(self.targets)
        starts.update(s[1] for s in orig.sections)
        self._runs()
        # slot -1 of a vftable with RTTI starts its item: the locator pointer is not the previous item's tail
        self.locator_slots = {v - 4 for v in self.vft_starts if self.locator_at(v - 4)}
        starts.update(self.locator_slots)
        # inside a run only vftable starts start an item
        self.inside_run = collections.Counter()
        kept = []
        for a in sorted(starts):
            r = self.run_of(a)
            if r is not None and a != r[0] and a not in self.vft_starts:
                self.inside_run['name' if a in self.names else 'target'] += 1
                continue
            kept.append(a)
        self.starts = kept

    def _runs(self):
        o = self.orig
        runs, cur = [], None
        for p in o.reloc_list:
            if o.is_code(p):
                continue
            if not o.is_code(o.u32(p)):
                cur = None
                continue
            if cur is not None and p == cur[1]:
                cur[1] = p + 4
            else:
                cur = [p, p + 4]
                runs.append(cur)
        self.runs = [tuple(r) for r in runs]
        self.run_starts = [r[0] for r in self.runs]
        self.vft_starts = set()
        for lo, hi in self.runs:
            for a in range(lo, hi, 4):
                if a == lo and self.locator_at(a - 4):
                    self.vft_starts.add(a)
                elif a != lo and (self.locator_at(a - 4) or any(n.startswith('??_7') for n in self.names.get(a, ()))):
                    self.vft_starts.add(a)
                elif a == lo and any(n.startswith('??_7') for n in self.names.get(a, ())):
                    self.vft_starts.add(a)

    def locator_at(self, p):
        """Is the dword at p a pointer to a complete object locator (signature 0, a type descriptor in .data)?"""
        o = self.orig
        if p not in o.relocs:
            return False
        col = o.u32(p)
        if o.section_name(col) != '.rdata' or not o.inside(col, 20):
            return False
        td = o.u32(col + 12)
        return o.u32(col) == 0 and o.section_name(td) == '.data' and o.read(td + 8, 3) == b'.?A'

    def run_of(self, a):
        i = bisect.bisect_right(self.run_starts, a) - 1
        if i >= 0 and a < self.runs[i][1]:
            return self.runs[i]
        return None

    def extent(self, a):
        """The original's extent of the item at a: the listed size of a function, else the gap to the next start
        (inside a run: to the next vftable start or the run's end), never past the section's end."""
        if a in self.functions:
            return self.functions[a]
        sec = self.orig.section(a)
        end = sec[2] if sec else a + 4
        r = self.run_of(a)
        if r is not None:
            nxt = a + 4
            while nxt < r[1] and nxt not in self.vft_starts:
                nxt += 4
            return min(nxt, end) - a
        i = bisect.bisect_right(self.starts, a)
        nxt = self.starts[i] if i < len(self.starts) else end
        return max(1, min(nxt, end) - a)

    def start_of(self, a):
        """The known start at or below a."""
        i = bisect.bisect_right(self.starts, a) - 1
        return self.starts[i] if i >= 0 else a

    def kind(self, a):
        o = self.orig
        if a in o.iat:
            return 'iat'
        sec = o.section_name(a)
        if sec == '.text':
            return 'function'
        if sec == '.tls':
            return 'tls'
        if a in self.vft_starts:
            return 'vftable'
        if a in self.locator_slots:
            return 'rtti'
        if self.run_of(a) is not None:
            return 'table'
        names = self.names.get(a, ())
        if any(n.startswith('??_R0') for n in names) or (sec == '.data' and o.read(a + 8, 3) == b'.?A'):
            return 'descriptor'
        if any(n.startswith(('??_R1', '??_R2', '??_R3', '??_R4')) for n in names):
            return 'rtti'
        if any('?1??' in n or '?2??' in n or '?3??' in n or '?4??' in n or '?5??' in n for n in names):
            return 'static'
        if sec in ('.rdata', '.data') and self.is_string(a):
            return 'string'
        return 'data'

    def is_string(self, a):
        raw = self.orig.read(a, 256)
        end = raw.find(b'\0')
        if end < 1:
            return False
        s = raw[:end]
        return all(32 <= c < 127 or c in (9, 10, 13) or c >= 0xa0 for c in s) and sum(c >= 0xa0 for c in s) * 4 <= len(s)

    def name(self, a):
        names = sorted(self.names.get(a, ()), key=lambda n: (n.startswith(('_fnv_', '?fnv')), len(n), n))
        return names[0] if names else ''


# -- T: what the relink places for an original address ---------------------------------------------------------------
class Places:
    """Placements (original start, original end, relink start, kind, name, source). covering(x) lists every placement
    that holds x; standing(y) every placement whose relink range holds y."""

    def __init__(self):
        self.rows = []

    def add(self, orig, size, relink, kind, name, source):
        if size > 0:
            self.rows.append((orig, orig + size, relink, kind, name, source))

    def build(self):
        self.rows.sort(key=lambda r: (r[0], -r[1]))
        self.starts = [r[0] for r in self.rows]
        self.maxend = []
        m = 0
        for r in self.rows:
            m = max(m, r[1])
            self.maxend.append(m)
        rev = sorted(((r[2], r[2] + r[1] - r[0], i) for i, r in enumerate(self.rows)), key=lambda t: (t[0], -t[1]))
        self.rev = rev
        self.rev_starts = [t[0] for t in rev]
        self.rev_maxend = []
        m = 0
        for t in rev:
            m = max(m, t[1])
            self.rev_maxend.append(m)

    def covering(self, x):
        out = []
        i = bisect.bisect_right(self.starts, x) - 1
        while i >= 0 and self.maxend[i] > x:
            r = self.rows[i]
            if r[1] > x:
                out.append(r)
            i -= 1
        return out

    def standing(self, y):
        out = []
        i = bisect.bisect_right(self.rev_starts, y) - 1
        while i >= 0 and self.rev_maxend[i] > y:
            t = self.rev[i]
            if t[1] > y:
                r = self.rows[t[2]]
                out.append((r[0] + y - r[2], r))
            i -= 1
        return out


# -- the comparison ---------------------------------------------------------------------------------------------------
class Check:
    def __init__(self, orig, relink, lmap, inputs):
        self.o, self.r, self.map, self.inputs = orig, relink, lmap, inputs
        self.known = Known(orig, inputs)
        self.places = Places()
        self.rows = []                          # one per piece compared (several per original address: copies)
        self.counts = collections.Counter()     # items, bytes and fields per origin
        self.fields = collections.Counter()     # field verdicts
        self.problems = collections.Counter()   # things the tool could not read
        self.problem_examples = collections.defaultdict(list)
        self._cache, self._relocs = {}, {}
        self.followed = set()
        self.notes = collections.Counter()
        self.code_targets = set()               # original addresses a DIR32 field of the original's code holds
        self.dry = False                        # a comparison that records nothing (identity checks)
        self.sites = {}                         # (X, Y) -> the original address of the first field seen
        self.neighbour = {}                     # (X, Y) -> the other original address the storage at Y is placed for
        self._same = {}
        self.learned_size = {}
        self._learned_index = None
        self.island_size = {}                   # (generated object, section) -> the island's own extent
        self.island_pad = {}                    # (generated object, section) -> the padding before its first item
        self._by_offset = None
        self.past_end_fields = collections.Counter()   # (X, Y) -> fields bound past the end of another placement
        self.past_end_sites = collections.defaultdict(list)
        self.past_end_what = {}
        self.inv_names = collections.defaultdict(set)
        for it in inputs.inventory['items']:
            if it['cls'] == 'library':
                self.inv_names[int(it['start'], 16)].update(it.get('names', ()))
        self.reach = collections.defaultdict(collections.Counter)   # X -> {Y: fields} over every field compared
        self.alternates = set()                 # X reached through another placement than the first: settled at the end
        self.pending = {}                       # (X, Y) -> hint for the piece at Y (followed in stage 2)
        self.sections_at = []                   # (relink start, relink end, object key, section index)
        self.learned = {}                       # (object key, section index) -> relink start, from local targets
        trap = lmap.groups.get('.text$fnvtrap')
        self.traps = set()
        if trap:
            self.traps.update(range(trap[0], trap[0] + trap[1]))
        for a, o in lmap.pub.get('_fnv_unreachable', ()):
            self.traps.add(a)
        self.unplaced_functions = []
        self.function_rows = []                 # (orig, size, relink, unit index, symbol, object key, sec, value)
        self.c_cases = []

    # -- placements ---------------------------------------------------------------------------------------------
    def place_all(self, libraries):
        t0 = time.time()
        inp, m = self.inputs, self.map
        recipe = collections.defaultdict(set)
        for u in inp.units:
            for n, a in u.get('symbols', {}).items():
                recipe[n].add(int(a, 16))
        self.recipe_unique = {n: next(iter(a)) for n, a in recipe.items() if len(a) == 1}
        # 1. listed functions, and every placed section of every decomp object
        by_unit = collections.defaultdict(list)
        for ui, u in enumerate(inp.units):
            by_unit[inp.unit_object[ui]].append(ui)
        for rel in sorted(inp.consumed):
            path = inp.object_path(rel)
            obj = load_object(path)
            pristine = load_object(inp.pristine_path(rel)) if inp.is_edited(rel) else obj
            base = os.path.basename(rel)
            for ui in by_unit.get(rel, ()):
                for fn in inp.units[ui]['functions']:
                    self._place_function(ui, fn, obj, pristine, rel, base)
            self._place_sections(obj, rel, base, objdata=True)
        # 2. code.obj and globals.obj: an island section's name carries the original address of its first item, each
        # island is a section group of its own in the map, and a section may open with padding that keeps the
        # original's alignment (offset 8 of .bss$G011c3208 is 0x011c3208): the names inside it say where offset 0 is
        own = re.compile(r'^_fnv_(?:code|data)_([0-9a-f]{8})$')
        gsyms = inp.globals_map['symbols']
        self.island_origin = {}
        # an island's own extent, as the link recorded it (a section can also end in padding)
        ends = {int(i['start'], 16): int(i['end'], 16) for i in inp.globals_map['islands']}
        for it in inp.code_islands['islands']:
            a = int(it['island'], 16)
            ends[a] = max(ends.get(a, 0), int(it['end'], 16))
        self.island_end = ends
        for gname in ('code.obj', 'globals.obj'):
            obj = load_object(inp.generated[gname])
            self._place_sections(obj, gname, gname, objdata=False)
            for sec in obj.sections[1:]:
                mm = re.match(r'^\.(\w+)\$(?:G|fnv)([0-9a-f]{8})$', sec.name)
                g = m.groups.get(sec.name)
                if g is None or not mm:
                    continue
                if g[1] != len(sec.data):
                    self.problems['island group length differs from its section'] += 1
                first = int(mm.group(2), 16)
                zero = set()
                for s in sec.symbols:
                    om = own.match(s.name)
                    if om:
                        zero.add(int(om.group(1), 16) - s.value)
                    elif s.name in gsyms:
                        zero.add(int(gsyms[s.name]['address'], 16) - s.value)
                if len(zero) > 1:
                    self.problems['island whose names disagree about its origin'] += 1
                # the padding keeps the original address modulo the section's alignment (an island with no names
                # inside has nothing else to say where its offset 0 is)
                n = (sec.flags >> 20) & 0xf
                align = 1 << (n - 1) if n else 16
                aligned = first - first % align
                if zero and min(zero) != aligned:
                    self.problems['island whose names and alignment disagree about its origin'] += 1
                origin = min(zero) if zero else aligned
                pad = first - origin
                self.island_origin[(gname, sec.index)] = origin
                self.sections_at.append((g[0], g[0] + len(sec.data), gname, sec.index))
                kind = 'island' if gname == 'code.obj' else 'globals'
                size = len(sec.data) - pad
                end = self.island_end.get(first)
                if end is not None and first < end <= first + size:
                    size = end - first
                elif end is None:
                    self.problems['island the link\'s tables do not list'] += 1
                self.island_size[(gname, sec.index)] = size
                self.island_pad[(gname, sec.index)] = pad
                self.places.add(first, size, g[0] + pad, kind, sec.name, gname)
        # 3. the runtime's sections, through the A1.3 inventory's names
        self._place_libraries(libraries)
        # 4. import slots and import thunks
        for slot, imp in self.o.iat.items():
            r = self.r.iat_of.get(imp)
            if r is not None:
                self.places.add(slot, 4, r, 'iat', '%s!%s' % imp, 'imports')
        self._place_import_thunks()
        self.places.build()
        self.sections_at.sort()
        self.sec_starts = [s[0] for s in self.sections_at]
        return time.time() - t0

    def _place_function(self, ui, fn, obj, pristine, rel, base):
        a, size = int(fn['address'], 16), fn['size']
        defs = [s for s in pristine.by_name.get(fn['symbol'], ()) if s.section > 0]
        if len(defs) != 1:
            self.problems['listed function: no single definition in its object'] += 1
            self.unplaced_functions.append((a, fn['symbol'], 'no single definition'))
            return
        s = obj.symbols.get(defs[0].index)
        if s is None or s.section <= 0:
            self.unplaced_functions.append((a, fn['symbol'], 'undefined in the edited object'))
            return
        vas = sorted(set(self.map.find(s.name, s.storage, base)))
        if not vas:
            self.unplaced_functions.append((a, fn['symbol'], 'not in the map (pruned)'))
            return
        if len(vas) > 1:
            self.problems['listed function: several addresses in the map'] += 1
        va = vas[0]
        self.places.add(a, size, va, 'function', fn['symbol'], self.inputs.units[ui]['source'])
        self.function_rows.append((a, size, va, ui, fn['symbol'], rel, s.section, s.value))

    def _place_sections(self, obj, key, mapobj, objdata):
        """Every section of an object that a public symbol in the map places (its relink start is that symbol's
        address minus its value), and, for decomp objects, every data symbol a unit's map binds to one address.
        mapobj is the object as the map's last column names it."""
        seen = set()
        for sym in obj.defined_symbols():
            if sym.storage != 2:
                continue
            sec = obj.sections[sym.section]
            if sec.flags & (SCN_REMOVE | SCN_INFO):
                continue
            vas = [a for a, o in self.map.pub.get(sym.name, ()) if o.lower() == mapobj]
            if len(vas) != 1:
                continue
            start = vas[0] - sym.value
            if sym.section not in seen:
                seen.add(sym.section)
                self.sections_at.append((start, start + len(sec.data), key, sym.section))
            if objdata and not sec.flags & SCN_CODE and sym.name in self.recipe_unique:
                a = self.recipe_unique[sym.name]
                n = piece_end(obj, sym.section, sym.value) - sym.value
                self.places.add(a, n, vas[0], 'objdata', sym.name, key)

    def _place_libraries(self, libraries):
        """A runtime section the inventory identifies at an original address is placed where the map puts the same
        member's same name. This reuses the A1.3 identification: a wrong one is invisible here."""
        members = {}
        for path in libraries:
            lib = os.path.splitext(os.path.basename(path))[0].lower()
            for mname, obj in Archive(path).objects():
                members.setdefault((lib, os.path.basename(mname.replace('\\', '/')).lower()), obj)
        self.lib_members = members
        used = collections.defaultdict(set)
        for name, rows in self.map.pub.items():
            for a, o in rows:
                if ':' in o and o.lower().endswith('.obj'):
                    used[tuple(o.lower().split(':', 1))].add(name)
        for key in used:
            obj = members.get(key)
            if obj is not None:
                self._place_sections(obj, 'lib:%s:%s' % key, '%s:%s' % key, objdata=False)
        n = 0
        for it in self.inputs.inventory['items']:
            if it['cls'] != 'library':
                continue
            m = re.match(r'^(\w+)\.lib\((.+)\)$', it['provider'])
            if not m:
                continue
            key = (m.group(1).lower(), m.group(2).lower())
            obj = members.get(key)
            start, end = int(it['start'], 16), int(it['end'], 16)
            if obj is None:
                continue
            for name in it.get('names', []):
                vas = [a for a, o in self.map.pub.get(name, ()) if o.lower() == '%s:%s' % key]
                defs = [s for s in obj.by_name.get(name, ()) if s.section > 0]
                if len(vas) == 1 and len(defs) == 1:
                    s = defs[0]
                    sec_start = vas[0] - s.value
                    size = min(end - start, len(obj.sections[s.section].data))
                    self.places.add(start, size, sec_start, 'library', name, '%s(%s)' % key)
                    n += 1
                    break
        self.library_placed = n
        # recipe names the runtime defines (data such as __tls_index, ___security_cookie), where the original holds
        # the member's bytes at the address the recipe gives (a unit's map can be wrong: one binds type_info's vftable
        # to a locator): every byte outside the member's fields equal, a base relocation at every field
        for name, a in self.recipe_unique.items():
            rows = self.map.pub.get(name, ())
            if len(rows) != 1 or ':' not in rows[0][1] or not rows[0][1].lower().endswith('.obj'):
                continue
            va, o = rows[0]
            if self.r.is_code(va) or not self.o.inside(a) or self.o.is_code(a):
                continue
            obj = members.get(tuple(o.lower().split(':', 1)))
            defs = [s for s in obj.by_name.get(name, ()) if s.section > 0] if obj is not None else []
            if len(defs) != 1:
                continue
            s = defs[0]
            sec = obj.sections[s.section]
            n = piece_end(obj, s.section, s.value) - s.value
            if not self._member_bytes(obj, sec, s.value, n, a):
                self.problem('runtime data a unit\'s map puts where the original holds other bytes', a, va)
                continue
            self.places.add(a, n, va, 'libdata', name, o)

    def _member_bytes(self, obj, sec, value, n, a):
        fields = {off - value for off, _, typ in sec.relocs if value <= off < value + n and typ == DIR32}
        for k in fields:
            if (a + k) not in self.o.relocs:
                return False
        if sec.flags & SCN_BSS:
            return all(b == 0 for b in self.o.read(a, n)) and not any(p for p in self.o.relocs_in(a, a + n))
        raw, mine = self.o.read(a, n), sec.data[value:value + n]
        for i in range(n):
            if any(i - 3 <= k <= i for k in fields):
                continue
            if raw[i] != mine[i]:
                return False
        return True

    def _place_import_thunks(self):
        rel = {}
        for name, rows in self.map.pub.items():
            for va, o in rows:
                if o.lower().endswith('.dll') and self.r.is_code(va) and self.r.read(va, 2) == b'\xff\x25':
                    imp = self.r.iat.get(self.r.u32(va + 2))
                    if imp:
                        rel[imp] = va
        for it in self.inputs.inventory['items']:
            if it['cls'] != 'import-thunk':
                continue
            a = int(it['start'], 16)
            if self.o.read(a, 2) == b'\xff\x25':
                imp = self.o.iat.get(self.o.u32(a + 2))
                if imp in rel:
                    self.places.add(a, 6, rel[imp], 'thunk', '%s!%s' % imp, 'imports')

    # -- one field --------------------------------------------------------------------------------------------
    def piece_at(self, y):
        i = bisect.bisect_right(self.sec_starts, y) - 1
        for j in range(i, max(i - 8, -1), -1):
            s = self.sections_at[j]
            if s[0] <= y < s[1]:
                return s
        return None

    def expected(self, x):
        """The relink addresses the placements give for x, best first (the one whose bytes agree longest)."""
        cands = self.places.covering(x)
        if not cands:
            return []
        exp = []
        for r in cands:
            y = r[2] + x - r[0]
            if y not in exp:
                exp.append(y)
        return exp

    def target(self, x, y, typ, hint, site=None):
        """Verdict for a field whose original target is x and relink target is y (site: the field's original address).

        Code is identity: y must be the placement for x (one jmp hop allowed: code.obj's runtime thunks). Data is
        settled in two parts: a target another placement also stands for is an identity question answered over
        every reference at the end (one storage per original address); a target no placement stands for, or one
        placed for another original address, is a piece whose bytes are compared in stage 2 (for read-only data
        equal bytes are enough: the original's pooled literal and a unit's own copy are the same constant)."""
        if not self.dry:
            self.reach[x][y] += 1
            if (x, y) not in self.sites:
                self.sites[(x, y)] = site
        exp = self.expected(x)
        if y in exp:
            return None
        if y == 0:
            return ('D', 'holds 0 where the original has an address')
        if y in self.traps:
            return ('D', 'reaches the trap _fnv_unreachable where the original has an address')
        if not self.o.inside(x):
            return ('B', 'the original holds an address outside the image here')
        stands = self.places.standing(y)
        if self.o.is_code(x):
            if self.r.is_code(y) and self.r.read(y, 1) == b'\xe9':
                hop = y + 5 + self.r.s32(y + 1)
                if hop in exp:
                    return None
            imp = self.import_thunk(self.o, x)
            if imp is not None:
                if self.import_thunk(self.r, y) == imp:
                    return None
                return ('C', 'reaches %s where the original calls the import thunk of %s!%s'
                        % (', '.join(self.map.names_at(y)[:1]) or hx(y), imp[0], imp[1]))
            what = ', '.join(sorted({'%s %s (original %s)' % (r[3], r[4], hx(o)) for o, r in stands})[:2]) or \
                ', '.join(self.map.names_at(y)[:2]) or 'code no placement stands for'
            if exp or x in self.known.functions:
                if self.dry:
                    return ('C', 'reaches another function')
                self.c_cases.append((x, y, site))
                same = self.code_same(x, y)
                tail = '; %s' % same if same else '; other code'
                if exp:
                    return ('C', 'reaches %s instead of the placement for %s%s' % (what, hx(x), tail))
                return ('C', 'reaches %s where the original calls its listed function at %s, which the relink '
                             'does not place%s' % (what, hx(x), tail))
            if not self.dry:
                self.pending.setdefault((x, y), hint)
            return 'pending'
        if any(o == x for o, r in stands):
            if not self.dry:
                self.alternates.add(x)
            return 'alternate'
        past = self.past_end(x, y, hint) if typ == DIR32 else None
        if past is not None:
            p, dist = past
            other = ', '.join(sorted({'%s %s' % (r[3], r[4]) for o, r in stands})[:1]) or \
                'storage no placement stands for'
            what = '%s (original %s..%s)' % (p[4], hx(p[0]), hx(p[1])) if p[0] != 'section' else \
                'a symbol of its own section (%s, %#x bytes)' % (p[1], p[3])
            if not self.dry:
                self.past_end_fields[(x, y)] += 1
                self.past_end_sites[(x, y)].append(site)
                self.past_end_what[(x, y)] = (what, dist)
            return ('C', 'bound as %s plus an offset that runs %d bytes past its end: lands on %s, where the relink '
                         'places %s at %s' % (what, dist, other, hx(x), hx(exp[0]) if exp else 'nothing'))
        if x in self.o.iat:
            imp = self.o.iat[x]
            return ('C', 'reaches %s where the original reads the import slot of %s!%s'
                    % (', '.join(self.map.names_at(y)[:1]) or hx(y), imp[0], imp[1]))
        if not self.dry:
            self.pending.setdefault((x, y), hint)
            if stands:
                self.neighbour[(x, y)] = min(o for o, r in stands)
        return 'pending'

    OWN_NAME = re.compile(r'(?:^|[?@_])(?:FUN|DAT|LAB|SUB|UNK|fnv_code|fnv_data|g)_[0-9a-f]{8}')

    def past_end(self, x, y, hint):
        """(what, distance) when the object's relocation names a symbol whose own storage ends before the symbol plus
        the field's addend (W1's "previous island plus its size"): in the original the bytes there are the next
        item, in the relink padding or whatever the linker put next. what is the placement row holding the named
        symbol, or the object section for a symbol the object defines itself."""
        if not hint:
            return None
        if hint[0] == 'ext':
            _, name, addend = hint
            rows = self.map.pub.get(name, ())
            if len(rows) != 1 or addend <= 0 or rows[0][0] + addend != y:
                return None
            m = rows[0][0]
            stands = self.places.standing(m)
            if not stands:
                return None
            o, p = max(stands, key=lambda t: t[1][1] - t[1][0])
            end = p[2] + (p[1] - p[0])
            return (p, y - end) if y >= end else None
        if hint[0] == 'local':
            _, key, sec_i, value, addend, typ, n = hint
            if (key, sec_i) in self.island_size:
                # an island section ends in padding: the island's own end is what the original's layout covers
                n = self.island_pad[(key, sec_i)] + self.island_size[(key, sec_i)]
            if typ == DIR32 and addend > 0 and value + addend >= n:
                return (('section', key, sec_i, n), value + addend - n)
        return None

    @staticmethod
    def empty_function(pe, a):
        """'ret' or 'ret N' when the code at a returns at once (with or without the /Od frame), else None."""
        raw = pe.read(a, 10)
        for frame in (b'', b'\x55\x8b\xec\x5d', b'\x8b\xff\x55\x8b\xec\x5d'):
            if raw.startswith(frame + b'\xc3'):
                return 'ret'
            if raw.startswith(frame + b'\xc2'):
                return 'ret %d' % struct.unpack_from('<H', raw, len(frame) + 1)[0]
        return None

    def code_same(self, x, y):
        """Why a call reaching another function than T(x) may behave the same: the storage at y holds the original's
        code at x (bytes and fields through T), or carries one of the names the recipe gives x (another copy of the
        same function, such as the runtime's own; names made from an address do not count). None otherwise."""
        key = (x, y)
        if key not in self._same:
            res = None
            ex, ey = self.empty_function(self.o, x), self.empty_function(self.r, y)
            if ex is not None and ex == ey:
                res = 'its code is the original\'s in effect: both are empty functions (%s)' % ex
            elif self.same_bytes(x, y):
                res = 'its code is the original\'s'
            else:
                if self.runtime_code(x):
                    # runtime code: only the inventory's identification counts (a unit's map calls the runtime's
                    # tolower both _tolower and __tolower, two functions that behave differently)
                    names = set(self.inv_names.get(x, ()))
                else:
                    names = {n for n in self.known.names.get(x, ()) if not self.OWN_NAME.search(n)}
                both = sorted(names & set(self.map.names_at(y)))
                if both:
                    res = 'the same function by name (%s), another copy' % both[0]
            self._same[key] = res
        return self._same[key]

    def problem(self, what, x=None, y=None):
        self.problems[what] += 1
        if x is not None and len(self.problem_examples[what]) < 5:
            self.problem_examples[what].append('%s -> %s' % (hx(x), hx(y) if y is not None else ''))

    @staticmethod
    def import_thunk(pe, a):
        """The import a `jmp dword ptr [slot]` at a jumps through, or None."""
        if pe.inside(a, 6) and pe.read(a, 2) == b'\xff\x25':
            return pe.iat.get(pe.u32(a + 2))
        return None

    def field(self, xs, ys, typ, hint):
        o, r = self.o, self.r
        if typ == DIR32:
            ov, rv = o.u32(xs), r.u32(ys)
            oh, rh = xs in o.relocs, ys in r.relocs
            if oh and rh:
                if o.is_code(xs) and not self.dry:
                    self.code_targets.add(ov)
                return self.target(ov, rv, typ, hint, xs)
            if oh:
                return ('D', 'holds 0 where the original has an address') if rv == 0 else \
                    ('B', 'a number where the original has an address')
            if rh:
                return ('B', 'an address where the original holds a number')
            return None if ov == rv else ('B', 'another number than the original (an absolute symbol)')
        if typ == REL32:
            return self.target(xs + 4 + o.s32(xs), ys + 4 + r.s32(ys), typ, hint, xs)
        if typ == SECREL:
            return self.target(o.tls + o.u32(xs), r.tls + r.u32(ys), typ, hint, xs)
        if typ == DIR32NB:
            return self.target(o.u32(xs) + o.base, r.u32(ys) + r.base, typ, hint, xs)
        return 'skip'

    # -- one piece --------------------------------------------------------------------------------------------
    def compare(self, x, y, size, fields):
        """Compare the relink's size bytes at y with the original's at x. fields: [(offset, type, hint)] relative to
        x, the object's relocations. Returns ([(offset, class, why)], fields compared, bytes differing)."""
        o, r = self.o, self.r
        out = []
        mask = set()
        nf = 0
        count = self.fields if not self.dry else collections.Counter()

        def verdict(k, v):
            if v is None:
                count['OK'] += 1
            elif v in ('pending', 'alternate'):
                count[v] += 1
            else:
                count[v[0]] += 1
                out.append((k, v[0], v[1]))

        for k, typ, hint in fields:
            if k < 0 or k + 4 > size:
                continue
            v = self.field(x + k, y + k, typ, hint)
            if v == 'skip':
                continue
            nf += 1
            mask.add(k)
            verdict(k, v)
        # the original's base relocations the object has no field for: an address held as a number; where the relink
        # relocates the field too, the object piece is not the whole story (the field is compared through T anyway)
        for p in o.relocs_in(x, x + size):
            k = p - x
            if k not in mask and k + 4 <= size:
                mask.add(k)
                if (y + k) in r.relocs:
                    if not self.dry:
                        self.problem('a field both images relocate that the object piece does not', x + k, y + k)
                    nf += 1
                    verdict(k, self.field(x + k, y + k, DIR32, None))
                elif r.u32(y + k) == 0:
                    t = o.u32(x + k)
                    verdict(k, ('D', 'holds 0 where the original has an address (of %s %s)' % (
                        self.known.kind(t) if o.inside(t) else 'something', 'the relink places'
                        if self.expected(t) else 'nothing in the relink stands for')))
                else:
                    verdict(k, ('B', 'a number where the original has an address'))
        for p in r.relocs_in(y, y + size):
            k = p - y
            if k not in mask and k + 4 <= size:
                mask.add(k)
                verdict(k, ('B', 'an address where the original holds a number'))
        # every other byte directly, between the fields
        pos, nb = 0, 0
        for k in sorted(mask) + [size]:
            if k > pos:
                a, b = o.read(x + pos, k - pos), r.read(y + pos, k - pos)
                if a != b:
                    diff = [i for i in range(len(a)) if a[i] != b[i]]
                    nb += len(diff)
                    out.append((pos + diff[0], 'B', 'bytes differ (%d)' % len(diff)))
            pos = max(pos, k + 4)
        out.sort()
        return out, nf, nb

    def _fields(self, obj, key, sec_i, relocs, value, size):
        """The object's relocations inside [value, value + size), relative to value, with a hint for the piece
        each targets (a symbol the object defines: its section and offset, which also teaches that section's relink
        start; else the external name)."""
        out = []
        lo = bisect.bisect_left(relocs, (value,))
        for off, typ, si, addend in relocs[lo:]:
            if off >= value + size:
                break
            s = obj.symbols.get(si)
            if s is None:
                hint = None
            elif s.section > 0:
                hint = ('local', key, s.section, s.value, addend, typ, len(obj.sections[s.section].data))
            else:
                hint = ('ext', s.name, addend if typ == DIR32 else 0)
            out.append((off - value, typ, hint))
        return out

    def _learn(self, va, fields):
        for k, typ, hint in fields:
            if hint and hint[0] == 'local' and typ in (DIR32, REL32):
                _, key, sec_i, value, addend, _, n = hint
                if typ == DIR32:
                    if (va + k) not in self.r.relocs:
                        continue
                    y = self.r.u32(va + k)
                else:
                    y = va + k + 4 + self.r.s32(va + k)
                start = y - addend - value
                prev = self.learned.setdefault((key, sec_i), start)
                if prev != start:
                    self.problems['a section placed at two addresses by its references'] += 1
                elif (key, sec_i) not in self.learned_size:
                    self.learned_size[(key, sec_i)] = n
                    self._learned_index = None

    def learned_at(self, y):
        """A section placed only through the references to its own symbols (statics: EH funclets, literals)."""
        if self._learned_index is None:
            rows = sorted((s, s + self.learned_size[k], k[0], k[1]) for k, s in self.learned.items()
                          if k in self.learned_size)
            self._learned_index = (rows, [r[0] for r in rows])
        rows, starts = self._learned_index
        i = bisect.bisect_right(starts, y) - 1
        for j in range(i, max(i - 8, -1), -1):
            if rows[j][0] <= y < rows[j][1]:
                return rows[j]
        return None

    def piece(self, x, y, size, fields, kind, name, unit, relink_size, origin):
        """Compare one piece and record its row: only as far as the relink's storage stands for the original's item
        (what follows a shorter storage is another item, whose fields must not be read as this one's)."""
        if relink_size is not None and relink_size < size:
            relink_size = self.continued(x, y, relink_size, size)
        verdicts, nf, nb = self.compare(x, y, min(size, relink_size) if relink_size is not None else size, fields)
        self._learn(y, fields)
        self.counts[origin + ': items'] += 1
        self.counts[origin + ': bytes'] += size
        self.counts[origin + ': fields'] += nf
        return self.row(x, y, size, verdicts, kind, name, unit, relink_size, origin)

    def continued(self, x, y, n, size):
        """How far the relink's storage at y keeps standing for the original's bytes from x: past its own end n, a
        placement that stands for x + n at y + n continues it (the same layout goes on)."""
        while n < size:
            nxt = [r for r in self.places.covering(x + n) if r[2] + (x + n - r[0]) == y + n]
            if not nxt:
                break
            n = min(size, max(r[1] for r in nxt) - x)
        if n < size and not self.o.is_writable(x) and not self.o.is_code(x):
            # read-only: the storage after it holds the original's following bytes (the same next item, unnamed),
            # so a read past the declared end still gets the original's data; zeros prove nothing
            rest = self.o.read(x + n, size - n)
            if any(rest) and rest == self.r.read(y + n, size - n) and not self.o.relocs_in(x + n, x + size) \
                    and not self.r.relocs_in(y + n, y + size):
                if not self.dry:
                    self.notes['read-only items continued by the original\'s following bytes'] += 1
                n = size
        return n

    def row(self, x, y, size, verdicts, kind, name, unit, relink_size, origin):
        cls, detail, why = 'OK', '', ''
        if relink_size is not None and relink_size < size:
            relink_size = self.continued(x, y, relink_size, size)
        if relink_size is not None and relink_size < size:
            verdicts = [v for v in verdicts if v[0] < relink_size]
            rest = self.o.read(x + relink_size, size - relink_size)
            why = 'cut' if any(rest) else 'cut-zero'
            # (milestone 3, stage 3d: the relink's storage ends where a runtime member's own section starts, at the
            # same address in both images, the item standing at its original address too. link.py places that
            # section by the original's pointers of the member's own code, and the extent this check reads for the
            # zero-filled item before it runs to the next address the original's code names, past the member's first
            # variable, which nothing names: ios.obj's _Fpz at 0x0126faf0, iosptrs.obj's _Ptr_cin at 0x0126fc4c.
            # The original's item ends there as well)
            if why == 'cut-zero' and x == y and self.runtime_section_at(y + relink_size):
                why = 'cut-zero at a runtime member\'s own section'
            cls = 'A'
            detail = 'the relink\'s storage ends after %#x of the original\'s %#x bytes%s%s' % (
                relink_size, size, '' if any(rest) else ' (the rest is zero in the original)',
                '; %d other differences before that' % len(verdicts) if verdicts else '')
        for c in ('D', 'C', 'B'):
            hits = sorted((v for v in verdicts if v[1] == c),
                          key=lambda v: ('its code is the original' in v[2] or 'the same function by name' in v[2], v[0]))
            if hits and cls == 'OK':
                cls = c
                k, _, why = hits[0]
                more = len(verdicts) - 1
                detail = '+%#x: %s%s' % (k, why, '; %d more' % more if more else '')
        row = dict(orig=hx(x), name=name, kind=kind, unit=unit, orig_size=size, relink_addr=hx(y),
                   relink_size=size if relink_size is None else relink_size, **{'class': cls})
        if cls != 'OK':
            row['detail'] = detail
            row['severity'] = self.severity(cls, kind, why, x)
            row['why'] = why
            if cls == 'A' and x in WIDTHS:
                row['severity'] = WIDTHS[x][0]
                row['detail'] = detail + '; reads decoded: ' + WIDTHS[x][1]
        row['origin'] = origin
        self.rows.append(row)
        return row

    def runtime_section_at(self, va):
        """A symbol of a runtime member (an object label lib:member) starts at relink address va (the map)."""
        i = bisect.bisect_left(self.map.starts, va)
        while i < len(self.map.rows) and self.map.rows[i][0] == va:
            if ':' in self.map.rows[i][2]:
                return True
            i += 1
        return False

    def severity(self, cls, kind, why, x):
        """stop: the game would call or read the wrong thing; debt: a kind docs/link.md "The debt" records; note:
        the rest (equal behaviour likely, or nothing the relink reaches)."""
        if cls == 'D':
            if 'trap' in why or 'import' in why or 'runtime' in why:
                return 'debt'
            return 'stop'
        if cls == 'A':
            if why == 'cut-zero' and not self.o.is_writable(x):
                return 'note'
            if why == 'cut-zero at a runtime member\'s own section':
                return 'note'
            return 'stop'
        if cls == 'B':
            return 'note' if kind == 'string' else 'stop'
        if cls == 'C':
            m = re.search(r'(?:the placement for|its listed function at) (0x[0-9a-f]{8})', why)
            if m and int(m.group(1), 16) in VERIFIED:
                return VERIFIED[int(m.group(1), 16)][0]
            if 'its code is the original\'s' in why or 'the same function by name' in why:
                return 'note'
            return 'note' if 'copies' in why and not self.o.is_writable(x) else 'stop'
        return 'note'

    # -- stage 1: code ------------------------------------------------------------------------------------------
    def stage1(self):
        t0 = time.time()
        inp = self.inputs
        rows = collections.defaultdict(list)
        for row in self.function_rows:
            rows[row[5]].append(row)
        for rel in sorted(rows):
            obj = load_object(inp.object_path(rel))
            relocs = {}
            for a, size, va, ui, symbol, _, sec_i, value in rows[rel]:
                if sec_i not in relocs:
                    relocs[sec_i] = section_relocs(obj.sections[sec_i])
                fields = self._fields(obj, rel, sec_i, relocs[sec_i], value, size)
                self.piece(a, va, size, fields, 'function', symbol, inp.units[ui]['source'],
                           piece_end(obj, sec_i, value) - value, 'function')
        # code.obj's islands
        obj = self.obj('code.obj')
        for sec in obj.sections[1:]:
            mm = re.match(r'^\.text\$fnv([0-9a-f]{8})$', sec.name)
            g = self.map.groups.get(sec.name)
            if not mm or g is None:
                continue
            a = int(mm.group(1), 16)
            pad = a - self.island_origin.get(('code.obj', sec.index), a)
            size = self.island_size.get(('code.obj', sec.index), len(sec.data) - pad)
            fields = self._fields(obj, 'code.obj', sec.index, section_relocs(sec), pad, size)
            self.piece(a, g[0] + pad, size, fields, 'island', sec.name, 'code.obj', None, 'island')
        # the code those reach that no placement stands for: EH handlers and funclets, unlisted code
        self.follow(code_only=True)
        return time.time() - t0

    # -- following targets no placement stands for --------------------------------------------------------------
    def obj(self, key):
        o = self._cache.get(key)
        if o is not None:
            return o
        if key in ('code.obj', 'globals.obj'):
            o = load_object(self.inputs.generated[key])
        elif key.startswith('lib:'):
            _, lib, member = key.split(':', 2)
            o = self.lib_members[(lib, member)]
        else:
            o = load_object(self.inputs.object_path(key))
        if len(self._cache) >= 48:
            for k in list(self._cache)[:16]:
                if k not in ('code.obj', 'globals.obj'):
                    del self._cache[k]
        self._cache[key] = o
        return o

    def relocs_of(self, key, sec_i):
        k = (key, sec_i)
        if k not in self._relocs:
            if len(self._relocs) > 4096:
                self._relocs.clear()
            self._relocs[k] = section_relocs(self.obj(key).sections[sec_i])
        return self._relocs[k]

    def locate(self, y, hint):
        """(object key, section index, offset) of the object piece the relink holds at y, or None."""
        if hint and hint[0] == 'local':
            start = self.learned.get((hint[1], hint[2]))
            if start is not None and start <= y:
                return hint[1], hint[2], y - start
        p = self.piece_at(y) or self.learned_at(y)
        if p is not None:
            return p[2], p[3], y - p[0]
        return None

    def literal_extent(self, x, name, size):
        """A literal's own extent at x in the original: a string to its terminator, a constant by its name."""
        m = re.match(r'^__(?:real|xmm)@([0-9a-f]+)$', name)
        if m:
            return min(size, len(m.group(1)) // 2)
        if name.startswith('??_C@_1'):
            raw = self.o.read(x, size)
            for i in range(0, len(raw) - 1, 2):
                if raw[i] == 0 and raw[i + 1] == 0:
                    return i + 2
            return size
        if name.startswith(('$SG', '??_C@')):
            raw = self.o.read(x, size)
            end = raw.find(b'\0')
            return end + 1 if end >= 0 else size
        return size

    def code_extent(self, x, size):
        """A code item's extent without the INT3 padding after it."""
        raw = self.o.read(x, size)
        n = len(raw.rstrip(b'\xcc'))
        return max(1, n)

    def item_extent(self, x):
        """The original's extent of an item someone else's storage stands for: the gap to the next start, but a
        string ends at its terminator and a type descriptor after its name (what follows is alignment)."""
        size = self.known.extent(x)
        if self.o.is_code(x):
            return self.code_extent(x, size)
        kind = self.known.kind(x)
        if kind == 'string' or (kind == 'static' and not self.o.is_writable(x) and self.known.is_string(x)):
            raw = self.o.read(x, size)
            end = raw.find(b'\0')
            return end + 1 if end >= 0 else size
        if kind == 'descriptor':
            raw = self.o.read(x + 8, max(0, size - 8))
            end = raw.find(b'\0')
            return 8 + end + 1 if end >= 0 else size
        return size

    def follow(self, code_only=False):
        """Compare the pieces the relink holds at targets no placement stands for, and what those reach, until no
        new target turns up."""
        rounds = 0
        while True:
            todo = [(xy, h) for xy, h in self.pending.items()
                    if xy not in self.followed and (not code_only or self.o.is_code(xy[0]))]
            if not todo:
                break
            rounds += 1
            located = []
            for (x, y), h in todo:
                self.followed.add((x, y))
                loc = self.locate(y, h)
                located.append((loc[0] if loc else '', x, y, loc))
            located.sort(key=lambda t: (t[0], t[1]))
            for key, x, y, loc in located:
                self._follow_one(x, y, loc)
        return rounds

    def _follow_one(self, x, y, loc):
        kind = self.known.kind(x)
        size = self.item_extent(x)
        name = self.known.name(x)
        if loc is None:
            # no object piece holds y (a thunk the linker made, a runtime piece no public symbol places): the relink's
            # own base relocations stand in for the fields
            self.problems['followed target that no object piece holds'] += 1
            fields = [(p - y, DIR32, None) for p in self.r.relocs_in(y, y + size)]
            self.piece(x, y, size, fields, kind, name, '', None, 'followed')
            return
        key, sec_i, off = loc
        obj = self.obj(key)
        sec = obj.sections[sec_i]
        if off >= len(sec.data):
            self.problems['followed target past its object section'] += 1
            return
        sym = None
        for s in sec.symbols:
            if s.value <= off and s.storage in (2, 3):
                sym = s
            elif s.value > off:
                break
        pname = sym.name if sym is not None else sec.name
        if sym is not None and sym.value == off:
            size = self.literal_extent(x, sym.name, size)
        own = piece_end(obj, sec_i, off) - off
        if key.startswith('lib:'):
            # a runtime member's piece is the original's own member's: its extent is the member's
            size = min(size, own)
        fields = self._fields(obj, key, sec_i, self.relocs_of(key, sec_i), off, size)
        unit = key if not key.startswith('lib:') else key[4:]
        row = self.piece(x, y, size, fields, kind, name or pname, unit, own, 'followed')
        other = self.neighbour.get((x, y))
        if other is not None and (row['class'] != 'OK' or self.o.is_writable(x)):
            # the storage at y is the one the relink places for another original address: the field reaches a
            # neighbour, not a copy of its own target (writable: even with equal bytes, a write lands on the
            # neighbour)
            row.update({'class': 'C', 'why': 'neighbour', 'severity': 'stop',
                        'detail': 'reaches the storage the relink places for %s (%s)%s at %s; %s' % (
                            hx(other), self.known.name(other) or '?',
                            ' whose bytes are not the original\'s' if row['class'] != 'OK' else
                            ', writable, instead of the original\'s item', hx(x), row.get('detail', ''))})
        site = self.sites.get((x, y))
        if site is not None and row['class'] != 'OK':
            row['detail'] = row.get('detail', '') + '; first reached from the original\'s %s' % hx(site)

    # -- stage 2: data ------------------------------------------------------------------------------------------
    def stage2(self):
        t0 = time.time()
        self.follow()
        self.globals_islands()
        self.object_data()
        self.follow()
        self.imports()
        self.inittab()
        self.locators()
        self.follow()
        self.identity()
        self.unreached()
        self.dead_copies()
        return time.time() - t0

    def referenced(self, x, y, n):
        """Does anything reach the relink's storage [y, y + n) standing for x: a compared field, or any address field
        of the relink pointing into it?"""
        if y in self.reach.get(x, ()):
            return True
        if not hasattr(self, '_targets'):
            self._targets = sorted({self.r.u32(p) for p in self.r.reloc_list})
        i = bisect.bisect_left(self._targets, y)
        return i < len(self._targets) and self._targets[i] < y + max(1, n)

    def dead_copies(self):
        """A storage compared because a name places it (globals.obj, object or runtime data) that no compared field
        reaches and no address field of the relink points into is a dead copy: its differences are notes. So is a
        vftable without its locator that nothing in the relink stores."""
        for row in self.rows:
            if row['class'] in ('OK', 'F') or row['origin'] not in ('globals', 'objdata', 'libdata', 'locator') \
                    or row.get('severity') != 'stop' or not row['relink_addr']:
                continue
            x, y = int(row['orig'], 16), int(row['relink_addr'], 16)
            n = row['relink_size']
            if row['origin'] == 'locator':
                # the row is slot -1; the storage that must be referenced is the vftable after it
                x, y, n = x + 4, y + 4, self.known.extent(x + 4)
            if self.referenced(x, y, n):
                continue
            row['severity'] = 'note'
            row['detail'] = row.get('detail', '') + '; nothing in the relink points at this storage (a dead copy)'
            self.notes['differences in storages nothing in the relink points at (dead copies): %s' %
                       row['origin']] += 1

    def globals_islands(self):
        """Each globals.obj island compared over its whole range (its relocations are the fields), then cut into the
        original's items at the known starts inside it; an item that runs past the island's end is continued only
        by a placement that keeps the layout."""
        obj = self.obj('globals.obj')
        starts = self.known.starts
        for sec in obj.sections[1:]:
            mm = re.match(r'^\.(\w+)\$G([0-9a-f]{8})$', sec.name)
            g = self.map.groups.get(sec.name)
            if not mm or g is None:
                continue
            first = int(mm.group(2), 16)
            pad = first - self.island_origin.get(('globals.obj', sec.index), first)
            x, y = first, g[0] + pad
            size = self.island_size.get(('globals.obj', sec.index), len(sec.data) - pad)
            fields = self._fields(obj, 'globals.obj', sec.index, self.relocs_of('globals.obj', sec.index), pad, size)
            verdicts, nf, nb = self.compare(x, y, size, fields)
            self._learn(y, fields)
            self.counts['globals: islands'] += 1
            self.counts['globals: bytes'] += size
            self.counts['globals: fields'] += nf
            i, j = bisect.bisect_left(starts, x), bisect.bisect_left(starts, x + size)
            inner = starts[i:j]
            if not inner or inner[0] != x:
                inner = [x] + inner
            vi = 0
            for n, s in enumerate(inner):
                e = self.known.extent(s)
                if self.known.kind(s) in ('string', 'descriptor'):
                    e = min(e, self.item_extent(s))
                inside = x + size - s
                end = s + min(e, inside)
                sub = []
                while vi < len(verdicts) and verdicts[vi][0] < end - x:
                    k, c, why = verdicts[vi]
                    if k >= s - x:
                        sub.append((k - (s - x), c, why))
                    vi += 1
                self.row(s, y + s - x, e, sub, self.known.kind(s), self.known.name(s), 'globals.obj',
                         inside if e > inside else None, 'globals')

    def object_data(self):
        """Data a unit's map binds to one address and an object (or the runtime) defines: compared over the
        original's extent, the defining object's relocations as fields."""
        todo = collections.defaultdict(list)
        for r in self.places.rows:
            if r[3] == 'objdata':
                todo[r[5]].append(r)
            elif r[3] == 'libdata':
                todo['lib:' + r[5].lower()].append(r)
        for key in sorted(todo):
            try:
                obj = self.obj(key)
            except KeyError:
                self.problems['object data whose object is not read'] += len(todo[key])
                continue
            for a, end, va, kind, name, _ in todo[key]:
                defs = [s for s in obj.by_name.get(name, ()) if s.section > 0]
                if len(defs) != 1:
                    self.problems['object data with no single definition'] += 1
                    continue
                s = defs[0]
                size = self.literal_extent(a, name, self.item_extent(a))
                own = piece_end(obj, s.section, s.value) - s.value
                if kind == 'libdata':
                    # the runtime's variable is the original's own member: its extent is the member's, the gap after
                    # it in the original is another runtime variable no name marks
                    size = min(size, own)
                fields = self._fields(obj, key, s.section, self.relocs_of(key, s.section), s.value, size)
                unit = key[4:] if key.startswith('lib:') else key
                self.piece(a, va, size, fields, self.known.kind(a), name, unit, own, kind)

    def imports(self):
        for slot, imp in sorted(self.o.iat.items()):
            r = self.r.iat_of.get(imp)
            row = dict(orig=hx(slot), name='%s!%s' % imp, kind='iat', unit=imp[0], orig_size=4,
                       relink_addr=hx(r) if r else '', relink_size=4 if r else 0, origin='iat')
            if r:
                row['class'] = 'OK'
            else:
                row.update({'class': 'D', 'detail': 'the relink imports no %s from %s' % (imp[1], imp[0]),
                            'severity': 'debt', 'why': 'missing import'})
            self.rows.append(row)

    def runtime_code(self, a):
        """Is a inside a runtime-library item of the A1.3 inventory?"""
        if not hasattr(self, '_lib_ranges'):
            rs = sorted((int(i['start'], 16), int(i['end'], 16)) for i in self.inputs.inventory['items']
                        if i['cls'] == 'library')
            self._lib_ranges = (rs, [r[0] for r in rs])
        rs, starts = self._lib_ranges
        i = bisect.bisect_right(starts, a) - 1
        return i >= 0 and a < rs[i][1]

    def inittab(self):
        """The original's C++ initialiser table slot for slot against code.obj's .CRT$XCT and .CRT$XCV."""
        t = self.inputs.inventory['summary']['init_tables']['C++ dynamic initializer']
        start, end = int(t[0], 16), int(t[1], 16)
        obj = self.obj('code.obj')
        x = start + 4
        for name in ('.CRT$XCT', '.CRT$XCV'):
            sec = next((s for s in obj.sections[1:] if s.name == name), None)
            g = self.map.groups.get(name)
            if sec is None or g is None:
                self.problems['initialiser table section missing'] += 1
                continue
            if g[1] != len(sec.data):
                self.problems['initialiser table group shared with another object'] += 1
            size = min(len(sec.data), end - x)
            fields = self._fields(obj, 'code.obj', sec.index, self.relocs_of('code.obj', sec.index), 0, size)
            verdicts, nf, nb = self.compare(x, g[0], size, fields)
            self.counts['inittab: slots'] += size // 4
            self.counts['inittab: fields'] += nf
            bad = []
            for k, c, why in verdicts:
                v = self.o.u32(x + k)
                if c in ('B', 'D') and (why.startswith('a number') or why.startswith('holds 0')) and \
                        self.r.u32(g[0] + k) == 0:
                    lib = self.runtime_code(v)
                    c, why = 'D', ('a runtime initialiser the original calls here, which the relink runs from the '
                                   'runtime\'s own .CRT$XCU slot' if lib else 'holds 0 where the original has an '
                                                                              'initialiser')
                bad.append((k, c, why))
            for k, c, why in bad:
                self.row(x + k, g[0] + k, 4, [(0, c, why)], 'inittab', 'slot %d of __xc_a' % ((x + k - start) // 4),
                         'code.obj', None, 'inittab')
            self.row(x, g[0], size, [], 'inittab', name + ' (%d slots)' % (size // 4), 'code.obj', None, 'inittab')
            x += size

    def locators(self):
        """Slot -1 of every vftable compared: the original's pointer to its complete object locator must reach the
        relink's copy of it (or what stands for it); a vftable the original compiled without RTTI is counted."""
        storages = collections.defaultdict(list)
        for row in self.rows:
            if row['kind'] == 'vftable' and row['relink_addr'] and row['origin'] != 'identity':
                storages[int(row['orig'], 16)].append((int(row['relink_addr'], 16), row))
        for x in sorted(storages):
            # the storage the references reach (most fields), else the first placement's
            ys = self.reach.get(x)
            exp = self.expected(x)
            cands = [y for y, _ in storages[x]]
            y = next((v for v, n in ys.most_common() if v in cands), None) if ys else None
            if y is None:
                y = next((v for v in exp if v in cands), cands[0])
            row = next(r for v, r in storages[x] if v == y)
            if not self.known.locator_at(x - 4):
                rh = (y - 4) in self.r.relocs
                self.notes['vftables without a locator in the original, the relink: %s' %
                           ('a pointer at slot -1' if rh else 'no pointer at slot -1')] += 1
                continue
            self.notes['vftables with a locator in the original'] += 1
            if (y - 4) not in self.r.relocs:
                v = self.r.u32(y - 4)
                td = self.o.u32(self.o.u32(x - 4) + 12)
                cls = self.o.read(td + 8, 96).split(b'\0')[0].decode('latin-1')
                self.row(x - 4, y - 4, 4, [(0, 'D', 'no locator at slot -1 (%s) of the vftable of %s'
                                            % ('0' if v == 0 else 'a number', cls))],
                         'rtti', 'slot -1 of ' + row['name'], row['unit'], None, 'locator')
                continue
            v = self.target(self.o.u32(x - 4), self.r.u32(y - 4), DIR32, None)
            self.fields['locator: ' + ('OK' if v is None else v if isinstance(v, str) else v[0])] += 1
            if isinstance(v, tuple):
                self.row(x - 4, y - 4, 4, [(0, v[0], v[1])], 'rtti', 'slot -1 of ' + row['name'], row['unit'], None,
                         'locator')

    def same_bytes(self, x, y):
        """Does the relink's storage at y hold the original's item at x (bytes and fields through T)? A comparison
        that records nothing."""
        size = self.known.extent(x)
        if self.o.is_code(x):
            size = self.code_extent(x, size)
        loc = self.locate(y, None)
        fields, own = [(p - y, DIR32, None) for p in self.r.relocs_in(y, y + size)], None
        if loc is not None:
            key, sec_i, off = loc
            obj = self.obj(key)
            sec = obj.sections[sec_i]
            if off < len(sec.data):
                for s in sec.symbols:
                    if s.value == off and s.storage in (2, 3):
                        size = self.literal_extent(x, s.name, size)
                        break
                fields = self._fields(obj, key, sec_i, self.relocs_of(key, sec_i), off, size)
                own = piece_end(obj, sec_i, off) - off
        self.dry = True
        try:
            verdicts, _, _ = self.compare(x, y, size, fields)
        finally:
            self.dry = False
        if own is not None and own < size:
            own = self.continued(x, y, own, size)
        return not verdicts and (own is None or own >= size)

    def identity(self):
        """One storage per original address: an address the compared fields reach at two or more storages is C when
        its storage carries identity (code, writable data, a vftable, a type descriptor). Each other storage's bytes
        are compared with the original's: a copy with the original's bytes is a note (equal code behaves the same,
        a descriptor with the original's name still matches by name), one with other bytes or writable storage is a
        stop (writes through one copy are not seen through the other). Read-only copies of equal bytes are counted
        (the original pooled them; a unit's own literal is the same constant)."""
        for x, ys in sorted(self.reach.items()):
            if len(ys) < 2:
                continue
            code = self.o.is_code(x)
            kind = 'function' if code else self.known.kind(self.known.start_of(x))
            writable = not code and self.o.is_writable(x) and kind != 'descriptor'
            if not (code or writable or kind in ('vftable', 'table', 'descriptor')):
                self.notes['read-only addresses reached at several storages (copies)'] += 1
                continue
            exp = self.expected(x)
            main = next((y for y, n in ys.most_common() if y in exp), ys.most_common(1)[0][0])
            parts, other = [], 0
            for y, n in ys.most_common():
                names = self.map.names_at(y)
                same = y == main or (self.code_same(x, y) is not None if code else self.same_bytes(x, y))
                other += not same
                if len(parts) < 4:
                    parts.append('%s %s (%d fields%s)' % (hx(y), names[0] if names else '', n,
                                                          '' if same else ', other bytes'))
            why = 'split-other' if other or writable else 'split-copies'
            sev = 'stop' if other or writable else 'note'
            if code and x in VERIFIED:
                sev, why = VERIFIED[x][0], 'verified'
            if sev == 'note':
                self.notes['identity: %s reached at several storages with the original\'s bytes' % kind] += 1
            row = self.row(x, main, self.known.extent(x),
                           [(0, 'C', 'reached at %d storages: %s' % (len(ys), '; '.join(parts)))],
                           kind, self.known.name(x), '', None, 'identity')
            row['severity'], row['why'] = sev, why
            site = next((self.sites.get((x, y)) for y in ys if y != main and self.sites.get((x, y))), None)
            if site is not None:
                row['detail'] += '; another storage first reached from the original\'s %s' % hx(site)

    def unreached(self):
        """Targets of the original's base relocations no placement stands for and no compared field reached: the
        relink holds nothing for them (W8's class F; noted here so every target has a row)."""
        sites = collections.defaultdict(int)
        for p in self.o.reloc_list:
            v = self.o.u32(p)
            if v in self.known.targets:
                sites[v] += 1
        for x in sorted(self.known.targets):
            if x in self.reach or self.places.covering(x):
                continue
            kind = self.known.kind(x)
            row = dict(orig=hx(x), name=self.known.name(x), kind=kind, unit='', orig_size=self.known.extent(x),
                       relink_addr='', relink_size=0, origin='unreached', severity='note', why='unreached')
            row['class'] = 'F'
            row['detail'] = 'no storage in the relink stands for it; %d original references' % sites[x]
            self.rows.append(row)
        for a, symbol, why in self.unplaced_functions:
            if self.places.covering(a):
                continue
            self.rows.append(dict(orig=hx(a), name=symbol, kind='function', unit='', orig_size=self.known.extent(a),
                                  relink_addr='', relink_size=0, origin='unreached', severity='note', why=why,
                                  detail='listed function not in the relink (%s)' % why, **{'class': 'F'}))

    def acceptance(self):
        """The spec's acceptance tests 1 and 2, measured on this run."""
        rows_at = collections.defaultdict(list)
        for r in self.rows:
            rows_at[r['orig']].append(r)

        def at(a):
            return [dict(cls=r['class'], kind=r['kind'], orig_size=r['orig_size'], relink=r['relink_addr'],
                         relink_size=r['relink_size'], origin=r['origin']) for r in rows_at.get(hx(a), [])]

        out = {'s_TaskletManager 0x011f8270': at(0x011f8270),
               'hkpBvTreeStreamAgent vftable 0x010ce838': at(0x010ce838)}
        ys = self.reach.get(0x01183fd0, {})
        out['descriptor 0x01183fd0'] = dict(storages=len(ys), fields=sum(ys.values()), rows=at(0x01183fd0))
        inside = []
        for x in self.code_targets:
            run = self.known.run_of(x)
            if run is not None and x != run[0] and x not in self.known.vft_starts:
                inside.append(x)
        ok = sum(1 for x in inside if self.reach.get(x) and all(y in self.expected(x) for y in self.reach[x]))
        out['slots inside a vftable run the original\'s code points at'] = dict(
            slots=len(inside), inside_their_copy=ok,
            starts_inside_runs_not_cutting_them=dict(self.known.inside_run))
        traps = collections.Counter()
        for p in self.r.reloc_list:
            if self.r.u32(p) not in self.traps:
                continue
            stands = self.places.standing(p)
            if not stands:
                traps['outside every placement (past the original\'s item)'] += 1
            elif any(q in self.o.relocs and self.o.is_code(self.o.u32(q)) for q, _ in stands):
                traps['where the original has a pointer to code'] += 1
            else:
                traps['where the original has no pointer'] += 1
        out['relink fields holding _fnv_unreachable'] = dict(traps)
        pe = self.past_end_fields
        out['fields bound as a name plus an offset past its placement\'s end'] = dict(
            fields=sum(pe.values()), original_addresses=len({x for x, y in pe}),
            by_section=dict(collections.Counter(self.o.section_name(x) for x, y in pe)),
            writable=len({x for x, y in pe if self.o.is_writable(x)}),
            each=['%s -> %s: %d fields, first from the original\'s %s' % (
                hx(x), hx(y), n, hx(self.sites[(x, y)]) if self.sites.get((x, y)) else '?')
                for (x, y), n in sorted(pe.items())])
        tls = {x: ys for x, ys in self.reach.items() if self.o.section_name(x) == '.tls'}
        out['TLS'] = dict(original_offsets_reached=len(tls),
                          relink_offsets=len({y for ys in tls.values() for y in ys}),
                          original_offsets_reached_at_several=sum(1 for ys in tls.values() if len(ys) > 1),
                          fields=sum(sum(ys.values()) for ys in tls.values()))
        out['D rows'] = dict(collections.Counter(r.get('why', '')[:60] for r in self.rows if r['class'] == 'D'))
        return out

    RULES = {
        'bind-call-by-address': 'a call or reference whose original target has a storage in the relink binds to '
                                'that storage (identity by address, as type descriptors are bound now); by name only '
                                'where no original address is known',
        'bind-offset-by-address': 'a reference written as a name plus an offset that runs past the end of the '
                                  'name\'s island binds by the original address it stands for, not by the name',
    }

    def groups(self, verified):
        """The findings of the fields of code, grouped by (original target, relink target), each with the rule that
        would fix it, its fields, the functions they are in, and a severity by behaviour: verified[original address]
        gives (severity, reason) where the behaviour was checked; else equal code or the same function by name is a
        note and other code a stop until checked."""
        starts = sorted(self.known.functions)

        def owner(site):
            i = bisect.bisect_right(starts, site) - 1
            if i >= 0 and site < starts[i] + self.known.functions[starts[i]]:
                return starts[i]
            return site

        def side(a, pe, names):
            return dict(address=hx(a), names=names[:3])

        out = []
        by = collections.defaultdict(list)
        for x, y, site in self.c_cases:
            by[(x, y)].append(site)
        for (x, y), sites in sorted(by.items(), key=lambda kv: -len(kv[1])):
            exp = self.expected(x)
            evidence = self.code_same(x, y) or 'other code'
            sev, reason = verified.get(x, ('note' if evidence != 'other code' else 'stop',
                                           evidence if evidence != 'other code' else 'other code, behaviour not checked'))
            out.append(dict(rule='bind-call-by-address', fields=len(sites),
                            from_code=sum(1 for s in sites if s is not None and self.o.is_code(s)),
                            functions=len({owner(s) for s in sites if s is not None}),
                            original=side(x, self.o, sorted(n for n in self.known.names.get(x, ()))),
                            relink=side(y, self.r, self.map.names_at(y)),
                            expected=hx(exp[0]) if exp else '', severity=sev, reason=reason,
                            sites=[hx(s) for s in sorted({s for s in sites if s is not None})]))
        for (x, y), sites in sorted(self.past_end_sites.items(), key=lambda kv: -len(kv[1])):
            what, dist = self.past_end_what[(x, y)]
            exp = self.expected(x)
            out.append(dict(rule='bind-offset-by-address', fields=len(sites),
                            from_code=sum(1 for s in sites if s is not None and self.o.is_code(s)),
                            functions=len({owner(s) for s in sites if s is not None}),
                            original=side(x, self.o, sorted(self.known.names.get(x, ()))),
                            relink=side(y, self.r, self.map.names_at(y)),
                            expected=hx(exp[0]) if exp else '', severity='stop' if self.o.is_writable(x) or
                            not self.same_bytes(x, y) else 'note',
                            reason='bound as %s plus an offset that runs %d bytes past its end; %s' % (
                                what, dist, 'writable: reads and writes go past the island' if self.o.is_writable(x)
                                else 'read-only: what lies past the island in the relink is read'),
                            sites=[hx(s) for s in sorted({s for s in sites if s is not None})]))
        return out

    # -- results ----------------------------------------------------------------------------------------------
    ORDER = ('D', 'C', 'A', 'B', 'E', 'F', 'OK')

    def items(self):
        """One item per original address: the worst class of its rows, the others' details appended."""
        by = collections.OrderedDict()
        for row in sorted(self.rows, key=lambda r: int(r['orig'], 16)):
            by.setdefault(row['orig'], []).append(row)
        out = []
        for orig, rows in by.items():
            rows.sort(key=lambda r: self.ORDER.index(r['class']))
            best = dict(rows[0])
            others = [r for r in rows[1:] if r['class'] != 'OK']
            if others:
                best['detail'] = '; '.join([best.get('detail', '')] + ['%s: %s' % (r['class'], r.get('detail', ''))
                                                                      for r in others[:2]]).strip('; ')
            if len(rows) > 1:
                best['copies'] = len({r['relink_addr'] for r in rows if r['relink_addr']})
            out.append(best)
        return out


# Behaviour of the calls that reach other code, checked by hand (docs/image_diff/bytes.md, "The calls that reach
# other code"): original target -> (severity, reason). tools/image_diff/bytes_calls.py prints the evidence (what each
# call site does with the result, what each side calls).
_STD = ('note', 'the same std template member compiled by the game and by libcpmt: both call the same routines '
                '(ios_base::_Init, widen, clear; ios_base\'s destructor), and the relink\'s operator delete is the '
                'game\'s allocator (listed FUN_00401030), so either copy frees what the game allocated')
_STRING = ('note', 'std::basic_string<char>::~basic_string, the game\'s copy and libcpmt\'s: both call _Tidy, which '
                   'frees through operator delete, the game\'s allocator in the relink')
_EXC = ('note', 'a std exception member, the game\'s copy and the runtime\'s: both run the base std::exception '
                'destructor and, deleting, the game\'s operator delete')
VERIFIED = {
    0x00406d00: ('note', 'both end in libcmt\'s _vsprintf_s_l(buffer, size, format, NULL, arguments): the game\'s '
                         'wrapper through _vsprintf_s, the relink\'s sprintf_s directly; truncation, the '
                         'invalid-parameter handler and the return value are that one routine\'s, at every site'),
    0x00ec61c0: ('note', 'the decomp\'s byte loop compiles (at /O2) to a call of the runtime\'s memset and returns '
                         'destination: memset\'s contract, size 0 included (nothing written); the original\'s memset '
                         'only adds a faster SSE2 path, and no call site reads the return value'),
    0x00ec67aa: ('stop', 'HashString (0x00ec1d50, blk_00ec0000_od.cpp) uses the result: the relink\'s __tolower (C '
                         '_tolower) returns c - \'A\' + \'a\' for every character where the original\'s tolower '
                         'changes only A..Z, so the hash of a string with any lowercase letter, digit or '
                         'punctuation differs from the original\'s; harmless only if every insert and lookup of that '
                         'table goes through this function and nothing keeps or orders by the hashes. Source fix: '
                         'the unit declares _tolower where the original calls tolower'),
    0x0044a540: _STRING, 0x00b09f70: _STRING,
    0x00ad0470: _STD, 0x00aca4b0: _STD, 0x00acdfa0: _STD, 0x00ac9c30: _STD, 0x00acdf60: _STD,
    0x0044a380: ('note', 'std::logic_error::what, the game\'s copy and libcpmt\'s: both return the message string\'s '
                         'c_str()'),
    0x00aca1e0: ('note', 'std::logic_error::what, the game\'s copy and libcpmt\'s: both return the message string\'s '
                         'c_str()'),
    0x0044d710: _EXC, 0x0044d6f0: _EXC, 0x00b09780: _EXC, 0x00aca220: _EXC, 0x0044a420: _EXC, 0x00b3c3f0: _EXC,
    0x0044a400: _EXC, 0x00b3c3b0: _EXC, 0x0044a3d0: _EXC, 0x0044dd10: _EXC, 0x00aca270: _EXC, 0x0044a9a0: _EXC,
    0x0044a450: _EXC, 0x00b3c440: _EXC,
    0x00dd55a0: ('stop', 'slot 0 of the decomp\'s 1-slot ??_7SpawnedBase@@6B@ (stored by FUN_00dd52a0_cls::'
                         'InitFromSource) reaches an empty function (ret, ICF-folded destructors) where the original\'s '
                         'slot holds CpuObject\'s deleting destructor, which destroys a member, frees the object and '
                         'makes a virtual call: the relink neither destroys nor frees it'),
}


# The constants the relink stores shorter than the original's item (class A), with every read of them decoded by
# tools/image_diff/bytes_calls.py --widths: original address -> (severity, reason). A read wider than the decomp's
# storage reads its neighbour (a stop, the instruction named); otherwise the shorter storage is never read past.
_FLOAT = 'every read is 4 bytes at +0 (%s): the decomp\'s 4-byte float is all the code reads; what follows it in ' \
         'the original is another constant no name marks'
WIDTHS = {
    0x010959f4: ('note', _FLOAT % 'fld, fcomp: 33 reads in the original, 3 of this storage in the relink'),
    0x0109696c: ('note', _FLOAT % 'fld: 33 in the original, 4 in the relink'),
    0x01096b8c: ('note', _FLOAT % 'fld: 31 in the original, 2 in the relink'),
    0x01099908: ('note', _FLOAT % 'fld: 2 in the original, 1 in the relink'),
    0x0109a918: ('note', _FLOAT % 'fld: 14 in the original, 2 in the relink'),
    0x010c71e0: ('note', 'every read is 16 bytes at +0 (movaps, addps: 169 reads in the original, 142 of this '
                         'storage in the relink): the decomp\'s 16-byte vector is all the code reads'),
    0x010a6318: ('note', 'only indexed 2-byte reads (movzx) of order[i], i below 19 by inflate\'s own loop: within '
                         'the decomp\'s 38-byte table; the rest of the original\'s gap is other zlib data'),
    0x010a8f10: ('note', 'only an indexed 4-byte read (sub) of base_dist[code], code below D_CODES (30) by zlib\'s '
                         'own tables: within the decomp\'s 120 bytes'),
    0x011373f4: ('stop', 'no code reads it: it is the decomp\'s own base class array of SpawnedBase (1 entry where '
                         'the original\'s has 5), which the RTTI runtime reads through the decomp\'s hierarchy of '
                         'the 1-slot vftable ??_7SpawnedBase@@6B@'),
}


def gate(chk):
    """The stage 1 numbers: listed functions, code islands and the code they reach."""
    c = chk.counts
    return dict(functions=c['function: items'], function_bytes=c['function: bytes'],
                function_fields=c['function: fields'], islands=c['island: items'], island_bytes=c['island: bytes'],
                island_fields=c['island: fields'], followed_code=c['followed: items'],
                followed_code_bytes=c['followed: bytes'], followed_code_fields=c['followed: fields'],
                listed_functions_not_placed=len(chk.unplaced_functions),
                field_verdicts=dict(chk.fields),
                classes=dict(collections.Counter(r['class'] for r in chk.rows)))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--stage', type=int, default=2, choices=(1, 2))
    p.add_argument('--snapshot', default=SNAPSHOT)
    p.add_argument('--image', default=IMAGE)
    p.add_argument('--out', default=OUT)
    a = p.parse_args()
    t0 = time.time()
    relink_exe = os.path.join(a.snapshot, 'FalloutNV_relink.exe')
    orig, relink = Pe(a.image), Pe(relink_exe)
    lmap = LinkMap(os.path.join(a.snapshot, 'FalloutNV_relink.map'), relink)
    inputs = Inputs(a.snapshot, a.image)
    consumed = inputs.check(relink_exe)
    print('images and map read (%.0f s); %d objects consumed, %d edited, newest object before the exe: %s'
          % (time.time() - t0, consumed['objects'], consumed['edited'], consumed['newest_object_before_exe']))
    chk = Check(orig, relink, lmap, inputs)
    dt = chk.place_all(inputs.libraries)
    print('placements: %d (%.0f s), %s' % (len(chk.places.rows), dt,
                                          dict(collections.Counter(r[3] for r in chk.places.rows))))
    dt = chk.stage1()
    g1 = gate(chk)
    print('stage 1 (%.0f s): %s' % (dt, json.dumps(g1)))
    stage1_c = [r for r in chk.rows if r['class'] != 'OK']
    acc = {}
    if a.stage == 2:
        dt = chk.stage2()
        print('stage 2 (%.0f s)' % dt)
        acc = chk.acceptance()
        for k, v in acc.items():
            if k != 'D rows':
                print('acceptance: %s: %s' % (k, json.dumps(v)[:300]))
    if os.environ.get('W5_ROWS'):
        with open(os.environ['W5_ROWS'], 'w', encoding='utf-8', newline='\n') as f:
            json.dump(chk.rows, f, indent=0)
    groups = chk.groups(VERIFIED)
    items = chk.items()
    counts = collections.Counter(i['class'] for i in items)
    m = re.search(r'tools/link.py last changed in commit: (\w+)', inputs.snapshot_txt)
    out = {'method': 'bytes',
           'snapshot': {'commit': m.group(1) if m else '', 'relink_sha256': relink.sha256, 'image_sha256': orig.sha256,
                        'objects': consumed},
           'counts': {k: counts.get(k, 0) for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')},
           'stage': a.stage, 'gate': g1, 'acceptance': acc, 'notes': dict(chk.notes), 'problems': dict(chk.problems),
           'problem_examples': dict(chk.problem_examples),
           'counts_by_origin': dict(chk.counts), 'rules': Check.RULES, 'groups': groups}
    rows = [{k: v for k, v in i.items() if k not in ('why', 'origin')} for i in items]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        # the spec's format, one item per line (the file stays readable and about half the size of an indented one)
        head = json.dumps(out, indent=1)
        f.write(head[:-2] + ',\n "items": [\n')
        f.write(',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows))
        f.write('\n ]\n}\n')
    print('items: %d %s; problems %s; notes %s' % (len(items), dict(counts), dict(chk.problems), dict(chk.notes)))
    by = collections.Counter((i['class'], i['kind'], i.get('severity', '')) for i in items if i['class'] != 'OK')
    for k, n in sorted(by.items(), key=lambda t: -t[1])[:40]:
        print('  %-5s %-11s %-5s %d' % (k[0], k[1], k[2], n))
    print('written %s (%.0f s in all)' % (a.out, time.time() - t0))
    if os.environ.get('W5_DEBUG'):
        causes = collections.Counter()
        for x, y, _ in chk.c_cases:
            names = lmap.names_at(y)
            causes[(hx(x), chk.known.name(x)[:50], names[0][:60] if names else hx(y))] += 1
        for k, n in causes.most_common(40):
            print('  C fields %4d  original %s %s  ->  relink %s' % (n, k[0], k[1], k[2]))
        for c in ('A', 'B', 'C', 'D'):
            for r in [i for i in items if i['class'] == c][:6]:
                print('   ', c, r['orig'], r['kind'], r['name'][:50], r.get('detail', '')[:160])


if __name__ == '__main__':
    raise SystemExit(main())

