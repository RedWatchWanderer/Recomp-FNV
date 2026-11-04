#!/usr/bin/env python3
"""Static check W1 "reloc" (docs/image_diff/spec.md): the relink against the original through the two executables'
base relocation tables.

Both images were linked /FIXED:NO, so each carries a .reloc table naming every absolute address field the loader
would patch if it moved the image. That table, read from the executables themselves, is this method's source of
truth for which dwords are addresses; nothing here trusts what the decomp declares. What an original address
becomes in the relink (the translation T) comes from the names that carry an original address: the recipe's listed
functions (units.json), globals.obj's islands (link_globals_map.json) and code.obj's (code_islands.json), the
runtime library sections of the A1.3 inventory (out_of_scope.json), the names every unit binds to one address, the
names that carry their address ($fnv<addr>, _fnv_code_/_fnv_data_<addr>, FUN_/DAT_<addr>), and the import tables
by DLL and function. T is many-to-many (a relink storage can stand for several original addresses, /OPT:ICF folds
functions); a field matches when the original's target is among the addresses the relink's target stands for.

Stage 1, the gate: every listed function's bytes in both images (and code.obj's items and the EH pieces a name
places). Address fields are the base relocations of either image, the rel32 branches (relative, so in no .reloc
table: decoded with tools/x86_len.py) and TLS offsets (a field relative to the .tls section, also in no table); each
is compared through T, every other byte must be equal.

Stage 2: every address field of the original in a data item (vftables, RTTI records, descriptors, EH tables, other
tables, the initialiser tables, the IAT, TLS callbacks): the item's place in the relink (a name, an island, else where
the relink's own references to it point), the relink's dword at each field through T, the runs of a vftable against
the relink's, the identity of every target (one relink storage each), and the relink's _fnv_unreachable slots.

Everything read from the images stays in memory; the output holds addresses, sizes, counts and names only
(docs/image_diff/reloc.md has the method and the findings).

usage: python tools/image_diff/reloc.py [--snapshot DIR] [--image EXE] [--units JSON] [--out-of-scope JSON]
                                        [--out tools/out/image_diff_reloc.json]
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
from pe_info import Image, imports                                    # noqa: E402
from x86_len import decode_one, DecodeError                           # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT_OF_SCOPE = os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json')
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_reloc.json')

MAP_LINE = re.compile(r'^\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:f\s+)?(?:i\s+)?(\S+)\s*$', re.I)
# names whose own identifier carries the original address (as tools/launch_probe.py reads them)
OWN = re.compile(r'^[?_]*(?:FUN|DAT|g|UNK|SUB|LAB|PTR|fnvFloat|_fnv_code|_fnv_data|fnv_code|fnv_data)_([0-9a-f]{8})(?:@|$)')
FNV = re.compile(r'\$fnv([0-9a-f]{8})$')
# a data name's decorated scalar type (`?x@@3MA` float, `3NB` const double, `3_NA` bool): its size in bytes
SCALAR_NAME = re.compile(r'@@3(_[NJK]|[CDEFGHIJKMNO])[ABCD]$')
SCALAR = {'C': 1, 'D': 1, 'E': 1, 'F': 2, 'G': 2, 'H': 4, 'I': 4, 'J': 4, 'K': 4, 'M': 4, 'N': 8, 'O': 8,
          '_N': 1, '_J': 8, '_K': 8}
# the compiler's tables of one function (SEH scope tables, C++ EH function info): each object has its own
COMPILER_TABLES = ('__sehtable$', '__ehfuncinfo$', '__unwindtable$', '__tryblocktable$', '__catchsym$',
                   '__ehhandler$', '__unwindfunclet$', '__catch$')


def h(a):
    return '0x%08x' % a


# ---------------------------------------------------------------------------------------------------------------
# the two executables

class PE:
    """One executable: sections, base relocations (HIGHLOW entries), imports, reads by virtual address."""

    def __init__(self, path):
        self.path = path
        self.img = img = Image(path)
        self.data = img.data
        self.base = img.base
        self.sections = []           # (start, end, raw end, raw pointer, name, characteristics), by address
        for s in img.sections:
            start = img.base + s['rva']
            self.sections.append((start, start + max(s['vsize'], s['rawsize']), start + s['rawsize'], s['rawptr'],
                                  s['name'], s['characteristics']))
        self.sections.sort()
        self.reloc_padding = 0
        self.relocs = self._relocations()
        self.reloc_set = set(self.relocs)
        self.imports = imports(img)

    def _relocations(self):
        rva, size = self.img.dir('BASERELOC')
        out = []
        end = rva + size
        while rva < end:
            page, block = struct.unpack_from('<II', self.data, self.img.off(rva))
            if block < 8:
                break
            o = self.img.off(rva) + 8
            for i in range((block - 8) // 2):
                e, = struct.unpack_from('<H', self.data, o + 2 * i)
                if e >> 12 == 3:                     # IMAGE_REL_BASED_HIGHLOW: a 32-bit address
                    out.append(self.base + page + (e & 0xfff))
                elif e >> 12 == 0:                   # IMAGE_REL_BASED_ABSOLUTE: block padding
                    self.reloc_padding += 1
                else:
                    raise ValueError('%s: relocation type %d' % (self.path, e >> 12))
            rva += block
        out.sort()
        return out

    def section(self, va):
        for s in self.sections:
            if s[0] <= va < s[1]:
                return s
        return None

    def section_name(self, va):
        s = self.section(va)
        return s[4] if s else None

    def is_code(self, va):
        s = self.section(va)
        return bool(s and s[5] & 0x20000000)

    def is_writable(self, va):
        s = self.section(va)
        return bool(s and s[5] & 0x80000000)

    def read(self, va, n):
        """n bytes at va (the zero-filled tail of a section reads as zeros); None outside every section."""
        s = self.section(va)
        if s is None:
            return None
        start, end, raw_end, ptr = s[:4]
        n = min(n, end - va)
        if va + n <= raw_end:
            return self.data[ptr + va - start:ptr + va - start + n]
        head = self.data[ptr + va - start:ptr + raw_end - start] if va < raw_end else b''
        return head + bytes(n - len(head))

    def u32(self, va):
        b = self.read(va, 4)
        return struct.unpack('<I', b)[0] if b is not None and len(b) == 4 else None

    def relocs_in(self, lo, hi):
        """Base-relocated fields in [lo, hi)."""
        return self.relocs[bisect.bisect_left(self.relocs, lo):bisect.bisect_left(self.relocs, hi)]

    def import_slots(self):
        """(dll, function) -> IAT slot address; function is a name or '#ordinal'."""
        out = {}
        for d in self.imports:
            for f in d['functions']:
                out[(d['dll'].lower(), f.get('name') or '#%d' % f['ordinal'])] = int(f['iat'], 16)
        return out

    def reloc_counts(self):
        by = collections.Counter(self.section_name(a) for a in self.relocs)
        return {'highlow': len(self.relocs), 'padding': self.reloc_padding, 'by_section': dict(sorted(by.items()))}


def read_map(path):
    """The link map's public and static symbols: (rows sorted by address, publics name -> address).
    Absolute symbols (section 0000) are numbers, not storage, and are left out."""
    rows, publics = [], {}
    static = False
    with open(path, encoding='latin-1') as f:
        for line in f:
            if line.startswith(' Static symbols'):
                static = True
            m = MAP_LINE.match(line)
            if not m or m.group(1) == '0000':
                continue
            va, name, obj = int(m.group(3), 16), m.group(2), m.group(4)
            if not va:
                continue
            rows.append((va, name, obj, not static))
            if not static:
                publics.setdefault(name, (va, obj))
    rows.sort()
    return rows, publics


# ---------------------------------------------------------------------------------------------------------------
# the translation T

class Pieces:
    """Ranges (start, size, other start, label), nearly disjoint, looked up by an address inside them. Ranges that
    share a start (functions /OPT:ICF folded into one) all count; beyond those, 16 earlier ranges are looked at, which
    covers the few that overlap (a piece of one source inside another's)."""

    def __init__(self, items):
        self.items = sorted(items)
        self.starts = [p[0] for p in self.items]

    def find(self, a):
        """[(other address for a, label, start, size)] for every piece holding a."""
        out = []
        i = bisect.bisect_right(self.starts, a) - 1
        k = 0
        while i >= 0 and k < 16:
            s, n, o, label = self.items[i]
            if s <= a < s + n:
                out.append((o + a - s, label, s, n))
            if not (i > 0 and self.items[i - 1][0] == s):
                k += 1
            i -= 1
        return out


class Translation:
    """T: original address -> relink addresses, and its inverse, from the names that carry an original address.

    Exact pieces keep the original's bytes and layout from end to end, so an offset inside one is the same offset in
    the relink: listed functions, globals.obj islands, code.obj items, runtime library sections, IAT slots. Anchors
    are single names; an address after an anchor is anchor + offset as far as the gap to the next name in the
    relink's map (that is all the map says of an object's item)."""

    def __init__(self, orig, rel, rows, publics, units, globals_map, code_islands, out_of_scope, log):
        self.orig, self.rel = orig, rel
        self.rows = rows
        self.row_vas = sorted({r[0] for r in rows})
        self.names_at = collections.defaultdict(list)            # relink address -> [(name, object)]
        for va, name, obj, public in rows:
            self.names_at[va].append((name, obj))
        self.stats = collections.Counter()
        exact = []                                               # (orig start, size, relink start, label)
        anchors = collections.defaultdict(set)                   # orig -> {relink}
        anchor_src = {}                                          # (orig, relink) -> source

        def anchor(o, r, src):
            if (o, r) not in anchor_src:
                anchors[o].add(r)
                anchor_src[(o, r)] = src
                self.stats['anchor: ' + src] += 1

        # 1. listed functions (the 19 names two units list at two addresses: the second is <name>$fnv<address>)
        self.functions = {}                                      # orig -> {'size', 'symbols', 'units', 'relink'}
        for u in units['units']:
            for fn in u.get('functions', []):
                a = int(fn['address'], 16)
                f = self.functions.setdefault(a, {'size': fn.get('size') or 1, 'symbols': [], 'units': [],
                                                  'relink': set()})
                f['size'] = max(f['size'], fn.get('size') or 1)
                f['symbols'].append(fn['symbol'])
                f['units'].append(u['source'])
                hit = publics.get(fn['symbol'] + '$fnv%08x' % a) or publics.get(fn['symbol'])
                if hit:
                    f['relink'].add(hit[0])
        for a, f in self.functions.items():
            for r in f['relink']:
                exact.append((a, f['size'], r, 'function'))
            self.stats['listed functions'] += 1
            self.stats['listed functions placed' if f['relink'] else 'listed functions not placed'] += 1
            if len(f['relink']) > 1:
                self.stats['listed functions placed twice or more'] += 1

        # 2. globals.obj islands: one anchor name translates the whole island
        gsyms = globals_map.get('symbols', {})
        self.globals_names = {}
        for n, v in gsyms.items():
            self.globals_names[n] = (int(v['address'], 16), v.get('size') or 1, v.get('kind'))
        for n in globals_map.get('added', []):                   # names the link added (_fnv_data_<address>)
            m = OWN.match(n)
            if m and n not in self.globals_names:
                self.globals_names[n] = (int(m.group(1), 16), 1, None)
        by_addr = sorted((a, n) for n, (a, s, k) in self.globals_names.items())
        addrs = [x[0] for x in by_addr]
        self.islands = []
        for isl in globals_map.get('islands', []):
            s, e = int(isl['start'], 16), int(isl['end'], 16)
            starts = set()
            for i in range(bisect.bisect_left(addrs, s), bisect.bisect_left(addrs, e)):
                a, n = by_addr[i]
                hit = publics.get(n)
                if hit and hit[1] == 'globals.obj':
                    starts.add(hit[0] - (a - s))
            if len(starts) > 1:
                self.stats['globals islands with disagreeing anchors'] += 1
            for r in starts:
                exact.append((s, e - s, r, 'globals island'))
            self.islands.append((s, e, isl.get('kind'), sorted(starts)))
            self.stats['globals islands' + (' placed' if starts else ' not found in the map')] += 1

        # 3. code.obj items
        for it in code_islands.get('islands', []):
            s, e = int(it['start'], 16), int(it['end'], 16)
            hit = publics.get('_fnv_code_%08x' % s)
            if not hit:
                for n in it.get('exports', []):
                    m = OWN.match(n)
                    if m and publics.get(n):
                        hit = (publics[n][0] - (int(m.group(1), 16) - s), None)
                        break
            if hit:
                exact.append((s, e - s, hit[0], 'code island'))
            self.stats['code islands' + (' placed' if hit else ' not found in the map')] += 1

        # 4. runtime library sections of the A1.3 inventory, by the member's public names
        self.unnamed_library = []
        for it in (out_of_scope or {}).get('items', []):
            if it.get('cls') != 'library':
                continue
            s, e = int(it['start'], 16), int(it['end'], 16)
            m = re.match(r'^(\w+)\.lib\((.*)\)$', it.get('provider', ''))
            want = ('%s:%s' % (m.group(1), m.group(2))).lower() if m else None
            hit = None
            for n in it.get('names', [])[:1]:                     # the inventory names a section by its first symbol
                p = publics.get(n)
                if p and p[1].lower() == want:
                    hit = p[0]
            if hit:
                exact.append((s, e - s, hit, 'library'))
            else:
                self.unnamed_library.append((s, e))
            self.stats['library sections' + (' placed' if hit else ' not named in the map')] += 1

        # 5. the IAT, slot by slot, by DLL and function
        oslots, rslots = orig.import_slots(), rel.import_slots()
        self.missing_imports = sorted(k for k in oslots if k not in rslots)
        self.added_imports = sorted(k for k in rslots if k not in oslots)
        self.iat = {}
        for k, a in oslots.items():
            if k in rslots:
                exact.append((a, 4, rslots[k], 'iat'))
                self.iat[a] = (k, rslots[k])
            else:
                self.iat[a] = (k, None)

        # 6. names: globals.obj names, $fnv<address>, names every unit binds to one address, names carrying theirs.
        # A static counts when its name is in no other object of the map, or names its function (the compiler's
        # __ehhandler$<function>, __unwindfunclet$<function>$0: every copy of it stands for the same piece)
        named = collections.defaultdict(set)
        self.orig_names = collections.defaultdict(set)           # original address -> every name a unit gives it
        for u in units['units']:
            for n, a in u.get('symbols', {}).items():
                named[n].add(int(a, 16))
                self.orig_names[int(a, 16)].add(n)
        unit_names = {n: next(iter(at)) for n, at in named.items() if len(at) == 1}
        self.unit_names = unit_names
        static_objects = collections.Counter(name for va, name, obj, public in rows if not public)
        # an object of the map is a unit's source with .obj for .cpp/.c; a static is that unit's own name
        by_object = collections.defaultdict(list)
        for u in units['units']:
            by_object[os.path.splitext(os.path.basename(u['source']))[0].lower() + '.obj'].append(u)
        for va, name, obj, public in rows:
            if not public:
                at = {int(u['symbols'][name], 16) for u in by_object.get(obj.lower(), ()) if name in u.get('symbols', {})}
                if len(at) == 1:
                    anchor(next(iter(at)), va, 'unit name (static, its object)')
                elif name in unit_names and (static_objects[name] == 1 or '$?' in name):
                    anchor(unit_names[name], va, 'unit name (static)')
                continue
            m = FNV.search(name)
            if m:
                anchor(int(m.group(1), 16), va, '$fnv')
                continue
            g = self.globals_names.get(name)
            if g and obj == 'globals.obj':
                anchor(g[0], va, 'globals name')
                continue
            if name in unit_names:
                anchor(unit_names[name], va, 'unit name')
                continue
            m = OWN.match(name)
            if m:
                anchor(int(m.group(1), 16), va, 'own address')

        # 7. type descriptors, by the class name they carry: RTTI identity is the descriptor's address, then its
        # name, so a descriptor in the relink stands for the original's of the same name (whichever object holds it)
        self.descriptors = {}
        for side, img, tv in (('orig', orig, unit_names.get('??_7type_info@@6B@')),
                              ('rel', rel, publics.get('??_7type_info@@6B@', (None,))[0])):
            found = collections.defaultdict(list)
            for p in img.relocs:
                if img.section_name(p) == '.data' and img.u32(p) == tv and img.u32(p + 4) == 0:
                    b = img.read(p + 8, 512)
                    if b[:3] == b'.?A' and b.find(b'\0') > 0:
                        found[b[:b.find(b'\0')].decode('latin-1')].append(p)
            self.descriptors[side] = found
            self.stats['type descriptors (%s), by class name' % side] = len(found)
        self.type_info_vftable = {'orig': unit_names.get('??_7type_info@@6B@'),
                                  'rel': publics.get('??_7type_info@@6B@', (None,))[0]}
        for name, ps in self.descriptors['orig'].items():
            for o in ps:
                for r in self.descriptors['rel'].get(name, ()):
                    anchor(o, r, 'type descriptor (class name)')

        # a listed function whose own symbol is not in the map may be there under another name for its address
        # (another unit's compile, an alias): its anchors at exactly its address are its placements
        for a, f in self.functions.items():
            if not f['relink'] and anchors.get(a):
                f['relink'] = set(anchors[a])
                f['by_other_name'] = True
                exact.extend((a, f['size'], r, 'function (another name)') for r in anchors[a])
                self.stats['listed functions not placed'] -= 1
                self.stats['listed functions placed under another name'] += 1

        # 8. islands and library sections no name places (globals.obj's islands reached only by pointers): where the
        # references of the pieces placed so far put them. Every original relocation from a placed piece into the
        # island votes for a relink start; the start most votes give is taken, and the votes that disagree stay
        # visible as fields whose target does not translate
        placed = Pieces(exact)
        unplaced = [(s, e - s, 'globals island (by references)') for s, e, k, st in self.islands if not st]
        unplaced += [(s, e - s, 'library (by references)') for s, e in self.unnamed_library]
        unplaced.sort()
        starts = [u[0] for u in unplaced]
        votes = collections.defaultdict(collections.Counter)
        for p in orig.relocs:
            o = orig.u32(p)
            i = bisect.bisect_right(starts, o) - 1
            if i < 0 or not unplaced[i][0] <= o < unplaced[i][0] + unplaced[i][1]:
                continue
            for pr, label, s, n in placed.find(p):
                if pr in rel.reloc_set:
                    votes[i][rel.u32(pr) - (o - unplaced[i][0])] += 1
        for i, (s, n, label) in enumerate(unplaced):
            if votes[i]:
                r, k = votes[i].most_common(1)[0]
                exact.append((s, n, r, label))
                self.stats[label + ': placed'] += 1
                if k < sum(votes[i].values()):
                    self.stats[label + ': references that disagree with the majority'] += sum(votes[i].values()) - k
            else:
                self.stats[label + ': no reference from a placed piece'] += 1

        self.exact = Pieces(exact)
        self.exact_by_relink = Pieces([(r, n, o, label) for o, n, r, label in exact])
        self.anchors = anchors
        self.anchor_src = anchor_src
        self.anchor_origs = sorted(anchors)
        # where an anchor's original item ends: the next original address a name or a piece starts at
        self.orig_bounds = sorted(set(self.anchor_origs) | {p[0] for p in exact})
        self.by_relink = collections.defaultdict(set)            # relink anchor address -> {orig}
        for o, rs in anchors.items():
            for r in rs:
                self.by_relink[r].add(o)
        # the relink's item starts: the map's names and the anchors found otherwise (type descriptors by class name)
        self.row_vas = sorted(set(self.row_vas) | set(self.by_relink))
        self.stats['exact pieces'] = len(exact)
        self.stats['anchors (original addresses)'] = len(anchors)
        for k in sorted(self.stats):
            log('  T: %-60s %d' % (k, self.stats[k]))

    def relink_extent(self, r):
        """Bytes from relink address r to the next name of the map above it."""
        i = bisect.bisect_right(self.row_vas, r)
        return (self.row_vas[i] - r) if i < len(self.row_vas) else 0

    def orig_extent(self, o):
        """Bytes from original address o to the next original address a name or a piece starts at."""
        i = bisect.bisect_right(self.orig_bounds, o)
        return (self.orig_bounds[i] - o) if i < len(self.orig_bounds) else 0

    def forward(self, p):
        """[(relink address, how)] for original address p."""
        out = [(r, label) for r, label, s, n in self.exact.find(p)]
        if out:
            return out
        i = bisect.bisect_right(self.anchor_origs, p) - 1
        if i >= 0:
            a = self.anchor_origs[i]
            for r in self.anchors[a]:
                if p - a < max(self.relink_extent(r), 1):
                    out.append((r + p - a, 'anchor'))
        return out

    def inverse(self, v):
        """The original addresses relink address v stands for. Through an anchor, only as far as both items reach:
        the next name in the relink's map and the next name or piece in the original."""
        out = {o for o, label, s, n in self.exact_by_relink.find(v)}
        i = bisect.bisect_right(self.row_vas, v) - 1
        if i >= 0:
            r = self.row_vas[i]
            for o in self.by_relink.get(r, ()):
                if v - r < max(self.orig_extent(o), 1):
                    out.add(o + v - r)
        return out

    def name_at(self, v):
        """(name, object, offset) of the nearest map name at or below relink address v."""
        i = bisect.bisect_right(self.row_vas, v) - 1
        while i >= 0 and not self.names_at.get(self.row_vas[i]):   # an anchor the map has no name at
            i -= 1
        if i < 0:
            return None
        r = self.row_vas[i]
        n, o = self.names_at[r][0]
        return n, o, v - r


# ---------------------------------------------------------------------------------------------------------------
# stage 1: the listed functions

def branch_fields(code, data_at, starts=None):
    """(offsets of rel32 fields, offset where data starts or None, decode error or None) for a function's bytes.
    A base-relocated dword at an instruction boundary is data: a switch's jump table, which MSVC puts after the
    function's code (with its byte index table after it); everything from there on is compared as data. `starts`,
    when given, receives every instruction's offset."""
    out = []
    i, n = 0, len(code)
    while i < n:
        if i in data_at:
            return out, i, None
        try:
            length, branch = decode_one(code, i)
        except DecodeError as e:
            return out, i, str(e)
        if starts is not None:
            starts.append(i)
        if branch and branch[1] == 4:
            out.append(i + branch[0])
        i += length
    if i > n:
        return out, None, 'the last instruction runs past the end'
    return out, None, None


def vftable_stores(img):
    """Addresses in read-only data that code stores with `mov dword ptr [mem], offset` (c7 /0 with a relocated
    immediate): the vftables constructors and destructors install. A vftable run ends where the next one starts,
    which matters where two classes compiled without RTTI (Havok's) have no locator slot between them."""
    out = set()
    text = next(s for s in img.sections if s[4] == '.text')
    for p in img.relocs:
        if not text[0] + 2 <= p < text[2]:
            continue
        for n in (2, 3, 4, 6, 7):          # ModRM; + disp8; + SIB and disp8; + disp32; + SIB and disp32
            b = img.read(p - n, n + 4)
            if b[0] != 0xc7 or (b[1] >> 3) & 7:
                continue
            try:
                length, branch = decode_one(b, 0)
            except DecodeError:
                continue
            if length == n + 4:
                v = img.u32(p)
                if img.section_name(v) == '.rdata':
                    out.add(v)
                break
    return out


def is_immediate(code, i, k):
    """True when the field at k is the instruction's immediate (push offset x, mov reg, offset x, cmp reg, offset x,
    mov [mem], offset x): the address is a value, which may point one past the end of an item (a loop's bound)."""
    try:
        length, branch = decode_one(code, i)
    except DecodeError:
        return False
    j = i
    while j < len(code) and code[j] in (0x66, 0xf2, 0xf3, 0x2e, 0x3e, 0x26, 0x36, 0x64, 0x65, 0xf0):
        j += 1
    op = code[j]
    if op == 0x68 or 0xb8 <= op <= 0xbf or op == 0x3d:           # push imm32, mov r32, imm32, cmp eax, imm32
        return k == j + 1
    if op in (0x81, 0xc7, 0x69):                                  # group-1 ALU, mov r/m32, imm32, imul
        return k == i + length - 4
    return False


TLS_WRITE = {0x89, 0x88, 0xc7, 0xc6, 0x01, 0x29, 0x09, 0x21, 0x31, 0x00, 0x08, 0x20, 0x28, 0x30}


def access(code, i):
    """'w' when the instruction at i writes its memory operand (mov, ALU to memory, inc/dec, fst, an SSE store),
    else 'r'."""
    while i < len(code) and code[i] in (0x66, 0xf2, 0xf3):
        i += 1
    if i + 1 >= len(code):
        return 'r'
    op, reg = code[i], (code[i + 1] >> 3) & 7
    if op in TLS_WRITE:
        return 'w'
    if op in (0xff, 0xfe):
        return 'w' if reg in (0, 1) else 'r'
    if op in (0x80, 0x81, 0x83):
        return 'r' if reg == 7 else 'w'
    if op == 0x0f and code[i + 1] in (0x11, 0x29, 0x7f, 0xd6):
        return 'w'
    if op in (0xd9, 0xdd):
        return 'w' if reg in (2, 3) else 'r'
    return 'r'


def compares_address(code, i, k):
    """True when the field at k is the immediate of a `cmp` at i (`cmp eax, offset x`, `cmp r/m32, offset x`): the
    code compares a pointer with the address itself, so only the same storage matches, whatever its bytes."""
    while i < len(code) and code[i] in (0x2e, 0x3e, 0x26, 0x36, 0x64, 0x65):
        i += 1
    if i + 1 >= len(code):
        return False
    if code[i] == 0x3d:
        return k == i + 1
    if code[i] == 0x81 and (code[i + 1] >> 3) & 7 == 7:
        try:
            length, branch = decode_one(code, i)
        except DecodeError:
            return False
        return k == i + length - 4
    return False


SSE_SCALAR = {0x51, 0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0x10, 0x11}


def operand_size(code, i, k):
    """Bytes the instruction at i reads or writes at its memory operand when the field at k is that operand's
    displacement, for the instructions that use a constant or a variable (mov, ALU, x87, SSE); None when unknown or
    when the field is an immediate (push offset, mov [reg], offset: the address itself is the value)."""
    pre = set()
    while i < len(code) and code[i] in (0x66, 0xf2, 0xf3, 0x2e, 0x3e, 0x26, 0x36, 0x64, 0x65, 0xf0):
        pre.add(code[i])
        i += 1
    if i + 2 >= len(code):
        return None
    op, nxt = code[i], code[i + 1]
    word = 2 if 0x66 in pre else 4
    if op in (0xa0, 0xa1, 0xa2, 0xa3):                          # mov al/eax <-> [moffs32]
        return (1 if op in (0xa0, 0xa2) else word) if k == i + 1 else None
    m = i + (2 if op == 0x0f else 1)                           # the ModRM byte
    if op == 0x0f and nxt in (0x38, 0x3a):
        return None
    mod, rm = code[m] >> 6, code[m] & 7
    sib = rm == 4
    # only an absolute operand ([disp32], no base or index register) reads one element at the address; with a
    # register the displacement is a table's base (`movsx ecx, byte [esi+table]`), whose extent is not the element's
    absolute = mod == 0 and (rm == 5 or sib and m + 1 < len(code) and code[m + 1] & 7 == 5 and
                             (code[m + 1] >> 3) & 7 == 4)
    if not absolute or k != m + 1 + sib:                       # the displacement follows the ModRM (and SIB)
        return None
    if op == 0x0f:
        if nxt in SSE_SCALAR:
            return 4 if 0xf3 in pre else 8 if 0xf2 in pre else 16
        if nxt in (0x28, 0x29, 0x54, 0x55, 0x56, 0x57, 0x5b, 0x6f, 0x7f, 0xdb, 0xdf, 0xeb, 0xef, 0xfe, 0xfa, 0xd4):
            return 16
        if nxt in (0x2e, 0x2f):
            return 8 if 0x66 in pre else 4
        if nxt in (0x2a, 0x2c, 0x2d, 0x5a):
            return 4 if 0xf3 in pre else 8
        if nxt in (0x12, 0x13, 0x16, 0x17, 0xd6):
            return 8
        if nxt in (0x6e, 0x7e):
            return 8 if 0xf3 in pre else 4
        if nxt in (0xb6, 0xbe):
            return 1
        if nxt in (0xb7, 0xbf):
            return 2
        return None
    reg = (code[m] >> 3) & 7
    if op in (0xd8, 0xda):
        return 4
    if op == 0xd9:
        return {0: 4, 2: 4, 3: 4, 5: 2, 7: 2}.get(reg)
    if op == 0xdc:
        return 8
    if op == 0xdd:
        return {0: 8, 1: 8, 2: 8, 3: 8}.get(reg)
    if op == 0xdb:
        return {0: 4, 1: 4, 2: 4, 3: 4, 5: 10, 7: 10}.get(reg)
    if op == 0xde:
        return 2
    if op == 0xdf:
        return {0: 2, 1: 2, 2: 2, 3: 2, 5: 8, 7: 8}.get(reg)
    if op in (0x00, 0x02, 0x08, 0x0a, 0x20, 0x22, 0x28, 0x2a, 0x30, 0x32, 0x38, 0x3a, 0x84, 0x86, 0x88, 0x8a, 0xa0,
              0xa2, 0xc6, 0x80, 0xf6, 0xfe):
        return 1
    if op in (0x01, 0x03, 0x09, 0x0b, 0x21, 0x23, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x87, 0x89, 0x8b, 0xa1,
              0xa3, 0xc7, 0x81, 0x83, 0xf7):
        return word
    if op == 0xff and reg in (0, 1, 2, 4, 6):                  # inc, dec, call, jmp, push through memory
        return 4
    return None


class Comparer:
    """Compares address fields through T: a field matches when the original's target is among the original
    addresses the relink's target stands for, or both point at read-only data with the same bytes (a literal the
    link kept because its bytes are what the original points at)."""

    def __init__(self, orig, rel, T, unreachable):
        self.orig, self.rel, self.T = orig, rel, T
        self.unreachable = unreachable
        # the TLS templates (the directory's raw data: what the loader copies for every thread) and the index variable
        self.orig_tls = struct.unpack_from('<III', orig.data, orig.img.off(orig.img.dir('TLS')[0]))
        self.rel_tls = struct.unpack_from('<III', rel.data, rel.img.off(rel.img.dir('TLS')[0]))
        self.orig_tls_index = self.orig_tls[2]
        # where a literal or a copied item ends: T's names and pieces, and every target a relocation names (the
        # spec's extent: the gap to the next known symbol or relocation target)
        self.orig_ends = sorted(set(T.orig_bounds) | {orig.u32(p) for p in orig.relocs})
        self.rel_ends = sorted(set(T.row_vas) | {rel.u32(p) for p in rel.relocs})
        self.detail = {}                     # (o, v) -> what a copy comparison found
        self.reached = []                    # (original target, relink target) of every field that translated
        self.pairs = []                      # (original target, relink target) of every field compared
        self.code_fields = []                # (original target, relink target, result) of code's address fields
        self.results = []                    # (original target, relink target, result) of every field compared
        self.vftable_starts = vftable_stores(orig)
        self.orig_descriptor = {p: n for n, ps in T.descriptors['orig'].items() for p in ps}
        self.rel_descriptor = {p: n for n, ps in T.descriptors['rel'].items() for p in ps}

    @staticmethod
    def text(b):
        return all(0x20 <= c < 0x7f or c in (9, 10, 13) for c in b)

    @staticmethod
    def end_after(ends, a):
        i = bisect.bisect_right(ends, a)
        return ends[i] - a if i < len(ends) else 0

    def literal_size(self, o, v, size=None):
        """A literal's extent: the operand size of the instruction that reads it when known, a __real@/__xmm@
        name's size, a scalar's from its decorated type (either side), a string (named ??_C@ or $SG on either side,
        or printable bytes and a terminator) through its terminator, else up to the next name, relocation target or
        relocated field on either side (at most 64)."""
        if size:
            return size
        w = self.T.name_at(v)
        names = ({w[0]} if w and w[2] == 0 else set()) | self.T.orig_names.get(o, set())
        for x in names:
            if x.startswith('__real@') or x.startswith('__xmm@'):
                return len(x.split('@')[1]) // 2
            if '@@3T__m128@@' in x:
                return 16
        sizes = {SCALAR[m.group(1)] for m in (SCALAR_NAME.search(x) for x in names) if m}
        if len(sizes) == 1:
            return sizes.pop()
        rb = self.rel.read(v, 4096)
        end = rb.find(b'\0')
        if any(x.startswith('??_C@_1') for x in names):          # a wide string: two zero bytes at an even offset
            end = next((i for i in range(0, len(rb) - 1, 2) if rb[i] == 0 and rb[i + 1] == 0), -1)
            return end + 2 if end >= 0 else 0
        if end >= 0 and (any(x.startswith('$SG') or x.startswith('??_C@') for x in names) or
                         end > 0 and self.text(rb[:end])):
            return end + 1
        n = min(max(self.end_after(self.rel_ends, v), 1), max(self.end_after(self.orig_ends, o), 1), 64)
        for img, a in ((self.orig, o), (self.rel, v)):
            nxt = img.relocs_in(a, a + n)
            if nxt:
                n = min(n, nxt[0] - a)
        return n

    def literal_equal(self, o, v, size=None):
        """None, or how o (original) and v (relink) hold the same literal (no relocated byte in it): 'literal equal'
        when both are read-only, else which side is writable. Two writable storages are two variables, never a
        literal."""
        if self.orig.section(o) is None or self.rel.section(v) is None or self.orig.is_code(o) or self.rel.is_code(v):
            return None
        ow, rw = self.orig.is_writable(o), self.rel.is_writable(v)
        if ow and rw:
            return None
        n = self.literal_size(o, v, size)
        if n <= 0 or self.orig.relocs_in(o, o + n) or self.rel.relocs_in(v, v + n):
            return None
        if self.orig.read(o, n) != self.rel.read(v, n):
            return None
        return 'literal equal' + (', the relink copy writable' if rw else ', the original writable' if ow else '')

    def run_length(self, img, a):
        """Relocated dwords pointing into code from a: a vftable's slots. In the original a run also ends where a
        unit names another vftable (two classes compiled without RTTI have no locator slot between them); a slot the
        code points at directly does not end it (docs/link.md, launch 63)."""
        n = 0
        while a + 4 * n in img.reloc_set and img.is_code(img.u32(a + 4 * n)):
            n += 1
            if img is self.orig and (a + 4 * n in self.vftable_starts or
                                     any(x.startswith('??_7') for x in self.T.orig_names.get(a + 4 * n, ()))):
                break
        return n

    def copy_compare(self, o, v, size=None):
        """A data item the relink holds at another storage, compared over the original item's extent (the operand
        size of the instruction that reads it, a run of code pointers, else the gap to the next name or relocation
        target, at most 256 bytes) with every relocated field through T: (bytes compared, slots of a run, first
        difference or None)."""
        run = 0 if size else self.run_length(self.orig, o)
        n = size or (4 * run if run else min(max(self.end_after(self.orig_ends, o), 1), 256))
        k = 0
        while k < n:
            po, pv = o + k, v + k
            fo, fv = po in self.orig.reloc_set, pv in self.rel.reloc_set
            if fo or fv:
                ov, rv = self.orig.u32(po), self.rel.u32(pv)
                if not (fo and fv):
                    return n, run, (k, 'an address against a number')
                if ov not in self.T.inverse(rv) and not self.literal_equal(ov, rv):
                    return n, run, (k, 'zero' if rv == 0 else 'the trap' if rv == self.unreachable else
                                    'another target')
                k += 4
                continue
            if self.orig.read(po, 1) != self.rel.read(pv, 1):
                return n, run, (k, 'other bytes')
            k += 1
        return n, run, None

    def target(self, o, v, size=None, identity=False, value=False):
        """How a field holding v in the relink compares with the original's o: 'translated', 'one past the end of
        the item before', 'zero', 'trap', a literal (literal_equal), 'another type descriptor', 'another writable
        storage', 'copy, equal through T' or 'copy that differs' (read-only data the relink holds at another
        storage), 'code at another place, equal through T', 'another value', 'untranslatable' (no name stands for v)
        or 'other target'. size: the operand size of the instruction that reads the field's target; identity: the
        code compares the address itself, so no copy can stand in for it; value: the comparison may be against one
        past the end of an item (a loop's bound)."""
        c = self._target(o, v, size, identity, value)
        self.results.append((o, v, c))
        return c

    def pairs_all(self):
        return self.results

    def _target(self, o, v, size, identity, value):
        self.pairs.append((o, v))
        if o in self.T.inverse(v):
            self.reached.append((o, v))
            return 'translated'
        if value and not self.orig.is_code(o) and o - 1 in self.T.inverse(v - 1):
            return 'one past the end of the item before'
        if v == 0:
            return 'zero'
        if v == self.unreachable:
            return 'trap'
        if o in self.orig_descriptor and v in self.rel_descriptor:
            self.detail[(o, v)] = (self.orig_descriptor[o], self.rel_descriptor[v])
            return 'another type descriptor'
        if identity:
            return 'another storage, compared by address'
        lit = self.literal_equal(o, v, size)
        if lit:
            return lit
        if self.orig.section(o) and self.rel.section(v) and not self.orig.is_code(o) and not self.rel.is_code(v):
            if self.orig.is_writable(o) and self.rel.is_writable(v):
                # another variable, whatever its bytes are now; a string literal the decomp keeps writable is a
                # copy (a table of string pointers into .data) when its bytes are the original's
                if any(x.startswith('$SG') or x.startswith('??_C@') for x in self.T.orig_names.get(o, ())):
                    n = self.literal_size(o, v)
                    if n > 0 and self.orig.read(o, n) == self.rel.read(v, n):
                        return 'another writable storage, a string with the original\'s bytes'
                return 'another writable storage'
            if not self.orig.is_writable(o) and not self.rel.is_writable(v):
                n, run, diff = self.copy_compare(o, v, size)
                self.detail[(o, v)] = (n, run, diff)
                if diff is None and any(x.startswith(COMPILER_TABLES) for x in self.T.orig_names.get(o, ())):
                    return 'the function\'s own compiler table, equal through T'
                return 'copy, equal through T' if diff is None else 'copy that differs'
        if self.orig.is_code(o) and self.rel.is_code(v) and self.code_copy_equal(o, v):
            # code no name places, or another function whose code is the same (/OPT:ICF folds equal functions,
            # and the two images fold differently)
            return 'code at another place, equal through T'
        if size and self.orig.section(o) and self.rel.section(v) and not self.orig.is_code(o) and \
                not self.rel.is_code(v) and self.orig.read(o, size) != self.rel.read(v, size):
            return 'another value'                               # an absolute read of other bytes
        if not self.T.inverse(v):
            return 'untranslatable'
        return 'other target'

    def code_copy_equal(self, o, v):
        """Code no name places (a compiler's adjustor thunk `sub ecx, 0x3c; jmp f`, a funclet): equal through T over
        the original's piece (a listed function's size, else up to the next bound, at most 64 bytes), every field
        through T's inverse alone."""
        n = self.T.functions[o]['size'] if o in self.T.functions else \
            min(max(self.end_after(self.orig_ends, o), 1), 64)
        ob, rb = self.orig.read(o, n), self.rel.read(v, n)
        if ob is None or rb is None or len(rb) < n:
            return False
        oreloc = {x - o for x in self.orig.relocs_in(o, o + n)}
        rel32, data_at, err = branch_fields(ob, oreloc)
        covered = set()
        for k in oreloc:
            if k + 4 > n or (v + k) not in self.rel.reloc_set:
                return False
            if struct.unpack_from('<I', ob, k)[0] not in self.T.inverse(struct.unpack_from('<I', rb, k)[0]):
                return False
            covered.update(range(k, k + 4))
        for k in rel32:
            if k in covered:
                continue
            to = (o + k + 4 + struct.unpack_from('<i', ob, k)[0]) & 0xffffffff
            tv = (v + k + 4 + struct.unpack_from('<i', rb, k)[0]) & 0xffffffff
            if not (o <= to < o + n and to - o == tv - v) and to not in self.T.inverse(tv) and \
                    not self.both_empty(to, tv):
                return False
            covered.update(range(k, k + 4))
        return all(ob[i] == rb[i] for i in range(n) if i not in covered)

    @staticmethod
    def empty_return(b):
        """The bytes a function that only returns pops ('' for `ret`, the imm16 for `ret n`), or None: `ret`,
        `ret n`, and the same after an empty frame (`push ebp; mov ebp, esp; pop ebp`)."""
        if b and b[:4] == b'\x55\x8b\xec\x5d':
            b = b[4:]
        if b and b[0] == 0xc3:
            return b''
        if b and b[0] == 0xc2 and len(b) >= 3:
            return bytes(b[1:3])
        return None

    def both_empty(self, o, v):
        """Both are a function that only returns, popping the same: /OPT:ICF folds many empty functions into one,
        and the original's folding differs from the relink's (an unwind funclet calls the game's folded empty
        function, `push ebp; mov ebp, esp; pop ebp; ret`, where the relink calls the runtime's placement operator
        delete, `ret`)."""
        a, b = self.empty_return(self.orig.read(o, 8)), self.empty_return(self.rel.read(v, 8))
        return a is not None and a == b

    def field_class(self, c, o, v):
        """(class, what) of a field's comparison, or None when it matches. A copy of a run that agrees for its first
        slots and then not is an item shorter in the relink (A); any other copy is another identity (C)."""
        if c == 'translated' or c.startswith('literal equal') or c.startswith('the function\'s own') or \
                c.startswith('code at another place') or c.startswith('one past the end'):
            return None
        if c in ('zero', 'trap'):
            return 'D', c
        if c == 'another type descriptor':
            return 'C', 'the type descriptor of %s where the original has %s' % (self.detail[(o, v)][1],
                                                                                  self.detail[(o, v)][0])
        if c.startswith('copy'):
            n, run, diff = self.detail[(o, v)]
            if diff is None:
                return 'C', 'a copy, equal through T over %d bytes, at another storage' % n
            if run and diff[0] >= 4:
                return 'A', 'a copy of a %d-slot run that agrees for %d slots (%s at slot %d)' % (
                    run, diff[0] // 4, diff[1], diff[0] // 4)
            return 'C', 'a copy that differs at +0x%x (%s)' % (diff[0], diff[1])
        return 'C', c

    def tls_offset(self, o, v):
        """o could be an offset into the original's TLS template and v one in the relink (a SECREL field: `mov
        eax,[edx+offset]` after `mov edx,[ecx+eax*4]` with eax the TLS index): in no .reloc table, so read as a pair of
        offsets. v is allowed past the relink's template (up to 16 MB) so that a field placed outside it is seen."""
        return o < self.orig_tls[1] - self.orig_tls[0] and v < 0x1000000


CLASS_ORDER = 'DCABF'          # an item's class is the most serious of its fields' (D empty or trapped first)


def compare_code(a, n, r, ob, rb, oreloc, rel32, starts, rel, cmp, fields, tls_fields):
    """Problems of one placement of original code [a, a+n) at relink r: (class, offset, what, original, relink).
    starts: the instruction offsets of the code part (for the operand size of a field's instruction)."""
    rreloc = {x - r for x in rel.relocs_in(r, r + n)}
    problems = []
    covered = set()
    for k in sorted(oreloc | rreloc):
        covered.update(range(k, k + 4))
        o, v = struct.unpack_from('<I', ob, k)[0], struct.unpack_from('<I', rb, k)[0]
        if k in oreloc and k in rreloc:
            i = bisect.bisect_right(starts, k) - 1          # operand_size checks k is that instruction's displacement
            size = operand_size(ob, starts[i], k) if i >= 0 else None
            # one past the end of an item is a plausible reading only for a comparison (a loop's bound, `cmp esi,
            # offset table+0x10`); a `mov edi, offset x` before `rep movsd` writes through it, so x is an item's start
            if i >= 0 and compares_address(ob, starts[i], k):
                c = cmp.target(o, v, identity=True, value=True)
            else:
                c = cmp.target(o, v, size)
            cmp.code_fields.append((o, v, c))
            fields['address: ' + c] += 1
            fc = cmp.field_class(c, o, v)
            if fc:
                problems.append((fc[0], k, 'address: ' + fc[1], o, v))
        elif k in oreloc:
            fields['address in the original, number in the relink'] += 1
            problems.append(('B', k, 'address in the original, number in the relink', o, v))
        else:
            fields['number in the original, address in the relink'] += 1
            problems.append(('B', k, 'number in the original, address in the relink', o, v))
    for k in rel32:
        if k in covered:
            continue
        covered.update(range(k, k + 4))
        o = (a + k + 4 + struct.unpack_from('<i', ob, k)[0]) & 0xffffffff
        v = (r + k + 4 + struct.unpack_from('<i', rb, k)[0]) & 0xffffffff
        if a <= o < a + n and o - a == v - r:
            fields['rel32: inside the function'] += 1
            continue
        c = cmp.target(o, v, value=False)                  # a branch target is code, never an end
        fields['rel32: ' + c] += 1
        fc = cmp.field_class(c, o, v)
        if fc:
            problems.append((fc[0], k, 'rel32: ' + fc[1], o, v))
    if ob == rb:
        return problems
    # every other byte must be equal; in code that reads the TLS index, a 4-byte window of offsets into both TLS
    # templates is a TLS field (judged after every function is read: one relink offset per original offset)
    uses_tls = any(struct.unpack_from('<I', ob, k)[0] == cmp.orig_tls_index for k in oreloc if k + 4 <= n)
    diff = [i for i in range(n) if i not in covered and ob[i] != rb[i]]
    seen = set()
    for i in diff:
        if i in seen:
            continue
        hit = None
        if uses_tls:
            for k in range(min(i, n - 4), max(0, i - 3) - 1, -1):
                if any(j in covered for j in range(k, k + 4)):
                    continue
                o, v = struct.unpack_from('<I', ob, k)[0], struct.unpack_from('<I', rb, k)[0]
                if cmp.tls_offset(o, v):
                    hit = (k, o, v)
                    break
        if hit:
            k, o, v = hit
            seen.update(range(k, k + 4))
            covered.update(range(k, k + 4))
            j = bisect.bisect_right(starts, k) - 1
            tls_fields.append((o, v, a, k, access(ob, starts[j]) if j >= 0 else 'r'))
            fields['TLS offset'] += 1
            problems.append(('T', k, 'TLS offset', o, v))
        else:
            seen.add(i)
            fields['bytes that differ outside address fields'] += 1
            problems.append(('B', i, 'byte differs outside address fields', ob[i], rb[i]))
    return problems


def code_items(T, code_islands, out_of_scope):
    """The code the relink places for original addresses: the listed functions, then (the same comparison, as a
    check of T on code that is the original's by construction) code.obj's items and the runtime library sections."""
    out = []
    for a in sorted(T.functions):
        f = T.functions[a]
        out.append(dict(f, orig=a, kind='function'))
    pieces = collections.defaultdict(set)
    for s, n, r, label in T.exact.items:
        if label in ('code island', 'library', 'library (by references)'):
            pieces[(s, n, label)].add(r)
    names = {}
    for it in code_islands.get('islands', []):
        names[int(it['start'], 16)] = (it.get('exports') or ['_fnv_code_' + it['start'][2:]])[0], it.get('needed_by', '')
    for it in (out_of_scope or {}).get('items', []):
        if it.get('cls') == 'library':
            names[int(it['start'], 16)] = (it.get('names') or ['?'])[0], it.get('provider', '')
    for (s, n, label), rs in sorted(pieces.items()):
        name, unit = names.get(s, ('?', ''))
        out.append({'orig': s, 'size': n, 'relink': rs, 'symbols': [name], 'units': [unit],
                    'kind': 'island' if label == 'code island' else 'function', 'library': label != 'code island'})
    # the compiler's EH pieces of the original (handler stubs, unwind funclets) that a name places at their own
    # address (the object's __ehhandler$<function> static): compared like code, they also tell stage 2 where the
    # relink keeps each function's EH tables (the stub's `mov eax, offset function info`)
    islands = sorted((s, n) for (s, n, label) in pieces if label == 'code island')
    for it in (out_of_scope or {}).get('items', []):
        if it.get('cls') != 'eh':
            continue
        s, e = int(it['start'], 16), int(it['end'], 16)
        i = bisect.bisect_right(islands, (s, 1 << 40)) - 1
        if i >= 0 and islands[i][0] <= s < islands[i][0] + islands[i][1]:
            continue                                            # a code.obj item: compared above
        if T.anchors.get(s):
            names_here = sorted(T.orig_names.get(s, ()), key=lambda x: (len(x), x)) or (it.get('names') or ['EH piece'])
            out.append({'orig': s, 'size': e - s, 'relink': set(T.anchors[s]), 'symbols': names_here[:1],
                        'units': [it.get('provider', '')], 'kind': 'function', 'eh': True})
    return out


def stage1(orig, rel, T, cmp, log, limit=None, code=None):
    """Every listed function placed in the relink (and code.obj's items and the library sections, when given),
    compared field by field."""
    t0 = time.time()
    by_what = collections.defaultdict(lambda: (collections.Counter(), collections.Counter()))  # -> (items, fields)
    tls_fields = []                          # (original offset, relink offset, function, offset in it)
    items = []
    done = 0
    for f in code or [dict(T.functions[a], orig=a, kind='function') for a in sorted(T.functions)]:
        a, n = f['orig'], f['size']
        what = 'library sections' if f.get('library') else 'code islands' if f['kind'] == 'island' else \
            'EH pieces' if f.get('eh') else 'functions'
        funcs, fields = by_what[what]
        funcs['total'] += 1
        if not f['relink']:
            funcs['not placed in the relink'] += 1
            items.append({'orig': a, 'f': f, 'relink': None, 'problems': [], 'nproblems': 0, 'what': what})
            continue
        ob = orig.read(a, n)
        oreloc = {x - a for x in orig.relocs_in(a, a + n)}
        starts = []
        rel32, data_at, err = branch_fields(ob, oreloc, starts)
        if err:
            funcs['undecodable from an offset on (the rest compared as data)'] += 1
        elif data_at is not None:
            funcs['with data after the code (a jump table)'] += 1
        if f.get('by_other_name'):
            funcs['placed under another name for its address'] += 1
        placements = []
        for r in sorted(f['relink']):
            placements.append((r, compare_code(a, n, r, ob, rel.read(r, n), oreloc, rel32, starts, rel, cmp, fields,
                                               tls_fields)))
        if len(placements) > 1:
            funcs['placed twice or more (copies compared each)'] += 1
        # one item per original function: the copy with the fewest problems speaks for it
        r, problems = min(placements, key=lambda x: len([p for p in x[1] if p[0] != 'T']))
        items.append({'orig': a, 'f': f, 'relink': r, 'copies': len(placements), 'problems': problems,
                      'decode': err, 'what': what})
        done += 1
        if limit and done >= limit:
            break
        if done % 20000 == 0:
            log('  stage 1: %d pieces of code, %.0f s' % (done, time.time() - t0))

    # TLS fields: every original TLS offset must become one relink offset inside the relink's template, or two
    # units' code reads two thread-local copies of one variable (or memory past every thread's TLS block)
    by_orig = collections.defaultdict(set)
    for o, v, a, k, acc in tls_fields:
        by_orig[o].add(v)
    split = {o for o, vs in by_orig.items() if len(vs) > 1}
    rsize = cmp.rel_tls[1] - cmp.rel_tls[0]
    outside = {v for o, v, a, k, acc in tls_fields if v + 4 > rsize}
    tls = {'fields': len(tls_fields), 'original offsets': len(by_orig),
           'relink offsets': len({v for o, v, a, k, acc in tls_fields}),
           'original offsets reached through two or more relink offsets': len(split),
           'fields at those offsets': sum(1 for o, v, a, k, acc in tls_fields if o in split),
           'relink offsets past the end of the relink TLS template': sorted(h(v) for v in outside),
           'fields past the end': sum(1 for o, v, a, k, acc in tls_fields if v in outside),
           'template sizes': {'original': cmp.orig_tls[1] - cmp.orig_tls[0], 'relink': rsize},
           'per original offset': {h(o): sorted(h(v) for v in vs) for o, vs in sorted(by_orig.items())}}
    for it in items:
        ps = []
        for p in it['problems']:
            if p[0] == 'T':
                if p[4] in outside:
                    ps.append(('C', p[1], 'TLS offset past the end of the relink TLS template', p[3], p[4]))
                elif p[3] in split:
                    ps.append(('C', p[1], 'TLS offset reached through %d relink offsets' % len(by_orig[p[3]]),
                               p[3], p[4]))
                continue
            ps.append(p)
        it['problems'] = ps
        it['nproblems'] = len(ps)
        funcs = by_what[it['what']][0]
        if it['relink'] is None:
            it['class'] = 'F'
        elif ps:
            it['class'] = min((p[0] for p in ps), key=CLASS_ORDER.index)
            funcs['with differences'] += 1
        else:
            it['class'] = 'OK'
            funcs['identical through T'] += 1
    examples = collections.defaultdict(list)
    for it in items:
        for p in it['problems'][:3]:
            if len(examples[p[2]]) < 12:
                examples[p[2]].append((h(it['orig']), it['f']['symbols'][0], '+0x%x' % p[1], h(p[3]), h(p[4])))
    log('  stage 1: %d pieces of code compared in %.0f s' % (done, time.time() - t0))
    out = {what: {'items': dict(by_what[what][0]), 'fields': dict(by_what[what][1])} for what in sorted(by_what)}
    out.update({'tls': tls, 'examples': {k: v for k, v in examples.items()}})
    return out, items, tls_fields


# ---------------------------------------------------------------------------------------------------------------
# stage 2: the original's address fields in data

DATA_SECTIONS = ('.rdata', '.data', 'CONST', '.tls')


def rtti_records(img, vftables):
    """The RTTI records reachable from the locator slot (slot -1) of the vftables, read from the relocations alone:
    {address: (kind, size, what)} for complete-object locators (20 bytes: signature 0, offsets, then relocated
    pointers to the type descriptor at +12 and the hierarchy at +16), class hierarchy descriptors (16: the base
    class array pointer at +12, the count at +8), base class arrays (4 per base) and base class descriptors (24, or
    28 with a hierarchy pointer at +24); and the vftables whose slot -1 is a locator."""
    rec, with_locator, todo = {}, set(), []
    for s in vftables:
        if s - 4 not in img.reloc_set:
            continue
        c = img.u32(s - 4)
        if img.section_name(c) != '.rdata' or img.u32(c) != 0 or c + 12 not in img.reloc_set or \
                c + 16 not in img.reloc_set:
            continue
        with_locator.add(s)
        rec[c] = ('rtti', 20, 'complete-object locator')
        todo.append(img.u32(c + 16))
    while todo:
        hd = todo.pop()
        if hd in rec or hd + 12 not in img.reloc_set or not 0 < img.u32(hd + 8) < 1000:
            continue
        n = img.u32(hd + 8)
        rec[hd] = ('rtti', 16, 'class hierarchy descriptor')
        b = img.u32(hd + 12)
        rec.setdefault(b, ('rtti', 4 * n, 'base class array'))
        for i in range(n):
            if b + 4 * i not in img.reloc_set:
                break
            d = img.u32(b + 4 * i)
            if d not in rec:
                size = 28 if d + 24 in img.reloc_set else 24
                rec[d] = ('rtti', size, 'base class descriptor')
                if size == 28:
                    todo.append(img.u32(d + 24))
    return rec, with_locator


EH_MAGIC = {0x19930520: 28, 0x19930521: 32, 0x19930522: 36}


def eh_tables(img):
    """The C++ exception tables, found from every relocation target that starts with a function-info magic number
    (0x19930520..22): [(address, what, size)] for the function info, its unwind map (8 bytes a state: next state,
    funclet), try-block map (20 bytes a try block) and each try block's handler array (16 bytes a catch: flags,
    type descriptor, catch object, handler)."""
    out = []
    seen = set()
    for p in img.relocs:
        f = img.u32(p)
        if f in seen or img.section_name(f) != '.rdata' or img.u32(f) not in EH_MAGIC:
            continue
        seen.add(f)
        out.append((f, 'EH function info', EH_MAGIC[img.u32(f)]))
        states, ntry = img.u32(f + 4), img.u32(f + 12)
        if 0 < states < 10000 and f + 8 in img.reloc_set:
            out.append((img.u32(f + 8), 'EH unwind map', 8 * states))
        if 0 < ntry < 1000 and f + 16 in img.reloc_set:
            t = img.u32(f + 16)
            out.append((t, 'EH try-block map', 20 * ntry))
            for i in range(ntry):
                ncatch = img.u32(t + 20 * i + 12)
                if 0 < ncatch < 100 and t + 20 * i + 16 in img.reloc_set:
                    out.append((img.u32(t + 20 * i + 16), 'EH handler array', 16 * ncatch))
    return out


def item_name(T, o, fallback=''):
    """A name for an original address: a unit's (the shortest, decorated names being long), else the fallback."""
    ns = sorted(T.orig_names.get(o, ()), key=lambda x: (len(x), x))
    return ns[0] if ns else fallback


class OriginalItems:
    """What the original's data holds, read from its relocations: vftables (a run of code pointers that code
    installs or a unit names ??_7, ended by the next vftable), the RTTI records their locator slots reach, the type
    descriptors, the IAT slots and the initialiser tables: {start: (kind, size, what)}. Their starts and ends become
    item bounds for T, so that no anchor stretches over a neighbour the map does not name (a 20-byte locator copy
    followed by padding must not stand for the next locator)."""

    def __init__(self, orig, T, cmp, worklist, oos):
        vstarts = set(cmp.vftable_starts)
        vstarts |= {a for a, ns in T.orig_names.items() if any(x.startswith('??_7') for x in ns)}
        vstarts |= {int(c['vftable'], 16) for c in worklist.get('classes', [])}
        self.vftables = {s for s in vstarts if orig.section_name(s) == '.rdata' and s in orig.reloc_set and
                         orig.is_code(orig.u32(s))}
        self.rec, self.with_locator = rtti_records(orig, self.vftables)
        self.placed_classes = {int(c['vftable'], 16): c for c in worklist.get('classes', [])}
        typed = {}
        for s in self.vftables:
            typed[s] = ('vftable', 4 * max(cmp.run_length(orig, s), 1), 'vftable')
        for a, v in self.rec.items():
            typed.setdefault(a, v)
        for name, ps in T.descriptors['orig'].items():
            for p in ps:
                typed.setdefault(p, ('descriptor', 8 + len(name) + 1, name))
        for a, what, size in eh_tables(orig):
            typed.setdefault(a, ('table', size, what))
        for a, ns in T.orig_names.items():                      # string literals, through their terminator
            if a not in typed and orig.section_name(a) == '.rdata' and \
                    any(x.startswith('??_C@') or x.startswith('$SG') for x in ns):
                b = orig.read(a, 4096) or b''
                wide = any(x.startswith('??_C@_1') for x in ns)
                end = next((i for i in range(0, len(b) - 1, 2) if b[i] == 0 and b[i + 1] == 0), -1) if wide \
                    else b.find(b'\0')
                if end >= 0:
                    typed[a] = ('string', end + (2 if wide else 1), 'string')
        for slot, (key, r) in T.iat.items():
            typed[slot] = ('iat', 4, '%s!%s' % key)
        self.inittabs = []
        for label, (s, e, n) in (oos or {}).get('summary', {}).get('init_tables', {}).items():
            s, e = int(s, 16), int(e, 16)
            typed[s] = ('inittab', e - s + 4, label)
            self.inittabs.append((label, s, e))
        self.typed = typed
        self.starts = sorted(typed)
        more = set(typed) | {s + v[1] for s, v in typed.items()} | {s - 4 for s in self.with_locator}
        T.orig_bounds = sorted(set(T.orig_bounds) | more)
        cmp.orig_ends = sorted(set(cmp.orig_ends) | more)

    def size_at(self, a, T):
        """The original item's size at a when known: a typed item's, else the largest globals.obj name's there."""
        if a in self.typed:
            return self.typed[a][1]
        if not hasattr(T, 'globals_size_at'):
            T.globals_size_at = {}
            for n, (x, s, k) in T.globals_names.items():
                if s > 1:
                    T.globals_size_at[x] = max(s, T.globals_size_at.get(x, 0))
        return T.globals_size_at.get(a)


def stage2(orig, rel, T, cmp, oi, oos, rows, publics, log):
    """Every address field of the original in data, item by item; the initialiser tables, the IAT, TLS callbacks;
    the identity of every target; the relink's traps."""
    t0 = time.time()
    items = []
    stats = collections.Counter()
    reached = collections.defaultdict(set)                       # original target -> relink targets
    for o, v in cmp.reached:
        reached[o].add(v)
    reached_vs = sorted(v for o, v in cmp.reached)

    def refs_into(r, n):
        return bisect.bisect_left(reached_vs, r + max(n, 1)) - bisect.bisect_left(reached_vs, r)

    # 1. typed items (OriginalItems)
    typed, with_locator, rec, inittabs = oi.typed, oi.with_locator, oi.rec, oi.inittabs
    placed_classes = oi.placed_classes
    tstarts = oi.starts
    stats['vftables (code stores, ??_7 names, the work list)'] = len(oi.vftables)
    stats['vftables with a locator at slot -1'] = len(with_locator)
    for kind, size, what in rec.values():
        stats['RTTI records: ' + what] += 1

    # 2. the original's data fields, by item: a typed item, else the gap between the bounds (names, pieces,
    #    relocation targets, typed items)
    bounds = sorted(set(cmp.orig_ends) | set(typed) | {s + v[1] for s, v in typed.items()})
    members = collections.defaultdict(list)
    generic = {}
    tls_dir = orig.base + orig.img.dir('TLS')[0]
    for p in orig.relocs:
        if orig.section_name(p) not in DATA_SECTIONS:
            continue
        stats['original data fields'] += 1
        if tls_dir <= p < tls_dir + 24:                          # the TLS directory: the 'tls' item compares it
            stats['original data fields in the TLS directory'] += 1
            continue
        if p + 4 in with_locator:                                # a vftable's locator slot
            members[p + 4].append(p)
            continue
        i = bisect.bisect_right(tstarts, p) - 1
        if i >= 0 and p < tstarts[i] + max(typed[tstarts[i]][1], 4):
            members[tstarts[i]].append(p)
            continue
        j = bisect.bisect_right(bounds, p) - 1
        s = bounds[j] if j >= 0 else p
        if s not in generic:
            nxt = bounds[j + 1] if j + 1 < len(bounds) else p + 4
            generic[s] = max(nxt - s, p + 4 - s)
        generic[s] = max(generic[s], p + 4 - s)
        members[s].append(p)

    pairs = sorted(set(cmp.pairs))                               # (original target, relink target), all fields
    pair_os = [x[0] for x in pairs]

    def by_references(s, n):
        """Where the relink's own references put the original item [s, s+n): every compared field whose original
        target lies in it votes for a relink start; the majority, with the share of votes it got."""
        votes = collections.Counter()
        kind = (orig.is_code(s), orig.is_writable(s))
        for o, v in pairs[bisect.bisect_left(pair_os, s):bisect.bisect_left(pair_os, s + max(n, 1))]:
            r = v - (o - s)
            if rel.section(r) and (rel.is_code(r), rel.is_writable(r)) == kind:  # data stays data, code code
                votes[r] += 1
        if not votes:
            return None
        r, k = votes.most_common(1)[0]
        return r, k, sum(votes.values())

    def placement(s, n):
        """(relink start, its extent there, how) for the original item [s, s+n): an exact piece; a name at s, or
        before s inside the original item that name has, as far as that item's known size; else where the relink's
        references to the item point. Of several candidates, the storage most translated references reach."""
        cands = []
        for r, label, ps, pn in T.exact.find(s):
            cands.append((r, ps + pn - s, label))
        if not cands:
            i = bisect.bisect_right(T.anchor_origs, s) - 1
            a = T.anchor_origs[i] if i >= 0 else None
            known = oi.size_at(a, T) if a is not None else None
            if a is not None and (a == s or known is not None and s - a < known):
                for r, label in T.forward(s):
                    cands.append((r, T.relink_extent(r), label))    # up to the next name of the relink's map
        if not cands:
            br = by_references(s, n)
            if br:
                return br[0], n, 'by references (%d of %d)' % (br[1], br[2])
            return None
        return max(cands, key=lambda c: (refs_into(c[0], n), c[2] != 'anchor'))

    unreachable = cmp.unreachable

    def describe(s):
        kind, n, what = typed.get(s) or (('table' if len(members[s]) > 1 else 'data'), generic[s], '')
        return kind, n, what

    def compare_item(s, pl):
        kind, n, what = describe(s)
        fl = sorted(members[s])
        it = {'orig': s, 'kind': kind, 'what': what, 'orig_size': n, 'fields': len(fl), 'problems': [],
              'name': item_name(T, s, what if kind in ('descriptor', 'table') else '')}
        stats['items: ' + kind] += 1
        r, rext, how = pl
        it['relink'] = r
        it['how'] = how
        it['relink_size'] = min(n, rext) if how != 'anchor' else rext
        stats['items placed: ' + how.split(' (')[0]] += 1
        for p in fl:
            d = p - s
            o = orig.u32(p)
            q = r + d
            if d >= 0 and d + 4 > rext:
                # a generic item is only the gap between bounds: the rest may be another item of the relink's
                alone = None if kind in ('vftable', 'rtti', 'descriptor') else placement(p, 4)
                if alone:
                    q = alone[0]
                else:
                    it['problems'].append(('A' if kind in ('vftable', 'rtti', 'descriptor') else 'F', d,
                                           'the relink item ends before this field (%d bytes)' % rext, o, None))
                    stats['fields: past the relink item'] += 1
                    continue
            v = rel.u32(q)
            if v is None:
                it['problems'].append(('D', d, 'no relink storage here', o, None))
                continue
            if q not in rel.reloc_set:
                if v == 0:
                    it['problems'].append(('D', d, 'zero where the original has an address', o, v))
                    stats['fields: zero, unrelocated'] += 1
                else:
                    it['problems'].append(('B', d, 'a number where the original has an address', o, v))
                    stats['fields: a number where the original has an address'] += 1
                continue
            c = cmp.target(o, v)
            stats['fields: ' + c] += 1
            fc = cmp.field_class(c, o, v)
            if fc:
                it['problems'].append((fc[0], d, fc[1], o, v))
        if kind == 'vftable':
            orun, rrun = n // 4, cmp.run_length(rel, r)
            it['runs'] = (orun, rrun)
            if rrun < orun:
                it['problems'].append(('A', 4 * rrun, 'the relink run has %d slots where the original has %d'
                                       % (rrun, orun), None, None))
            if s not in with_locator:
                # a class compiled without RTTI: no locator at slot -1 in the original (a zero, a number or the
                # previous vftable's last slot), so none in the relink either; typeid or dynamic_cast on it fails in
                # both images (the spec's known debt: flagged, not a difference)
                it['no_locator'] = True
                q = r - 4
                same = (q in rel.reloc_set) == (s - 4 in orig.reloc_set)
                it['problems'].append(('D', -4, 'no complete-object locator at slot -1 in the original%s' % (
                    '; the relink likewise' if same else '; the relink holds %s there' % (
                        'an address' if q in rel.reloc_set else 'a number')), None, None))
        return it

    # items placed only by references can depend on another item's fields (an unwind map is reached from its
    # function info, the function info from the EH handler stub): passes until no item is newly placed, each
    # with the pairs the items compared so far added
    todo = [s for s in sorted(members) if describe(s)[0] not in ('iat', 'inittab')]
    done = {}
    for rnd in range(6):
        if rnd:
            pairs[:] = sorted(set(cmp.pairs))
            pair_os[:] = [x[0] for x in pairs]
        left = []
        for s in todo:
            pl = placement(s, describe(s)[1])
            if pl is None:
                left.append(s)
            else:
                done[s] = compare_item(s, pl)
        stats['placement pass %d: items placed' % (rnd + 1)] = len(todo) - len(left)
        if not left or len(left) == len(todo):
            todo = left
            break
        todo = left
    for s in todo:
        kind, n, what = describe(s)
        stats['items: ' + kind] += 1
        stats['items not placed: ' + kind] += 1
        done[s] = {'orig': s, 'kind': kind, 'what': what, 'orig_size': n, 'fields': len(members[s]),
                   'problems': [], 'name': item_name(T, s, what if kind in ('descriptor', 'table') else ''),
                   'relink': None, 'relink_size': None}
    items.extend(done[s] for s in sorted(done))
    log('  stage 2: %d data items compared in %.0f s' % (len(items), time.time() - t0))

    # 3. the IAT, slot by slot; the initialiser tables in order; TLS callbacks
    for slot, (key, r) in sorted(T.iat.items()):
        it = {'orig': slot, 'kind': 'iat', 'what': '%s!%s' % key, 'name': '%s!%s' % key, 'orig_size': 4,
              'relink': r, 'relink_size': 4 if r else None, 'problems': [], 'fields': 0}
        if r is None:
            it['problems'].append(('D', 0, 'the relink does not import %s from %s' % (key[1], key[0]), None, None))
        items.append(it)
    by_name = {n: va for va, n, obj, public in rows if public}
    rel_tabs = {'C++ dynamic initializer': ('___xc_a', '___xc_z'), 'C initializer': ('___xi_a', '___xi_z'),
                'C pre-terminator': ('___xp_a', '___xp_z'), 'C terminator': ('___xt_a', '___xt_z')}
    inittab = {}
    for label, s, e in inittabs:
        oe = [orig.u32(p) for p in range(s, e + 4, 4) if p in orig.reloc_set and orig.u32(p)]
        a, z = (by_name.get(x) for x in rel_tabs.get(label, (None, None)))
        re_ = [rel.u32(p) for p in range(a, z + 4, 4) if p in rel.reloc_set and rel.u32(p)] if a and z else []
        # each original entry finds the first unused relink entry standing for it; then the order of those matches
        where = collections.defaultdict(list)
        for i, v in enumerate(re_):
            for o in T.inverse(v):
                where[o].append(i)
        matched, missing = [], []
        used = set()
        for k, o in enumerate(oe):
            if where.get(o):
                j = where[o].pop(0)
                matched.append(j)
                used.add(j)
            else:
                missing.append((k, o))
        # a runtime library initialiser T has no name for: the relink entry in the same library member stands for it
        members = {}
        for it_ in (oos or {}).get('items', []):
            if it_.get('cls') == 'library':
                members[(int(it_['start'], 16), int(it_['end'], 16))] = it_.get('provider', '')
        mstarts = sorted(members)

        def member_of(o):
            i = bisect.bisect_right(mstarts, (o, 1 << 40)) - 1
            if i >= 0 and mstarts[i][0] <= o < mstarts[i][1]:
                m = re.match(r'^(\w+)\.lib\((.*)\)$', members[mstarts[i]])
                return ('%s:%s' % (m.group(1), m.group(2))).lower() if m else None
            return None
        moved, still = [], []
        for k, o in missing:
            want = member_of(o)
            j = next((j for j, v in enumerate(re_) if j not in used and want and
                      (T.name_at(v) or ('', ''))[1].lower() == want), None)
            if j is not None:
                used.add(j)
                moved.append((k, j, want))
            else:
                still.append(o)
        out_of_order = sum(1 for x, y in zip(matched, matched[1:]) if y < x)
        extra = len(re_) - len(used)
        inittab[label] = {'original entries': len(oe), 'relink entries': len(re_), 'matched through T': len(matched),
                          'runtime initialisers matched by library member, at another position':
                              ['%s: slot %d of %d -> %d of %d' % (w, k, len(oe), j, len(re_)) for k, j, w in moved],
                          'original entries the relink lacks': [h(o) for o in still],
                          'relink entries for nothing of the original': extra,
                          'matched entries out of the original order': out_of_order}
        it = {'orig': s, 'kind': 'inittab', 'what': label, 'name': label, 'orig_size': e + 4 - s,
              'relink': a, 'relink_size': (z + 4 - a) if a and z else None, 'problems': [], 'fields': len(oe)}
        for o in still:
            it['problems'].append(('D', 0, 'an initialiser the relink does not run', o, None))
        if moved:
            it['problems'].append(('B', 0, '%d runtime initialisers run at another position (%s)' % (
                len(moved), ', '.join(w.split(':')[1] for k, j, w in moved)), None, None))
        if out_of_order:
            it['problems'].append(('B', 0, '%d initialisers run out of the original order' % out_of_order, None, None))
        items.append(it)
    ocb = cmp.orig_tls  # (start, end, index) of the templates; the callbacks are both directories' fourth field
    cb = {}
    for side, img in (('original', orig), ('relink', rel)):
        rva = img.img.dir('TLS')[0]
        table = struct.unpack_from('<IIII', img.data, img.img.off(rva))[3]
        n = 0
        while table and img.u32(table + 4 * n):
            n += 1
        cb[side] = n
    items.append({'orig': ocb[0], 'kind': 'tls', 'what': 'TLS template and callbacks', 'name': 'TLS directory',
                  'orig_size': ocb[1] - ocb[0], 'relink': cmp.rel_tls[0], 'relink_size': cmp.rel_tls[1] - cmp.rel_tls[0],
                  'problems': [] if cb['original'] == cb['relink'] else
                  [('D', 0, 'TLS callbacks: %d in the original, %d in the relink' % (cb['original'], cb['relink']),
                    None, None)], 'fields': 0, 'callbacks': cb})

    # 4. identity: every original target the translated fields reach must be one storage in the relink
    split = {o: vs for o, vs in reached.items() if len(vs) > 1}
    stats['original targets reached by translated fields'] = len(reached)
    stats['original targets reached at two or more relink storages'] = len(split)
    by_start = {it['orig']: it for it in items}
    for o, vs in sorted(split.items()):
        code = orig.is_code(o)
        stats['split targets: ' + ('code' if code else 'writable data' if orig.is_writable(o) else 'read-only data')] += 1
        it = by_start.get(o)
        problem = ('C', 0, '%d relink storages stand for this address and each is reached: %s' % (
            len(vs), ', '.join(h(v) for v in sorted(vs)[:4])), o, None)
        if it is None:
            it = {'orig': o, 'kind': 'function' if code else 'static' if orig.is_writable(o) else 'data',
                  'what': 'target', 'name': item_name(T, o), 'orig_size': max(T.orig_extent(o), 1),
                  'relink': min(vs), 'relink_size': None, 'problems': [], 'fields': 0, 'target_only': True}
            items.append(it)
            by_start[o] = it
        it['problems'].append(problem)

    # 5. the relink's traps: every relink field holding _fnv_unreachable, where the original has a field or not
    traps = collections.Counter()
    trap_list = []
    for q in rel.relocs:
        if rel.u32(q) != unreachable:
            continue
        # the original position: through an exact piece, else the nearest name below it (unbounded: a trap is
        # where the relink item runs past the original's)
        origs = {o for o, label, ps, pn in T.exact_by_relink.find(q)}
        past = False
        if not origs:
            i = bisect.bisect_right(T.row_vas, q) - 1
            row = T.row_vas[i] if i >= 0 else None
            for o in T.by_relink.get(row, ()):
                p = o + q - row
                size = oi.size_at(o, T) or T.orig_extent(o)
                if p >= o + size:                                # past the original item: another item there
                    past = True
                else:
                    origs.add(p)
        hit = [p for p in origs if p in orig.reloc_set]
        if hit:
            o = orig.u32(hit[0])
            kind = 'where the original has code' if orig.is_code(o) else 'where the original has data'
        elif past:
            kind = 'past the end of the original item (the relink item is longer)'
        elif origs:
            kind = 'where the original has no address field'
        else:
            kind = 'in an item no name places'
        traps[kind] += 1
        trap_list.append((q, sorted(origs)[:1], kind))
        if hit and orig.is_code(orig.u32(hit[0])):
            i = bisect.bisect_right(tstarts, hit[0]) - 1
            s = tstarts[i] if i >= 0 else None
            it = by_start.get(s)
            if it is not None:
                it['problems'].append(('D', hit[0] - s, 'the relink slot traps where the original has code',
                                       orig.u32(hit[0]), unreachable))
    stats.update({'relink fields holding _fnv_unreachable: ' + k: v for k, v in traps.items()})

    # 6. every other address the original's relocations point at in data (statics, strings, constants): one item
    #    each, OK when every translated reference reaches one relink storage
    covered = set(by_start)
    for o, vs in sorted(reached.items()):
        if o in covered or orig.is_code(o) or orig.section(o) is None:
            continue
        size = oi.size_at(o, T) or max(T.orig_extent(o), 1)
        ex = T.exact.find(o)
        items.append({'orig': o, 'kind': 'static' if orig.is_writable(o) else 'data', 'what': 'target',
                      'name': item_name(T, o), 'orig_size': size, 'relink': min(vs),
                      'relink_size': min(size, ex[0][2] + ex[0][3] - o) if ex else None, 'problems': [],
                      'fields': 0, 'target_only': True})
        stats['targets: one storage'] += 1
    log('  stage 2: identity, traps, IAT, initialiser tables in %.0f s' % (time.time() - t0))
    return items, dict(stats), inittab, cb, trap_list, split


# ---------------------------------------------------------------------------------------------------------------
# the findings grouped by the link rule that would fix each class, with a whole-image count per rule

def descriptor_class(name):
    """The type descriptor's name string a `??_R0?AVTESForm@@@8` symbol stands for (`.?AVTESForm@@`), or None."""
    return '.' + name[5:-2] if name.startswith('??_R0') and name.endswith('@8') else None


def rules(orig, rel, T, cmp, oi, units, tls_fields):
    """Each rule: what it says, the whole-image count of what it would change, and the evidence per case. Returns
    (rules, fields): fields maps (original target, relink target) of a compared field to the rule it belongs to."""
    out, fields = {}, {}

    # rule 1: one storage per original TLS offset, the template laid out and initialised as the original's
    rt0, rsize = cmp.rel_tls[0], cmp.rel_tls[1] - cmp.rel_tls[0]
    ot0 = cmp.orig_tls[0]
    per = collections.defaultdict(lambda: collections.defaultdict(lambda: {'fields': 0, 'reads': 0, 'writes': 0,
                                                                          'functions': set()}))
    for o, v, a, k, acc in tls_fields:
        c = per[o][v]
        c['fields'] += 1
        c['reads' if acc == 'r' else 'writes'] += 1
        c['functions'].add(a)
    table, split, crossed, init = {}, 0, [], []
    for o in sorted(per):
        copies = per[o]
        oi_ = orig.u32(ot0 + o)
        rows_ = {}
        for v, c in sorted(copies.items()):
            ri = rel.u32(rt0 + v) if v + 4 <= rsize else None
            rows_[h(v)] = {'fields': c['fields'], 'reads': c['reads'], 'writes': c['writes'],
                           'functions': [h(a) for a in sorted(c['functions'])],
                           'initial value': 'past the end of the template' if ri is None else
                           ('the original\'s' if ri == oi_ else 'another')}
        written = [v for v, c in copies.items() if c['writes']]
        only_read = [v for v, c in copies.items() if not c['writes']]
        split += len(copies) > 1
        if written and only_read:
            crossed.append({'offset': h(o), 'copies': len(copies),
                            'written through': {h(v): [T.functions[a]['symbols'][0] if a in T.functions else h(a)
                                                        for a in sorted(copies[v]['functions'])][:8] for v in written},
                            'read through (never written there)': len(only_read),
                            'functions that only read': sum(len(copies[v]['functions']) for v in only_read)})
        bad = [v for v in copies if v + 4 > rsize or rel.u32(rt0 + v) != oi_]
        if bad:
            init.append({'offset': h(o), 'copies': len(copies), 'copies with another initial value': len(bad),
                         'past the end of the template': [h(v) for v in bad if v + 4 > rsize]})
        table[h(o)] = rows_
    out['1 TLS: one storage per original TLS offset'] = {
        'rule': 'give .tls the original\'s layout and initial bytes (one island of the original\'s template, 708 '
                'bytes), and bind every TLS field (SECREL) of verified code by the original\'s offset at that spot to '
                'island + offset, as the layout rule does for .bss and the external-COMDAT rule for statics',
        'whole image': {'TLS fields': len(tls_fields), 'original offsets': len(per),
                        'relink offsets': len({v for o, v, a, k, acc in tls_fields}),
                        'original offsets with two or more relink copies': split,
                        'functions': len({a for o, v, a, k, acc in tls_fields}),
                        'offsets written through one copy and read through another': len(crossed),
                        'offsets whose copies start with another value than the original\'s': len(init)},
        'written through one copy, read through another': crossed, 'initial values': init,
        'per original offset (relink offset: fields, reads, writes, functions, initial value)': table}

    # rule 2: a descriptor name may stand only for an original descriptor that carries that name
    orig_desc = {p: n for n, ps in T.descriptors['orig'].items() for p in ps}
    bound = collections.defaultdict(lambda: collections.defaultdict(list))     # name -> address -> [units]
    for u in units['units']:
        for n, a in u.get('symbols', {}).items():
            if descriptor_class(n):
                bound[n][int(a, 16)].append(u['source'])
    verdict = collections.Counter()
    wrong = []
    for n, at in sorted(bound.items()):
        want = descriptor_class(n)
        for a, us in sorted(at.items()):
            have = orig_desc.get(a)
            if have is None:
                v = 'no descriptor at that address in the original'
            elif have == want:
                v = 'the original\'s name'
            elif have[4:] == want[4:] and {have[:4], want[:4]} == {'.?AU', '.?AV'}:
                v = 'the original\'s name but struct for class (or the reverse)'
            else:
                v = 'another class'
                wrong.append({'name': n, 'address': h(a), 'the original\'s descriptor there': have,
                              'units': us[:6], 'units binding the name elsewhere': sum(len(x) for b, x in at.items()
                                                                                    if b != a),
                              'other addresses': [h(b) for b in sorted(at) if b != a][:4]})
            verdict[v] += 1
    live = [(h(o), cmp.detail[(o, v)][1], cmp.detail[(o, v)][0]) for o, v, c in cmp.results
            if c == 'another type descriptor']
    for o, v, c in cmp.results:
        if c == 'another type descriptor':
            fields[(o, v)] = '2 descriptor identity'
    out['2 descriptors: a name stands only for a descriptor carrying it'] = {
        'rule': 'bind a reference whose original target is a type descriptor to the descriptor at that address (the '
                'image\'s pointer at the spot), whatever name the unit uses; refuse a unit binding that places a '
                'descriptor name where the original\'s descriptor carries another class',
        'whole image (every unit binding of a ??_R0 name: name, address)': dict(verdict),
        'bindings to another class\'s descriptor': wrong,
        'fields of the relink that reach another class\'s descriptor (code and data)': len(live),
        'those fields (original target, relink class, original class)': sorted(set(live))[:60]}

    # rule 3: a reference binds to the island containing its address, never to an island below plus an offset past
    # that island's end
    isl = sorted((r, s, n) for s, n, r, label in T.exact.items if label.startswith('globals island'))
    rstarts = [x[0] for x in isl]
    by_orig = sorted((s, n, r) for r, s, n in isl)
    ostarts = [x[0] for x in by_orig]
    past = []
    for o, v, c in sorted(set(cmp.results)):                 # sorted: the same output on every run
        if c in ('translated', 'one past the end of the item before') or c.startswith('literal equal'):
            continue
        # an island J below the relink target, with the target at J's start + (o - J's original start) but past
        # J's end: the islands just below v (another island may start at v itself)
        i = bisect.bisect_right(rstarts, v) - 1
        for r, s, n in isl[max(0, i - 3):i + 1]:
            if v >= r + n and v - r == o - s:
                j = bisect.bisect_right(ostarts, o) - 1
                holder = by_orig[j] if j >= 0 and by_orig[j][0] <= o < by_orig[j][0] + by_orig[j][1] else None
                past.append({'original target': h(o), 'relink target': h(v), 'island': '%s+%d' % (h(s), n),
                             'offset': o - s, 'the island holding the target': '%s+%d' % (h(holder[0]), holder[1])
                             if holder else None, 'what the relink reads there': T.name_at(v)[0] if T.name_at(v)
                             else None})
                fields[(o, v)] = '3 island binding'
                break
    out['3 islands: a reference binds to the island that holds its address'] = {
        'rule': 'a reference binds to the globals.obj island that contains its original address (at a boundary, '
                'the island that starts there), never to an island below it plus an offset past that island\'s end',
        'whole image (compared fields bound as island + offset >= the island\'s size)': len(past),
        'of which the target lies in another island': sum(1 for x in past if x['the island holding the target']),
        'cases': past}

    # rule 4: every reference to a vftable address reaches the copy with the original's extent
    runs = {s: v[1] // 4 for s, v in oi.typed.items() if v[0] == 'vftable'}
    rs = sorted(runs)
    short = collections.defaultdict(lambda: collections.defaultdict(int))
    for o, v, c in cmp.results:
        i = bisect.bisect_right(rs, o) - 1
        if i < 0 or not rs[i] <= o < rs[i] + 4 * runs[rs[i]]:
            continue
        s = rs[i]
        storage = v - (o - s)
        if rel.section(storage) is None:
            continue
        rr = cmp.run_length(rel, storage)
        if rr < runs[s]:
            short[s][(storage, rr)] += 1
            fields[(o, v)] = '4 vftable identity'
    out['4 vftables: every reference reaches the copy with the original\'s extent'] = {
        'rule': 'when a copy with the original\'s extent exists for a vftable address, every reference to any storage '
                'standing for that address binds to that copy (identity by address, as redirect_descriptors does '
                'for type descriptors)',
        'whole image (references reaching a storage shorter than the original\'s vftable)':
            sum(n for x in short.values() for n in x.values()),
        'vftables': len(short),
        'cases': [{'vftable': h(s), 'original slots': runs[s],
                   'storages reached': [{'relink': h(st), 'slots': rr, 'references': n} for (st, rr), n in sorted(x.items())]}
                  for s, x in sorted(short.items())]}
    return out, fields


# ---------------------------------------------------------------------------------------------------------------
# the output: the spec's items, classes and severities

def problem_severity(p, it):
    """stop: the game would call or read the wrong thing; debt: known and recorded in docs/link.md The debt (classes
    compiled without RTTI, the imports and initialisers the relink drops or moves); note: everything else (copies of
    read-only data and code that are equal through T, fields T cannot judge)."""
    w = re.sub(r'^(address|rel32): ', '', p[2])
    if w.startswith('no complete-object locator') or w.startswith('the relink does not import') or \
            w.startswith('an initialiser the relink') or 'runtime initialisers run at another position' in w:
        return 'debt'
    if 'relink storages stand for this address' in w and \
            (it['kind'] in ('function', 'island', 'vftable', 'descriptor', 'data', 'string') or it.get('read_only')):
        return 'note'                                           # copies of code or read-only data, each reached
    if w.startswith('a copy, equal through T') or w in ('untranslatable', 'the relink item ends before this field') \
            or w.endswith('a string with the original\'s bytes'):
        return 'note'
    if p[0] == 'F':
        return 'note'
    return 'stop'


def severity(cls, problems, it):
    """The most serious of the item's problems (stop, then debt, then note); OK and unplaced items are notes."""
    if cls in ('OK', 'F') or not problems:
        return 'note'
    found = {problem_severity(p, it) for p in problems}
    return 'stop' if 'stop' in found else 'debt' if 'debt' in found else 'note'


def detail_of(it, problems, what):
    """One sentence: the first problem of the item's class, where, and how many more."""
    if not problems:
        if it.get('relink') is None:
            return 'the relink places nothing for this %s' % what
        return ''
    cls = min((p[0] for p in problems), key=CLASS_ORDER.index)
    first = next(p for p in problems if p[0] == cls)
    where = ('+0x%x' % first[1]) if isinstance(first[1], int) and first[1] >= 0 else \
        ('slot -1' if first[1] == -4 else '')
    more = len(problems) - 1
    return '%s%s%s' % (where + ': ' if where else '', first[2], ' (and %d more)' % more if more else '')


def rule_of(p, fields):
    """The link rule a problem belongs to: the per-field verdicts of rules(), else by what the problem is."""
    if p[3] is not None and p[4] is not None and (p[3], p[4]) in fields:
        return fields[(p[3], p[4])]
    w = re.sub(r'^(address|rel32): ', '', p[2])
    for prefix, rule in (('TLS offset', '1 TLS layout'), ('the type descriptor of', '2 descriptor identity'),
                         ('no complete-object locator', 'debt: classes compiled without RTTI'),
                         ('the relink does not import', 'debt: imports'),
                         ('an initialiser the relink', 'debt: initialisers'),
                         ('runtime initialisers run', 'debt: initialisers')):
        if w.startswith(prefix) or prefix in w:
            return rule
    if p[1] == -4 and (w.startswith('zero') or w == 'other target'):
        return '5 vftable copies start at slot -1'
    if p[0] == 'A' and 'run' in w:
        return '4 vftable identity'
    if 'relink storages stand for this address' in w:
        return 'identity of copies'
    if w == 'another value':
        return '6 statics keep the original\'s read-only bytes'
    return 'other'


def output_items(items1, items2, T, fields):
    out = []
    unit_of = {}
    for u in T.units_list:
        for n, a in u.get('symbols', {}).items():
            unit_of.setdefault(int(a, 16), u['source'])

    def extra(problems, cls, it):
        """The spec's optional keys: the rule of the item's most serious problem (the first a stop, else the first
        of its class), the offsets of all."""
        if not problems:
            return {}
        stops = [p for p in problems if problem_severity(p, it) == 'stop']
        first = stops[0] if stops else next(p for p in problems if p[0] == cls)
        if first[2].startswith('a copy that differs') and it.get('what') == 'EH try-block map':
            return {'rule': '2 descriptor identity', 'offsets': ['0x%x' % first[1]]}   # its handler array's catch type
        offs = []
        for p in problems:
            x = ('-0x%x' % -p[1]) if p[1] < 0 else ('0x%x' % p[1])
            if x not in offs:
                offs.append(x)
        return {'rule': rule_of(first, fields), 'offsets': offs[:16]}

    for it in items1:
        f = it['f']
        cls = it['class']
        kind = 'island' if f['kind'] == 'island' else 'function'
        out.append(dict({'orig': h(it['orig']), 'name': f['symbols'][0], 'kind': kind, 'unit': f['units'][0],
                         'orig_size': f['size'], 'relink_addr': h(it['relink']) if it['relink'] is not None else None,
                         'relink_size': f['size'] if it['relink'] is not None else None, 'class': cls,
                         'detail': detail_of(it, it['problems'], 'function'),
                         'severity': severity(cls, it['problems'], {'kind': kind})}, **extra(it['problems'], cls, {'kind': kind})))
    for it in items2:
        ps = it['problems']
        cls = ('F' if it.get('relink') is None else 'OK') if not ps else min((p[0] for p in ps),
                                                                               key=CLASS_ORDER.index)
        kind = it['kind'] if it['kind'] in ('function', 'island', 'vftable', 'descriptor', 'rtti', 'static', 'data',
                                            'table', 'string', 'iat', 'inittab', 'tls') else 'data'
        out.append(dict({'orig': h(it['orig']), 'name': it.get('name') or it.get('what') or '', 'kind': kind,
                         'unit': unit_of.get(it['orig'], ''), 'orig_size': it.get('orig_size'),
                         'relink_addr': h(it['relink']) if it.get('relink') is not None else None,
                         'relink_size': it.get('relink_size'), 'class': cls,
                         'detail': detail_of(it, ps, it.get('what') or kind),
                         'severity': severity(cls, ps, dict(it, read_only=not T.orig.is_writable(it['orig'])))},
                        **extra(ps, cls, it)))
    # one item per original address: a function and a target at the same address merge, the worse class kept
    def rank(c):
        return CLASS_ORDER.index(c) if c in CLASS_ORDER else len(CLASS_ORDER)
    merged = {}
    for x in out:
        y = merged.get(x['orig'])
        if y is None or rank(x['class']) < rank(y['class']):
            merged[x['orig']] = x
    return [merged[k] for k in sorted(merged)]


def acceptance(orig, rel, T, cmp, oi, items1, items2, trap_list, split):
    """The spec's acceptance tests, as this method measures them."""
    out = {}
    # 1. the four fixed stops
    tm = 0x011f8270
    refs = [(o, v, c) for o, v, c in cmp.code_fields if tm <= o < tm + 0x878]
    stor = {v - (o - tm) for o, v, c in refs if c == 'translated'}
    out['s_TaskletManager 0x011f8270'] = {
        'original size': oi.size_at(tm, T), 'code fields reaching it': len(refs),
        'translated': sum(1 for o, v, c in refs if c == 'translated'), 'relink storages': [h(s) for s in sorted(stor)],
        'relink extent there': next((n + s - tm for r, l, s, n in T.exact.find(tm)), None)}
    vft = next((it for it in items2 if it['orig'] == 0x010ce838), None)
    out['hkpBvTreeStreamAgent vftable 0x010ce838'] = {
        'runs (original, relink)': vft and vft.get('runs'), 'class problems': vft and [p[2] for p in vft['problems']],
        'code fields reaching another storage': [(h(o), h(v), c) for o, v, c in cmp.code_fields
                                                 if o == 0x010ce838 and c != 'translated']}
    d = 0x01183fd0
    refs = [(o, v, c) for o, v, c in cmp.pairs_all() if o == d]
    out['type descriptor 0x01183fd0'] = {
        'fields reaching it': len(refs), 'translated': sum(1 for o, v, c in refs if c == 'translated'),
        'relink storages': sorted({h(v) for o, v, c in refs if c == 'translated'})}
    runs = sorted((s, s + v[1]) for s, v in oi.typed.items() if v[0] == 'vftable')
    starts = [r[0] for r in runs]
    inner = {}
    for o, v, c in cmp.code_fields:
        i = bisect.bisect_right(starts, o) - 1
        if i >= 0 and runs[i][0] < o < runs[i][1]:
            inner.setdefault(o, set()).add(c)
    named_inner = set()
    for a, ns in T.orig_names.items():
        i = bisect.bisect_right(starts, a) - 1
        if i >= 0 and runs[i][0] < a < runs[i][1]:
            named_inner.add(a)
    out['vftable slots the code points at, inside their vftables'] = {
        'original addresses the code points at': len(inner),
        'all fields translated': sum(1 for cs in inner.values() if cs == {'translated'}),
        'not': [h(o) for o, cs in sorted(inner.items()) if cs != {'translated'}][:20],
        'addresses inside vftable runs that a unit names': len(named_inner)}
    # 2. the known debts
    nl = [it for it in items2 if it.get('no_locator')]
    out['vftables with no locator at slot -1'] = {
        'all': len(nl), 'of the classes the link places (rtti_worklist)': sum(1 for it in nl if it['orig'] in oi.placed_classes),
        'the work list says no-rtti': sum(1 for c in oi.placed_classes.values() if c.get('category') == 'no-rtti')}
    out['_fnv_unreachable in relink fields'] = dict(collections.Counter(t[2] for t in trap_list))
    out['imports the relink lacks'] = ['%s!%s' % k for k in T.missing_imports]
    out['imports the relink adds'] = ['%s!%s' % k for k in T.added_imports]
    return out


def sha256(path):
    d = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            d.update(chunk)
    return d.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--snapshot', default=SNAPSHOT)
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--units', default=UNITS)
    ap.add_argument('--out-of-scope', help='the A1.3 inventory (names the runtime sections); default: the '
                                           'snapshot\'s tools_out/out_of_scope.json, else tools/out/out_of_scope.json')
    ap.add_argument('--out', default=OUT)
    args = ap.parse_args()

    def log(*a):
        print(*a, flush=True)

    t0 = time.time()
    exe = os.path.join(args.snapshot, 'FalloutNV_relink.exe')
    orig, rel = PE(args.image), PE(exe)
    log('original %s: .reloc %s' % (os.path.basename(args.image), json.dumps(orig.reloc_counts())))
    log('relink   %s: .reloc %s' % (os.path.basename(exe), json.dumps(rel.reloc_counts())))
    rows, publics = read_map(os.path.splitext(exe)[0] + '.map')
    log('map: %d names (%d public)' % (len(rows), len(publics)))
    with open(args.units, encoding='utf-8') as f:
        units = json.load(f)
    with open(os.path.join(args.snapshot, 'tools_out', 'link_globals_map.json'), encoding='utf-8') as f:
        globals_map = json.load(f)
    with open(os.path.join(args.snapshot, 'tools_out', 'code_islands.json'), encoding='utf-8') as f:
        code_islands = json.load(f)
    with open(os.path.join(args.snapshot, 'tools_out', 'rtti_worklist.json'), encoding='utf-8') as f:
        worklist = json.load(f)
    oos = None
    if not args.out_of_scope:                                   # the snapshot carries a copy since 2026-11-03 23:35
        snap = os.path.join(args.snapshot, 'tools_out', 'out_of_scope.json')
        args.out_of_scope = snap if os.path.exists(snap) else OUT_OF_SCOPE
    if os.path.exists(args.out_of_scope):
        with open(args.out_of_scope, encoding='utf-8') as f:
            oos = json.load(f)
    else:
        log('no A1.3 inventory at %s: runtime sections, EH pieces and initialiser tables are not compared'
            % args.out_of_scope)
    T = Translation(orig, rel, rows, publics, units, globals_map, code_islands, oos, log)
    T.units_list = units['units']
    cmp = Comparer(orig, rel, T, publics.get('_fnv_unreachable', (None,))[0])
    oi = OriginalItems(orig, T, cmp, worklist, oos)
    log('T and the original\'s items in %.0f s' % (time.time() - t0))

    # stage 1: the listed functions, code.obj's items and the EH pieces names place (the runtime library
    # sections are not compared: T has no names for the runtime's own data, so they would only measure T)
    code = [c for c in code_items(T, code_islands, oos) if not c.get('library')]
    s1, items1, tls_fields = stage1(orig, rel, T, cmp, log, code=code)
    for what in ('functions', 'code islands', 'EH pieces'):
        log('stage 1, %s: %s' % (what, json.dumps(s1.get(what))))
    log('stage 1, TLS: %s' % json.dumps({k: v for k, v in s1['tls'].items() if k != 'per original offset'}))
    # stage 2
    items2, s2, inittab, cb, trap_list, split = stage2(orig, rel, T, cmp, oi, oos, rows, publics, log)
    acc = acceptance(orig, rel, T, cmp, oi, items1, items2, trap_list, split)
    by_rule, rule_fields = rules(orig, rel, T, cmp, oi, units, tls_fields)
    out_items = output_items(items1, items2, T, rule_fields)
    per_rule = collections.Counter((x.get('rule'), x['severity']) for x in out_items if x.get('rule'))
    by_rule['items per rule and severity'] = {'%s: %s' % k: n for k, n in sorted(per_rule.items())}
    counts = collections.Counter(x['class'] for x in out_items)
    out = {'method': 'reloc',
           'snapshot': {'commit': snapshot_commit(args.snapshot), 'relink_sha256': sha256(exe),
                        'image_sha256': sha256(args.image)},
           'counts': {k: counts.get(k, 0) for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')},
           'items': out_items}
    os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        f.write('{"method": "reloc", "snapshot": %s, "counts": %s, "items": [\n' % (
            json.dumps(out['snapshot']), json.dumps(out['counts'])))
        f.write(',\n'.join(json.dumps(x) for x in out_items))
        f.write('\n]}\n')
    stats_path = os.path.splitext(args.out)[0] + '_stats.json'
    by = collections.Counter((x['kind'], x['class'], x['severity']) for x in out_items)
    with open(stats_path, 'w', encoding='utf-8') as f:
        json.dump({'reloc': {'original': orig.reloc_counts(), 'relink': rel.reloc_counts()}, 'T': dict(T.stats),
                   'stage 1': {k: v for k, v in s1.items() if k != 'examples'}, 'stage 2': s2,
                   'initialiser tables': inittab, 'TLS callbacks': cb, 'acceptance': acc, 'rules': by_rule,
                   'items by kind, class and severity': {'%s %s %s' % k: n for k, n in sorted(by.items())}},
                  f, indent=1)
    for name, r in by_rule.items():
        if isinstance(r, dict) and 'whole image' in ' '.join(r):
            log('rule %s: %s' % (name, json.dumps({k: v for k, v in r.items() if k.startswith('whole image')})))
    log('items per rule: %s' % json.dumps(by_rule['items per rule and severity']))
    log('stage 2: %s' % json.dumps({k: v for k, v in s2.items() if not k.startswith('placement pass')}))
    log('initialiser tables: %s' % json.dumps(inittab))
    log('acceptance: %s' % json.dumps(acc))
    log('counts: %s; %d items -> %s (+ %s), %.0f s' % (json.dumps(out['counts']), len(out_items), args.out,
                                                     os.path.basename(stats_path), time.time() - t0))
    return 0


def snapshot_commit(snapshot):
    """The main checkout's commit SNAPSHOT.txt records (`... last changed in commit: <sha> ...`)."""
    try:
        with open(os.path.join(snapshot, 'SNAPSHOT.txt'), encoding='utf-8') as f:
            m = re.search(r'commit: ([0-9a-f]{7,40})', f.read())
        return m.group(1) if m else None
    except OSError:
        return None


if __name__ == '__main__':
    sys.exit(main())
