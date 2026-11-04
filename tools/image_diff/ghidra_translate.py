"""The translation T between the original's addresses and the relink's, for the static check W3 "ghidra".

T is built from the snapshot alone (C:/fnv-toolchain/image_diff/snapshot): the relink's link map gives every name's
address in the relink; what original address a name stands for comes from
  - the recipe (fnv_decomp/build/units.json): each listed function's address and size, and every name the units'
    symbol maps bind to one address only (vftables, descriptors, variables, runtime functions the game calls);
  - globals.obj (tools_out/link_globals_map.json): each data name's original address and size, and its islands, which
    keep the original's layout from end to end (one piece each, placed through any of its names);
  - code.obj (tools_out/code_islands.json): each code item copied from the image (_fnv_code_<address>);
  - names that carry their address: <name>$fnv<address>, _fnv_code_/_fnv_data_<address>, FUN_/DAT_/g_... <address>.
A piece is (original start, size, relink start, name, kind). An original address can lie in several pieces: two
storages for one original item (an object's copy of a vftable and globals.obj's, say) are kept apart, so that a
reference can be checked against every storage the relink has for its original target (T.all), and a split is
visible. T.one picks the storage of the largest piece holding the address (an island or a listed function before a
1-byte name).
"""
import bisect
import collections
import json
import os
import re

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
UNITS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                     'fnv_decomp', 'build', 'units.json')

MAP_LINE = re.compile(r'^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:f\s+)?(?:i\s+)?(\S+)\s*$', re.I)
OWN = re.compile(r'^[?_]*(?:FUN|DAT|g|UNK|SUB|LAB|PTR|fnvFloat|_fnv_code|_fnv_data|fnv_code|fnv_data)_([0-9a-f]{8})(?:@|$)')
FNV = re.compile(r'^(.*)\$fnv([0-9a-f]{8})$')
# a line of the map's section table that is a globals.obj island or a code.obj item:
#  0002:0009db50 000010b0H .rdata$G00ee6e60        DATA
SECTION_LINE = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+(\S+\$(?:G|fnv)([0-9a-f]{8}))\s+\S+\s*$',
                          re.I)


class Intervals:
    """Pieces (start, size, value...) sorted by start; every piece holding an address. The scan back stops where no
    earlier piece reaches the address (the running maximum of the ends), so it is short where pieces do not nest."""

    def __init__(self, pieces):
        self.p = sorted(pieces, key=lambda x: (x[0], -x[1]))
        self.starts = [x[0] for x in self.p]
        self.maxend = []
        m = -1
        for x in self.p:
            m = max(m, x[0] + max(x[1], 1))
            self.maxend.append(m)

    def holding(self, a):
        out = []
        i = bisect.bisect_right(self.starts, a) - 1
        while i >= 0 and self.maxend[i] > a:
            x = self.p[i]
            if x[0] <= a < x[0] + max(x[1], 1):
                out.append(x)
            i -= 1
        return out


class Index:
    """Intervals per kind of piece: pieces of one kind seldom nest (an island holds thousands of names, but no other
    island), so each kind's scan stays short. Same interface as Intervals; starts lists every piece's start."""

    def __init__(self, pieces):
        kinds = collections.defaultdict(list)
        for x in pieces:
            kinds[x[4]].append(x)
        self.parts = [Intervals(v) for v in kinds.values()]
        self.starts = sorted(x[0] for x in pieces)

    def holding(self, a):
        out = []
        for part in self.parts:
            out.extend(part.holding(a))
        return out


class T:
    def __init__(self, snapshot=SNAPSHOT, units=UNITS):
        # the relink's extent (its PE header): names outside it are absolute symbols (numbers), not storage
        with open(os.path.join(snapshot, 'FalloutNV_relink.exe'), 'rb') as f:
            head = f.read(0x400)
        pe = int.from_bytes(head[0x3c:0x40], 'little')
        base = int.from_bytes(head[pe + 52:pe + 56], 'little')
        self.relink_extent = (base + 0x1000, base + int.from_bytes(head[pe + 80:pe + 84], 'little'))
        nsec = int.from_bytes(head[pe + 6:pe + 8], 'little')
        sh = pe + 24 + int.from_bytes(head[pe + 20:pe + 22], 'little')
        section_va = {i + 1: base + int.from_bytes(head[sh + 40 * i + 12:sh + 40 * i + 16], 'little')
                      for i in range(nsec)}
        self.map_rows = []                       # (relink address, name, object)
        self.contributions = []                  # (original start, length, relink start, section name)
        with open(os.path.join(snapshot, 'FalloutNV_relink.map'), encoding='latin-1') as f:
            for line in f:
                m = MAP_LINE.match(line)
                if m and m.group(3) != '<absolute>' and self.relink_extent[0] <= int(m.group(2), 16) < self.relink_extent[1]:
                    self.map_rows.append((int(m.group(2), 16), m.group(1), m.group(3)))
                    continue
                m = SECTION_LINE.match(line)
                if m:
                    va = section_va.get(int(m.group(1), 16))
                    if va is not None:
                        self.contributions.append((int(m.group(5), 16), int(m.group(3), 16),
                                                   va + int(m.group(2), 16), m.group(4)))
        self.map_rows.sort()
        self.relink_of = {}
        for a, n, o in self.map_rows:
            self.relink_of.setdefault(n, a)

        recipe = collections.defaultdict(set)    # listed function symbol -> {(address, size)}
        named = collections.defaultdict(set)
        self.listed = {}                         # original address -> (size, symbol, unit)
        with open(units, encoding='utf-8') as f:
            for u in json.load(f)['units']:
                for fn in u.get('functions', []):
                    a = int(fn['address'], 16)
                    recipe[fn['symbol']].add((a, fn.get('size') or 1))
                    self.listed[a] = (fn.get('size') or 1, fn['symbol'], u['source'])
                for n, a in u.get('symbols', {}).items():
                    named[n].add(int(a, 16))
        self.unit_names = {n: next(iter(s)) for n, s in named.items() if len(s) == 1}

        with open(os.path.join(snapshot, 'tools_out', 'link_globals_map.json'), encoding='utf-8') as f:
            g = json.load(f)
        self.globals = {n: (int(v['address'], 16), v.get('size') or 1) for n, v in g['symbols'].items()}
        self.islands = [(int(i['start'], 16), int(i['end'], 16), i.get('kind')) for i in g['islands']]
        with open(os.path.join(snapshot, 'tools_out', 'code_islands.json'), encoding='utf-8') as f:
            c = json.load(f)
        self.code_items = [(int(i['start'], 16), int(i['end'], 16), i.get('exports', []), i.get('cls'),
                            int(i.get('island') or i['start'], 16)) for i in c['islands']]

        fnv = collections.defaultdict(set)
        for a, n, o in self.map_rows:
            m = FNV.match(n)
            if m:
                fnv[m.group(1)].add(int(m.group(2), 16))
        pieces = []
        gen = []
        for a, n, o in self.map_rows:
            m = FNV.match(n)
            if m:
                orig = int(m.group(2), 16)
                if n in self.globals:            # a static globals.obj provides at its original address
                    pieces.append((orig, self.globals[n][1], a, n, 'global'))
                    if o == 'globals.obj':
                        gen.append((orig, a))
                    continue
                size = next((s for x, s in recipe.get(m.group(1), ()) if x == orig), 1)
                pieces.append((orig, size, a, n, 'listed' if size > 1 else 'name'))
                continue
            if n in recipe:
                cands = sorted(recipe[n])
                taken = fnv.get(n, ())
                rest = [c for c in cands if c[0] not in taken] or cands
                orig, size = rest[0]
                pieces.append((orig, size, a, n, 'listed'))
                continue
            if n in self.globals:
                orig, size = self.globals[n]
                pieces.append((orig, size, a, n, 'global'))
                if o == 'globals.obj':
                    gen.append((orig, a))
                continue
            if n in self.unit_names:
                pieces.append((self.unit_names[n], 1, a, n, 'name'))
                continue
            m = OWN.match(n)
            if m:
                pieces.append((int(m.group(1), 16), 1, a, n, 'name'))
                if o == 'globals.obj':
                    gen.append((int(m.group(1), 16), a))
        # globals.obj's islands keep the original's layout end to end, and so do code.obj's items: one piece each,
        # placed by the map's section table (a contribution `<section>$G<address>` or `.text$fnv<address>`: the
        # island's original start in its name, its place and length in the relink), names inside or not
        # A section keeps its island's original offset modulo 16 (its alignment), so the island starts that many bytes
        # into the contribution: the contribution's length less the island's size (globals.obj's map; code.obj's
        # items, grouped by island).
        sizes = {s: e - s for s, e, kind in self.islands}
        code_end = collections.defaultdict(int)
        for s, e, exports, cls, island in self.code_items:
            code_end[island] = max(code_end[island], e)
        sizes.update({s: e - s for s, e in code_end.items()})
        placed = set()
        for orig, length, a, n in self.contributions:
            kind = 'code' if n.startswith('.text$fnv') else 'island'
            pad = length - sizes[orig] if orig in sizes else orig % 16
            if not 0 <= pad < 16 or pad % 16 != orig % 16 and kind == 'island':
                pad = orig % 16
            pieces.append((orig, length - pad, a + pad, n, kind))
            placed.add(orig)
        # an island the section table does not show (none expected): placed through any of its names
        gen.sort()
        gs = [x[0] for x in gen]
        for s, e, kind in self.islands:
            if s in placed:
                continue
            i = bisect.bisect_left(gs, s)
            if i < len(gen) and gen[i][0] < e:
                pieces.append((s, e - s, gen[i][1] - (gen[i][0] - s), 'island@%08x' % s, 'island'))
        self.pieces = pieces
        self._index()

    def _index(self):
        self.fwd = Index([(o, size, a, n, k) for o, size, a, n, k in self.pieces])
        self.rev = Index([(a, size, o, n, k) for o, size, a, n, k in self.pieces])

    def extend(self, items):
        """Give an item the relink places under a name of its own (a 1-byte piece: an object's vftable, literal or
        table) the original's extent: items = [(original start, size)]. Offset k of the original's item then stands
        for offset k of the relink's storage, which is what the comparison then checks. Returns the pieces added."""
        added = []
        for o, size in items:
            hits = self.fwd.holding(o)
            if not hits or any(x[1] >= size for x in hits):
                continue
            storages = {}
            for x in hits:
                # a literal (`??_C@`, `__real@`) is one constant of its own size: it never stands for more
                if x[0] == o and not x[3].startswith(('??_C@', '__real@')):
                    storages.setdefault(x[2], x[3])
            added.extend((o, size, a, n, 'extent') for a, n in sorted(storages.items()))
        self.pieces.extend(added)
        self._index()
        return added

    def all(self, orig):
        """Every relink address that stands for the original address (each storage once)."""
        return sorted({a + orig - o for o, size, a, n, k in self.fwd.holding(orig)})

    def one(self, orig):
        hits = self.fwd.holding(orig)
        if not hits:
            return None
        o, size, a, n, k = max(hits, key=lambda x: (x[1], x[4] == 'listed'))
        return a + orig - o

    def piece(self, orig):
        hits = self.fwd.holding(orig)
        return max(hits, key=lambda x: (x[1], x[4] == 'listed')) if hits else None

    def item(self, orig):
        """(original start, size, name) of the smallest sized piece holding the address that is not a whole island
        (a variable globals.obj provides, a listed function, a code item), or None."""
        hits = [x for x in self.fwd.holding(orig) if x[1] > 1 and x[4] != 'island']
        if not hits:
            return None
        o, size, a, n, k = min(hits, key=lambda x: x[1])
        return o, size, n

    def back(self, relink):
        """The original address a relink address stands for (the largest piece holding it), or None."""
        hits = self.rev.holding(relink)
        if not hits:
            return None
        a, size, o, n, k = max(hits, key=lambda x: x[1])
        return o + relink - a

    def back_all(self, relink):
        return sorted({o + relink - a for a, size, o, n, k in self.rev.holding(relink)})

    def name_at(self, relink):
        """The map name holding a relink address and the offset into it."""
        i = bisect.bisect_right(self.map_rows, (relink, '\uffff')) - 1
        if i < 0:
            return None, 0
        return self.map_rows[i][1], relink - self.map_rows[i][0]
