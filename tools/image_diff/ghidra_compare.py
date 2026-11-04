"""Static check W3 "ghidra": the relink's Ghidra analysis against the original's, item by item through T.

    python tools/image_diff/ghidra_compare.py gate       # stage 1: counts side by side, T on 200 sampled functions
    python tools/image_diff/ghidra_compare.py compare    # stage 2: every difference classed -> tools/out/image_diff_ghidra.json

Inputs: the two exports tools/image_diff/ghidra_run.py makes (C:/fnv-toolchain/ghidra_relink/export/{original,relink})
and the translation T (tools/image_diff/ghidra_translate.py: the snapshot's map, globals.obj and code.obj maps, the
recipe). Docs: docs/image_diff/ghidra.md; the spec all eight checks share: docs/image_diff/spec.md.

What is compared (each against the storage T gives for the original's item):
  functions     every function of the original's .text: placed, a function in the relink's analysis, same body size
  references    every reference the original's analysis made from a placed instruction or data item: the relink's
                reference from the same place must reach a storage of the original's target (the engine of the
                check; differences are classed on the target's item)
  vftables      every vftable the original's RTTI gives (and the no-RTTI ones of the link's work list): the locator at
                slot -1, the number of slots, every slot's target
  descriptors   every type descriptor: one storage per original descriptor, and no second descriptor of the same
                class that anything reaches; every locator's hierarchy, base by base
  imports       every function the original imports
  data items    every data item of the original that something references: placed, and referenced in the relink
"""
import argparse
import bisect
import collections
import json
import os
import random
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import ghidra_translate  # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
EXPORT = TOOLCHAIN + '/ghidra_relink/export'
SNAPSHOT = ghidra_translate.SNAPSHOT
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_ghidra.json')
ORIGINAL_IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
RELINK_IMAGE = os.path.join(SNAPSHOT, 'FalloutNV_relink.exe')
TRAP = '_fnv_unreachable'
CODE_TYPES = set('cCjJ')


def rows(path):
    with open(path, encoding='utf-8') as f:
        for line in f:
            yield line.rstrip('\n').split('\t')


def h(a):
    return '0x%08x' % a


class Export:
    """One program's Ghidra export (tools/image_diff/ghidra_export.java), with the indexes the comparison needs."""

    def __init__(self, which, full=False):
        self.which = which
        d = os.path.join(EXPORT, which)
        self.dir = d
        self.meta = {r[0]: r[1] for r in rows(os.path.join(d, 'meta.tsv'))}
        self.blocks = [(r[0], int(r[1], 16), int(r[2], 16), r[4], r[5]) for r in rows(os.path.join(d, 'blocks.tsv'))
                       if r[6] == 'ram']
        self.functions = {}
        franges = []
        for r in rows(os.path.join(d, 'functions.tsv')):
            ranges = [tuple(int(x, 16) for x in s.split('-')) for s in r[5].split(';')] if len(r) > 5 and r[5] else []
            e = int(r[0], 16)
            self.functions[e] = (int(r[1]), int(r[2]), r[3], r[4], ranges)
            franges.extend((s, x, e) for s, x in ranges)
        franges.sort()
        self.franges = franges
        self.frange_starts = [x[0] for x in franges]
        self.data = {}
        for r in rows(os.path.join(d, 'data.tsv')):
            self.data[int(r[0], 16)] = (int(r[1]), r[2], r[3] if len(r) > 3 else '')
        self.data_starts = sorted(self.data)
        if full:
            self.load_full()

    def load_full(self):
        d = self.dir
        self.refs = [(int(r[0], 16), int(r[1], 16), r[2], int(r[3]), r[4], r[5], int(r[6]))
                     for r in rows(os.path.join(d, 'refs.tsv'))]
        self.by_from = collections.defaultdict(list)          # (from, operand) -> [(to, type, length)]
        for f, t, typ, op, src, kind, ln in self.refs:
            self.by_from[(f, op)].append((t, typ, ln))
        self.to_sorted = sorted(t for f, t, typ, op, src, kind, ln in self.refs)
        self.ext = {}
        for r in rows(os.path.join(d, 'ext.tsv')):
            self.ext.setdefault(int(r[0], 16), (r[1], r[2], r[3]))
        # (type 0 is IMAGE_REL_BASED_ABSOLUTE, a block's padding entry: Ghidra records it at the page's first
        # address, where nothing is relocated)
        self.relocs = sorted(int(r[0], 16) for r in rows(os.path.join(d, 'relocs.tsv')) if r[1] != '0')
        self.reloc_set = set(self.relocs)
        self.code_runs = sorted((int(r[0], 16), int(r[1], 16)) for r in rows(os.path.join(d, 'coverage.tsv')) if r[2] == 'c')
        self.code_starts = [x[0] for x in self.code_runs]
        self.ptrs = {int(r[0], 16): (int(r[1], 16), r[2]) for r in rows(os.path.join(d, 'ptrs.tsv'))}
        self.td = {int(r[0], 16): r[2] for r in rows(os.path.join(d, 'rtti_td.tsv'))}
        self.col = {}
        for r in rows(os.path.join(d, 'rtti_col.tsv')):
            self.col[int(r[0], 16)] = dict(sig=int(r[1]), off=int(r[2]), cd=int(r[3]), td=int(r[4], 16),
                                           chd=int(r[5], 16))
        self.chd = {}
        for r in rows(os.path.join(d, 'rtti_chd.tsv')):
            bases = []
            for b in r[4:]:
                bcd, td, ncont, mdisp, pdisp, vdisp, attr = b.split(',')
                bases.append((int(td, 16), int(mdisp), int(pdisp), int(vdisp)))
            self.chd[int(r[0], 16)] = dict(attr=int(r[1]), n=int(r[2]), bca=int(r[3], 16), bases=bases)
        self.vft = {int(r[0], 16): dict(slots=int(r[1]), col=int(r[2], 16), ns=r[3])
                    for r in rows(os.path.join(d, 'vftables.tsv'))}
        self.colptrs = collections.defaultdict(list)          # locator -> [slot -1 addresses]
        for r in rows(os.path.join(d, 'colptrs.tsv')):
            self.colptrs[int(r[1], 16)].append(int(r[0], 16))
        self.taken = set()          # addresses code takes as a value (another item starts there)
        self.code_refs_to = set()   # addresses code references in any way
        for f, t, typ, op, src, kind, ln in self.refs:
            if kind == 'i':
                self.code_refs_to.add(t)
                if typ == 'd':
                    self.taken.add(t)

    def block(self, a):
        for name, s, e, flags, init in self.blocks:
            if s <= a < e:
                return name
        return None

    def text(self):
        return next((s, e) for name, s, e, flags, init in self.blocks if name == '.text')

    def function_at(self, a):
        """Entry of the function whose body holds a, or None."""
        i = bisect.bisect_right(self.frange_starts, a) - 1
        for j in range(i, max(i - 8, -1), -1):
            s, e, entry = self.franges[j]
            if s <= a < e:
                return entry
        return None

    def data_at(self, a):
        """Start of the data item holding a, or None."""
        i = bisect.bisect_right(self.data_starts, a) - 1
        if i >= 0:
            s = self.data_starts[i]
            if a < s + self.data[s][0]:
                return s
        return None

    def is_code(self, a):
        i = bisect.bisect_right(self.code_starts, a) - 1
        return i >= 0 and a < self.code_runs[i][1]

    def relocated(self, a, n):
        i = bisect.bisect_left(self.relocs, a)
        return i < len(self.relocs) and self.relocs[i] < a + max(n, 1)

    def relocs_in(self, a, n):
        return self.relocs[bisect.bisect_left(self.relocs, a):bisect.bisect_left(self.relocs, a + max(n, 1))]

    def refs_into(self, a, n):
        return bisect.bisect_left(self.to_sorted, a + max(n, 1)) - bisect.bisect_left(self.to_sorted, a)


def by_block(x, items):
    c = collections.Counter()
    for a in items:
        c[x.block(a) or '?'] += 1
    return c


def function_verdicts(T, o, r):
    ts, te = o.text()
    verdict = {}
    for e in sorted(e for e in o.functions if ts <= e < te):
        here = T.all(e)
        if not here:
            verdict[e] = 'not placed'
            continue
        size = o.functions[e][0]
        got = [r.functions[x][0] for x in here if x in r.functions]
        if not got:
            verdict[e] = 'no function there'
        elif size in got:
            verdict[e] = 'same size'
        else:
            verdict[e] = 'other size'
    return verdict


def gate(a):
    t0 = time.time()
    T = ghidra_translate.T()
    o, r = Export(a.original), Export('relink')
    out = {'analysis': {}, 'counts': {}, 'sample': {}, 'all_functions': {}}
    for x in (o, r):
        out['analysis'][x.which] = {k: x.meta.get(k) for k in ('program', 'ghidra', 'functions', 'data_items',
                                                               'memory_references', 'vftables', 'locators',
                                                               'type_descriptors')}
    print('%-28s %12s %12s' % ('', 'original', 'relink'))
    for k in ('functions', 'data_items', 'memory_references', 'external_references', 'relocations', 'vftables',
              'locators', 'type_descriptors', 'hierarchies', 'pointers_in_data', 'locator_pointers', 'bookmarks'):
        print('%-28s %12s %12s' % (k, o.meta.get(k), r.meta.get(k)))
        out['counts'][k] = [o.meta.get(k), r.meta.get(k)]
    fo, fr = by_block(o, o.functions), by_block(r, r.functions)
    do, dr = by_block(o, o.data), by_block(r, r.data)
    print('\nby block            functions o/r          data items o/r')
    for b in sorted(set(fo) | set(fr) | set(do) | set(dr)):
        print('  %-10s %10d %10d   %10d %10d' % (b, fo[b], fr[b], do[b], dr[b]))
    out['counts']['functions_by_block'] = {b: [fo[b], fr[b]] for b in sorted(set(fo) | set(fr))}
    out['counts']['data_by_block'] = {b: [do[b], dr[b]] for b in sorted(set(do) | set(dr))}

    # T on the original's functions: the relink's function at the translated entry and its size
    verdict = function_verdicts(T, o, r)
    c = collections.Counter(verdict.values())
    out['all_functions'] = dict(c)
    print('\nT over all %d original functions in .text: %s' % (len(verdict), dict(c)))
    placed = [e for e in sorted(verdict) if verdict[e] != 'not placed']
    sample = sorted(random.Random(a.seed).sample(placed, 200))
    cs = collections.Counter(verdict[e] for e in sample)
    out['sample'] = {'seed': a.seed, 'of': len(placed), 'verdicts': dict(cs),
                     'misses': [{'orig': h(e), 'relink': [h(x) for x in T.all(e)], 'orig_size': o.functions[e][0],
                                 'relink_sizes': [r.functions[x][0] for x in T.all(e) if x in r.functions],
                                 'name': T.piece(e)[3], 'verdict': verdict[e]}
                                for e in sample if verdict[e] != 'same size']}
    print('T on 200 sampled placed functions (seed %d): %s' % (a.seed, dict(cs)))
    for m in out['sample']['misses']:
        print('   ', m)
    path = os.path.join(EXPORT, 'gate.json')
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=1)
    print('\nwrote %s (%.0f s)' % (path, time.time() - t0))


# The link rule that would fix each kind of finding (docs/image_diff/ghidra.md, "Findings by rule"): the first row
# whose class, kind (None: any) and words of the detail match.
RULES = [
    ('D', 'rtti', 'starts at the vftable', 'vftable-island-locator'),
    ('C', 'rtti', 'starts at the vftable', 'vftable-island-locator'),
    ('D', 'rtti', 'holds no locator', 'locator-slot'),
    ('D', 'rtti', 'compiled without RTTI', 'no-rtti'),
    ('C', 'rtti', 'without RTTI', 'no-rtti'),
    ('C', 'rtti', 'another locator', 'locator-of-class'),
    ('C', 'rtti', 'hierarchy differs', 'hierarchy'),
    ('D', 'rtti', 'no locator at the relink', 'hierarchy'),
    ('A', 'vftable', "slots in the relink's storage", 'vftable-island-extent'),
    ('D', 'vftable', 'hold no pointer', 'vftable-island-extent'),
    ('D', 'vftable', 'past the original', 'trap-past-end'),
    ('D', 'vftable', 'where the original has code', 'trap'),
    ('C', 'vftable', 'the vftable reference reaches', 'vftable-reference'),
    ('C', 'vftable', 'with the same', 'one-vftable-storage'),
    ('C', 'vftable', 'the literal', 'literal-for-address'),
    ('C', 'vftable', 'another storage of the vftable', 'one-vftable-storage'),
    ('C', 'vftable', 'reach another function', 'vftable-slots'),
    ('C', 'vftable', "runtime library's own copy", 'runtime-library'),
    ('C', 'descriptor', 'another name', 'descriptor-by-address'),
    ('C', 'descriptor', '', 'one-descriptor-storage'),
    ('D', 'iat', '', 'imports'),
    ('A', 'function', 'bytes of body', 'function-body'),
    ('C', 'function', 'runtime library code', 'runtime-library'),
    ('C', 'function', 'with no original counterpart', 'call-into-function'),
    ('C', None, 'an equivalent function', 'library-copy'),
    ('C', None, "the runtime library's own", 'runtime-library'),
    ('C', None, 'the literal', 'literal-for-address'),
    ('B', None, 'runtime library code', 'runtime-library'),
    ('B', None, '', 'address-fields'),
    ('D', None, 'holds none', 'address-fields'),
    ('D', None, 'INT3', 'trap'),
    ('D', None, "past the original's item", 'trap-past-end'),
    ('D', None, 'reaches code', 'trap'),
    ('A', None, 'is shorter', 'item-extent'),
    ('A', None, 'lays the item out differently', 'item-layout'),
    ('C', None, '', 'bind-by-address'),
    ('F', None, '', 'reach'),
    ('D', None, '', 'reach'),
]


def rule_of(cls, kind, detail):
    for c, k, words, rule in RULES:
        if c == cls and (k is None or k == kind) and words in detail:
            return rule
    return None


class Report:
    """The items of the spec's output, one per (original address, kind)."""

    SEVERITY = {'stop': 0, 'debt': 1, 'note': 2}

    def __init__(self, T, units_of):
        self.T = T
        self.units_of = units_of
        self.items = {}

    def add(self, orig, kind, cls, detail, severity='note', name=None, orig_size=None, relink=None, relink_size=None,
            basis=None, **extra):
        key = (orig, kind)
        old = self.items.get(key)
        # one item per place and kind: a finding replaces OK, a more severe finding replaces a milder one
        if old and (cls == 'OK' or (old['class'] != 'OK' and
                                    self.SEVERITY[old['severity']] <= self.SEVERITY[severity])):
            if cls != 'OK' and old['class'] != 'OK':
                old.setdefault('also', []).append(detail)
            return old
        p = self.T.piece(orig)
        name = name or (p[3] if p else None)
        it = {'orig': h(orig), 'name': name, 'kind': kind, 'unit': self.units_of.get(name),
              'orig_size': orig_size, 'relink_addr': h(relink) if relink is not None else None,
              'relink_size': relink_size, 'class': cls, 'detail': detail, 'severity': severity}
        if cls != 'OK':
            it['rule'] = rule_of(cls, kind, basis or detail)
        it.update(extra)
        self.items[key] = it
        return it


EH_TYPES = ('FuncInfo', 'UnwindMapEntry', 'TryBlockMapEntry', 'HandlerType', 'IPToStateMapEntry', 'ESTypeList')
RTTI_TYPES = ('TypeDescriptor', 'RTTICompleteObjectLocator', 'RTTIClassHierarchyDescriptor', 'RTTIBaseClassDescriptor',
              'RTTIBaseClassArray')
FUNCLET = re.compile(r'^(Unwind|Catch|Catch_All)@')
DEFAULT_NAME = re.compile(r'^(?:thunk_)?(?:FUN|LAB|SUB)_[0-9a-f]{8}$')


def name_kind(n):
    m = FUNCLET.match(n)
    if m:
        return m.group(1)
    return 'default' if DEFAULT_NAME.match(n) else 'named'


class Image:
    """Bytes of a PE image by virtual address (for content checks of literals; nothing is copied out)."""

    def __init__(self, path):
        with open(path, 'rb') as f:
            self.b = f.read()
        pe = int.from_bytes(self.b[0x3c:0x40], 'little')
        base = int.from_bytes(self.b[pe + 52:pe + 56], 'little')
        n = int.from_bytes(self.b[pe + 6:pe + 8], 'little')
        sh = pe + 24 + int.from_bytes(self.b[pe + 20:pe + 22], 'little')
        self.secs = []
        for i in range(n):
            vs, va, rs, ro = struct.unpack_from('<IIII', self.b, sh + 40 * i + 8)
            self.secs.append((base + va, base + va + max(vs, rs), ro, rs))

    def u32(self, a):
        b = self.read(a, 4)
        return int.from_bytes(b, 'little') if b else None

    def read(self, a, n):
        for s, e, ro, rs in self.secs:
            if s <= a and a + n <= e:
                off = a - s
                head = self.b[ro + off:ro + min(rs, off + n)] if off < rs else b''
                return head + bytes(n - len(head))
        return None


def correspond(T, o, r, img_o, img_r, rounds=12):
    """Extend T to what no name translates (the exception-handling pieces the compiler makes: handler stubs, their
    FuncInfo and unwind/try maps, the funclets; RTTI records and anonymous literals objects keep): where a translated
    place of the original references such a target, the relink's reference from the same place names its storage.
    Accepted only when every such reference agrees on one storage, and only for code (a function of the same kind of
    name: two funclets, two default names, or one default name, never two different library names; unnamed code such
    as a handler stub up to the next entry), exception-handling tables and RTTI records of the same type (a type
    descriptor with the same class name), and other data with the same bytes. Returns {original: relink} and the
    refusals, one per target."""
    added, refused = {}, {}
    entries = sorted(set(o.functions) | o.taken)

    def same_size(e):
        return any(r.functions.get(x, (None,))[0] == o.functions[e][0] for x in T.all(e))

    def accept(t, g):
        """(size, None) or (None, why not)."""
        if o.is_code(t):
            if not r.is_code(g):
                return None, 'code in the original, no code in the relink'
            if t in o.functions:
                if g not in r.functions:
                    return None, 'a function in the original, none at the relink target'
                ka, kb = name_kind(o.functions[t][3]), name_kind(r.functions[g][3])
                if ka != kb and 'default' not in (ka, kb):
                    return None, 'functions of other kinds'
                if ka == kb == 'named' and o.functions[t][3] != r.functions[g][3]:
                    return None, 'functions of two different library names'
                if r.functions[g][0] != o.functions[t][0]:
                    return None, 'a function of another body size'
                return o.functions[t][0], None
            i = bisect.bisect_right(entries, t)
            end = entries[i] if i < len(entries) else t + 1
            run = bisect.bisect_right(o.code_starts, t) - 1
            return max(1, min(end, o.code_runs[run][1]) - t), None
        d, dr = o.data.get(t), r.data.get(g)
        if d is not None and any(k in d[1] for k in EH_TYPES + RTTI_TYPES):
            if dr is None or dr[1] != d[1]:
                return None, 'an exception-handling table or RTTI record of another type'
            if 'TypeDescriptor' in d[1] and o.td.get(t) != r.td.get(g):
                return None, 'a type descriptor of another class name'
            return d[0], None
        size = d[0] if d is not None else 4
        a, b = img_o.read(t, size), img_r.read(g, size)
        if a is None or a != b:
            return None, 'data of other bytes'
        return size, None

    cands = []                                   # address references to what T does not know, made once
    for f, t, typ, op, src, kind, ln in o.refs:
        if kind == 'u' or o.block(t) not in ('.text', '.rdata', '.data'):
            continue
        if typ not in 'cCjJ' and not o.relocated(f, ln if kind == 'i' else 4):
            continue
        if not T.all(t):
            cands.append((f, t, op, kind))
    for _ in range(rounds):
        seen = collections.defaultdict(set)
        for f, t, op, kind in cands:
            if t in added:
                continue
            fr = T.all(f)
            if not fr:
                continue
            if kind == 'i':
                e = o.function_at(f)
                if (e is not None and not same_size(e)) or not r.is_code(fr[0]):
                    continue
            for x in fr:
                got = r.by_from.get((x, op))
                if got:
                    seen[t].update(g for g, gt, gl in got)
                    break
                if kind == 'd' and x in r.ptrs:
                    seen[t].add(r.ptrs[x][0])
                    break
        new = []
        for t, gs in seen.items():
            if len(gs) != 1:
                refused[t] = 'the relink reaches several storages'
                continue
            g = next(iter(gs))
            size, why = accept(t, g)
            if why:
                refused[t] = why
                continue
            refused.pop(t, None)
            new.append((t, size, g, 'corr@%08x' % t, 'corr'))
            added[t] = g
        if not new:
            break
        T.pieces.extend(new)
        T._index()
    return added, collections.Counter(refused.values())


def run_length(x, v, limit=4096, extent=None):
    """Slots of the vftable at v: aligned pointers into code from v on, up to the next item (a slot -1 locator
    pointer, an address code takes as a value, another vftable's label). With extent (the relink's storage of an
    original vftable): the leading pointers into code, at most that many, whatever the relink's code points at."""
    n = 0
    while n < limit and (extent is None or n < extent):
        a = v + 4 * n
        p = x.ptrs.get(a)
        if p is None or p[1] not in 'FIU' or x.block(p[0]) != '.text':
            break
        if extent is None and n > 0 and (a in x.taken or a in x.vft):
            break
        n += 1
    return n


def compare(a):
    t0 = time.time()
    T = ghidra_translate.T()
    o, r = Export(a.original, full=True), Export('relink', full=True)
    print('loaded in %.0f s' % (time.time() - t0), flush=True)
    units_of = {}
    for addr, (size, sym, unit) in T.listed.items():
        units_of.setdefault(sym, unit)
    rep = Report(T, units_of)
    trap = T.relink_of.get(TRAP)
    stats = collections.OrderedDict()

    # the original's vftables: those its RTTI gives, and those the link's work list knows the original compiled
    # without RTTI; each one's slots as the original's analysis has them
    work = json.load(open(os.path.join(SNAPSHOT, 'tools_out', 'rtti_worklist.json'), encoding='utf-8'))
    no_rtti = {int(c['vftable'], 16): c for c in work['classes'] if c.get('category') == 'no-rtti'}
    runs = {v: run_length(o, v) for v in sorted(set(o.vft) | set(no_rtti))}
    # T knows only the start of an item the relink places under a name of its own: give it the original's extent
    ext = [(d, size) for d, (size, typ, label) in o.data.items()
           if size > 1 and o.block(d) in ('.rdata', '.data', '.tls', 'CONST')]
    ext += [(v, 4 * n) for v, n in runs.items() if n > 1]
    # and code a name stands for by its first byte (a runtime function, a handler stub `__ehhandler$...`): the
    # function's body, or unnamed code up to the next entry or place the code takes as a value
    entries = sorted(set(o.functions) | o.taken)
    for p in T.pieces:
        if p[1] == 1 and o.is_code(p[0]):
            if p[0] in o.functions:
                ext.append((p[0], o.functions[p[0]][0]))
            else:
                i = bisect.bisect_right(entries, p[0])
                end = entries[i] if i < len(entries) else p[0] + 1
                ext.append((p[0], min(end, o.code_runs[bisect.bisect_right(o.code_starts, p[0]) - 1][1]) - p[0]))
    stats['T pieces given the original item\'s extent'] = len(T.extend(ext))
    # import address table slots, by the import's name (Ghidra's external reference from each slot)
    slot_r = {}
    for f, (lib, n, typ) in r.ext.items():
        if r.block(f) != '.text':
            slot_r.setdefault((lib.upper(), n), f)
    iat = [(f, 4, slot_r[(lib.upper(), n)], 'iat:%s!%s' % (lib, n), 'iat') for f, (lib, n, typ) in o.ext.items()
           if o.block(f) != '.text' and (lib.upper(), n) in slot_r]
    T.pieces.extend(iat)
    T._index()
    stats['T pieces for import slots'] = len(iat)
    img_o, img_r = Image(ORIGINAL_IMAGE), Image(RELINK_IMAGE)
    corr, refused = correspond(T, o, r, img_o, img_r)
    stats['T extended by correspondence'] = {'pieces': len(corr), 'refused': dict(refused)}
    print('T by correspondence: %d pieces; refused %s' % (len(corr), dict(refused)), flush=True)

    def relink_desc(t):
        if t is None:
            return 'nothing'
        n, off = T.name_at(t)
        return '%s+0x%x' % (n, off) if n else h(t)

    print('%.0f s' % (time.time() - t0), flush=True)
    # 1. functions
    verdict = function_verdicts(T, o, r)
    stats['functions'] = dict(collections.Counter(verdict.values()))
    callers = collections.defaultdict(list)          # every reference to a function's entry, by kind of source
    for f, t, typ, op, src, kind, ln in o.refs:
        if t in verdict:
            callers[t].append((f, typ, kind))
    r_refs_to = collections.defaultdict(list)
    for f, t, typ, op, src, kind, ln in r.refs:
        if t in r.functions or not r.is_code(t) or kind == 'd':
            r_refs_to[t].append((f, typ, kind))
    r_entries = sorted(r.functions)
    o_starts = sorted(o.functions)

    def starts_inside(entries, a, n):
        i = bisect.bisect_right(entries, a)
        return [y for y in entries[i:i + 64] if y < a + n]

    def how_reached(e):
        """How the original's analysis reaches a function: calls, jumps, pointers in data, address taken in code."""
        c = collections.Counter('call' if typ in 'cC' else 'jump' if typ in 'jJ' else
                                'pointer in data' if kind == 'd' else 'address taken in code' for f, typ, kind in callers[e])
        return ', '.join('%d %s' % (n, k) for k, n in c.most_common()) or 'no reference (an entry Ghidra found by pattern)'

    reasons_a, reasons_b = collections.Counter(), collections.Counter()
    for e, v in verdict.items():
        size = o.functions[e][0]
        here = T.all(e)
        if v == 'same size':
            x = next(x for x in here if x in r.functions and r.functions[x][0] == size)
            rep.add(e, 'function', 'OK', 'same entry and body size in both analyses', orig_size=size, relink=x,
                    relink_size=size)
        elif v == 'other size':
            x = next(x for x in here if x in r.functions)
            size_r = r.functions[x][0]
            if size_r < size:
                cut = [y for y in starts_inside(r_entries, x, size)]
                why = ('the relink analysis starts another function inside it at +0x%x (%s)'
                       % (cut[0] - x, ', '.join('%s %s from %s' % ('call' if typ in 'cC' else 'jump' if typ in 'jJ'
                                                                   else 'pointer', h(f2), relink_desc(f2))
                                                for f2, typ, kind in r_refs_to.get(cut[0], [])[:2]) or 'found by pattern')
                       if cut else 'the relink body ends earlier (a call it takes for one that never returns)')
            else:
                inner = [y for y in starts_inside(o_starts, e, size_r)]
                why = ('the original analysis starts %s inside it at +0x%x, which the relink body takes in'
                       % (o.functions[inner[0]][3], inner[0] - e) if inner else
                       'the relink body runs on (a call the original takes for one that never returns)')
            reasons_a[why.split(' (')[0].split(' at +')[0] if size_r < size or not inner else
                      'the original analysis starts a %s inside it, which the relink body takes in'
                      % ('catch funclet' if FUNCLET.match(o.functions[inner[0]][3]) else 'function')] += 1
            rep.add(e, 'function', 'A', 'the relink analysis gives the function %d bytes of body, the original %d: %s'
                    % (size_r, size, why), 'note', orig_size=size, relink=x, relink_size=size_r)
        elif v == 'no function there':
            x = here[0]
            inside = r.function_at(x)
            refs_r = r_refs_to.get(x, [])
            if inside is not None:
                how = 'inside the relink function at %s (%s), which takes it in' % (h(inside), relink_desc(inside))
            elif not r.is_code(x):
                how = 'bytes the relink analysis never disassembled: nothing it follows reaches them'
            elif refs_r:
                how = 'code the relink reaches only by %s, never as a call' % (
                    ', '.join(sorted({'jump' if typ in 'jJ' else 'pointer' for f2, typ, kind in refs_r})))
            else:
                how = 'code with no reference in the relink (disassembled from a neighbour), so no function'
            reasons_b[how.split(' (')[0].split(' at ')[0].split(':')[0]] += 1
            rep.add(e, 'function', 'F', 'placed, but the relink analysis never starts a function there: %s; the '
                    'original reaches it by %s' % (how, how_reached(e)), 'note', orig_size=size, relink=x)
        else:
            placed_callers = [f for f, typ, kind in callers.get(e, ()) if T.all(f)]
            rep.add(e, 'function', 'F', 'not placed in the relink; the original reaches it by %s, %d of those places '
                    'placed' % (how_reached(e), len(placed_callers)), 'note', orig_size=size)
    stats['functions of another size, by reason'] = dict(reasons_a)
    stats['functions with code but no function in the relink, by reason'] = dict(reasons_b)
    print('functions:', stats['functions'], dict(reasons_a), dict(reasons_b), flush=True)


    print('%.0f s' % (time.time() - t0), flush=True)
    # 2. references, from every placed instruction and data item of the original. A data reference (read, write,
    # address taken) is an address only where the original relocates the field: Ghidra also turns numbers that fall
    # inside the image into references, and the same number falls elsewhere in the relink's layout. Calls and jumps
    # are relative, addresses by construction.
    WATCH = {'s_TaskletManager': (0x011f8270, 0x878), 'hkpBvTreeStreamAgent::vftable': (0x010ce838, 56),
             'TESWorldSpace descriptor': (0x01183fd0, 28), 'vftable 0x010c45cc': (0x010c45cc, 196)}
    watched = {k: collections.Counter() for k in WATCH}
    rs, calib, ps = collections.Counter(), collections.Counter(), collections.Counter()
    examples = collections.defaultdict(list)
    seen_from = set()
    listed_src = False

    outcomes = collections.defaultdict(set)     # original target -> what the references to it came to

    def count(what, t=None):
        rs[what] += 1
        if listed_src:
            calib[what] += 1
        if t is not None:
            outcomes[t].add(what)
            for k, (s, n) in WATCH.items():
                if s <= t < s + n:
                    watched[k][what] += 1

    def item_of(t):
        """(kind, start, size) of the original's item holding t: a function of the analysis; a variable whose
        extent the link knows (globals.obj gives the original's layout; Ghidra leaves most of .bss undefined or
        types one field of an object); a data item of the analysis; else the address alone."""
        e = o.function_at(t)
        if e is not None:
            return 'function', e, o.functions[e][0]
        it = T.item(t)
        if it is not None:
            return ('function' if it[0] in T.listed else 'data'), it[0], it[1]
        d = o.data_at(t)
        if d is not None:
            return 'data', d, o.data[d][0]
        return 'data', t, 1

    o_entries = sorted(o.functions)
    map_starts = [x[0] for x in T.map_rows]

    def map_object(g):
        i = bisect.bisect_right(map_starts, g) - 1
        return T.map_rows[i][2] if i >= 0 else None

    def canon(n):
        """A function name as Function ID and the map spell it, made comparable: the bare name of a decorated one
        (`??0length_error@std@@...` is length_error's constructor, `?what@runtime_error@std@@...` is what)."""
        n = (n or '').split('::')[-1].replace('FID_conflict:', '')
        m = re.match(r'^\?\?([01])(\w+)@', n)
        if m:
            return ('~' if m.group(1) == '1' else '') + m.group(2).lower()
        return n.lstrip('?').lstrip('_').split('@')[0].lower()

    def library(a):
        """The runtime library member that holds a relink address (libcmt, libcpmt, oldnames), or None."""
        obj = map_object(a) or ''
        return obj if obj.split(':')[0].lower() in ('libcmt', 'libcpmt', 'oldnames') else None

    def cstr(img, a, n=256):
        b = img.read(a, n) or b''
        return b.split(b'\0')[0] if b'\0' in b else None

    def same_content(t, g, n):
        """n bytes of read-only data at the original's t and the relink's g say the same: equal bytes, a field the
        original relocates aside, which must be relocated in the relink too and reach a storage of the original's
        target (a table of pointers copied by an object)."""
        a_, b_ = img_o.read(t, n), img_r.read(g, n)
        if a_ is None or b_ is None:
            return False
        fields = o.relocs_in(t, n)
        masked = set()
        for p in fields:
            q = g + (p - t)
            if q not in r.reloc_set:
                return False
            v_o, v_r = img_o.u32(p), img_r.u32(q)
            if v_r not in T.all(v_o):
                # a pointer to something no name translates (a string of a table zlib keeps): the same string
                c_o, c_r = cstr(img_o, v_o), cstr(img_r, v_r)
                if c_o is None or c_o != c_r:
                    return False
            masked.update(range(p - t, p - t + 4))
        return all(a_[i] == b_[i] for i in range(n) if i not in masked)

    def literal_size(g):
        """The extent of the literal the relink reaches at g, from its decorated name: `__real@` and 8 or 16 hex digits
        is a float or a double, `??_C@` a string up to its terminator; None for anything else."""
        n, off = T.name_at(g)
        m = re.match(r'^__real@([0-9a-f]+)$', n or '')
        if m and off == 0:
            return len(m.group(1)) // 2
        if (n or '').startswith('??_C@') and off == 0:
            c = cstr(img_r, g, 4096)
            return len(c) + 1 if c is not None else None
        return None

    def equivalent(t, g):
        """The original's function at t and the relink's at g have one body size and the same bytes, the bytes of
        relocated fields (in either image) aside."""
        n = o.functions[t][0]
        if r.functions[g][0] != n or n > 65536:
            return False
        a_, b_ = img_o.read(t, n), img_r.read(g, n)
        if a_ is None or b_ is None:
            return False
        skip_o = {p - t + k for p in o.relocs_in(t, n) for k in range(4)}
        skip_r = {p - g + k for p in r.relocs_in(g, n) for k in range(4)}
        if {p - t for p in o.relocs_in(t, n)} != {p - g for p in r.relocs_in(g, n)}:
            return False
        i = 0
        while i < n:
            if i in skip_o or i in skip_r or a_[i] == b_[i] and not (a_[i] in (0xe8, 0xe9) and i + 5 <= n and
                                                                    a_[i + 1:i + 5] != b_[i + 1:i + 5]):
                i += 1
                continue
            # a relative call or jump (an adjustor thunk's `jmp`) to two copies of one target
            if a_[i] == b_[i] and a_[i] in (0xe8, 0xe9) and i + 5 <= n:
                t2 = t + i + 5 + int.from_bytes(a_[i + 1:i + 5], 'little', signed=True)
                g2 = g + i + 5 + int.from_bytes(b_[i + 1:i + 5], 'little', signed=True)
                if g2 in T.all(t2) or library(g2) or g2 in r.functions and t2 in o.functions and \
                        r.functions[g2][0] == o.functions[t2][0]:
                    i += 5
                    continue
            return False
        return True

    def judge(f, t, x, tos, kind, tally):
        """The original's reference from f reaches t; the relink's from x reaches tos (one or more targets)."""
        targets = T.all(t)
        k, s, size = item_of(t)
        sev = 'stop' if (kind == 'd' or r.function_at(x) is not None) else 'note'
        src = 'code' if kind == 'i' else 'data'
        ok = [g for g in tos if g in targets]
        if ok:
            g = ok[0]
            x_s = T.one(s)
            if k == 'data' and size > 1 and x_s is not None and x_s <= g:
                n, off = T.name_at(g)
                start = g - off
                if start > x_s:
                    b = T.back(start)
                    if b is None or not s <= b < s + size:
                        tally('the target lies in another item of the relink', t)
                        rep.add(s, k, 'A', "from %s the original reaches offset 0x%x of its item; the relink's storage "
                                "of the item (%s) is shorter: that offset is %s, another item"
                                % (h(f), t - s, relink_desc(x_s), relink_desc(g)), sev, orig_size=size, relink=x_s)
                        return
            # T can hold two storages for one original address when a unit names a literal there: a literal whose
            # bytes spell what the original holds (`"@\nT"` for a vftable's first slot 0x00540a40). Where the
            # original's item holds relocated fields, a literal cannot stand for it: in the relink those are other
            # addresses
            n_g, off_g = T.name_at(g)
            if len(targets) > 1 and n_g and n_g.startswith(('??_C@', '__real@')) and o.relocs_in(s, size):
                tally('a literal where the original has an item with addresses', t)
                rep.add(s, k, 'C', "from %s the original reaches %s, which holds addresses; the relink reaches the "
                        "literal %s, whose bytes stand for the original's addresses (not the relink's)"
                        % (h(f), h(t), relink_desc(g)), sev, orig_size=size, relink=g)
                return
            p = T.piece(t)
            tally('same target, T by correspondence' if p and p[4] == 'corr' else 'same target', t)
            return
        g = tos[0]
        if g == trap:
            tally('the relink reaches the trap', t)
            rep.add(s, k, 'D', "the original's %s at %s reaches %s; the relink's reaches %s (INT3)"
                    % (src, h(f), h(t), TRAP), sev, orig_size=size, relink=T.one(s))
            return
        # inside code: a table or label of a function (a switch table after the body), reached at the same offset of
        # the function's translated storage
        if o.block(t) == '.text':
            i = bisect.bisect_right(o_entries, t) - 1
            e_t = o_entries[i] if i >= 0 else None
            if e_t is not None and any(g == y + (t - e_t) for y in T.all(e_t)):
                tally('the same offset of the translated function (a table or label inside code)', t)
                return
        # another function with the original's bytes, relocated fields aside: the library's own copy of code the
        # original took from a game object, or two identical functions /OPT:ICF folded into one
        if t in o.functions and g in r.functions and equivalent(t, g):
            tally('an equivalent function at another storage', t)
            rep.add(t, 'function', 'C', 'from %s the original reaches %s, the relink an equivalent function at another '
                    'storage (%s: the same bytes, relocated fields aside)' % (h(f), h(t), relink_desc(g)), 'note',
                    orig_size=o.functions[t][0], relink=g)
            return
        # a constant: read-only data whose bytes the relink's target holds too (the link keeps an object's literal
        # where its bytes are the original's); for a constant the storage does not matter, only the bytes
        if k == 'data' and o.block(t) in ('.rdata', '.text'):
            # from the byte the code points at to the item's end (code may point past a string's first character),
            # or over the literal the relink reaches (a float, a double, a string)
            n = literal_size(g) or min(max(s + size - t, 4), 4096)
            typ_o = o.data.get(s, (0, ''))[1].lower()
            if 'string' in typ_o or 'unicode' in typ_o or typ_o.startswith('char'):
                c = cstr(img_o, t, 4096)
                n = len(c) + 1 if c is not None else n          # a string: up to its terminator
            if same_content(t, g, n):
                tally('another storage with the same bytes (a constant)', t)
                return
        # a vftable: another storage behaves the same only if it holds the original's slots (the decomp's own short
        # array `_g_vtblAgent` holds 4 of hkpBvTreeStreamAgent's 14, then the next item)
        if t in runs and runs[t] > 0:
            n_o = runs[t]
            agree = sum(1 for i in range(n_o) if r.ptrs.get(g + 4 * i) and
                        (r.ptrs[g + 4 * i][0] in T.all(o.ptrs[t + 4 * i][0]) or library(r.ptrs[g + 4 * i][0])))
            tally('another storage of a vftable, %s' % ('every slot agrees' if agree == n_o else 'other slots'), t)
            if agree == n_o:
                rep.add(t, 'vftable', 'C', 'from %s the original reaches its vftable %s, the relink another storage of '
                        'it (%s) with the same %d slots' % (h(f), h(t), relink_desc(g), n_o), 'note', relink=g)
            else:
                rep.add(t, 'vftable', 'C', "from %s the original reaches its vftable %s (%d slots); the relink stores "
                        "another storage, %s, of which %d slots agree (the vftable reference reaches a shorter or other "
                        "array)" % (h(f), h(t), n_o, relink_desc(g), agree), sev, orig_size=4 * n_o, relink=g)
            return
        # a type descriptor: another storage of the same class name matches by name at run time (a string compare);
        # one of another name does not match at all
        if s in o.td and g - (t - s) in r.td:
            same = r.td[g - (t - s)] == o.td[s]
            tally('another descriptor storage, %s' % ('the same name' if same else 'another name'), t)
            rep.add(s, 'descriptor', 'C', 'from %s the original reaches its descriptor %s (%s), the relink another '
                    'storage of %s %s' % (h(f), h(s), o.td[s], 'the same name' if same else 'another name:',
                                          relink_desc(g) if same else r.td[g - (t - s)]),
                    'note' if same else sev, name=o.td[s], relink=g)
            return
        # the runtime library's own copy (libcmt, libcpmt): the link gives library names to the library (docs/link.md,
        # step 1), where the original had its copy of the code; a note, unless Function ID names another function
        n_g, off_g = T.name_at(g)
        lib = map_object(g)
        if lib and lib.split(':')[0].lower() in ('libcmt', 'libcpmt', 'oldnames'):
            n_o = o.functions[t][3] if t in o.functions else ''
            other = n_o and name_kind(n_o) == 'named' and canon(n_o) != canon(n_g)
            tally("the runtime library's own copy" + (' of another function' if other else ''), t)
            rep.add(s, k, 'C', "from %s the original reaches %s%s, the relink the runtime library's own %s (%s)"
                    % (h(f), h(t), ' (%s)' % n_o if n_o else '', relink_desc(g), lib),
                    'stop' if other else 'note', orig_size=size, relink=g)
            return
        if not targets:
            tally('target not placed, the relink reaches another storage', t)
            rep.add(s, k, 'C', "the original's target %s has no storage in the relink; from %s the relink reaches %s"
                    % (h(t), h(f), relink_desc(g)), sev, orig_size=size, relink=g)
            return
        back = T.back_all(g)
        if any(s <= b < s + size for b in back):
            tally('another offset of the same item', t)
            rep.add(s, k, 'A', 'from %s the original reaches %s, the relink %s, which stands for %s of the same '
                    'original item: the relink lays the item out differently'
                    % (h(f), h(t), relink_desc(g), '/'.join(h(b) for b in back)), sev, orig_size=size, relink=T.one(s))
            return
        tally('another storage', t)
        rep.add(s, k, 'C', 'from %s the original reaches %s (relink %s), the relink reaches %s%s'
                % (h(f), h(t), '/'.join(h(y) for y in targets), relink_desc(g),
                   (' = original ' + '/'.join(h(b) for b in back)) if back else ' (no original counterpart)'),
                sev, orig_size=size, relink=g)

    skip = ('.reloc', '.rsrc', 'Headers', '.bind')
    for f, t, typ, op, src, kind, ln in o.refs:
        if kind == 'u' or o.block(f) in skip:
            continue
        e = o.function_at(f) if kind == 'i' else None
        listed_src = e in T.listed and verdict.get(e) == 'same size'
        if o.block(t) not in ('.text', '.rdata', '.data', '.tls', 'CONST'):
            count('target outside the image\'s code and data (the TEB block, headers, resources)')
            continue
        fr = T.all(f)
        if not fr:
            count('source not placed')
            continue
        if e is not None and verdict.get(e, 'same size') != 'same size':
            # the relink's copy of the source function is not the original's (another body size or none):
            # instruction by instruction comparison would compare different code
            count('source function of another size in the relink')
            continue
        seen_from.add((f, op))
        # of several storages of the source (an object's compile and code.obj's copy), the live one: inside a function
        # of the relink's analysis
        fr = sorted(fr, key=lambda y: r.function_at(y) is None)
        x = fr[0]
        if kind == 'i' and not r.is_code(x):
            count('source not disassembled in the relink')
            continue
        if typ in 'cCjJ':
            # relative calls and jumps, and the cases of a switch: the relink's analysis gives the targets
            hit = [r.by_from[(y, op)] for y in fr if (y, op) in r.by_from]
            if not hit:
                count('a computed jump the relink analysis did not resolve' if typ in 'CJ' else
                      'a call or jump with no reference in the relink', t)
                continue
            judge(f, t, x, [g[0] for g in hit[0]], kind, count)
            continue
        # an address field: one the original relocates, whose value is the target. Ghidra's reference picks the
        # operand; the comparison reads the field itself on both sides (a reference Ghidra computes, the entry of a
        # switch table `jmp [ecx*4+table]` for one, can differ between the analyses while the fields agree)
        fields = [p for p in o.relocs_in(f, ln if kind == 'i' else 4)]
        if not fields:
            count('a number in the original (no relocation)')
            continue
        at = [p for p in fields if img_o.u32(p) == t]
        if not at:
            count("a reference Ghidra computes from the field, not the field's value")
            continue
        p = at[0]
        xr = x + (p - f)
        if xr not in r.reloc_set:
            count('an address in the original, a number in the relink', t)
            k, s, size = item_of(t)
            lib = library(x)
            rep.add(s, k, 'B', "the original's %s at %s holds an address (%s), the relink's at %s a number%s"
                    % ('instruction' if kind == 'i' else 'dword', h(f), h(t), h(x),
                       ' (runtime library code of another build: %s)' % lib if lib else ''),
                    'note' if lib else 'stop' if kind == 'd' or r.function_at(x) is not None else 'note',
                    orig_size=size)
            continue
        judge(f, t, x, [img_r.u32(xr)], kind, count)
    listed_src = False

    # every relocated dword of the original's data that points into the image and that the analysis did not type
    # as a pointer (tables, records): the dword at the translated place
    def ptally(what, t=None):
        ps[what] += 1
        if t is not None:
            outcomes[t].add(what)

    for p, (val, kd) in sorted(o.ptrs.items()):
        if (p, 0) in o.by_from or o.block(p) not in ('.rdata', '.data', '.tls', 'CONST') or not o.relocated(p, 4):
            continue
        xs = T.all(p)
        if not xs:
            ps['source not placed'] += 1
            continue
        x = xs[0]
        q = r.ptrs.get(x)
        if q is None:
            ps['no address in the relink'] += 1
            k, s, size = item_of(p)
            rep.add(s, k, 'D', "the original's dword at %s holds an address (%s); the relink's at %s holds none"
                    % (h(p), h(val), h(x)), 'stop', orig_size=size, relink=T.one(s))
            continue
        judge(p, val, x, [q[0]], 'd', ptally)

    # the reverse: an address in the relink where the original has a number (a relocated field of the relink's
    # instruction or dword at a place where the original's has none)
    for (x, op), got in r.by_from.items():
        if r.block(x) in skip:
            continue
        b = T.back(x)
        if b is None or (b, op) in seen_from or (b, op) in o.by_from:
            continue
        to, typ, ln = got[0]
        kind = 'i' if r.is_code(x) else 'd'
        n = ln if kind == 'i' else 4
        if typ in 'cCjJ' or len(r.relocs_in(x, n)) <= len(o.relocs_in(b, n)):
            continue
        extra = [q for q in r.relocs_in(x, n) if b + (q - x) not in o.reloc_set]
        if extra and all(img_r.u32(q) in T.all(img_o.u32(b + (q - x))) for q in extra):
            # the original holds the absolute address without a relocation (it never moves from its preferred base);
            # the relink relocates it to the storage of the same target: consistent
            rs['an address the original does not relocate, the relink does, the same target'] += 1
            continue
        rs['an address in the relink, a number in the original'] += 1
        k, s, size = item_of(b)
        lib = library(x)
        rep.add(s, k, 'B', "the relink's %s at %s holds an address (%s) where the original's at %s holds a number%s"
                % ('instruction' if kind == 'i' else 'dword', h(x), relink_desc(to), h(b),
                   ' (runtime library code of another build: %s)' % lib if lib else ''),
                'note' if lib else 'stop' if kind == 'd' or r.function_at(x) is not None else 'note', orig_size=size)
    for x, (val, kd) in sorted(r.ptrs.items()):
        if not r.relocated(x, 4) or (x, 0) in r.by_from:
            continue
        b = T.back(x)
        if b is None or o.relocated(b, 4):
            continue
        ps['an address in the relink, a number in the original'] += 1
        k, s, size = item_of(b)
        rep.add(s, k, 'B', "the relink's dword at %s holds an address (%s) where the original's at %s holds a number"
                % (h(x), relink_desc(val), h(b)), 'stop', orig_size=size)

    # code of the relink that stands for nothing of the original (the decomp's own helpers, reached by name): a call or
    # jump of it into the middle of an original function lands where the original never enters that function
    ro = collections.Counter()
    for f, t, typ, op, src, kind, ln in r.refs:
        if kind != 'i' or typ not in 'cj' or T.back(f) is not None:
            continue
        b = T.back(t)
        if b is None:
            continue
        e = o.function_at(b)
        if e is None or e == b:
            ro['to the start of an original function' if e == b else 'to no original function'] += 1
            continue
        if r.function_at(f) is not None and r.function_at(f) == r.function_at(t):
            # a jump inside one function of the relink, whose own body T only partly covers (a library function of
            # another build): not a way into the original's function
            ro['inside one relink function'] += 1
            continue
        lib = library(f)
        ro['into the middle of an original function' + (' (from runtime library code)' if lib else '')] += 1
        rep.add(e, 'function', 'C', "code of the relink with no original counterpart (%s%s) %s %s, %d bytes into the "
                "original's function %s, not its start" % (relink_desc(f), ', runtime library code of another build: '
                                                            + lib if lib else '', 'calls' if typ == 'c' else 'jumps to',
                                                            h(t), b - e, h(e)),
                'note' if lib else 'stop' if r.function_at(f) is not None else 'note', orig_size=o.functions[e][0],
                relink=T.one(e))
    stats['relink-only code reaching original functions'] = dict(ro)
    print('relink-only code:', dict(ro), flush=True)
    stats['references'] = dict(rs)
    stats['references from listed functions of the same size (calibration)'] = dict(calib)
    stats['relocated dwords of the original the analysis did not type'] = dict(ps)
    stats['references into the four fixed stops'] = {k: dict(v) for k, v in watched.items()}
    stats['examples'] = {k: [[h(y) for y in e] for e in v] for k, v in examples.items()}
    print('references:', dict(rs), flush=True)
    print('calibration (listed functions):', dict(calib), flush=True)
    print('untyped relocated dwords:', dict(ps), flush=True)
    print('the four stops:', stats['references into the four fixed stops'], flush=True)

    print('%.0f s' % (time.time() - t0), flush=True)
    # 3. vftables
    vs = collections.Counter()
    inside = collections.Counter()
    for v in sorted(runs):
        n_o = runs[v]
        if v in o.vft:
            name = o.vft[v]['ns'] + '::vftable'
            ghidra_o = o.vft[v]['slots']
        else:
            name = no_rtti[v].get('original') or no_rtti[v].get('decomp')
            name = (name if isinstance(name, str) else '/'.join(name or [])) + '::vftable (no RTTI)'
            ghidra_o = None
        here = T.all(v)
        if not here:
            vs['not placed'] += 1
            rep.add(v, 'vftable', 'F', 'not placed in the relink (%d slots in the original)' % n_o, 'note', name=name,
                    orig_size=4 * n_o)
            continue
        x = T.one(v)
        n_r = run_length(r, x, extent=n_o)
        found = []                                   # (class, severity, text)
        # slot -1: the locator, an item of its own (kind rtti, at the slot's original address)
        c_o = o.ptrs.get(v - 4, (None, ''))[0] if v in o.vft else None
        c_r = r.ptrs.get(x - 4, (None, ''))[0]
        loc_name = name.replace('::vftable', '::locator slot')
        island = any(p[0] == x and p[4] == 'island' for p in T.rev.holding(x))
        cause = ('; the globals.obj island that provides the vftable starts at the vftable, so slot -1 is whatever '
                 'precedes it in the relink' if island else '')
        if v in o.vft:
            if c_r is None or c_r not in r.col:
                rep.add(v - 4, 'rtti', 'D', "slot -1 of the vftable holds no locator in the relink (the original's: "
                        "%s); typeid and dynamic_cast on the class find no RTTI%s" % (h(c_o), cause), 'stop',
                        name=loc_name, orig_size=4, relink=x - 4)
            elif c_r not in T.all(c_o):
                td_o, td_r = o.td.get(o.col.get(c_o, {}).get('td')), r.td.get(r.col[c_r]['td'])
                rep.add(v - 4, 'rtti', 'C', "slot -1 is another locator (%s for %s; the original's %s for %s)%s"
                        % (h(c_r), td_r, h(c_o), td_o, cause), 'stop' if td_o != td_r else 'note', name=loc_name,
                        orig_size=4, relink=x - 4)
            else:
                rep.add(v - 4, 'rtti', 'OK', "slot -1 is the original's locator through T", name=loc_name,
                        orig_size=4, relink=x - 4)
        elif c_r in r.col:
            rep.add(v - 4, 'rtti', 'C', 'the relink has a locator at slot -1 (%s, %s) where the original compiled the '
                    'class without RTTI' % (h(c_r), r.td.get(r.col[c_r]['td'])), 'note', name=loc_name, orig_size=4,
                    relink=x - 4)
        else:
            rep.add(v - 4, 'rtti', 'D', 'no RTTI locator at slot -1, as in the original (compiled without RTTI)',
                    'debt', name=loc_name, orig_size=4, relink=x - 4)
        # the slots the original has
        def slot_agrees(t, g):
            """A relink slot target g stands for the original's t: through T, the runtime library's own copy of it,
            or an equivalent function."""
            return (g in T.all(t) or library(g) is not None or
                    (t in o.functions and g in r.functions and equivalent(t, g)))

        traps, other, missing, libs = [], [], [], []
        for i in range(n_o):
            t = o.ptrs[v + 4 * i][0]
            p = r.ptrs.get(x + 4 * i)
            if p is None:
                missing.append(i)
            elif p[0] == trap:
                traps.append(i)
            elif p[0] not in T.all(t):
                (libs if slot_agrees(t, p[0]) else other).append((i, t, p[0]))
        if libs:
            i, t, g = libs[0]
            found.append(('C', 'note', "%d slots reach the runtime library's own copy or an equivalent function "
                          '(slot %d: the original %s, the relink %s)' % (len(libs), i, h(t), relink_desc(g))))
        if n_r < n_o:
            found.append(('A', 'stop', "%d slots in the relink's storage where the original has %d" % (n_r, n_o)))
        if traps:
            found.append(('D', 'stop', 'slots %s reach %s where the original has code' % (
                ','.join(map(str, traps[:12])), TRAP)))
        if missing:
            found.append(('D', 'stop', 'slots %s hold no pointer in the relink' % ','.join(map(str, missing[:12]))))
        if other:
            i, t, g = other[0]
            found.append(('C', 'stop', '%d slots reach another function (slot %d: the original %s, the relink %s)'
                          % (len(other), i, h(t), relink_desc(g))))
        # slots past the original's end: the link points them at the trap (the decomp declares more virtual
        # functions than the class has); byte-identical code never calls them
        k = n_o
        past = []
        while k < n_o + 512:
            p = r.ptrs.get(x + 4 * k)
            if p is None or p[0] != trap:
                break
            past.append(k)
            k += 1
        if past:
            found.append(('D', 'debt', '%d slots past the original\'s %d reach %s' % (len(past), n_o, TRAP)))
        reached = [y for y in here if y != x and r.refs_into(y, 4 * max(n_o, 1))]
        if reached:
            lit = [y for y in reached if relink_desc(y).startswith(('??_C@', '__real@'))]
            # a second storage that holds the same slots behaves the same (only a comparison of vftable pointers
            # tells the copies apart); one that holds fewer or other slots is another vftable
            def copy_slots(y):
                return sum(1 for i in range(n_o) if r.ptrs.get(y + 4 * i) and
                           slot_agrees(o.ptrs[v + 4 * i][0], r.ptrs[y + 4 * i][0]))
            bad = [y for y in reached if y in lit or copy_slots(y) < n_o]
            found.append(('C', 'stop' if bad else 'note', 'another storage of the vftable that the relink reaches: %s '
                          '(the owner %s)%s' % (', '.join('%s, %d references, %d of %d slots agree'
                                                          % (relink_desc(y), r.refs_into(y, 4 * max(n_o, 1)),
                                                             copy_slots(y), n_o) for y in reached), relink_desc(x),
                                                "; the literal stands for the vftable: its bytes spell the original's "
                                                "first slot, not the relink's" if lit else
                                                '' if bad else '; an identical copy')))
        # what the original's code points at inside the vftable lies inside the relink's storage too
        for s in range(v + 4, v + 4 * n_o, 4):
            if s in o.code_refs_to:
                inside['code points at a slot inside a vftable'] += 1
                if x + (s - v) in T.all(s):
                    inside['inside the same storage in the relink'] += 1
                else:
                    inside['elsewhere in the relink'] += 1
                    found.append(('A', 'stop', 'the original\'s code points at slot %d, which T places outside the '
                                  'vftable' % ((s - v) // 4)))
        found.sort(key=lambda f: Report.SEVERITY[f[1]])
        cls, sev = (found[0][0], found[0][1]) if found else ('OK', 'note')
        vs[cls] += 1
        rep.add(v, 'vftable', cls, '; '.join(f[2] for f in found) or
                "%d slots, every one reaching the original's target through T" % n_o, sev,
                name=name, orig_size=4 * n_o, basis=found[0][2] if found else None, relink=x, relink_size=4 * (n_r + len(past)),
                ghidra_slots=[ghidra_o, r.vft.get(x, {}).get('slots')])
    stats['vftables'] = dict(vs)
    stats['vftable slots the original\'s code points at'] = dict(inside)
    print('vftables:', dict(vs), dict(inside), flush=True)

    # every place of the relink that holds the trap's address: where it stands in the original
    tr = collections.Counter()
    starts = sorted(x for x in T.rev.starts)
    for x, (val, kd) in sorted(r.ptrs.items()):
        if val != trap:
            continue
        b = T.back(x)
        if b is not None:
            k, s, size = item_of(b)
            p = o.ptrs.get(b)
            what = ('a pointer to code' if p and o.block(p[0]) == '.text' else 'no pointer to code')
            tr['inside an original item: the original has %s there' % what] += 1
            if p and o.block(p[0]) == '.text':
                rep.add(s, k, 'D', "the relink's dword at %s reaches %s where the original's at %s reaches code (%s)"
                        % (h(x), TRAP, h(b), h(p[0])), 'stop', orig_size=size, relink=T.one(s))
            continue
        # past the end of an original item: attribute it to the storage it follows
        i = bisect.bisect_right(starts, x) - 1
        owner = T.back(starts[i]) if i >= 0 else None
        tr['past the end of an original item'] += 1
        if owner is not None:
            k, s, size = item_of(owner)
            kind = 'vftable' if s in runs else k
            rep.add(s, kind, 'D', "past the original's item, the relink's dword at %s reaches %s (a slot or entry the "
                    'decomp declares beyond the original\'s end; byte-identical code never reads it)' % (h(x), TRAP),
                    'debt', orig_size=size, relink=T.one(s))
    for f, t, typ, op, src, kind, ln in r.refs:
        if t == trap and kind == 'i':
            tr['code of the relink reaching the trap'] += 1
    stats['places holding the trap'] = dict(tr)
    print('trap:', dict(tr), flush=True)

    print('%.0f s' % (time.time() - t0), flush=True)
    # 4. descriptors: one storage per original descriptor, no second descriptor of a class that anything reaches
    ds = collections.Counter()
    norm = lambda n: (n or '').replace('.?AU', '.?AV')
    by_name_r = collections.defaultdict(list)
    for d, n in r.td.items():
        by_name_r[norm(n)].append(d)
    claimed = set()
    for d, n in sorted(o.td.items()):
        here = T.all(d)
        claimed.update(here)
        tds = [x for x in here if x in r.td]
        others = [x for x in by_name_r.get(norm(n), []) if x not in here]
        reached = [x for x in others if r.refs_into(x, 8)]
        if not here:
            ds['not placed'] += 1
            rep.add(d, 'descriptor', 'F', 'not placed in the relink', 'note', name=n)
            continue
        if len(here) > 1:
            ds['C'] += 1
            rep.add(d, 'descriptor', 'C', '%d storages for one original descriptor: %s' % (len(here), ', '.join(map(h, here))),
                    'stop', name=n, relink=here[0])
            continue
        if not tds or r.td[tds[0]] != n:
            ds['C'] += 1
            rep.add(d, 'descriptor', 'C', 'the storage T gives (%s) is %s' % (h(here[0]), ('a descriptor of ' + r.td[tds[0]])
                                                                          if tds else 'no descriptor in the relink analysis'),
                    'stop', name=n, relink=here[0])
            continue
        if reached:
            ds['C'] += 1
            # dynamic_cast and catch compare descriptors by address, then by name: a second storage with the
            # original's name costs a string compare; one with another name (struct for class) fails the match
            other_name = any(r.td[x] != n for x in reached)
            rep.add(d, 'descriptor', 'C', 'a second descriptor of the class in the relink, reached by %d references: %s'
                    % (sum(r.refs_into(x, 8) for x in reached), ', '.join('%s (%s)' % (h(x), r.td[x]) for x in reached)),
                    'stop' if other_name else 'note', name=n, relink=here[0])
            continue
        ds['OK'] += 1
        rep.add(d, 'descriptor', 'OK', 'one storage, the original\'s class name%s'
                % ('; %d unreached copies of the class' % len(others) if others else ''), name=n, relink=here[0])
    # relink descriptors nothing in the original stands for, reached by something
    for d, n in r.td.items():
        if d in claimed or T.back(d) is not None:
            continue
        refs = r.refs_into(d, 8)
        if refs:
            ds['relink-only, reached'] += 1
            stats.setdefault('relink-only descriptors reached', []).append((h(d), n, refs))
    stats['descriptors'] = dict(ds)
    print('descriptors:', dict(ds), flush=True)

    print('%.0f s' % (time.time() - t0), flush=True)
    # 5. hierarchies: every locator of the original, its relink storage's hierarchy base by base
    hs = collections.Counter()
    for c, info in sorted(o.col.items()):
        x = T.one(c)
        if x is None:
            hs['not placed'] += 1
            continue
        if x not in r.col:
            hs['no locator in the relink analysis'] += 1
            rep.add(c, 'rtti', 'D', 'no locator at the relink\'s storage %s' % h(x), 'note',
                    name=o.td.get(info['td'], '?') + ' locator')
            continue
        bo = o.chd.get(info['chd'], {}).get('bases', [])
        br = r.chd.get(r.col[x]['chd'], {}).get('bases', [])
        tr = [(T.back(td), m, p, vd) for td, m, p, vd in br]
        if bo == tr and (info['off'], info['cd']) == (r.col[x]['off'], r.col[x]['cd']):
            hs['OK'] += 1
            rep.add(c, 'rtti', 'OK', '%d bases, the original\'s descriptors and offsets' % len(bo),
                    name=o.td.get(info['td'], '?') + ' locator', relink=x)
        else:
            hs['C'] += 1
            rep.add(c, 'rtti', 'C', 'the hierarchy differs: %d bases in the original, %d in the relink (%s)'
                    % (len(bo), len(br), ', '.join(r.td.get(td, h(td)) for td, m, p, vd in br[:6])), 'stop',
                    name=o.td.get(info['td'], '?') + ' locator', relink=x)
    stats['hierarchies'] = dict(hs)
    print('hierarchies:', dict(hs), flush=True)

    print('%.0f s' % (time.time() - t0), flush=True)
    # 6. imports
    imp_o = collections.defaultdict(list)
    for f, (lib, n, typ) in o.ext.items():
        if o.block(f) != '.text':
            imp_o[(lib.upper(), n)].append(f)
    imp_r = {(lib.upper(), n) for f, (lib, n, typ) in r.ext.items() if r.block(f) != '.text'}
    ims = collections.Counter()
    for (lib, n), at in sorted(imp_o.items()):
        if (lib, n) in imp_r:
            ims['OK'] += 1
            rep.add(at[0], 'iat', 'OK', 'imported by the relink too', name='%s!%s' % (lib, n))
        else:
            ims['D'] += 1
            rep.add(at[0], 'iat', 'D', 'the relink does not import it', 'debt', name='%s!%s' % (lib, n))
    stats['imports'] = dict(ims)
    stats['imports added by the relink'] = sorted('%s!%s' % k for k in imp_r - set(imp_o))
    print('imports:', dict(ims), stats['imports added by the relink'], flush=True)

    print('%.0f s' % (time.time() - t0), flush=True)
    # 7. data items something references: placed and referenced in the relink. What the engine already judged decides
    # first: an item the relink does not place but whose references all reach an equal constant is served
    OKLIKE = {'same target', 'same target, T by correspondence', 'another storage with the same bytes (a constant)',
              'the same offset of the translated function (a table or label inside code)'}
    dsx = collections.Counter()
    targets_seen = sorted(outcomes)
    refs_from = collections.defaultdict(set)
    for f, t, typ, op, src, kind, ln in o.refs:
        refs_from[t].add(f)
    for d in o.data_starts:
        blk = o.block(d)
        if blk not in ('.rdata', '.data', '.tls', 'CONST'):
            continue
        size, typ, label = o.data[d]
        n_o = o.refs_into(d, size)
        if not n_o:
            continue
        i, j = bisect.bisect_left(targets_seen, d), bisect.bisect_left(targets_seen, d + size)
        judged = set().union(*(outcomes[t] for t in targets_seen[i:j])) if j > i else set()
        here = T.all(d)
        if not here:
            if judged - OKLIKE:
                dsx['not placed, references judged above'] += 1
                continue
            if judged:
                dsx['not placed, served by an equal constant or the same table'] += 1
                rep.add(d, 'data', 'OK', 'not placed under its own name; every judged reference reaches an equal '
                        'constant or the same table in the relink', orig_size=size)
                continue
            sources = set()
            for t in targets_seen[i:j] or range(d, d + min(size, 4096)):
                sources |= refs_from.get(t, set())
            placed = [f for f in sources if T.all(f)]
            dsx['not placed'] += 1
            rep.add(d, 'data', 'F', 'not placed in the relink; %d of the %d places that reference it in the original '
                    'are placed, and none of their references was judged (numbers, or code of another size)'
                    % (len(placed), len(sources)), 'note', orig_size=size)
            continue
        x = T.one(d)
        n_r = r.refs_into(x, size)
        if n_r == 0 and not (judged & OKLIKE):
            dsx['placed, no reference in the relink'] += 1
            rep.add(d, 'data', 'D', 'the original references it %d times, the relink analysis never (reached only by '
                    'name, or its users are not placed)' % n_o, 'note', orig_size=size, relink=x)
        else:
            dsx['OK'] += 1
            rep.add(d, 'data', 'OK', 'placed and referenced (%d references in the original, %d in the relink)'
                    % (n_o, n_r), orig_size=size, relink=x)
    stats['data items'] = dict(dsx)
    print('data items:', dict(dsx), flush=True)

    # 8. the lists behind the counts (tools/out/image_diff_ghidra_details.json)
    details = collections.OrderedDict()
    # vftables the original's RTTI gives that the relink's analysis does not label, and why
    why_c, rows_c = collections.Counter(), []
    for v in sorted(o.vft):
        x = T.one(v)
        if x is None:
            why_c['not placed'] += 1
            continue
        if x in r.vft:
            why_c['a vftable of the relink analysis too'] += 1
            continue
        c_r = r.ptrs.get(x - 4, (None, ''))[0]
        if c_r not in r.col:
            why = 'slot -1 holds no locator'
        elif r.td.get(r.col[c_r]['td']) != o.td.get(o.col.get(o.vft[v]['col'], {}).get('td')):
            why = "slot -1 holds another class's locator"
        else:
            others = [y + 4 for y in r.colptrs.get(c_r, []) if y + 4 != x]
            why = ('the locator has another vftable too, which the relink analysis labelled' if others else
                   'the relink analysis did not take it for a vftable')
        why_c[why] += 1
        rows_c.append({'orig': h(v), 'class': o.vft[v]['ns'], 'relink': h(x), 'why': why})
    details['vftables with RTTI in the original, not in the relink analysis'] = {'counts': dict(why_c), 'items': rows_c}
    # descriptors by name: how many storages each class name has on each side
    names_o, names_r = collections.Counter(o.td.values()), collections.Counter(r.td.values())
    extra = []
    for n in sorted(set(names_r) | set(names_o)):
        if names_r[n] > names_o[n]:
            stor = sorted(d for d, m in r.td.items() if m == n)
            extra.append({'name': n, 'original': names_o[n], 'relink': names_r[n],
                          'relink storages': ['%s (%d references%s)' % (h(d), r.refs_into(d, 8),
                                                                        ', T: ' + h(T.back(d)) if T.back(d) else '')
                                              for d in stor]})
    details['descriptor names with more storages in the relink'] = {
        'original descriptors': len(o.td), 'relink descriptors': len(r.td), 'names': len(extra), 'items': extra}
    # one class per descriptor: per class name, the storages the relink's RTTI records name (bases of hierarchies)
    by_name = collections.defaultdict(set)
    for c, info in r.chd.items():
        for td, m, p, vd in info['bases']:
            by_name[r.td.get(td, h(td))].add(td)
    split = {n: sorted(h(d) for d in ds) for n, ds in by_name.items() if len(ds) > 1}
    details['class names whose relink hierarchies name more than one descriptor'] = split
    # exception handling per function: the original's FuncInfo against the relink's, through T
    def eh(x):
        out = {}
        for row in rows(os.path.join(x.dir, 'eh.tsv')):
            if row[0].startswith('#'):
                continue
            rec = dict(fi=int(row[0], 16), states=int(row[3]), tries=int(row[5]), handlers=int(row[6]),
                       unwind=[int(a, 16) for a in row[4].split(',') if a], catch=[int(a, 16) for a in row[7].split(',') if a])
            for fn in row[1].split(','):
                if fn:
                    out.setdefault(int(fn, 16), rec)
        return out
    eh_o, eh_r = eh(o), eh(r)
    ec, ex = collections.Counter(), []
    for fn, a_ in sorted(eh_o.items()):
        xs = [y for y in T.all(fn) if y in eh_r]
        if not T.all(fn):
            ec['function not placed'] += 1
            continue
        if not xs:
            ec['no exception handling found at the relink function'] += 1
            if len(ex) < 40:
                ex.append({'function': h(fn), 'relink': h(T.one(fn)), 'what': 'no FuncInfo'})
            continue
        b_ = eh_r[xs[0]]
        same = (a_['states'], a_['tries'], a_['handlers']) == (b_['states'], b_['tries'], b_['handlers'])
        fun_ok = all(any(y in b_['unwind'] for y in T.all(u)) for u in a_['unwind']) and \
            all(any(y in b_['catch'] for y in T.all(c)) for c in a_['catch'])
        k = ('same states, try blocks and handlers' if same else 'other states, try blocks or handlers') + \
            (', funclets through T' if fun_ok else ', funclets not all through T')
        ec[k] += 1
        if (not same or not fun_ok) and len(ex) < 40:
            ex.append({'function': h(fn), 'relink': h(xs[0]), 'original': [a_['states'], a_['tries'], a_['handlers']],
                       'relink_eh': [b_['states'], b_['tries'], b_['handlers']], 'funclets through T': fun_ok})
    funclets = [e for e in o.functions if FUNCLET.match(o.functions[e][3])]
    details['exception handling per function'] = {
        'functions with a FuncInfo': len(eh_o), 'counts': dict(ec), 'examples': ex,
        'original funclets': len(funclets),
        'funclets by verdict': dict(collections.Counter(verdict.get(e, 'outside .text') for e in funclets))}
    stats['exception handling per function'] = dict(ec)
    stats['funclets by verdict'] = details['exception handling per function']['funclets by verdict']
    stats['vftables with RTTI in the original, not in the relink analysis'] = dict(why_c)
    stats['descriptor names with more storages in the relink'] = len(extra)
    stats['class names whose relink hierarchies name more than one descriptor'] = len(split)
    with open(OUT.replace('.json', '_details.json'), 'w', encoding='utf-8') as f:
        json.dump(details, f, indent=1)
    print('details:', {k: v for k, v in stats.items() if k in ('exception handling per function', 'funclets by verdict',
          'vftables with RTTI in the original, not in the relink analysis', 'descriptor names with more storages in the relink',
          'class names whose relink hierarchies name more than one descriptor')}, flush=True)

    print('%.0f s' % (time.time() - t0), flush=True)
    # write
    items = sorted(rep.items.values(), key=lambda it: (Report.SEVERITY[it['severity']], it['class'], it['orig']))
    counts = collections.Counter(it['class'] for it in items)
    snap = open(os.path.join(SNAPSHOT, 'SNAPSHOT.txt'), encoding='utf-8').read()
    commit = re.search(r'last changed in commit: ([0-9a-f]{7,40})', snap)
    sha_r = re.search(r'sha256 relink: ([0-9a-f]{64})', snap)
    sha_o = re.search(r'sha256 original .*: ([0-9a-f]{64})', snap)
    commit, sha_r, sha_o = (m.group(1) if m else None for m in (commit, sha_r, sha_o))
    out = {'method': 'ghidra', 'snapshot': {'commit': commit, 'relink_sha256': sha_r, 'image_sha256': sha_o},
           'counts': {k: counts.get(k, 0) for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')},
           'stats': stats, 'items': items}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8') as f:
        # one item per line: the file stays greppable, and small enough for the compile step to read eight of
        f.write('{"method": "ghidra", "snapshot": %s, "counts": %s,\n"stats": %s,\n"items": [\n'
                % (json.dumps(out['snapshot']), json.dumps(out['counts']), json.dumps(out['stats'])))
        f.write(',\n'.join(json.dumps(it, separators=(',', ':')) for it in out['items']))
        f.write('\n]}\n')
    print('counts:', out['counts'])
    print('wrote %s (%d items, %.0f s)' % (OUT, len(items), time.time() - t0))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd')
    p = sub.add_parser('gate')
    p.add_argument('--seed', type=int, default=3)
    p.add_argument('--original', default='original', help='which export stands for the original (original_fnv: the A1.3 analysis)')
    p.set_defaults(func=gate)
    p = sub.add_parser('compare')
    p.add_argument('--original', default='original')
    p.set_defaults(func=compare)
    a = ap.parse_args()
    if not a.cmd:
        ap.error('gate or compare')
    a.func(a)


if __name__ == '__main__':
    main()
