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
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import ghidra_translate  # noqa: E402

EXPORT = 'C:/fnv-toolchain/ghidra_relink/export'
SNAPSHOT = ghidra_translate.SNAPSHOT
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_ghidra.json')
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
        self.relocs = sorted(int(r[0], 16) for r in rows(os.path.join(d, 'relocs.tsv')))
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


class Report:
    """The items of the spec's output, one per (original address, kind)."""

    SEVERITY = {'stop': 0, 'debt': 1, 'note': 2}

    def __init__(self, T, units_of):
        self.T = T
        self.units_of = units_of
        self.items = {}

    def add(self, orig, kind, cls, detail, severity='note', name=None, orig_size=None, relink=None, relink_size=None,
            **extra):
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
        it.update(extra)
        self.items[key] = it
        return it


def run_length(x, v, limit=4096, extent=None):
    """Slots of the vftable at v: aligned pointers into code from v on, up to the next item (a slot -1 locator
    pointer, an address code takes as a value) or, with extent, at most that many slots."""
    n = 0
    while n < limit and (extent is None or n < extent):
        a = v + 4 * n
        p = x.ptrs.get(a)
        if p is None or p[1] not in 'FIU' or x.block(p[0]) != '.text':
            break
        if n > 0 and (a in x.taken or a in x.vft):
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
    stats['T pieces given the original item\'s extent'] = len(T.extend(ext))

    def relink_desc(t):
        if t is None:
            return 'nothing'
        n, off = T.name_at(t)
        return '%s+0x%x' % (n, off) if n else h(t)

    # 1. functions
    verdict = function_verdicts(T, o, r)
    stats['functions'] = dict(collections.Counter(verdict.values()))
    callers = collections.defaultdict(list)
    for f, t, typ, op, src, kind, ln in o.refs:
        if typ in 'cj' and t in verdict:
            callers[t].append(f)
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
            rep.add(e, 'function', 'A', 'the relink analysis gives the function %d bytes of body, the original %d'
                    % (size_r, size), 'note', orig_size=size, relink=x, relink_size=size_r)
        elif v == 'no function there':
            x = here[0]
            inside = r.function_at(x)
            how = ('inside the relink function at %s' % h(inside)) if inside is not None else \
                ('code no function holds' if r.is_code(x) else 'bytes the relink analysis never disassembled')
            placed_callers = [f for f in callers.get(e, ()) if T.all(f)]
            rep.add(e, 'function', 'F', 'placed, but the relink analysis never starts a function there (%s); %d of '
                    'its %d original callers are placed' % (how, len(placed_callers), len(callers.get(e, ()))),
                    'note', orig_size=size, relink=x)
        else:
            placed_callers = [f for f in callers.get(e, ()) if T.all(f)]
            rep.add(e, 'function', 'F', 'not placed in the relink; %d of its %d original callers are placed'
                    % (len(placed_callers), len(callers.get(e, ()))), 'note', orig_size=size)
    print('functions:', stats['functions'], flush=True)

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

    def count(what, t=None):
        rs[what] += 1
        if listed_src:
            calib[what] += 1
        if t is not None:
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
            tally('same target', t)
            return
        g = tos[0]
        if g == trap:
            tally('the relink reaches the trap', t)
            rep.add(s, k, 'D', "the original's %s at %s reaches %s; the relink's reaches %s (INT3)"
                    % (src, h(f), h(t), TRAP), sev, orig_size=size, relink=T.one(s))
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
        seen_from.add((f, op))
        if typ not in 'cCjJ' and not o.relocated(f, ln if kind == 'i' else 4):
            count('a number in the original (no relocation)')
            continue
        hit = [(x, r.by_from[(x, op)]) for x in fr if (x, op) in r.by_from]
        x = fr[0]
        if not hit and kind == 'd' and x in r.ptrs:
            hit = [(x, [(r.ptrs[x][0], typ, 4)])]
        if not hit:
            if kind == 'i' and not r.is_code(x):
                count('source not disassembled in the relink')
                continue
            if r.relocated(x, ln if kind == 'i' else 4):
                count('relocated in both, no reference in the relink', t)
                if len(examples['relocated in both, no reference in the relink']) < 20:
                    examples['relocated in both, no reference in the relink'].append((f, t, x))
                continue
            count('an address in the original, a number in the relink', t)
            k, s, size = item_of(t)
            rep.add(s, k, 'B', "the original's %s at %s holds an address (%s), the relink's at %s a number"
                    % ('instruction' if kind == 'i' else 'dword', h(f), h(t), h(x)),
                    'stop' if kind == 'd' or r.function_at(x) is not None else 'note', orig_size=size)
            continue
        x, got = hit[0]
        judge(f, t, x, [g[0] for g in got], kind, count)
    listed_src = False

    # every relocated dword of the original's data that points into the image and that the analysis did not type
    # as a pointer (tables, records): the dword at the translated place
    def ptally(what, t=None):
        ps[what] += 1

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
        rs['an address in the relink, a number in the original'] += 1
        k, s, size = item_of(b)
        rep.add(s, k, 'B', "the relink's %s at %s holds an address (%s) where the original's at %s holds a number"
                % ('instruction' if kind == 'i' else 'dword', h(x), relink_desc(to), h(b)),
                'stop' if kind == 'd' or r.function_at(x) is not None else 'note', orig_size=size)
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

    stats['references'] = dict(rs)
    stats['references from listed functions of the same size (calibration)'] = dict(calib)
    stats['relocated dwords of the original the analysis did not type'] = dict(ps)
    stats['references into the four fixed stops'] = {k: dict(v) for k, v in watched.items()}
    stats['examples'] = {k: [[h(y) for y in e] for e in v] for k, v in examples.items()}
    print('references:', dict(rs), flush=True)
    print('calibration (listed functions):', dict(calib), flush=True)
    print('untyped relocated dwords:', dict(ps), flush=True)
    print('the four stops:', stats['references into the four fixed stops'], flush=True)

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
        if v in o.vft:
            if c_r is None or c_r not in r.col:
                rep.add(v - 4, 'rtti', 'D', "slot -1 of the vftable holds no locator in the relink (the original's: "
                        "%s); typeid and dynamic_cast on the class find no RTTI" % h(c_o), 'stop', name=loc_name,
                        orig_size=4, relink=x - 4)
            elif c_r not in T.all(c_o):
                td_o, td_r = o.td.get(o.col.get(c_o, {}).get('td')), r.td.get(r.col[c_r]['td'])
                rep.add(v - 4, 'rtti', 'C', "slot -1 is another locator (%s for %s; the original's %s for %s)"
                        % (h(c_r), td_r, h(c_o), td_o), 'stop' if td_o != td_r else 'note', name=loc_name,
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
        traps, other, missing = [], [], []
        for i in range(n_o):
            t = o.ptrs[v + 4 * i][0]
            p = r.ptrs.get(x + 4 * i)
            if p is None:
                missing.append(i)
            elif p[0] == trap:
                traps.append(i)
            elif p[0] not in T.all(t):
                other.append((i, t, p[0]))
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
            found.append(('C', 'stop', 'another storage of the vftable that the relink reaches: %s (the owner %s)'
                          % (', '.join('%s, %d references' % (relink_desc(y), r.refs_into(y, 4 * max(n_o, 1)))
                                       for y in reached), relink_desc(x))))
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
                name=name, orig_size=4 * n_o, relink=x, relink_size=4 * (n_r + len(past)),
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
            rep.add(d, 'descriptor', 'C', 'a second descriptor of the class in the relink, reached by %d references: %s'
                    % (sum(r.refs_into(x, 8) for x in reached), ', '.join('%s (%s)' % (h(x), r.td[x]) for x in reached)),
                    'stop', name=n, relink=here[0])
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

    # 7. data items something references: placed and referenced in the relink
    dsx = collections.Counter()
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
        here = T.all(d)
        if not here:
            sources = set()
            for t in range(d, d + size):
                sources |= refs_from.get(t, set())
            placed = [f for f in sources if T.all(f)]
            dsx['not placed'] += 1
            if (d, 'data') not in rep.items:
                rep.add(d, 'data', 'F' if not placed else 'D', 'not placed in the relink; %d of the %d places that '
                        'reference it in the original are placed' % (len(placed), len(sources)),
                        'note' if not placed else 'stop', orig_size=size)
            continue
        x = T.one(d)
        n_r = r.refs_into(x, size)
        if n_r == 0:
            dsx['placed, no reference in the relink'] += 1
            if (d, 'data') not in rep.items:
                rep.add(d, 'data', 'D', 'the original references it %d times, the relink analysis never (reached only '
                        'by name, or its users are not placed)' % n_o, 'note', orig_size=size, relink=x)
        else:
            dsx['OK'] += 1
            if (d, 'data') not in rep.items:
                rep.add(d, 'data', 'OK', 'placed and referenced (%d references in the original, %d in the relink)'
                        % (n_o, n_r), orig_size=size, relink=x)
    stats['data items'] = dict(dsx)
    print('data items:', dict(dsx), flush=True)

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
        json.dump(out, f, indent=0)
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
