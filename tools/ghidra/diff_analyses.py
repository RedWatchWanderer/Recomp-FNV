#!/usr/bin/env python3
"""Two Ghidra analyses of the plain image, and the A1.3 inventories made from them, side by side.

    python tools/ghidra/diff_analyses.py
        [--old-ghidra tools/out/ghidra_functions_a13.json] [--new-ghidra tools/out/ghidra_functions.json]
        [--old-bodies <functions.tsv>] [--new-bodies <functions.tsv>] [--reference-bodies <functions.tsv>]
        [--old-scope tools/out/out_of_scope.json] [--new-scope tools/out/out_of_scope_v2.json]
        [--islands tools/out/code_islands.json] [--image C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe]
        [--out tools/out/ghidra_reanalysis_diff_v2.json]

Functions (tools/ghidra/ExportFunctions.java's exports): counts by kind of name and by block; code, data and undefined
bytes per block; entries added and removed; kept entries resized or renamed; old functions the new analysis splits (an
added entry inside an old body) and new functions that take in a removed entry (merged); where each added entry was in
the old analysis (inside a function, code outside every function, undefined bytes, data). The JSON gives a body as min,
max and a number of ranges, and a body of several ranges (2,119 in the A1.3 analysis) is not [min, max]. Exact bodies
come from a functions.tsv that tools/image_diff/ghidra_export.java wrote from the same project (--old-bodies,
--new-bodies), checked against the JSON entry by entry. Without one, a body of several ranges stays out of the
containment questions and is counted as unresolved. --reference-bodies compares the new analysis with another made by
the same procedure (W3's): same entries, sizes and ranges.

References are counted in the image, not by either analysis: the base relocations that hold an entry (vftable slots,
pointer tables, push offset) and the E8/E9 rel32 branches that land on it (candidates: instruction boundaries are not
known), as tools/out_of_scope.py counts them.

The inventory (tools/out_of_scope.py run on each export): every summary key and top-level table; items by class; every
old item matched to the new items over its bytes (same extent and class, with or without other fields changed, or
re-cut). Library placements (with the same-bytes choices, `chosen_over` and `ties`), import thunks and third-party items
come from bytes and relocations, not from Ghidra; they are compared like everything else. --islands checks the code
the link copies from the image (tools/out/code_islands.json, tools/gen_code.py): which of its items the new inventory
cuts differently.

Layout, names and counts only; nothing of the image's bytes is written. Python 3.8 standard library.
docs/ghidra_reanalysis.md has the results.
"""
import argparse
import bisect
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from out_of_scope import Program, scan_branches, hx       # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')

FUNCLET = re.compile(r'^(Unwind|Catch|Catch_All)@')
DEFAULT = re.compile(r'^(?:thunk_)?FUN_[0-9a-f]{8}$')
TOP = 15


# -- Ghidra exports ---------------------------------------------------------------------------------------------------
def load_ghidra(path):
    with open(path, encoding='utf-8') as f:
        g = json.load(f)
    blocks = [(b['name'], int(b['start'], 16), int(b['end'], 16) + 1) for b in g['blocks']]
    fns = {int(fn['entry'], 16): fn for fn in g['functions'] if not fn.get('external')}
    cov = sorted((int(a, 16), int(b, 16), k.split(':')[0]) for a, b, k in g['coverage'])
    head = {k: g.get(k) for k in ('program', 'compiler', 'analyzed', 'compiler_spec')}
    return {'path': path, 'head': head, 'blocks': blocks, 'fns': fns, 'cov': cov, 'cov_starts': [c[0] for c in cov]}


def load_bodies(path):
    """functions.tsv of tools/image_diff/ghidra_export.java: entry, size, ranges, flags, name, start-end;..."""
    out = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            ranges = [tuple(int(x, 16) for x in r.split('-')) for r in p[5].split(';') if r]
            out[int(p[0], 16)] = (int(p[1]), ranges, p[4])
    return out


def attach_bodies(g, tsv_path):
    """Exact bodies: from the TSV when it describes the same functions, else from the JSON where a body is one range."""
    fns = g['fns']
    g['bodies_from'] = 'json (one-range bodies only)'
    tsv = load_bodies(tsv_path) if tsv_path and os.path.exists(tsv_path) else None
    if tsv is not None:
        bad = [e for e in set(fns) | set(tsv) if e not in fns or e not in tsv or tsv[e][0] != fns[e]['size']
               or len(tsv[e][1]) != fns[e]['ranges']]
        if bad:
            print('%s does not describe %s (%d functions differ, e.g. %s): bodies of several ranges stay unresolved'
                  % (tsv_path, g['path'], len(bad), [hx(e) for e in sorted(bad)[:3]]))
            tsv = None
        else:
            g['bodies_from'] = tsv_path
    bodies, inexact = {}, []
    for e, fn in fns.items():
        lo, hi = int(fn['min'], 16), int(fn['max'], 16) + 1
        if tsv is not None:
            bodies[e] = tsv[e][1]
        elif fn['ranges'] == 1:
            bodies[e] = [(lo, hi)]
        else:
            inexact.append((lo, hi, e))
    rows = sorted((s, t, e) for e, rs in bodies.items() for s, t in rs)
    g['bodies'] = bodies
    g['body_rows'], g['body_starts'] = rows, [r[0] for r in rows]
    g['inexact'] = sorted(inexact)


def owner(g, a):
    """The entry of the function whose body holds a; None when none does; 'unresolved' when only an inexact one may."""
    i = bisect.bisect_right(g['body_starts'], a) - 1
    if i >= 0 and g['body_rows'][i][0] <= a < g['body_rows'][i][1]:
        return g['body_rows'][i][2]
    if any(lo <= a < hi for lo, hi, _ in g['inexact']):
        return 'unresolved'
    return None


def cov_kind(g, a):
    i = bisect.bisect_right(g['cov_starts'], a) - 1
    if i >= 0 and g['cov'][i][0] <= a < g['cov'][i][1]:
        return g['cov'][i][2]
    return 'outside executable blocks'


def block_of(g, a):
    return next((n for n, s, e in g['blocks'] if s <= a < e), '?')


def kind_of(fn):
    if FUNCLET.match(fn['name']):
        return 'exception-handling funclet'
    if fn.get('fid'):
        return 'Function ID name'
    if fn.get('thunk'):
        return 'thunk'
    if DEFAULT.match(fn['name']):
        return 'default name (FUN_)'
    return 'other name'


def where_in(g, a):
    """What analysis g had at a: an entry, inside a function body, or the coverage kind outside every function."""
    if a in g['fns']:
        return 'function entry'
    o = owner(g, a)
    if o == 'unresolved':
        return 'unresolved (a body of several ranges without exact ranges)'
    if o is not None:
        return 'inside a function (%s)' % kind_of(g['fns'][o])
    return 'outside functions: %s' % cov_kind(g, a)


def image_refs(image, entries):
    prog = Program(image)
    targets = {e for e in entries if prog.lo <= e < prog.hi}
    branches = scan_branches(prog, targets)
    return {e: len(prog.refs.get(e, ())) + len(branches.get(e, ())) for e in entries}


def compare_functions(old, new, refs):
    fo, fn_ = old['fns'], new['fns']
    added = sorted(set(fn_) - set(fo))
    removed = sorted(set(fo) - set(fn_))
    common = sorted(set(fo) & set(fn_))
    resized = [e for e in common if fo[e]['size'] != fn_[e]['size']]
    renamed = [e for e in common if fo[e]['name'] != fn_[e]['name']]

    def row(g, e, **more):
        fn = g['fns'][e]
        r = collections.OrderedDict([('entry', hx(e)), ('name', fn['name']), ('kind', kind_of(fn)), ('size', fn['size']),
                                     ('ranges', fn['ranges']), ('block', block_of(g, e)), ('references', refs.get(e, 0))])
        r.update(more)
        return r

    # an old function is split when an added entry lies inside its old body; a new function merges when a removed
    # entry lies inside its new body
    split = collections.defaultdict(list)
    added_where = collections.Counter()
    added_where_by_kind = collections.defaultdict(collections.Counter)
    for e in added:
        w = where_in(old, e)
        added_where[w] += 1
        added_where_by_kind[kind_of(fn_[e])][w] += 1
        o = owner(old, e)
        if isinstance(o, int):
            split[o].append(e)
    merged = collections.defaultdict(list)
    removed_where = collections.Counter()
    for e in removed:
        w = where_in(new, e)
        removed_where[w] += 1
        o = owner(new, e)
        if isinstance(o, int):
            merged[o].append(e)

    def cov_bytes(g):
        out = collections.defaultdict(collections.Counter)
        for a, b, k in g['cov']:
            out[block_of(g, a)][k] += b - a
        return {blk: dict(c) for blk, c in out.items()}

    grew = [e for e in resized if fn_[e]['size'] > fo[e]['size']]
    default_added = [e for e in added if kind_of(fn_[e]) != 'exception-handling funclet']
    return collections.OrderedDict([
        ('exports', {'old': dict(old['head'], bodies=old['bodies_from'], unresolved_bodies=len(old['inexact'])),
                     'new': dict(new['head'], bodies=new['bodies_from'], unresolved_bodies=len(new['inexact']))}),
        ('functions', collections.OrderedDict([
            ('old', len(fo)), ('new', len(fn_)), ('kept', len(common)), ('added', len(added)), ('removed', len(removed)),
            ('resized', len(resized)), ('grew', len(grew)), ('shrank', len(resized) - len(grew)),
            ('renamed', len(renamed)), ('old functions split', len(split)),
            ('added entries inside an old body', sum(len(v) for v in split.values())),
            ('new functions taking in a removed entry', len(merged))])),
        ('by kind of name', {'old': dict(collections.Counter(kind_of(f) for f in fo.values())),
                             'new': dict(collections.Counter(kind_of(f) for f in fn_.values()))}),
        ('by block', {'old': dict(collections.Counter(block_of(old, e) for e in fo)),
                      'new': dict(collections.Counter(block_of(new, e) for e in fn_))}),
        ('multi-range bodies', {'old': sum(1 for f in fo.values() if f['ranges'] > 1),
                                'new': sum(1 for f in fn_.values() if f['ranges'] > 1)}),
        ('added, by kind', dict(collections.Counter(kind_of(fn_[e]) for e in added))),
        ('added, by block', dict(collections.Counter(block_of(new, e) for e in added))),
        ('added, what the old analysis had there', dict(added_where)),
        ('added, by kind and what the old analysis had there', {k: dict(v) for k, v in added_where_by_kind.items()}),
        ('added bytes', sum(fn_[e]['size'] for e in added)),
        ('removed, by kind', dict(collections.Counter(kind_of(fo[e]) for e in removed))),
        ('removed, what the new analysis has there', dict(removed_where)),
        ('renamed, old kind -> new kind', dict(collections.Counter('%s -> %s' % (kind_of(fo[e]), kind_of(fn_[e]))
                                                                   for e in renamed))),
        ('coverage bytes, old', cov_bytes(old)),
        ('coverage bytes, new', cov_bytes(new)),
        ('removed (all)', [row(old, e, now=where_in(new, e), now_inside=hx(owner(new, e)) if isinstance(owner(new, e), int)
                               else None) for e in removed]),
        ('renamed (first %d)' % TOP, [dict(entry=hx(e), old=fo[e]['name'], new=fn_[e]['name']) for e in renamed[:TOP]]),
        ('largest resizes', [row(new, e, name_old=fo[e]['name'], size_old=fo[e]['size'], ranges_old=fo[e]['ranges'],
                                 added_entries_inside_old_body=len(split.get(e, ())))
                             for e in sorted(resized, key=lambda e: -abs(fn_[e]['size'] - fo[e]['size']))[:TOP]]),
        ('most referenced added (not funclets)', [row(new, e, before=where_in(old, e))
                                                  for e in sorted(default_added, key=lambda e: (-refs.get(e, 0), e))[:TOP]]),
        ('largest added (not funclets)', [row(new, e, before=where_in(old, e))
                                          for e in sorted(default_added, key=lambda e: (-fn_[e]['size'], e))[:TOP]]),
        ('largest splits', [row(old, e, size_new=fn_[e]['size'] if e in fn_ else None, added_entries_inside=len(v),
                                first=[hx(x) for x in v[:4]])
                            for e, v in sorted(split.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:TOP]]),
        ('merges', [row(new, e, removed_entries_inside=[hx(x) for x in v])
                    for e, v in sorted(merged.items())]),
    ])


def compare_reference(new, ref_path):
    """The new analysis against another made by the same procedure: same entries, sizes and range counts?"""
    ref = load_bodies(ref_path)
    fns = new['fns']
    only_new = sorted(set(fns) - set(ref))
    only_ref = sorted(set(ref) - set(fns))
    size = [e for e in set(fns) & set(ref) if fns[e]['size'] != ref[e][0]]
    ranges = [e for e in set(fns) & set(ref) if fns[e]['ranges'] != len(ref[e][1])]

    def full(fn):   # the TSV writes the name with its namespace (template arguments may hold '::' too)
        return fn['namespace'] + '::' + fn['name'] if fn.get('namespace') else fn['name']
    names = [e for e in set(fns) & set(ref) if ref[e][2] != full(fns[e])]
    return collections.OrderedDict([
        ('reference', ref_path), ('functions', {'new': len(fns), 'reference': len(ref)}),
        ('only in new', [hx(e) for e in only_new[:TOP]] + (['... %d' % len(only_new)] if len(only_new) > TOP else [])),
        ('only in reference', [hx(e) for e in only_ref[:TOP]] + (['... %d' % len(only_ref)] if len(only_ref) > TOP else [])),
        ('counts', {'only in new': len(only_new), 'only in reference': len(only_ref), 'other size': len(size),
                    'other number of ranges': len(ranges), 'other name': len(names)}),
        ('other size (first %d)' % TOP, [dict(entry=hx(e), new=fns[e]['size'], reference=ref[e][0])
                                         for e in sorted(size)[:TOP]]),
        ('other name (first %d)' % TOP, [dict(entry=hx(e), new=fns[e]['name'], reference=ref[e][2])
                                         for e in sorted(names)[:TOP]]),
    ])


# -- inventories ------------------------------------------------------------------------------------------------------
def span(it):
    return int(it['start'], 16), int(it['end'], 16)


class Items:
    def __init__(self, items):
        self.items = sorted(items, key=lambda it: span(it))
        self.starts = [span(it)[0] for it in self.items]

    def over(self, s, e):
        """Items overlapping [s, e)."""
        i = max(0, bisect.bisect_right(self.starts, s) - 1)
        out = []
        while i < len(self.items) and self.starts[i] < e:
            a, b = span(self.items[i])
            if b > s:
                out.append(self.items[i])
            i += 1
        return out

    def exact(self, s, e, cls):
        return next((it for it in self.over(s, e) if span(it) == (s, e) and it['cls'] == cls), None)


def short(it):
    return collections.OrderedDict([('start', it['start']), ('end', it['end']), ('bytes', span(it)[1] - span(it)[0]),
                                    ('cls', it['cls']), ('names', it.get('names'))])


def compare_scopes(old_path, new_path, islands_path):
    with open(old_path, encoding='utf-8') as f:
        a = json.load(f)
    with open(new_path, encoding='utf-8') as f:
        b = json.load(f)
    old, new = Items(a['items']), Items(b['items'])
    same, fields, recut = [], collections.Counter(), []
    field_examples = collections.defaultdict(list)
    for it in old.items:
        s, e = span(it)
        twin = new.exact(s, e, it['cls'])
        if twin is None:
            recut.append((it, new.over(s, e)))
            continue
        diff = sorted(k for k in set(it) | set(twin) if it.get(k) != twin.get(k))
        if not diff:
            same.append(it)
        for k in diff:
            fields[(it['cls'], k)] += 1
            if len(field_examples[(it['cls'], k)]) < 4:
                field_examples[(it['cls'], k)].append(dict(start=it['start'], old=it.get(k), new=twin.get(k)))
    matched_new = {(it['start'], it['end'], it['cls']) for it in a['items']}
    only_new = [it for it in new.items if (it['start'], it['end'], it['cls']) not in matched_new]

    def by_class(items):
        c, n = collections.Counter(), collections.Counter()
        for it in items:
            c[it['cls']] += 1
            n[it['cls']] += span(it)[1] - span(it)[0]
        return {k: {'items': c[k], 'bytes': n[k]} for k in sorted(c)}

    recut_rows = []
    for it, pieces in recut:
        recut_rows.append(collections.OrderedDict([('old', short(it)), ('new', [short(p) for p in pieces])]))
    tables = collections.OrderedDict()
    for k in a:
        if k in ('items', 'note'):
            continue
        if k == 'summary':
            tables[k] = {sk: ('same' if a[k].get(sk) == b[k].get(sk) else {'old': a[k].get(sk), 'new': b[k].get(sk)})
                         for sk in sorted(set(a[k]) | set(b[k]))}
        else:
            tables[k] = 'same' if a.get(k) == b.get(k) else 'differs'
    out = collections.OrderedDict([
        ('items', collections.OrderedDict([
            ('old', len(old.items)), ('new', len(new.items)), ('same extent and class', len(old.items) - len(recut)),
            ('identical', len(same)), ('old items re-cut', len(recut)), ('new items without an old twin', len(only_new))])),
        ('by class, old', by_class(old.items)),
        ('by class, new', by_class(new.items)),
        ('re-cut, by old class', dict(collections.Counter(it['cls'] for it, _ in recut))),
        ('new items without an old twin, by class', dict(collections.Counter(it['cls'] for it in only_new))),
        ('same extent, other fields (class: field -> items)', {'%s: %s' % k: v for k, v in sorted(fields.items())}),
        ('other fields, examples', {'%s: %s' % k: v for k, v in sorted(field_examples.items())}),
        ('summary and tables', tables),
        ('re-cut (all)', recut_rows),
    ])
    if islands_path and os.path.exists(islands_path):
        with open(islands_path, encoding='utf-8') as f:
            rows = json.load(f)['islands']
        on_old = [r for r in rows if old.exact(int(r['start'], 16), int(r['end'], 16), r['cls'])]
        changed = [r for r in on_old if not new.exact(int(r['start'], 16), int(r['end'], 16), r['cls'])]
        moved = []
        for r in changed:
            s, e = int(r['start'], 16), int(r['end'], 16)
            moved.append(collections.OrderedDict([('start', r['start']), ('end', r['end']), ('cls', r['cls']),
                                                  ('island', r.get('island')), ('needed_by', r.get('needed_by')),
                                                  ('exports', r.get('exports')),
                                                  ('new', [short(p) for p in new.over(s, e)])]))
        out['code islands of the link'] = collections.OrderedDict([
            ('source', islands_path), ('items copied', len(rows)), ('on an item of the old inventory', len(on_old)),
            ('not an item of the old inventory', len(rows) - len(on_old)),
            ('on an item the new inventory cuts differently', len(changed)),
            ('changed, by class', dict(collections.Counter(r['cls'] for r in changed))),
            ('changed (all)', moved)])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    out_dir = os.path.join(ROOT, 'tools', 'out')
    ap.add_argument('--old-ghidra', default=os.path.join(out_dir, 'ghidra_functions_a13.json'))
    ap.add_argument('--new-ghidra', default=os.path.join(out_dir, 'ghidra_functions.json'))
    ap.add_argument('--old-bodies', help='functions.tsv (tools/image_diff/ghidra_export.java) of the old analysis')
    ap.add_argument('--new-bodies', help='functions.tsv of the new analysis')
    ap.add_argument('--reference-bodies', help='functions.tsv of another analysis made the way the new one was')
    ap.add_argument('--old-scope', default=os.path.join(out_dir, 'out_of_scope.json'))
    ap.add_argument('--new-scope', default=os.path.join(out_dir, 'out_of_scope_v2.json'))
    ap.add_argument('--islands', default=os.path.join(out_dir, 'code_islands.json'))
    ap.add_argument('--image', default=TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe')
    ap.add_argument('--out', default=os.path.join(out_dir, 'ghidra_reanalysis_diff_v2.json'))
    a = ap.parse_args()
    old, new = load_ghidra(a.old_ghidra), load_ghidra(a.new_ghidra)
    attach_bodies(old, a.old_bodies)
    attach_bodies(new, a.new_bodies)
    refs = image_refs(a.image, set(old['fns']) | set(new['fns']))
    result = collections.OrderedDict()
    result['note'] = ('tools/ghidra/diff_analyses.py: %s against %s. Layout, names and counts only; gitignored.'
                      % (a.new_ghidra, a.old_ghidra))
    result['ghidra'] = compare_functions(old, new, refs)
    if a.reference_bodies:
        result['new against reference'] = compare_reference(new, a.reference_bodies)
    if os.path.exists(a.old_scope) and os.path.exists(a.new_scope):
        result['inventory'] = compare_scopes(a.old_scope, a.new_scope, a.islands)
    with open(a.out, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=1)
    g = result['ghidra']
    print(json.dumps(collections.OrderedDict((k, g[k]) for k in ('exports', 'functions', 'by kind of name',
                                                                 'added, what the old analysis had there')), indent=1))
    if 'new against reference' in result:
        print('against reference:', json.dumps(result['new against reference']['counts']))
    if 'inventory' in result:
        inv = result['inventory']
        print(json.dumps(collections.OrderedDict((k, inv[k]) for k in (
            'items', 're-cut, by old class', 'new items without an old twin, by class',
            'same extent, other fields (class: field -> items)')), indent=1))
        if 'code islands of the link' in inv:
            isl = inv['code islands of the link']
            print('code islands:', json.dumps({k: v for k, v in isl.items() if k != 'changed (all)'}))
    print('wrote', a.out)


if __name__ == '__main__':
    main()
