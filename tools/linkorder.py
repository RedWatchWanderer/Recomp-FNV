#!/usr/bin/env python3
"""Plan A1, first item: what the original .text layout looks like in terms of the decomp's units.

Reads fnv_decomp/build/units.json (the public build recipe: addresses, sizes, symbols; no bytes of the game) and
writes a JSON inventory plus a short text summary. Nothing here needs the executable.

The plan assumed each unit occupies one contiguous address range, so sorting units by lowest address would give the
original link order. It does not: functions of one unit are interleaved with functions of others all over .text.
The reasons are visible in the recipe itself:
  * /Gy puts every function in its own COMDAT; the linker places COMDATs in object order, but inline and template
    functions (COMDATs that several objects define) land where the FIRST object defining them was linked, and
    `_h_unit.cpp` / `_variant.cpp` units are the decomp's own containers for such functions, not original TUs.
  * `src/staging/blk_*` units are address blocks that have not been attributed to a source file yet.
  * `src/generated/*_initializers.cpp` hold the dynamic initialisers (`??__E...`) that the compiler emits in .text$di
    style sections next to the data they initialise, not next to the code of their TU.
So the useful atoms for a relink are the *runs*: maximal address-contiguous sequences of functions from one unit.
A unit with one run is a candidate original TU; a unit with many runs is a container that must be split (or the
link must use /ORDER) before a relink can reproduce the layout.

usage: python tools/linkorder.py [--units fnv_decomp/build/units.json] [--out tools/out/linkorder.json]
"""
import argparse
import collections
import json
import os
import sys


def category(source):
    if source.startswith('src/staging/'):
        return 'staging'
    if source.startswith('src/generated/'):
        return 'generated'
    if '_h_unit' in source:
        return 'header-unit'
    if '_variant' in source:
        return 'variant'
    return 'regular'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--units', default=os.path.join('fnv_decomp', 'build', 'units.json'))
    ap.add_argument('--out', default=os.path.join('tools', 'out', 'linkorder.json'))
    args = ap.parse_args()

    with open(args.units, encoding='utf-8') as f:
        recipe = json.load(f)
    units = recipe['units']

    # Every function in address order, tagged with its unit index.
    functions = sorted((int(fn['address'], 16), fn['size'], ui) for ui, u in enumerate(units) for fn in u['functions'])
    tails = sorted((int(t['address'], 16), t['size'], ui) for ui, u in enumerate(units) for t in u.get('eh_tails', []))

    # Runs: consecutive functions (in address order) that belong to the same unit.
    runs = []
    for addr, size, ui in functions:
        if runs and runs[-1]['unit'] == ui:
            runs[-1]['end'] = addr + size
            runs[-1]['functions'] += 1
            runs[-1]['bytes'] += size
        else:
            runs.append({'unit': ui, 'start': addr, 'end': addr + size, 'functions': 1, 'bytes': size})
    runs_by_unit = collections.defaultdict(list)
    for i, r in enumerate(runs):
        runs_by_unit[r['unit']].append(i)

    # Gaps: address space between consecutive recipe functions that no unit claims (padding, CRT, compiler helpers,
    # EH tails, thunks: the out-of-scope ~2%). Tails are reported separately since the recipe does list them.
    gaps = []
    for (a, s, _), (b, _, _) in zip(functions, functions[1:]):
        if b - (a + s) > 0:
            gaps.append({'start': a + s, 'end': b, 'bytes': b - (a + s)})
    tail_lo, tail_hi = (tails[0][0], tails[-1][0] + tails[-1][1]) if tails else (0, 0)
    for g in gaps:
        g['holds_eh_tails'] = g['start'] < tail_hi and g['end'] > tail_lo

    per_unit = []
    for ui, u in enumerate(units):
        rs = [runs[i] for i in runs_by_unit[ui]]
        largest = max(rs, key=lambda r: r['bytes'])
        per_unit.append({
            'source': u['source'],
            'category': category(u['source']),
            'compiler': u['compiler'],
            'flags': u['flags'],
            'functions': len(u['functions']),
            'bytes': sum(fn['size'] for fn in u['functions']),
            'eh_tails': len(u.get('eh_tails', [])),
            'lowest': '0x%08x' % min(r['start'] for r in rs),
            'highest': '0x%08x' % max(r['end'] for r in rs),
            'runs': len(rs),
            'largest_run': {'start': '0x%08x' % largest['start'], 'end': '0x%08x' % largest['end'],
                            'bytes': largest['bytes'], 'share': round(largest['bytes'] / sum(r['bytes'] for r in rs), 3)},
        })

    by_cat = collections.defaultdict(lambda: collections.Counter())
    for pu in per_unit:
        c = by_cat[pu['category']]
        c['units'] += 1
        c['functions'] += pu['functions']
        c['bytes'] += pu['bytes']
        c['runs'] += pu['runs']
        c['largest_run_bytes'] += pu['largest_run']['bytes']
        c['single_run_units'] += pu['runs'] == 1

    covered = sum(s for _, s, _ in functions)
    span = functions[-1][0] + functions[-1][1] - functions[0][0]
    summary = {
        'text_lowest': '0x%08x' % functions[0][0],
        'text_highest': '0x%08x' % (functions[-1][0] + functions[-1][1]),
        'recipe_function_bytes': covered,
        'span_bytes': span,
        'covered_share': round(covered / span, 4),
        'units': len(units),
        'runs': len(runs),
        'gaps': len(gaps),
        'gap_bytes': sum(g['bytes'] for g in gaps),
        'gaps_16_bytes_or_more': sum(1 for g in gaps if g['bytes'] >= 16),
        'gap_bytes_16_or_more': sum(g['bytes'] for g in gaps if g['bytes'] >= 16),
        'eh_tails': {'count': len(tails), 'lowest': '0x%08x' % tail_lo, 'highest': '0x%08x' % tail_hi,
                     'bytes': sum(s for _, s, _ in tails)},
        'by_category': {k: dict(v) for k, v in sorted(by_cat.items())},
    }

    out = {
        'note': 'Derived from fnv_decomp/build/units.json (addresses and sizes only). See tools/linkorder.py.',
        'summary': summary,
        'units_by_lowest_address': sorted(per_unit, key=lambda pu: pu['lowest']),
        'runs': [{'start': '0x%08x' % r['start'], 'end': '0x%08x' % r['end'], 'unit': units[r['unit']]['source'],
                  'functions': r['functions'], 'bytes': r['bytes']} for r in runs],
        # Gaps under 16 bytes are function alignment padding; only the larger ones (real unlisted code) are listed.
        'gaps_16_bytes_or_more_largest_first': sorted(({**g, 'start': '0x%08x' % g['start'], 'end': '0x%08x' % g['end']}
                                                       for g in gaps if g['bytes'] >= 16), key=lambda g: -g['bytes']),
    }
    os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=1)

    s = summary
    print('text %s..%s: %d recipe function bytes in a %d-byte span (%.1f%% covered); %d units, %d runs, %d gaps (%d bytes)'
          % (s['text_lowest'], s['text_highest'], s['recipe_function_bytes'], s['span_bytes'], 100 * s['covered_share'],
             s['units'], s['runs'], s['gaps'], s['gap_bytes']))
    print('EH tails: %d in %s..%s (%d bytes)' % (s['eh_tails']['count'], s['eh_tails']['lowest'], s['eh_tails']['highest'],
                                                s['eh_tails']['bytes']))
    print('%-12s %6s %7s %9s %7s %10s %12s' % ('category', 'units', 'funcs', 'bytes', 'runs', 'one-run', 'largest-run%'))
    for cat, c in sorted(s['by_category'].items(), key=lambda kv: -kv[1]['bytes']):
        print('%-12s %6d %7d %9d %7d %10d %11.1f%%' % (cat, c['units'], c['functions'], c['bytes'], c['runs'],
                                                      c['single_run_units'], 100 * c['largest_run_bytes'] / c['bytes']))
    print('most fragmented units:')
    for pu in sorted(per_unit, key=lambda pu: -pu['runs'])[:8]:
        print('  %4d runs  %s' % (pu['runs'], pu['source']))
    print('wrote', args.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
