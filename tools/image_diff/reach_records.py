#!/usr/bin/env python3
"""W8 "reach", the records a fix needs for two of its stop mechanisms (docs/image_diff/reach.md), counted over the
whole image. Python 3.8, standard library; reads the recipe, your plain image, the snapshot and the built objects
(C:/fnv-toolchain/obj, and the link's edited copies in C:/fnv-toolchain/link/obj for the places it reports).

1. Type-descriptor names bound to another class: every `??_R0<name>@8` a unit's symbols map binds to an address,
   against the decorated name of the type descriptor your image has there. A unit that names BGSPerk's descriptor
   `??_R0?AVActorValueInfo@@@8` compiles a type check against the wrong class once the link resolves that name.
2. Lost addends: every DIR32 relocation of a listed function whose field in the built object carries a nonzero
   addend (the compiler folds `symbol + constant` into the field), and what the relink's field holds: the original's
   target (kept), the symbol's own address (the addend lost), or something else.

usage: python tools/image_diff/reach_records.py [--out tools/out/image_diff_reach_records.json]
Writes addresses, names and counts only.
"""
import argparse
import collections
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import reach                                    # noqa: E402
from reach import hx, log                       # noqa: E402
from coff_lib import CoffObject                 # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
OBJ = TOOLCHAIN + '/obj'
EDITED = TOOLCHAIN + '/link/obj'
DIR32 = 6


def descriptors(o):
    """Original address -> decorated class name of every type descriptor (its first field the runtime's
    type_info vftable, relocated, and a name `.?A...` at +8)."""
    pe = o.pe
    first = collections.Counter()
    for t in o.reloc_targets_in_data:
        v = pe.u32(t)
        if t in pe.reloc_set and v is not None and pe.bytes_at(t + 8, 3) == b'.?A':
            first[v] += 1
    vft = first.most_common(1)[0][0]
    out = {}
    for t in o.reloc_targets_in_data:
        if pe.u32(t) == vft and t in pe.reloc_set and pe.bytes_at(t + 8, 3) == b'.?A':
            out[t] = pe.bytes_at(t + 8, 200).split(b'\0')[0].decode('latin-1')
    return out, vft


def descriptor_bindings(o):
    tds, vft = descriptors(o)
    by_name = collections.defaultdict(list)
    for a, n in tds.items():
        by_name[n].append(a)
    rows = collections.Counter()
    units = collections.defaultdict(set)
    pairs = collections.defaultdict(set)
    examples = []
    for u in o.units:
        for n, a in u['symbols'].items():
            if not (n.startswith('??_R0') and n.endswith('@8')):
                continue
            a = int(a, 16)
            want = '.' + n[5:-2]
            have = tds.get(a)
            if have is None:
                kind = 'no type descriptor at that address'
            elif have == want:
                kind = 'the same class'
            elif have[:4] in ('.?AU', '.?AV') and want[:4] in ('.?AU', '.?AV') and have[4:] == want[4:]:
                kind = 'struct against class only'
            else:
                kind = 'another class'
            rows[kind] += 1
            units[kind].add(u['source'])
            pairs[kind].add((n, a))
            if kind == 'another class':
                examples.append(dict(unit=u['source'], name=n, address=hx(a), original_class_there=have,
                                     correct_address=[hx(x) for x in sorted(by_name.get(want, []))]))
    topic = [e for e in examples if e['unit'].endswith('testopicinfo.cpp')]
    return dict(type_info_vftable=hx(vft), type_descriptors=len(tds),
                bindings={k: dict(bindings=v, names_and_addresses=len(pairs[k]), units=len(units[k]))
                          for k, v in rows.items()},
                testopicinfo=topic, another_class=sorted(examples, key=lambda e: (e['unit'], e['name'])))


def addends(o, r):
    """Every DIR32 relocation inside a listed function whose built object's field holds a nonzero addend."""
    objs = json.load(open(os.path.join(OBJ, 'objs.json'), encoding='utf-8'))['units']
    obj_of = {x['source']: x['object'] for x in objs}
    by_unit = collections.defaultdict(list)
    for a, (size, sym, unit) in o.listed.items():
        by_unit[unit].append((a, size, sym))
    out = collections.Counter()
    lost, other = [], []
    t0 = time.time()
    for n, (unit, fns) in enumerate(sorted(by_unit.items())):
        path = os.path.join(OBJ, obj_of.get(unit, ''))
        if not os.path.isfile(path):
            out['object missing'] += 1
            continue
        with open(path, 'rb') as f:
            co = CoffObject(f.read(), path)
        for a, size, sym in fns:
            here = r.listed_here.get(a)
            defs = [s for s in co.by_name.get(sym, []) if s.defined]
            if not defs or here is None:
                continue
            s = defs[0]
            sec = co.sections[s.section]
            for off, si, typ in sec.relocs:
                if typ != DIR32 or not (s.value <= off < s.value + size):
                    continue
                addend = struct.unpack_from('<i', sec.data, off)[0]
                if addend == 0:
                    continue
                k = off - s.value
                ofield = o.pe.u32(a + k)
                rfield = r.pe.u32(here[0] + k)
                mapped, how = r.original(rfield) if rfield is not None else (None, None)
                target = co.symbols[si].name if si in co.symbols else '?'
                rec = dict(function=hx(a), name=sym, unit=unit, object=obj_of.get(unit), section=sec.name,
                           offset=hx(off), site=hx(a + k), symbol=target, addend=addend,
                           original_field=hx(ofield or 0), relink_field_stands_for=hx(mapped) if mapped else None)
                sym_here, sym_how = None, None  # the relink's address of the symbol's original address, and how
                if ofield is not None:
                    sym_here, sym_how = r.here((ofield - addend) & 0xffffffff)
                kept = sym_here is not None and rfield is not None and (rfield - sym_here) & 0xffffffff == addend & 0xffffffff
                if mapped is not None and mapped == ofield:
                    out['kept'] += 1
                elif mapped is not None and ofield is not None and (mapped - (ofield - addend)) & 0xffffffff == 0:
                    out['addend lost'] += 1
                    lost.append(rec)
                elif kept and r.here(ofield)[0] is None and not (sym_how or '').startswith('globals.obj'):
                    # an object's own data: its extent is its definition's, which this method does not measure
                    out['addend kept, inside an object definition (not measured)'] += 1
                elif kept and r.here(ofield)[0] is None:
                    rec['why'] = 'addend kept; the relink has no storage at the original target'
                    out['addend kept, no storage at the target'] += 1
                    other.append(rec)
                elif kept:
                    rec['why'] = 'addend kept; the target lies outside the symbol storage (a biased base)'
                    out['addend kept, a biased base'] += 1
                    other.append(rec)
                elif mapped is None:
                    out['the relink value is not placed by this method'] += 1
                else:
                    out['another target'] += 1
                    other.append(rec)
        if n % 500 == 0:
            log('addends: %d units, %s (%.0f s)' % (n, dict(out), time.time() - t0))
    # what the link's edited copy of each object holds at the lost places
    for rec in lost + other:
        path = os.path.join(EDITED, rec['object'])
        if not os.path.isfile(path):
            rec['edited'] = 'the link left the object unedited'
            continue
        with open(path, 'rb') as f:
            co = CoffObject(f.read(), path)
        secs = [x for x in co.sections[1:] if x.name == rec['section']]
        hit = None
        for sec in secs:
            for off, si, typ in sec.relocs:
                if off == int(rec['offset'], 16) and typ == DIR32:
                    hit = (co.symbols[si].name if si in co.symbols else '?',
                           struct.unpack_from('<i', sec.data, off)[0])
            if hit:
                break
        rec['edited'] = dict(symbol=hit[0], addend=hit[1]) if hit else 'not found in the edited copy'
    return dict(counts=dict(out), lost=lost, other=other[:200], other_count=len(other))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', default=os.path.join(reach.ROOT, 'tools', 'out', 'image_diff_reach_records.json'))
    ap.add_argument('--cache', default=os.environ.get('REACH_CACHE', os.path.join(reach.ROOT, 'tools', 'out')))
    args = ap.parse_args()
    o = reach.Original(reach.IMAGE, args.cache, reach.SNAPSHOT)
    r = reach.Relink(reach.SNAPSHOT, o)
    res = dict(descriptor_bindings=descriptor_bindings(o))
    log('descriptor bindings: %s' % res['descriptor_bindings']['bindings'])
    res['addends'] = addends(o, r)
    log('addends: %s' % res['addends']['counts'])
    with open(args.out, 'w', encoding='utf-8', newline='') as f:
        json.dump(res, f, indent=1)
        f.write('\n')
    summary = dict(descriptors=res['descriptor_bindings']['bindings'],
                   testopicinfo=res['descriptor_bindings']['testopicinfo'],
                   addends=res['addends']['counts'],
                   lost=res['addends']['lost'][:20])
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
