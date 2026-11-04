#!/usr/bin/env python3
"""Plan A2.1 -> milestone 2: how split is RTTI in the relink?

The decomp gives one class of the original several names (findings section 12): each unit's compile emits its own
vftable and type descriptor under its own name, and RTTI compares classes by type descriptor (pointer, then
decorated name). tools/link.py binds every reference whose original address is known to one owner per address, so
references the binding reaches use one descriptor per original class. What is left are references by name only (from
code and data whose place in the original is unknown). This counts, over the objects exactly as linked (the edited
copies listed in the link's response file), the live relocations to vftables (??_7) and type descriptors (??_R0)
that name a non-owner of an original address that several names share.

usage: python tools/rtti_split.py [--rsp C:/fnv-toolchain/link/FalloutNV_relink.rsp]
"""
import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import coff_lib     # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--rsp', default=TOOLCHAIN + '/link/FalloutNV_relink.rsp')
    ap.add_argument('--undefined', default=os.path.join(ROOT, 'tools', 'out', 'undefined.json'))
    args = ap.parse_args()
    with open(args.undefined, encoding='utf-8') as f:
        placements = json.load(f)['data_placements']
    # the owner link.py's binding picks for a data address: the first external placement by (address, -size, name)
    owner, names_at = {}, collections.defaultdict(set)
    for a, size, name, external, where in sorted(placements, key=lambda p: (int(p[0], 16), -p[1], p[2] or '')):
        if external and name and name.startswith(('??_7', '??_R0')):
            owner.setdefault(int(a, 16), name)
            names_at[int(a, 16)].add(name)
    address_of = {n: a for a, ns in names_at.items() for n in ns}
    split = {a for a, ns in names_at.items() if len(ns) > 1}
    # a vftable every object emits shorter than the original's is owned by the original's copy (_fnv_data_<address>)
    from out_of_scope import Program
    from undefined_symbols import IMAGE
    prog = Program(IMAGE)
    starts = {int(p[0], 16) for p in placements}
    longest = collections.defaultdict(int)
    for a, size, name, external, where in placements:
        if name and name.startswith('??_7'):
            longest[int(a, 16)] = max(longest[int(a, 16)], size)
    for a, size in longest.items():
        n = 0
        while (not n or a + n not in starts) and a + n in prog.site_set and prog.section(prog.u32(a + n)) == '.text':
            n += 4
        if size < n:
            owner[a] = '_fnv_data_%08x' % a
            split.add(a)
    with open(args.rsp, encoding='latin-1') as f:
        paths = [l.strip().strip('"') for l in f if l.strip().endswith('.obj"')]
    refs = collections.Counter()
    classes = collections.defaultdict(set)
    # what decides behaviour: a reference by name to a descriptor that is not the one the link binds by address
    # meets the bound one by pointer only if it is that one, else by name; so count, by where the reference is, those
    # to a descriptor whose class name is not the original's (they fail the name comparison too)
    by_name = collections.Counter()

    def where(sec):
        if sec.is_code:
            return 'code'
        if sec.name.startswith('.xdata'):
            return 'exception tables'
        if sec.name.startswith(('.rdata$r', '.data$r')):
            return 'RTTI records'
        return 'other data'

    def original_name(a):
        raw = prog.read(a + 8, 160) or b''
        return raw.split(bytes([0]))[0]
    for p in paths:
        if os.path.basename(p) in ('globals.obj', 'code.obj', 'aliases.obj'):
            continue
        with open(p, 'rb') as f:
            o = coff_lib.CoffObject(f.read(), p)
        for sec in o.sections[1:]:
            if sec.name.startswith('.debug$'):
                continue
            for off, si, typ in sec.relocs:
                n = o.symbols[si].name
                a = address_of.get(n)
                if a is None or a not in split:
                    continue
                kind = 'vftable' if n.startswith('??_7') else 'type descriptor'
                if n == owner[a]:
                    refs[kind + ': the owner'] += 1
                else:
                    refs[kind + ': another name'] += 1
                    classes[kind].add(a)
                if kind == 'type descriptor':
                    d = next((x for x in o.symbols.values() if x.name == n and x.section > 0), None)
                    if d is not None:
                        mine = (o.sections[d.section].data or b'')[d.value + 8:].split(bytes([0]))[0]
                        by_name['%s: %s' % (where(sec), 'the original name' if mine == original_name(a)
                                            else 'another class name')] += 1
    out = dict(split_addresses={k: sum(1 for a in split if owner[a].startswith(p))
                                for k, p in (('vftables', '??_7'), ('type_descriptors', '??_R0'))},
               live_references=dict(refs), classes_still_split={k: len(v) for k, v in classes.items()},
               descriptor_references_by_name=dict(sorted(by_name.items())))
    print(json.dumps(out, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
