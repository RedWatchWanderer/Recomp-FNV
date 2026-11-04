#!/usr/bin/env python3
"""Plan A2, milestone 2: does each class the link places a vftable for have the original's RTTI hierarchy?

For every vftable tools/link.py places (the `??_7` entries of A1.4's data placements, the set the link itself uses),
the original's hierarchy is read from your plain image (the locator at vftable[-1], its hierarchy, base class array
and base descriptors: each base's type descriptor and offset) and a relink's from its executable, translated through
its link map (tools/launch_probe.Symbols). A base agrees when the relink's descriptor is the relink's owner of the
original's descriptor and its offset is the same. Categories:
  equal                    the original's hierarchy
  base-count               another number of bases
  descriptors-or-offsets   the same number, another descriptor or offset somewhere
  no-rtti                  the original's vftable[-1] is no locator (a class without RTTI): nothing to compare
  unreadable               the relink's side cannot be read
Run on a relink linked with `tools/link.py --no-original-rtti` this is the work list of the class declarations the
decomp gets wrong (docs/link.md): each is a candidate source fix. On a normal link every class with RTTI is equal.

--offsets checks that each placed vftable is stored where its locator says: every `mov [reg+disp], vftable` of the
relink's code, against the locator's offset. Code from the original (listed functions, islands) agrees by
construction, so a mismatch there means a vftable mapped to the wrong original one; a store with no displacement
where the offset is not 0 (`this` adjusted first) cannot be judged.

Writes tools/out/rtti_classes.json (addresses and names only; gitignored).
usage: python tools/rtti_classes.py [--exe C:/fnv-toolchain/link/FalloutNV_relink.exe] [--offsets] [--out PATH]
"""
import argparse
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from pe_info import Image                                         # noqa: E402
from undefined_symbols import Survey, TOOLCHAIN, IMAGE            # noqa: E402
import launch_probe                                               # noqa: E402


def hx(a):
    return '0x%08x' % a


class Img:
    def __init__(self, path):
        self.img = Image(path)
        self.base = self.img.base
        self.secs = [(self.base + s['rva'], self.base + s['rva'] + max(s['vsize'], s['rawsize']), s)
                     for s in self.img.sections]

    def section(self, va):
        return next((s for lo, hi, s in self.secs if lo <= va < hi), None)

    def read(self, va, n):
        s = self.section(va)
        if s is None:
            return b''
        o = va - self.base - s['rva']
        raw = self.img.data[s['rawptr'] + o:s['rawptr'] + min(o + n, s['rawsize'])] if o < s['rawsize'] else b''
        return raw + bytes(min(n, s['vsize'] - o) - len(raw)) if len(raw) < n else raw

    def u32(self, va):
        raw = self.read(va, 4) if va else b''
        return int.from_bytes(raw, 'little') if len(raw) == 4 else None

    def is_data(self, va):
        s = self.section(va)
        return s is not None and s['name'] in ('.rdata', '.data')

    def sites(self):
        rva, size = next(((r, n) for name, r, n in self.img.directories if name == 'BASERELOC'), (0, 0))
        raw, out, i = self.read(self.base + rva, size), set(), 0
        while i + 8 <= len(raw):
            page, blk = int.from_bytes(raw[i:i + 4], 'little'), int.from_bytes(raw[i + 4:i + 8], 'little')
            if blk < 8:
                break
            for j in range(i + 8, i + blk, 2):
                e = int.from_bytes(raw[j:j + 2], 'little')
                if e >> 12 == 3:
                    out.add(self.base + page + (e & 0xfff))
            i += blk
        return out


def hierarchy(img, vft):
    """The class at vftable vft: locator, offset of this vftable in the complete object, descriptor, and the bases
    (descriptor, mdisp) of its hierarchy; None without a readable locator."""
    col = img.u32(vft - 4) if vft else None
    if not col or not img.is_data(col) or img.u32(col) != 0:
        return None
    chd = img.u32(col + 16)
    if not chd or not img.is_data(chd):
        return None
    n, bca = img.u32(chd + 8), img.u32(chd + 12)
    if not n or n > 256 or not bca or not img.is_data(bca):
        return None
    bases = []
    for i in range(n):
        bcd = img.u32(bca + 4 * i)
        if not bcd or not img.is_data(bcd):
            return None
        bases.append((img.u32(bcd), img.u32(bcd + 8)))
    return dict(col=col, offset=img.u32(col + 4), td=img.u32(col + 12), bases=bases)


def td_name(img, td):
    raw = img.read(td + 8, 160) if td else b''
    return raw.split(b'\0')[0].decode('latin-1')


def class_name(decorated):
    """.?AVTESQuest@@ -> TESQuest; .?AUFoo@ns@@ -> ns::Foo"""
    m = re.match(r'^\.\?A[UVW](.*)@@$', decorated)
    return '::'.join(reversed(m.group(1).split('@'))) if m else decorated


def vftable_class(name):
    """??_7Foo@ns@@6B@ -> ns::Foo; ??_7Foo@@6BBase@@@ -> Foo {for Base}"""
    m = re.match(r'^\?\?_7(.*?)@@6B(.*)@$', name)
    if not m:
        return name
    s = '::'.join(reversed(m.group(1).split('@')))
    rest = m.group(2).rstrip('@')
    return s + (' {for %s}' % '::'.join(reversed(rest.split('@'))) if rest else '')


def store_displacement(img, site):
    """The displacement of a `mov dword ptr [reg+disp], imm32` whose immediate is at site, None when the code there is
    not such a store, 'indirect' for a SIB form ([esp+...], an indexed address)."""
    for back, size in ((2, 0), (3, 1), (6, 4)):
        raw = img.read(site - back, back)
        if len(raw) < back or raw[0] != 0xC7:
            continue
        modrm = raw[1]
        mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
        if reg != 0 or mod != {0: 0, 1: 1, 4: 2}[size]:
            continue
        if rm == 4:
            return 'indirect'
        if mod == 0 and rm == 5:
            continue
        return 0 if size == 0 else int.from_bytes(raw[2:2 + size], 'little', signed=True)
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--exe', default=os.path.join(TOOLCHAIN, 'link', 'FalloutNV_relink.exe'))
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--objs', default=os.path.join(TOOLCHAIN, 'obj'))
    ap.add_argument('--msvc-root', default=os.path.join(TOOLCHAIN, 'sp1'))
    ap.add_argument('--offsets', action='store_true', help='check where the relink stores each placed vftable')
    ap.add_argument('--descriptors', default=os.path.join(ROOT, 'tools', 'out', 'link_rtti.json'),
                    help="link.py's list of type descriptors it gives the original's copy (no owner, or an owner of "
                         "another class name), to tag each class whose own descriptor is one")
    ap.add_argument('--out', default=os.path.join(ROOT, 'tools', 'out', 'rtti_classes.json'))
    args = ap.parse_args()
    sv = Survey(args.objs, args.image, args.msvc_root, log=lambda *a: None)
    vfts = collections.defaultdict(set)
    for a, size, name, external, where in sv.data_placements():
        if name and name.startswith('??_7'):
            vfts[a].add(name)
    orig, rel = Img(args.image), Img(args.exe)
    syms = launch_probe.Symbols(os.path.abspath(args.exe), True)
    rows, stats = [], collections.Counter()
    for v, names in sorted(vfts.items()):
        row = dict(vftable=hx(v), decomp=sorted({vftable_class(n) for n in names}))
        o = hierarchy(orig, v)
        if o is None:
            row['category'] = 'no-rtti'
        else:
            row['original'] = class_name(td_name(orig, o['td']))
            row['descriptor'] = hx(o['td'])
            row['offset'] = o['offset']
            rv = syms.here(v)
            r = hierarchy(rel, rv) if rv else None
            if r is None:
                row['category'] = 'unreadable'
            elif len(r['bases']) != len(o['bases']):
                row.update(category='base-count', bases=[len(o['bases']), len(r['bases'])])
            else:
                # a base agrees when its descriptor stands for the original's (the owner, or the original's copy
                # where the owner carried another name) and carries the original's name, at the same offset; a copy
                # in a globals.obj island that has no name in the map cannot be placed, and is judged by its name
                bad, by_name = [], 0
                for i, ((otd, om), (rtd, rm)) in enumerate(zip(o['bases'], r['bases'])):
                    placed = syms.here(otd) == rtd or syms.original(rtd) == otd
                    if om != rm or td_name(rel, rtd) != td_name(orig, otd) or \
                            (not placed and (syms.original(rtd) is not None or syms.at(rtd) is None)):
                        bad.append(i)
                    elif not placed:
                        by_name += 1
                if by_name:
                    stats['bases judged by name (descriptor in an unnamed island)'] += by_name
                # the decomp declares `struct` where the original has `class` (.?AU for .?AV): a mechanical,
                # byte-preserving source fix when it is all that differs
                sv = [om == rm and td_name(rel, rtd).replace('.?AU', '.?AV') == td_name(orig, otd).replace('.?AU', '.?AV')
                      for i, ((otd, om), (rtd, rm)) in enumerate(zip(o['bases'], r['bases'])) if i in bad]
                if bad and all(sv):
                    row['only'] = 'struct-vs-class'
                if bad:
                    i = bad[0]
                    row.update(category='descriptors-or-offsets', first=dict(
                        index=i, original=class_name(td_name(orig, o['bases'][i][0])), offset=o['bases'][i][1],
                        relink=class_name(td_name(rel, r['bases'][i][0])), relink_offset=r['bases'][i][1]))
                else:
                    row['category'] = 'equal'
            if rv:
                row['relink_vftable'] = hx(rv)
        stats[row['category']] += 1
        rows.append(row)
    fixes = {}
    if args.descriptors and os.path.exists(args.descriptors):
        with open(args.descriptors, encoding='utf-8') as f:
            fixes = {d['address']: d['reason'] for d in json.load(f).get('descriptors', [])}
    for row in rows:
        if row.get('descriptor') in fixes:
            row['descriptor_fix'] = {'no owner': 'no-owner-descriptor',
                                     'owner of another name': 'wrong-name-owner'}.get(fixes[row['descriptor']])
            stats['own descriptor: %s' % row['descriptor_fix']] += 1
    wrong = sum(1 for r in rows if r['category'] in ('base-count', 'descriptors-or-offsets'))
    stats['of those, only struct-vs-class'] = sum(1 for r in rows if r.get('only') == 'struct-vs-class')
    report = dict(note='tools/rtti_classes.py: the relink\'s RTTI hierarchy of every class the link places a vftable '
                       'for, against the original\'s. Addresses and names only; gitignored.',
                  exe=os.path.abspath(args.exe), summary=dict(stats), declarations_the_decomp_gets_wrong=wrong,
                  unreadable_on_the_relink_side=sorted({r.get('original', r['vftable']) for r in rows
                                                        if r['category'] == 'unreadable'}),
                  classes=rows)
    print('%d placed vftables: %s' % (len(rows), ', '.join('%s %d' % kv for kv in stats.most_common())))
    if args.offsets:
        col_off = {int(r['relink_vftable'], 16): r['offset'] for r in rows if 'relink_vftable' in r and 'offset' in r}
        text = next(s for lo, hi, s in rel.secs if s['name'] == '.text')
        lo, hi = rel.base + text['rva'], rel.base + text['rva'] + text['vsize']
        check = collections.Counter()
        mismatches = []
        for site in sorted(rel.sites()):
            if not lo <= site < hi:
                continue
            target = rel.u32(site)
            if target not in col_off:
                continue
            disp = store_displacement(rel, site)
            if disp is None:
                continue
            where = 'original code' if syms.original(site) is not None else 'other code'
            if disp == 'indirect' or (disp == 0 and col_off[target]):
                check['%s: cannot judge' % where] += 1
            elif disp == col_off[target]:
                check['%s: agrees' % where] += 1
            else:
                check['%s: differs' % where] += 1
                mismatches.append(dict(site=hx(site), function=syms.name(site), vftable=hx(target),
                                       store_offset=disp, locator_offset=col_off[target], code=where))
        report['offsets'] = dict(summary=dict(check), mismatches=mismatches[:500])
        print('vftable stores: %s' % ', '.join('%s %d' % kv for kv in sorted(check.items())))
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1)
    print('wrote %s' % args.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
