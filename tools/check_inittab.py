#!/usr/bin/env python3
"""Plan A2.1: read the C/C++ initialiser tables of the relinked executable and check that every entry is code.

The CRT calls each non-null pointer between ___xc_a and ___xc_z (C++ dynamic initialisers) and between ___xi_a and
___xi_z (C initialisers) at startup, before WinMain. An entry that points anywhere but at the start of a function is
a crash before the first frame. Each entry is reported with the symbol of the link map at its target, and flagged
when the target is not in .text or is not exactly a symbol's address.

usage: python tools/check_inittab.py [--exe C:/fnv-toolchain/link/FalloutNV_relink.exe]
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from launch_probe import Symbols         # noqa: E402
from pe_info import Image                # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--exe', default=TOOLCHAIN + '/link/FalloutNV_relink.exe')
    args = ap.parse_args()
    img = Image(args.exe)
    syms = Symbols(args.exe, relink=True)      # the map lies beside the exe
    by_name = {name: a for a, name, obj in syms.rows}
    text = next(s for s in img.sections if s['name'] == '.text')
    lo, hi = img.base + text['rva'], img.base + text['rva'] + text['vsize']
    bad = 0
    for first, last in (('___xi_a', '___xi_z'), ('___xc_a', '___xc_z')):
        a, z = by_name[first], by_name[last]
        n = nonzero = 0
        for p in range(a + 4, z, 4):
            v = img.u32(p - img.base)
            n += 1
            if not v:
                continue
            nonzero += 1
            w = syms.at(v)
            if not lo <= v < hi or not w or w['offset']:
                bad += 1
                if bad <= 20:
                    print('  BAD %s slot %s -> %s %s' % (first, hex(p), hex(v), w))
        print('%s..%s: %d slots, %d entries' % (first, last, n, nonzero))
    print('%d entries that are not the start of a function in .text' % bad)
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
