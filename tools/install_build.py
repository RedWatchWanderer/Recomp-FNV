#!/usr/bin/env python3
"""Install a relink into the link folder for tools/launch_probe.py, verified (A3 linker pass 4; from passes 2 and 3's
scripts).

A link's out-dir holds FalloutNV_relink.exe, .map and .pdb, hashes.txt (sha256sum lines of what the link wrote) and
checkpoint.txt (tools/layout_diff.py --checkpoint and --checkpoint-five of its exe). This copies the three files into
the link folder (C:/fnv-toolchain/link by default, the folder the probe runs FalloutNV_relink.exe from) and checks every
step against those records, so that no hash is ever typed and a copy that differs from what the link wrote is caught:

  1. the source's three files against its hashes.txt (a file hashes.txt does not list is taken as it is: say so);
  2. the link folder's three files before the copy, against --plain (the plain relink copied aside: it is the one file
     set nothing else holds), reported, not a condition;
  3. the copy, then the link folder's three files again, against the expected hashes;
  4. both checkpoints of the installed exe, against <source or --checkpoint-from>/checkpoint.txt.

Exit 0 only when every comparison of 1, 3 and 4 holds. It reads and writes nothing else: never the game folder, never
your saves. Run it only when the link folder is yours (between a session's "game lock yours" and "game lock released").

usage: python tools/install_build.py <out-dir of a link> [--link-folder C:/fnv-toolchain/link] [--plain <dir>]
           [--checkpoint-from <dir>]
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLCHAIN = os.environ.get('FNV_TOOLCHAIN', 'C:/fnv-toolchain')
NAMES = ('FalloutNV_relink.exe', 'FalloutNV_relink.map', 'FalloutNV_relink.pdb')


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def recorded(folder):
    """{file name: SHA-256} from a link's hashes.txt (sha256sum format), or {}."""
    out = {}
    p = os.path.join(folder, 'hashes.txt')
    if os.path.exists(p):
        for line in open(p, encoding='utf-8'):
            parts = line.split()
            if len(parts) == 2:
                out[os.path.basename(parts[1].lstrip('*'))] = parts[0]
    return out


def checkpoints(exe):
    """[whole image, five fields] of exe, by tools/layout_diff.py."""
    out = []
    for flag in ('--checkpoint', '--checkpoint-five'):
        r = subprocess.run([sys.executable, os.path.join(HERE, 'layout_diff.py'), flag, exe], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True)
        out.append(r.stdout.split()[0] if r.stdout.split() else '?')
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('src', help="a link's out-dir")
    ap.add_argument('--link-folder', default=TOOLCHAIN + '/link')
    ap.add_argument('--plain', help='the plain relink copied aside (reported against the link folder before the copy)')
    ap.add_argument('--checkpoint-from', help='the folder whose checkpoint.txt the installed exe must give (default: src)')
    args = ap.parse_args()
    src, link = os.path.abspath(args.src), os.path.abspath(args.link_folder)
    if os.path.normcase(src) == os.path.normcase(link):
        raise SystemExit('install_build.py: the source is the link folder')
    ok = True
    rec = recorded(src)
    expect = {}
    for n in NAMES:
        h = sha(os.path.join(src, n))
        if n in rec:
            same = h == rec[n]
            ok &= same
            print('source      %-22s %s  hashes.txt %s' % (n, h, 'equal' if same else 'DIFFERS: ' + rec[n]))
        else:
            print('source      %-22s %s  (hashes.txt does not list it: the file itself)' % (n, h))
        expect[n] = rec.get(n, h)
    plain = {n: sha(os.path.join(args.plain, n)) for n in NAMES} if args.plain else {}
    for n in NAMES:
        p = os.path.join(link, n)
        h = sha(p) if os.path.exists(p) else None
        what = ('the plain relink' if plain and h == plain.get(n) else 'not the plain relink') if plain else ''
        print('link before %-22s %s  %s' % (n, h, what))
    if not ok:
        print('NOT COPIED: a source file differs from its recorded hash')
        return 2
    for n in NAMES:
        shutil.copyfile(os.path.join(src, n), os.path.join(link, n))
    for n in NAMES:
        h = sha(os.path.join(link, n))
        same = h == expect[n]
        ok &= same
        print('link after  %-22s %s  %s' % (n, h, 'verified' if same else 'DIFFERS from ' + expect[n]))
    cp_dir = args.checkpoint_from or src
    want = [w for w in open(os.path.join(cp_dir, 'checkpoint.txt'), encoding='utf-8').read().split() if len(w) == 64]
    got = checkpoints(os.path.join(link, 'FalloutNV_relink.exe'))
    for label, g, w in zip(('checkpoint', 'five-field'), got, want):
        same = g == w
        ok &= same
        print('%-11s %s  %s' % (label, g, ("= %s's" % cp_dir) if same else 'DIFFERS from ' + w))
    print('install: ' + ('OK' if ok else 'FAILED'))
    return 0 if ok else 3


if __name__ == '__main__':
    sys.exit(main())
