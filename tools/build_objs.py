#!/usr/bin/env python3
"""Plan A1.4, step 1: compile every unit of the recipe once and keep the objects for the link work.

fnv_decomp/tools/build_and_match.py compiles each unit into a temporary folder, compares it and deletes it. The link
work needs the objects themselves, so this tool runs the matcher's exact command for every unit of
fnv_decomp/build/units.json (tools/msvc.py, the unit's compiler and flags, `/c /nologo`, `/I include`, run from the
decomp's root) and keeps each object in a folder outside the repository, by default C:/fnv-toolchain/obj.

Objects are compiled from the decomp's source alone; nothing of the game is read. They are still never committed or
shared (CLAUDE.md): they are the game's code, rebuilt.

Object names mirror the source path: src/fallout/ai/actor.cpp -> <out>/src/fallout/ai/actor.obj. Ten sources are
compiled twice by the recipe (different flags, or the same flags with a different function list); the second compile
gets `.2` before the extension (src/bsmenu/tile.2.obj). The manifest <out>/objs.json lists, per unit in recipe order,
its source, compiler, flags, object path (relative to <out>) and status.

usage: python tools/build_objs.py [--out C:/fnv-toolchain/obj] [--toolchain C:/fnv-toolchain] [--jobs 8]
           [--only TEXT]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
DECOMP = ROOT / 'fnv_decomp'
# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')


def object_names(units):
    """Recipe order -> object path relative to the output folder, unique per unit."""
    seen, out = {}, []
    for u in units:
        stem = u['source'].rsplit('.', 1)[0]
        n = seen[stem] = seen.get(stem, 0) + 1
        out.append(stem + ('' if n == 1 else '.%d' % n) + '.obj')
    return out


def compile_unit(unit, obj):
    obj.parent.mkdir(parents=True, exist_ok=True)
    if obj.exists():
        obj.unlink()    # a failed compile must not leave last run's object behind
    r = subprocess.run([sys.executable, str(DECOMP / 'tools/msvc.py'), '--compiler', unit['compiler'], '/c', '/nologo']
                       + unit['flags'] + ['/I' + str(DECOMP / 'include'), str(DECOMP / unit['source']), '/Fo' + str(obj)],
                       cwd=str(DECOMP), capture_output=True, text=True, errors='replace')
    if r.returncode or not obj.exists():
        return 'compile-failed', (r.stdout + r.stderr)[-400:]
    return 'ok', ''


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', default=TOOLCHAIN + '/obj')
    ap.add_argument('--toolchain', default=TOOLCHAIN, help='sets FNV_MSVC9_ROOT etc. when they are not set')
    ap.add_argument('--jobs', type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument('--only', help='only units whose source path contains this text (the manifest keeps the rest)')
    args = ap.parse_args()
    for var, sub in (('FNV_MSVC9_ROOT', 'sp1'), ('FNV_MSVC9_RTM_ROOT', 'rtm'), ('FNV_MSVC8_ROOT', 'vc8')):
        os.environ.setdefault(var, os.path.join(args.toolchain, sub))
    out = Path(args.out)
    if os.path.normcase(str(out.resolve())).startswith(os.path.normcase(str(ROOT.resolve()))):
        raise SystemExit('build_objs.py: keep objects outside the repository (got %s)' % out)
    units = json.loads((DECOMP / 'build/units.json').read_text())['units']
    names = object_names(units)
    manifest_path = out / 'objs.json'
    previous = {}
    if manifest_path.exists():
        previous = {(e['source'], e['object']): e for e in json.loads(manifest_path.read_text())['units']}
    todo = [i for i, u in enumerate(units) if not args.only or args.only in u['source']]
    print('compiling %d of %d units into %s (%d jobs)...' % (len(todo), len(units), out, args.jobs), flush=True)
    t0 = time.time()
    results = {}

    def job(i):
        return i, compile_unit(units[i], out / names[i])

    with ThreadPoolExecutor(args.jobs) as pool:
        for n, (i, (status, error)) in enumerate(pool.map(job, todo), 1):
            results[i] = (status, error)
            if status != 'ok':
                print('%-15s %s %s' % (status.upper(), units[i]['source'], error[-200:].strip()), flush=True)
            if n % 250 == 0:
                print('... %d of %d units [%.0fs]' % (n, len(todo), time.time() - t0), flush=True)
    entries = []
    for i, u in enumerate(units):
        if i in results:
            status, error = results[i]
        else:
            old = previous.get((u['source'], names[i]))
            status, error = (old['status'], old.get('error', '')) if old else ('not-built', '')
            if status == 'ok' and not (out / names[i]).exists():
                status = 'missing'
        e = dict(unit=i, source=u['source'], compiler=u['compiler'], flags=u['flags'], object=names[i], status=status)
        if error:
            e['error'] = error
        entries.append(e)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps({'note': 'tools/build_objs.py: one object per recipe unit, compiled with the '
                                                 'recipe\'s exact command. Never commit or share these objects.',
                                         'units': entries}, indent=1) + '\n')
    ok = sum(e['status'] == 'ok' for e in entries)
    print('%d of %d units compiled this run, %d of %d objects present and ok [%.0fs]; manifest %s' % (
        sum(1 for s, _ in results.values() if s == 'ok'), len(todo), ok, len(entries), time.time() - t0, manifest_path))
    return 0 if ok == len(entries) else 1


if __name__ == '__main__':
    sys.exit(main())
