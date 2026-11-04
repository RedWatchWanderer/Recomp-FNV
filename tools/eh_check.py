#!/usr/bin/env python3
"""Plan A1.3, EH follow-up: do the units that own the parents already compile the EH code the recipe does not list?

tools/out_of_scope.py ties every unlisted piece of .text$x (unwind funclets and __ehhandler$ stubs) to its parent
function. Most parents are recipe functions, but fnv_decomp/tools/build_and_match.py locates and compares a unit's
.text$x sections only when the unit lists `eh_tails`, so for most of those units nobody has compared them. This tool
compiles each unit that owns such a parent exactly as the matcher does, runs the matcher's own eh_sections() on the
object (imported from fnv_decomp/tools, not copied or changed), and records every .text$x piece it located: where
the original has it and whether it matched byte for byte, relocations included.

The same compile also answers it for atexit destructors (.text$yd) and initialisers (.text$yc) that a listed function
references with an absolute address (an initialiser pushes the destructor it registers): the object's section is
compared, relocated bytes masked, with the original at the address the original pushes. These are fixed-byte
comparisons; a section only matches when it is also exactly as long as the original's item (tools/out_of_scope.py).

tools/out_of_scope.py reads the result (when present) and marks each unlisted EH piece as compiled-match,
compiled-differs or not-emitted, which says whether a relink gets it for free from the unit's object.

Output: tools/out/eh_check.json (addresses and verdicts only, no bytes; gitignored like everything in tools/out).

usage: python tools/eh_check.py [--image C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe]
           [--scope tools/out/out_of_scope.json] [--toolchain C:/fnv-toolchain] [--jobs 8] [--out tools/out/eh_check.json]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
DECOMP = ROOT / 'fnv_decomp'
sys.path.insert(0, str(DECOMP / 'tools'))
import build_and_match as bam          # noqa: E402  (upstream, used read-only)
from compare import Coff, Pe, compare  # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')

DIR32 = 0x06
WIDTH = {0x06: 4, 0x07: 4, 0x14: 4, 0x0b: 4, 0x0a: 2}


def yd_sections(coff, pe, unit):
    """[address, size, fixed bytes equal] for each .text$yc/.text$yd section a listed function points at."""
    out, seen = [], set()
    for fn in unit['functions']:
        try:
            sym = coff.named(fn['symbol'])
        except ValueError:
            continue
        sec = coff.sections[sym['section']]
        start, address = sym['value'], int(fn['address'], 16)
        original = pe.read(address, fn['size'])
        for offset, index, kind in sec['relocs']:
            target = coff.symbols[index]
            if kind != DIR32 or not start <= offset < start + fn['size'] - 3 or target['section'] <= 0:
                continue
            tsec = coff.sections[target['section']]
            if not tsec['name'].startswith(('.text$yd', '.text$yc')) or target['section'] in seen:
                continue
            seen.add(target['section'])
            at = int.from_bytes(original[offset - start:offset - start + 4], 'little') - target['value']
            data = tsec['data']
            masked = set()
            for o, _, k in tsec['relocs']:
                masked.update(range(o, o + WIDTH.get(k, 4)))
            try:
                theirs = pe.read(at, len(data))
            except ValueError:
                continue
            same = all(i in masked or data[i] == theirs[i] for i in range(len(data)))
            out.append(['0x%08x' % at, len(data), same, tsec['name']])
    return out

PARENT = re.compile(r'^compiler: \.text\$x of (0x[0-9a-f]+) in (.+)$')
REGISTERED = re.compile(r'^compiler: atexit destructor registered by (src/\S+) at ')


def check(unit, pe, names, scratch):
    work = Path(tempfile.mkdtemp(dir=scratch))
    obj = work / 'unit.obj'
    try:
        r = subprocess.run([sys.executable, str(DECOMP / 'tools/msvc.py'), '--compiler', unit['compiler'], '/c', '/nologo']
                           + unit['flags'] + ['/I' + str(DECOMP / 'include'), str(DECOMP / unit['source']), '/Fo' + str(obj)],
                           cwd=str(DECOMP), capture_output=True, text=True, errors='replace')
        if r.returncode or not obj.exists():
            return dict(source=unit['source'], status='compile-failed', error=r.stdout[-300:])
        coff = Coff(obj)
        manifest = dict(symbols=unit.get('symbols', {}), functions=unit['functions'],
                        literal_symbols=unit.get('literal_symbols', []))
        rows = compare(coff, pe, manifest, None)
        sections, _, errors = bam.eh_sections(coff, pe, unit, rows, names)
        return dict(source=unit['source'], status='ok',
                    mismatched_functions=sum(1 for x in rows if x['verdict'] != 'match'),
                    sections=[['0x%08x' % s, '0x%08x' % e, bool(ok), p] for s, e, ok, p, _ in sections],
                    yd=yd_sections(coff, pe, unit), errors=errors[:5])
    except Exception as e:   # report and keep going, like the matcher
        return dict(source=unit['source'], status='error', error=str(e)[:300])
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--image', default=TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe')
    ap.add_argument('--scope', default=str(ROOT / 'tools' / 'out' / 'out_of_scope.json'))
    ap.add_argument('--toolchain', default=TOOLCHAIN, help='sets FNV_MSVC9_ROOT etc. when they are not set')
    ap.add_argument('--jobs', type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument('--out', default=str(ROOT / 'tools' / 'out' / 'eh_check.json'))
    args = ap.parse_args()
    for var, sub in (('FNV_MSVC9_ROOT', 'sp1'), ('FNV_MSVC9_RTM_ROOT', 'rtm'), ('FNV_MSVC8_ROOT', 'vc8')):
        os.environ.setdefault(var, os.path.join(args.toolchain, sub))
    t0 = time.time()
    pe = Pe(Path(args.image))
    ok, hits, total = bam.image_ok(pe)
    if not ok:
        print('image check failed (%d of %d probes): not the plain 1.4.0.525 code' % (hits, total))
        return 3
    with open(args.scope, encoding='utf-8') as f:
        scope = json.load(f)
    wanted = set()
    for it in scope['items']:
        m = PARENT.match(it['provider'] or '') if it['cls'] == 'eh' else None
        if m:
            wanted.add(m.group(2))
        m = REGISTERED.match(it['provider'] or '') if it['cls'] == 'atexit' else None
        if m:
            wanted.add(m.group(1))
    units = [u for u in json.loads((DECOMP / 'build/units.json').read_text())['units'] if u['source'] in wanted]
    names = bam.recipe_names(json.loads((DECOMP / 'build/units.json').read_text())['units'])
    print('compiling %d units that own parents of unlisted EH code (%d jobs)...' % (len(units), args.jobs), flush=True)
    scratch = tempfile.mkdtemp(prefix='fnv_ehcheck_')
    done = []
    try:
        with ThreadPoolExecutor(args.jobs) as pool:
            for n, r in enumerate(pool.map(lambda u: check(u, pe, names, scratch), units), 1):
                done.append(r)
                if r['status'] != 'ok':
                    print('%-15s %s %s' % (r['status'].upper(), r['source'], r.get('error', '')[:120]), flush=True)
                if n % 100 == 0:
                    print('... %d of %d units [%.0fs]' % (n, len(units), time.time() - t0), flush=True)
        # Every listed function matches in the full build, so a unit reporting one that differs (or a failed
        # compile) is suspect: once, a parallel run here reported a differing function that serial runs never
        # reproduced. Check such units again, one at a time, and keep the second answer.
        by_source = {u['source']: u for u in units}
        for i, r in enumerate(done):
            if r['status'] != 'ok' or r.get('mismatched_functions'):
                again = check(by_source[r['source']], pe, names, scratch)
                again['rechecked'] = True
                print('rechecked %s: %s, %s differing functions (was %s, %s)' % (
                    r['source'], again['status'], again.get('mismatched_functions'), r['status'],
                    r.get('mismatched_functions')), flush=True)
                done[i] = again
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    located = sum(len(r.get('sections', [])) for r in done)
    matched = sum(1 for r in done for s in r.get('sections', []) if s[2])
    yd = [y for r in done for y in r.get('yd', [])]
    print('%d units: %d ok; %d .text$x pieces located, %d matched; %d .text$yc/.text$yd sections, %d with equal fixed '
          'bytes [%.0fs]' % (len(done), sum(r['status'] == 'ok' for r in done), located, matched, len(yd),
                             sum(1 for y in yd if y[2]), time.time() - t0))
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump({'note': 'tools/eh_check.py: .text$x pieces the parents\' units compile, located and compared with the '
                           'owner\'s image by fnv_decomp\'s own eh_sections(). Addresses and verdicts only; gitignored.',
                   'units': done}, f, indent=1)
    print('wrote', args.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
