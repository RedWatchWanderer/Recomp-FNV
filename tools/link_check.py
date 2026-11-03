#!/usr/bin/env python3
"""Plan A1.4, step 4: a trial link of the decomp's objects, to count and classify what link.exe cannot resolve.

This is not the relink (plan A2.1, tools/link.py): it produces no usable executable and makes no layout decision. It
links every object tools/build_objs.py built (one per source: the recipe compiles ten sources twice and both objects
define the same names), optionally tools/gen_globals.py's globals.obj, the SP1 runtime libraries and the import
library of each DLL the original imports, with the original's options (/SUBSYSTEM:WINDOWS /FIXED:NO, entry point
WinMainCRTStartup, /SAFESEH:NO since the original has no load-config directory). It then reads link.exe's
LNK2001/LNK2019 (unresolved), LNK2005 (defined twice) and LNK1120 (the count) messages and classifies every unresolved
name with tools/out/undefined.json.

--implibs makes import libraries for the DLLs the toolchain has none for (d3dx9_38, DINPUT8, DSOUND, steam_api,
binkw32, libvorbisfile, XINPUT1_3): lib /DEF with the names the objects use, then each short import record's name type is set
so the name it imports is the one in your image's import table (lib /DEF can only strip a leading underscore), and
re-read to check. --alias-functions also links an object of weak externals (COFF aliases) binding every function
name tools/undefined_symbols.py finds a definition for at its address: a preview of what A2's name binding leaves.

Everything is written to --out-dir (default C:/fnv-toolchain/link, outside the repository); the summary goes to
tools/out/link_check.json (names and counts only).

usage: python tools/link_check.py [--no-globals] [--implibs] [--alias-functions] [--name trial]
           [--objs C:/fnv-toolchain/obj] [--globals C:/fnv-toolchain/link/globals.obj] [--out-dir C:/fnv-toolchain/link]
"""
import argparse
import collections
import json
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import coff_lib                                                                     # noqa: E402
from gen_globals import CoffWriter, SYM_ABSOLUTE                                    # noqa: E402
from undefined_symbols import TOOLCHAIN, RUNTIME_LIBS, link_objects                 # noqa: E402

WEAK_EXTERNAL = 105     # IMAGE_SYM_CLASS_WEAK_EXTERNAL
SEARCH_ALIAS = 3        # IMAGE_WEAK_EXTERN_SEARCH_ALIAS

MSVC = os.path.join(ROOT, 'fnv_decomp', 'tools', 'msvc.py')
UNRESOLVED = re.compile(r'error LNK20(?:01|19): unresolved external symbol (?:"[^"]*" \((?P<dec>[^)\s]+)\)|(?P<bare>\S+))')
DUPLICATE = re.compile(r'error LNK2005: (?:"[^"]*" \((?P<dec>[^)\s]+)\)|(?P<bare>\S+)) already defined in (?P<where>\S+)')
COUNT = re.compile(r'fatal error LNK1120: (\d+) unresolved externals')
CODE = re.compile(r'\b(?:fatal )?(error|warning) (LNK\d+)')


def run_tool(tool, args, log):
    env = dict(os.environ)
    for var, sub in (('FNV_MSVC9_ROOT', 'sp1'), ('FNV_MSVC9_RTM_ROOT', 'rtm'), ('FNV_MSVC8_ROOT', 'vc8')):
        env.setdefault(var, os.path.join(TOOLCHAIN, sub))
    with open(log, 'w', encoding='utf-8', errors='replace') as f:
        r = subprocess.run([sys.executable, MSVC, '--tool', tool] + args, stdout=f, stderr=subprocess.STDOUT, env=env,
                           cwd=os.path.dirname(log))
    with open(log, encoding='utf-8', errors='replace') as f:
        return r.returncode, f.read()


def make_import_libs(missing, out_dir):
    """One import library per DLL in `missing` ({dll: [(symbol without __imp_, imported name or #ordinal)]})."""
    made = []
    os.makedirs(out_dir, exist_ok=True)
    for dll, entries in sorted(missing.items()):
        base = os.path.splitext(dll)[0].lower()
        lines = ['LIBRARY %s' % dll, 'EXPORTS']
        want = {}
        for i, (sym, imp) in enumerate(entries):
            name = sym[1:] if sym.startswith('_') else sym     # lib /DEF puts the leading underscore back
            if imp.startswith('#'):
                lines.append('  %s @%s NONAME' % (name, imp[1:]))
            else:
                lines.append('  %s' % name)
            want[sym] = imp
        deffile = os.path.join(out_dir, base + '.def')
        lib = os.path.join(out_dir, base + '.lib')
        with open(deffile, 'w', encoding='latin-1') as f:
            f.write('\n'.join(lines) + '\n')
        code, text = run_tool('link', ['/LIB', '/NOLOGO', '/MACHINE:X86', '/DEF:' + deffile, '/OUT:' + lib],
                              os.path.join(out_dir, base + '.log'))
        if code:
            raise SystemExit('lib /DEF failed for %s:\n%s' % (dll, text[-800:]))
        # set each record's name type so that it imports exactly the image's name
        with open(lib, 'rb') as f:
            data = bytearray(f.read())
        archive = coff_lib.Archive(lib)
        for _, start, size in archive.members:
            sig1, sig2 = struct.unpack_from('<HH', data, start)
            if sig1 or sig2 != 0xffff:
                continue
            rec = coff_lib.ImportRecord(bytes(data[start:start + size]))
            target = want.get(rec.symbol)
            if target is None or target.startswith('#'):
                continue
            info, = struct.unpack_from('<H', data, start + 18)
            for name_type in (1, 2, 3):
                rec.name_type = name_type
                if rec.import_name == target:
                    struct.pack_into('<H', data, start + 18, (info & ~0x1c) | (name_type << 2))
                    break
            else:
                raise SystemExit('%s: no name type makes %s import %s' % (dll, rec.symbol, target))
        with open(lib, 'wb') as f:
            f.write(data)
        got = {r.symbol: r.import_name for r in coff_lib.Archive(lib).imports()}
        bad = [s for s, imp in want.items() if got.get(s) != imp]
        if bad:
            raise SystemExit('%s: records do not import what the image does: %s' % (dll, bad[:5]))
        made.append(lib)
    return made


def write_alias_object(pairs, path):
    """An object holding one weak external per (name, definition): COFF's own alias (storage class 105, "search
    alias"). The linker uses the definition only where nothing defines the name. 116,000 /ALTERNATENAME options on
    the command line keep VC9's link.exe busy for many minutes; weak externals go through its symbol table."""
    w = CoffWriter()
    w.symbol('@feat.00', 1, SYM_ABSOLUTE, 0, 3)
    for name, target in pairs:
        w.symbol(name, 0, 0, 0x20, WEAK_EXTERNAL, struct.pack('<II', w.external(target), SEARCH_ALIAS) + bytes(10))
    w.write(path)
    return path


def parse(text):
    unresolved, duplicates, codes = set(), collections.defaultdict(set), collections.Counter()
    count = None
    for line in text.splitlines():
        m = UNRESOLVED.search(line)
        if m:
            unresolved.add(m.group('dec') or m.group('bare'))
        m = DUPLICATE.search(line)
        if m:
            duplicates[m.group('dec') or m.group('bare')].add(m.group('where'))
        m = COUNT.search(line)
        if m:
            count = int(m.group(1))
        m = CODE.search(line)
        if m:
            codes['%s %s' % (m.group(1), m.group(2))] += 1
    return unresolved, duplicates, count, codes


def classify(unresolved, rows, gmap):
    """Each unresolved name -> (kind, class): kind data/function/import, class from undefined.json or a reason."""
    out = {}
    code_targets = gmap.get('code_targets', {}) if gmap else {}
    aliases = gmap.get('aliases', {}) if gmap else {}
    alias_targets = collections.defaultdict(list)
    for n, t in aliases.items():
        alias_targets[t].append(n)
    for n in unresolved:
        r = rows.get(n)
        if n.startswith('__imp_'):
            out[n] = ('import', r['resolution'] if r else 'import')
        elif r:
            out[n] = (r['kind'], r['resolution'])
        elif n in code_targets:
            out[n] = ('function', 'pointer from generated data to code nothing defines')
        elif n == '_WinMain@16':
            out[n] = ('function', 'WinMain (wincrt0.obj; the decomp names it ?FUN_0086a850@@YGHIIII@Z)')
        elif n in alias_targets:
            out[n] = ('data', 'alias target not defined')
        else:
            out[n] = ('other', 'not in undefined.json (referenced by a library member)')
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objs', default=TOOLCHAIN + '/obj')
    ap.add_argument('--globals', default=TOOLCHAIN + '/link/globals.obj')
    ap.add_argument('--no-globals', action='store_true', help='link without globals.obj (the "before" count)')
    ap.add_argument('--implibs', action='store_true', help='make import libraries for the DLLs the toolchain lacks')
    ap.add_argument('--alias-functions', action='store_true', help='also bind function names by address (A2 preview)')
    ap.add_argument('--msvc-root', default=os.environ.get('FNV_MSVC9_ROOT', TOOLCHAIN + '/sp1'))
    ap.add_argument('--undefined', default=os.path.join(ROOT, 'tools', 'out', 'undefined.json'))
    ap.add_argument('--map-json', default=os.path.join(ROOT, 'tools', 'out', 'globals_map.json'))
    ap.add_argument('--out-dir', default=TOOLCHAIN + '/link')
    ap.add_argument('--name', default=None, help='name of this run (default: before, after, after+implibs, ...)')
    ap.add_argument('--report', default=os.path.join(ROOT, 'tools', 'out', 'link_check.json'))
    args = ap.parse_args()
    t0 = time.time()
    name = args.name or ('before' if args.no_globals else 'after') + ('+implibs' if args.implibs else '') + \
        ('+function-aliases' if args.alias_functions else '')
    with open(args.undefined, encoding='utf-8') as f:
        und = json.load(f)
    rows = {r['name']: r for r in und['symbols']}
    gmap = None
    if not args.no_globals:
        with open(args.map_json, encoding='utf-8') as f:
            gmap = json.load(f)
    with open(os.path.join(args.objs, 'objs.json'), encoding='utf-8') as f:
        manifest = json.load(f)['units']
    with open(os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json'), encoding='utf-8') as f:
        units = json.load(f)['units']
    objects = [os.path.join(args.objs, e['object']) for e in link_objects(manifest, units)]
    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    libs = [os.path.join(args.msvc_root, rel) for rel in RUNTIME_LIBS]
    libs += [os.path.join(args.msvc_root, 'SDK', 'Lib', lib) for lib in sorted({l for l in und['import_libs'].values() if l})]
    if args.implibs:
        libs += make_import_libs(und['missing_imports'], os.path.join(out_dir, 'implib'))
    options = ['/NOLOGO', '/MACHINE:X86', '/SUBSYSTEM:WINDOWS', '/FIXED:NO', '/ENTRY:WinMainCRTStartup', '/SAFESEH:NO',
               '/INCREMENTAL:NO', '/OUT:' + os.path.join(out_dir, name + '.exe'),
               '/MAP:' + os.path.join(out_dir, name + '.map')]
    inputs = objects + ([] if args.no_globals else [os.path.abspath(args.globals)]) + libs
    if args.alias_functions:
        pairs = [(r['name'], r['target']) for r in und['symbols'] if r['kind'] == 'function' and r.get('target')
                 and r['resolution'] in ('alias', 'library', 'import-thunk')]
        inputs.insert(len(objects), write_alias_object(pairs, os.path.join(out_dir, 'function_aliases.obj')))
    rsp = os.path.join(out_dir, name + '.rsp')
    with open(rsp, 'w', encoding='latin-1') as f:
        f.write('\n'.join(options + ['"%s"' % p for p in inputs]) + '\n')
    print('%s: linking %d objects%s and %d libraries...' % (name, len(objects), '' if args.no_globals else ' + globals.obj',
                                                          len(libs)), flush=True)
    code, text = run_tool('link', ['@' + rsp], os.path.join(out_dir, name + '.log'))
    unresolved, duplicates, count, codes = parse(text)
    cls = classify(unresolved, rows, gmap)
    by_kind = collections.Counter(k for k, _ in cls.values())
    by_class = collections.Counter('%s: %s' % kc for kc in cls.values())
    data_left = sorted(n for n, (k, _) in cls.items() if k == 'data')
    result = dict(name=name, exit_code=code, seconds=round(time.time() - t0), objects=len(objects),
                  globals=not args.no_globals, implibs=args.implibs, alias_functions=args.alias_functions,
                  lnk1120=count, unresolved=len(unresolved), unresolved_by_kind=dict(by_kind),
                  unresolved_by_class=dict(sorted(by_class.items(), key=lambda kv: -kv[1])),
                  data_symbols_unresolved=data_left, duplicate_definitions=len(duplicates), messages=dict(codes),
                  unresolved_examples={c: sorted(n for n, kc in cls.items() if '%s: %s' % kc == c)[:8] for c in by_class})
    report = {}
    if os.path.exists(args.report):
        with open(args.report, encoding='utf-8') as f:
            report = json.load(f)
    report[name] = result
    with open(args.report, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1)
    with open(os.path.join(out_dir, name + '.unresolved.txt'), 'w', encoding='utf-8') as f:
        for n in sorted(cls):
            f.write('%s\t%s\t%s\n' % (cls[n][0], cls[n][1], n))
    print('%s: exit %d in %ds; LNK1120 reports %s unresolved externals (%d distinct names parsed); %d names defined '
          'twice (LNK2005)' % (name, code, time.time() - t0, count, len(unresolved), len(duplicates)))
    print('  by kind: %s' % ', '.join('%s %d' % kv for kv in sorted(by_kind.items())))
    for c, v in sorted(by_class.items(), key=lambda kv: -kv[1]):
        print('  %7d  %s' % (v, c))
    print('  data symbols unresolved: %d%s' % (len(data_left), (' (' + ', '.join(data_left[:5]) + ')') if data_left else ''))
    print('  messages: %s' % ', '.join('%s x%d' % kv for kv in sorted(codes.items())))
    print('wrote %s and %s' % (args.report, os.path.join(out_dir, name + '.unresolved.txt')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
