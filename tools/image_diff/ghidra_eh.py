"""Static check W3 "ghidra": every function's C++ exception handling as one Ghidra export shows it -> eh.tsv.

    python tools/image_diff/ghidra_eh.py C:/fnv-toolchain/ghidra_relink/export/original
    python tools/image_diff/ghidra_eh.py C:/fnv-toolchain/ghidra_relink/export/relink

A function with C++ exception handling stores the address of its handler stub (`push offset __ehhandler$F` in its
prologue); the stub loads the address of the function's FuncInfo (`mov eax, offset FuncInfo`) and jumps to
__CxxFrameHandler3; the FuncInfo points at the unwind map (one entry per state, each naming the unwind funclet that
undoes it) and the try-block map (each try block's handlers, each naming a catch funclet). Ghidra's exception-handling
analyzer types all of these; this script follows the export's references from each FuncInfo outwards and writes one
row per FuncInfo:

    funcinfo  functions  stub  states  unwind_funclets  try_blocks  handlers  catch_funclets

(addresses as 8 hex digits, lists comma-separated; `states` and `try_blocks` are the lengths of the arrays Ghidra
typed, `handlers` the number of HandlerType entries). Layout and names only, like the export it reads.
"""
import bisect
import collections
import os
import re
import stat
import sys

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
ARRAY = re.compile(r'^(\w+?)(?:\[(\d+)\])?$')


def rows(path):
    with open(path, encoding='utf-8') as f:
        for line in f:
            yield line.rstrip('\n').split('\t')


def main(d):
    data = {int(r[0], 16): (int(r[1]), r[2]) for r in rows(os.path.join(d, 'data.tsv'))}
    refs = sorted((int(r[0], 16), int(r[1], 16), r[2], r[5]) for r in rows(os.path.join(d, 'refs.tsv')))
    froms = [x[0] for x in refs]
    to = collections.defaultdict(list)
    for f, t, typ, kind in refs:
        to[t].append((f, typ, kind))
    taken = sorted({t for f, t, typ, kind in refs if kind == 'i' and typ == 'd'})
    functions = {}
    franges = []
    for r in rows(os.path.join(d, 'functions.tsv')):
        e = int(r[0], 16)
        functions[e] = r[4]
        for s in r[5].split(';') if len(r) > 5 and r[5] else ():
            a, b = (int(x, 16) for x in s.split('-'))
            franges.append((a, b, e))
    franges.sort()
    fstarts = [x[0] for x in franges]

    def function_at(a):
        i = bisect.bisect_right(fstarts, a) - 1
        for j in range(i, max(i - 8, -1), -1):
            if franges[j][0] <= a < franges[j][1]:
                return franges[j][2]
        return None

    def targets(a, n):
        """References from [a, a+n): (from, to)."""
        i = bisect.bisect_left(froms, a)
        out = []
        while i < len(refs) and refs[i][0] < a + n:
            out.append((refs[i][0], refs[i][1]))
            i += 1
        return out

    def typed(a, name):
        x = data.get(a)
        if not x:
            return None
        m = ARRAY.match(x[1])
        return (int(m.group(2) or 1), x[0]) if m and m.group(1) == name else None

    out = []
    for fi in sorted(a for a, (n, t) in data.items() if t == 'FuncInfo'):
        stubs, fns = set(), set()
        for f, typ, kind in to.get(fi, ()):
            if kind != 'i':
                continue
            i = bisect.bisect_right(taken, f) - 1            # the stub starts where a function takes its address
            stub = taken[i] if i >= 0 and f - taken[i] < 64 else f
            stubs.add(stub)
            fns.update(e for e in (function_at(g) for g, typ2, kind2 in to.get(stub, ()) if kind2 == 'i') if e)
        states = tries = handlers = 0
        unwind, catch = set(), set()
        for f, t in targets(fi, data[fi][0]):
            um, tb = typed(t, 'UnwindMapEntry'), typed(t, 'TryBlockMapEntry')
            if um:
                states = um[0]
                unwind.update(g for f2, g in targets(t, um[1]) if g in functions)
            elif tb:
                tries = tb[0]
                for f2, ha in targets(t, tb[1]):
                    hx = typed(ha, 'HandlerType')
                    if hx:
                        handlers += hx[0]
                        catch.update(g for f3, g in targets(ha, hx[1]) if g in functions)
        out.append((fi, sorted(fns), sorted(stubs), states, sorted(unwind), tries, handlers, sorted(catch)))
    path = os.path.join(d, 'eh.tsv')
    if os.path.exists(path):
        os.chmod(path, stat.S_IWRITE)            # the exports are published read-only (ghidra_run.py)
    with open(path, 'w', encoding='utf-8') as w:
        w.write('# funcinfo\tfunctions\tstub\tstates\tunwind_funclets\ttry_blocks\thandlers\tcatch_funclets\n')
        for fi, fns, stubs, states, unwind, tries, handlers, catch in out:
            w.write('%08x\t%s\t%s\t%d\t%s\t%d\t%d\t%s\n' % (fi, ','.join('%08x' % x for x in fns),
                                                         ','.join('%08x' % x for x in stubs), states,
                                                         ','.join('%08x' % x for x in unwind), tries, handlers,
                                                         ','.join('%08x' % x for x in catch)))
    os.chmod(path, stat.S_IREAD)
    funclets = sum(len(x[4]) for x in out) + sum(len(x[7]) for x in out)
    print('%s: %d FuncInfo, %d with a function, %d funclets (%d unwind, %d catch)'
          % (path, len(out), sum(1 for x in out if x[1]), funclets, sum(len(x[4]) for x in out),
             sum(len(x[7]) for x in out)))


if __name__ == '__main__':
    for arg in sys.argv[1:] or [TOOLCHAIN + '/ghidra_relink/export/original', TOOLCHAIN + '/ghidra_relink/export/relink']:
        main(arg)
