#!/usr/bin/env python3
"""The evidence behind the severities of the calls that reach other code (W5 "bytes", docs/image_diff/bytes.md).

Needs capstone (`python -m pip install --user capstone`; checked with 5.0.9 on Python 3.8.2). Reads the groups that
tools/image_diff/bytes.py wrote to tools/out/image_diff_bytes.json and, for each group whose original target is given
on the command line (or every stop group of rule bind-call-by-address):
  - at every call site in the original, whether the caller reads EAX (the return value) before writing it, within
    the instructions after the call up to the next branch, call or return;
  - the argument the call site pushes last (the first parameter) when it is an immediate or a register loaded nearby;
  - the functions the original target and the relink target call (names: the relink's map; the original's: the
    recipe's and the A1.3 inventory's), which shows two copies that end in the same runtime routine.
Prints names, addresses and counts only. usage: python tools/image_diff/bytes_calls.py [0xORIGINAL ...]
"""
import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bytes as w5                               # noqa: E402  (tools/image_diff/bytes.py)
import capstone                                  # noqa: E402
from capstone import x86                         # noqa: E402

EAX = {x86.X86_REG_EAX, x86.X86_REG_AX, x86.X86_REG_AL, x86.X86_REG_AH}


def disasm(md, pe, a, n=48):
    out = []
    for ins in md.disasm(pe.read(a, n * 8), a):
        out.append(ins)
        if len(out) >= n or ins.mnemonic in ('ret', 'retn', 'jmp') or ins.mnemonic.startswith('int'):
            break
    return out


def uses_return(md, pe, site):
    """'reads' / 'overwrites' / 'unknown': what the caller does with EAX after the call whose rel32 field is at
    site (the call starts at site - 1)."""
    after = site + 4
    for ins in disasm(md, pe, after, 12):
        read, written = ins.regs_access()
        if EAX & set(read):
            return 'reads (%s)' % ins.mnemonic
        if EAX & set(written):
            return 'overwrites'
        if ins.mnemonic in ('ret', 'retn') or ins.mnemonic.startswith('j') or ins.mnemonic == 'call':
            return 'leaves it (%s)' % ins.mnemonic
    return 'unknown'


def calls(md, pe, a, names):
    out = []
    for ins in disasm(md, pe, a, 64):
        if ins.mnemonic in ('call', 'jmp') and ins.operands and ins.operands[0].type == x86.X86_OP_IMM:
            t = ins.operands[0].imm
            out.append('%s %s' % (ins.mnemonic, names(t)))
        if ins.mnemonic in ('ret', 'retn'):
            break
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('targets', nargs='*')
    p.add_argument('--json', default=w5.OUT)
    a = p.parse_args()
    with open(a.json, encoding='utf-8') as f:
        groups = json.load(f)['groups']
    orig, relink = w5.Pe(w5.IMAGE), w5.Pe(os.path.join(w5.SNAPSHOT, 'FalloutNV_relink.exe'))
    lmap = w5.LinkMap(os.path.join(w5.SNAPSHOT, 'FalloutNV_relink.map'), relink)
    inputs = w5.Inputs(w5.SNAPSHOT, w5.IMAGE)
    known = w5.Known(orig, inputs)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    want = {int(t, 16) for t in a.targets}

    def oname(t):
        n = known.name(t)
        return '%s %s' % (w5.hx(t), n[:60]) if n else w5.hx(t)

    def rname(t):
        n = lmap.names_at(t)
        return '%s %s' % (w5.hx(t), n[0][:60]) if n else w5.hx(t)

    for g in groups:
        x, y = int(g['original']['address'], 16), int(g['relink']['address'], 16)
        if want and x not in want:
            continue
        if not want and (g['rule'] != 'bind-call-by-address' or g['severity'] != 'stop'):
            continue
        print('== original %s -> relink %s: %d fields in %d functions' % (oname(x), rname(y), g['fields'],
                                                                           g['functions']))
        use = collections.Counter()
        for s in g['sites']:
            site = int(s, 16)
            if orig.is_code(site) and orig.read(site - 1, 1) == b'\xe8':
                use[uses_return(md, orig, site)] += 1
            else:
                use['not a call (a pointer field)'] += 1
        print('   the return value at the call sites:', dict(use))
        print('   the original target calls:', calls(md, orig, x, oname)[:8])
        print('   the relink target calls:  ', calls(md, relink, y, rname)[:8])


if __name__ == '__main__':
    raise SystemExit(main())
