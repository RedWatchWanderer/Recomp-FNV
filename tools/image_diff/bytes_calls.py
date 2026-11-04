#!/usr/bin/env python3
"""The evidence behind two kinds of severity in W5 "bytes" (docs/image_diff/bytes.md): the calls that reach other
code, and the constants the relink stores shorter than the original's item.

REQUIRES capstone (`python -m pip install --user capstone`; checked with capstone 5.0.9 on Python 3.8.2, per user,
nothing system-wide). tools/image_diff/bytes.py itself needs only the standard library; its VERIFIED and WIDTHS tables
hold what this tool showed.

Calls (default): reads the groups bytes.py wrote to tools/out/image_diff_bytes.json and, for each group whose original
target is given on the command line (or every stop group of rule bind-call-by-address):
  - at every call site in the original, whether the caller reads EAX (the return value) before writing it, within
    the instructions after the call up to the next branch, call or return;
  - the functions the original target and the relink target call (names: the relink's map; the original's: the
    recipe's and the A1.3 inventory's), which shows two copies that end in the same runtime routine.
Widths (--widths): for every class A data item of severity stop (or the original addresses given), every instruction
of the original that reads the item (its base relocations into the item, inside code) and every instruction of the
relink that reads the relink's storage for it, with the offset and width of the read: a read past the end of the
decomp's storage reads its neighbour.
Prints names, addresses and counts only. usage: python tools/image_diff/bytes_calls.py [--widths] [0xORIGINAL ...]
"""
import argparse
import bisect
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


def instruction_at(md, pe, start, site):
    """The instruction that holds the byte at site, disassembling from start (a function's first byte)."""
    if start is None or not start <= site < start + 0x40000:
        return None
    for ins in md.disasm(pe.read(start, site - start + 16), start):
        if ins.address <= site < ins.address + ins.size:
            return ins
        if ins.address > site:
            break
    return None


def access(ins, lo, hi):
    """How ins uses the range [lo, hi): (offset, width, 'read'|'write'|'indexed read'...) for a memory operand whose
    displacement lies in it, ('address taken', mnemonic) for an immediate that does."""
    for op in ins.operands:
        if op.type == x86.X86_OP_MEM and lo <= (op.mem.disp & 0xffffffff) < hi:
            how = 'write' if op.access & capstone.CS_AC_WRITE and not op.access & capstone.CS_AC_READ else 'read'
            if op.mem.base or op.mem.index:
                how = 'indexed ' + how
            return (op.mem.disp & 0xffffffff) - lo, op.size, how
        if op.type == x86.X86_OP_IMM and lo <= (op.imm & 0xffffffff) < hi:
            return (op.imm & 0xffffffff) - lo, 0, 'address taken'
    return None


def widths(md, orig, relink, lmap, known, inputs, items):
    """Every read of each item in both images, against the decomp's storage."""
    starts = sorted(known.functions)
    extra = sorted({int(i['start'], 16) for i in inputs.code_islands['islands']} |
                   {int(i['start'], 16) for i in inputs.inventory['items']})
    code_rows = [(va, name) for va, name, o in lmap.rows if relink.is_code(va)]
    code_starts = [va for va, _ in code_rows]

    def ostart(site):
        i = bisect.bisect_right(starts, site) - 1
        if i >= 0 and site < starts[i] + known.functions[starts[i]]:
            return starts[i], known.name(starts[i])
        j = bisect.bisect_right(extra, site) - 1
        return (extra[j], known.name(extra[j])) if j >= 0 else (None, '')

    def rstart(site):
        i = bisect.bisect_right(code_starts, site) - 1
        return code_rows[i] if i >= 0 else (None, '')

    for it in items:
        x, e = int(it['orig'], 16), it['orig_size']
        y, n = int(it['relink_addr'], 16), it['relink_size']
        print('== %s %s: the original\'s item %d bytes, the decomp\'s storage %d bytes at %s' % (
            it['orig'], it['name'][:60], e, n, it['relink_addr']))
        for label, pe, lo, hi, find in (('original', orig, x, x + e, ostart), ('relink', relink, y, y + max(n, e),
                                                                                rstart)):
            seen = collections.Counter()
            past = []
            for site in pe.relocs_in(pe.base, pe.end):
                if not pe.is_code(site) or not lo <= pe.u32(site) < hi:
                    continue
                start, fname = find(site)
                ins = instruction_at(md, pe, start, site)
                acc = access(ins, lo, hi) if ins is not None else None
                if acc is None:
                    seen['not decoded'] += 1
                    continue
                k, w, how = acc
                seen['%s %d bytes at +%#x (%s)' % (how, w, k, ins.mnemonic)] += 1
                # a read that starts inside the decomp's storage and ends past it (the original's code reads the
                # same width at the same offset: listed functions are the original's bytes)
                if w and k < n < k + w and how == 'read':
                    past.append('%s %d bytes at +%#x: %s at %s in %s' % (
                        ins.mnemonic, w, k, ins.op_str[:48], w5.hx(site), fname[:60]))
            print('   %s: %s' % (label, dict(seen)))
            if past:
                print('   %s reads wider than the decomp\'s storage: %d, e.g. %s' % (label, len(past),
                                                                                 ' | '.join(past[:3])))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('targets', nargs='*')
    p.add_argument('--json', default=w5.OUT)
    p.add_argument('--widths', action='store_true')
    a = p.parse_args()
    with open(a.json, encoding='utf-8') as f:
        data = json.load(f)
    groups = data['groups']
    orig, relink = w5.Pe(w5.IMAGE), w5.Pe(os.path.join(w5.SNAPSHOT, 'FalloutNV_relink.exe'))
    lmap = w5.LinkMap(os.path.join(w5.SNAPSHOT, 'FalloutNV_relink.map'), relink)
    inputs = w5.Inputs(w5.SNAPSHOT, w5.IMAGE)
    known = w5.Known(orig, inputs)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    want = {int(t, 16) for t in a.targets}
    if a.widths:
        items = [i for i in data['items'] if i['class'] == 'A' and i['kind'] in ('data', 'static')
                 and (int(i['orig'], 16) in want if want else i.get('severity') == 'stop' or
                      int(i['orig'], 16) in w5.WIDTHS)]
        widths(md, orig, relink, lmap, known, inputs, items)
        return 0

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
