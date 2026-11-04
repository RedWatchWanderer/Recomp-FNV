#!/usr/bin/env python3
"""Static check W8 "reach": what the original can reach that the relink cannot (docs/image_diff/spec.md, reach.md).

The original's reference graph is built from your own plain image and the analysis of it, nothing else:

- items: the recipe's listed functions and EH tails (fnv_decomp/build/units.json), the A1.3 inventory of everything
  else in .text (tools/out/out_of_scope.json: runtime sections, EH pieces, initialisers, atexit destructors, unlisted
  code, NVAPI stubs, import thunks), Ghidra's functions for what is left (tools/out/ghidra_functions.json), and data
  items cut at every address something names (the units' symbol maps, globals.obj's names, the RTTI records, the
  initialiser tables, the IAT slots). A vftable is one item from its locator slot to the end of its run of code
  pointers, and an initialiser table is one item: a name inside them cuts nothing (link.py's rule since launch 63);
- edges: every relative branch that leaves its item (decoded: Ghidra's code runs linearly, the rest by recursive
  descent from every known code address, jump tables through the relocations), and every base relocation of the
  image (an address held in code or data, read from the image);
- roots, as the brief defines them: the real entry point (libcmt's _WinMainCRTStartup), the TLS callbacks, the
  initialiser tables, and every vftable and table slot (a relocated code pointer in data). A second, strict walk uses
  the first three kinds only; an item it reaches is reachable at run time through a chain from the entry point.

The relink's side comes from the snapshot only (C:/fnv-toolchain/image_diff/snapshot: the exe, its map,
tools_out/link_globals_map.json, code_islands.json): which original items it has, where, and what its copy of a
reference points at, translated back to original addresses through the map's names.

Everything written holds addresses, sizes, counts and names; never bytes of the game.

usage: python tools/image_diff/reach.py [--stage 1|2] [--coarse] [--snapshot DIR] [--image EXE] [--cache DIR]
       (docs/image_diff/reach.md has the method, the results and the design decisions)
"""
import argparse
import array
import bisect
import collections
import json
import os
import re
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from pe_info import Image          # noqa: E402  (the repo's own PE reader)
from x86_len import decode_one, DecodeError, PREFIXES   # noqa: E402

# a git worktree of this repository under <main checkout>/.claude/worktrees/<name> has no tools/out of its own: read
# the main checkout's, three folders up; any other checkout reads only its own
MAIN_CHECKOUT = (os.path.dirname(os.path.dirname(os.path.dirname(ROOT)))
                 if os.path.basename(os.path.dirname(os.path.dirname(ROOT))) == '.claude' else ROOT)
# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_reach.json')
GHIDRA_EXPORT = TOOLCHAIN + '/ghidra_relink/export/original'         # W3's analysis of the original (VS compiler)
DATA_SECTIONS = ('.rdata', '.data', '.tls', 'CONST')
DINPUT = (0x00ee6e60, 0x00ee81e0)       # dinput8.lib's c_dfDI* data formats, in the original's .text (findings 11)
BRANCH_KINDS = {1: 'call rel32', 2: 'jmp rel32', 3: 'jmp rel8', 4: 'jcc rel32', 5: 'jcc rel8', 6: 'loop rel8'}


def tools_out(name):
    """tools/out/<name> of this checkout, else the main checkout's (a worktree has no tools/out of its own)."""
    for base in (ROOT, MAIN_CHECKOUT):
        p = os.path.join(base, 'tools', 'out', name)
        if os.path.exists(p):
            return p
    raise SystemExit('missing tools/out/%s (regenerate it in the main checkout)' % name)


def hx(a):
    return '0x%08x' % a


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


# ---------------------------------------------------------------------------------------------------------------
# PE helpers on top of pe_info.Image

class PE:
    """An image's sections by virtual address, its base relocations and the dwords they hold."""

    def __init__(self, path, original=False):
        self.path = path
        self.original = original        # the plain image: dinput8's data formats in .text are data, not code
        self.img = Image(path)
        self.base = self.img.base
        self.secs = []
        for s in self.img.sections:
            va = self.base + s['rva']
            backed = min(s['rawsize'], s['vsize']) if s['vsize'] else s['rawsize']     # the bytes the file holds
            self.secs.append((va, va + max(s['vsize'], s['rawsize']), va + backed, s['name'], s['rawptr'],
                              s['characteristics']))
        self.secs.sort()
        self.relocs = self._relocations()          # sorted VAs of HIGHLOW sites
        self.reloc_set = set(self.relocs)

    def section(self, va):
        for s in self.secs:
            if s[0] <= va < s[1]:
                return s
        return None

    def sec(self, name):
        return next(s for s in self.secs if s[3] == name)

    def file_backed(self, va, n=4):
        s = self.section(va)
        return s is not None and va + n <= s[2]

    def u32(self, va):
        s = self.section(va)
        if s is None or va + 4 > s[2]:
            return None
        return struct.unpack_from('<I', self.img.data, s[4] + va - s[0])[0]

    def bytes_at(self, va, n):
        s = self.section(va)
        if s is None:
            return b''
        o = s[4] + va - s[0]
        return self.img.data[o:o + max(0, min(n, s[2] - va))]

    def is_code(self, va):
        s = self.section(va)
        return s is not None and bool(s[5] & 0x20000000) and not (DINPUT[0] <= va < DINPUT[1] and self.original)

    def in_data(self, va):
        s = self.section(va)
        return s is not None and s[3] in DATA_SECTIONS

    def _relocations(self):
        rva, size = self.img.dir('BASERELOC')
        out = []
        end = rva + size
        d = self.img.data
        while rva < end:
            page, block = struct.unpack_from('<II', d, self.img.off(rva))
            if block < 8:
                break
            o = self.img.off(rva) + 8
            for k in range((block - 8) // 2):
                e, = struct.unpack_from('<H', d, o + 2 * k)
                if e >> 12 == 3:
                    out.append(self.base + page + (e & 0xfff))
            rva += block
        out.sort()
        return out

    def tls(self):
        rva, size = self.img.dir('TLS')
        if not rva:
            return [], None
        start, end, index, callbacks, zero_fill, chars = struct.unpack_from('<IIIIII', self.img.data, self.img.off(rva))
        cbs = []
        p = callbacks
        while callbacks and self.u32(p):
            cbs.append(self.u32(p))
            p += 4
        return cbs, self.base + rva


# ---------------------------------------------------------------------------------------------------------------
# Items

class Items:
    """Non-overlapping items sorted by start."""

    def __init__(self, rows):
        rows = sorted(rows, key=lambda r: (r[0], -(r[1] - r[0])))
        out = []
        for r in rows:
            if out and r[0] < out[-1][1]:
                prev = out[-1]
                if r[0] == prev[0]:
                    continue                                    # same start: the first (the longest) wins
                out[-1] = (prev[0], r[0]) + tuple(prev[2:])     # an overlapping neighbour ends the previous one
            out.append(tuple(r))
        self.rows = out
        self.starts = [r[0] for r in out]
        self.ends = [r[1] for r in out]
        self.by_start = {r[0]: i for i, r in enumerate(out)}

    def at(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and a < self.ends[i]:
            return i
        return -1

    def __len__(self):
        return len(self.rows)


# ---------------------------------------------------------------------------------------------------------------
# The original

def load_ghidra_export(folder):
    """W3's export of the original analysed with the compiler set to Visual Studio (functions.tsv, coverage.tsv,
    refs.tsv under C:/fnv-toolchain/ghidra_relink/export/original), in the shape of A1.3's ghidra_functions.json."""
    functions = []
    with open(os.path.join(folder, 'functions.tsv'), encoding='utf-8') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) < 6:
                continue
            ranges = [r.split('-') for r in p[5].split(';') if '-' in r]
            lo = min(int(a, 16) for a, b in ranges) if ranges else int(p[0], 16)
            hi = max(int(b, 16) for a, b in ranges) if ranges else int(p[0], 16) + 1
            functions.append(dict(entry='0x' + p[0], size=int(p[1]), min='0x%08x' % lo, max='0x%08x' % (hi - 1),
                                  ranges=int(p[2]), name=p[4], namespace=None))
    coverage = []
    kinds = {'c': 'code', 'd': 'data', 'u': 'undefined'}
    with open(os.path.join(folder, 'coverage.tsv'), encoding='utf-8') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) >= 3:
                coverage.append(['0x' + p[0], '0x' + p[1], kinds.get(p[2], p[2])])
    return dict(functions=functions, coverage=coverage, folder=folder)


class Original:
    def __init__(self, image, cache, snapshot, fine=True, ghidra_export=None, ghidra_refs=False):
        self.cache = cache
        self.snapshot = snapshot
        self.fine = fine                # data items also end at every relocation target (the spec's extent)
        self.ghidra_export = ghidra_export
        self.ghidra_refs = ghidra_refs  # add Ghidra's memory references (refs.tsv) as edges
        t0 = time.time()
        self.pe = PE(image, original=True)
        log('original: %d base relocations' % len(self.pe.relocs))
        self.text = self.pe.sec('.text')
        with open(UNITS, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        with open(tools_out('out_of_scope.json'), encoding='utf-8') as f:
            self.inventory = json.load(f)
        if self.ghidra_export:
            self.ghidra = load_ghidra_export(self.ghidra_export)
            self.ghidra_source_tag = 'vs%d' % len(self.ghidra['functions'])
        else:
            with open(tools_out('ghidra_functions.json'), encoding='utf-8') as f:
                self.ghidra = json.load(f)
            self.ghidra_source_tag = 'a13'
        summ = self.inventory['summary']
        self.entry = int(summ['win_main_crt_startup'], 16)
        self.init_tables = {k: (int(v[0], 16), int(v[1], 16)) for k, v in summ['init_tables'].items()}
        self.listed = {}                # address -> (size, symbol, unit)
        self.listed_rows = 0
        self.unit_names = collections.defaultdict(set)     # name -> addresses the units bind it to
        for u in self.units:
            for fn in u['functions']:
                self.listed_rows += 1
                self.listed.setdefault(int(fn['address'], 16), (fn['size'], fn['symbol'], u['source']))
            for n, a in u['symbols'].items():
                self.unit_names[n].add(int(a, 16))
        self.listed_names = {sym for size, sym, unit in self.listed.values()}
        self.build_code_items()
        self.decode()
        self.build_data_items()
        self.build_edges()
        log('original graph in %.0f s' % (time.time() - t0))

    # -- code items ------------------------------------------------------------------------------------------------
    def build_code_items(self):
        rows = []
        for a, (size, sym, unit) in self.listed.items():
            rows.append((a, a + max(size, 1), 'listed', sym, unit))
        self.parent_of = {}             # EH piece -> the function it belongs to
        for u in self.units:
            for t in u.get('eh_tails', []):
                a = int(t['address'], 16)
                rows.append((a, a + max(t['size'], 1), 'eh_tail', 'EH tail of ' + t['parent'], u['source']))
                self.parent_of[a] = int(t['parent'], 16)
        for i in self.inventory['items']:
            s, e = int(i['start'], 16), int(i['end'], 16)
            name = (i.get('names') or [i.get('provider')])[0]
            rows.append((s, e, i['cls'], name, i.get('provider')))
            if i['cls'] == 'eh' and i.get('parent'):
                self.parent_of[s] = int(i['parent'], 16)
        known = Items(rows)
        self.ghidra_only = 0
        tva, tend = self.text[0], self.text[2]
        for f in self.ghidra['functions']:
            a = int(f['entry'], 16)
            if not (tva <= a < tend) or known.at(a) >= 0:
                continue
            end = int(f['max'], 16) + 1 if f['ranges'] == 1 else a + 1
            k = bisect.bisect_right(known.starts, a)
            if k < len(known.starts):
                end = min(end, known.starts[k])         # never into an item the recipe or the inventory knows
            rows.append((a, max(end, a + 1), 'ghidra', f['name'], f.get('namespace')))
            self.ghidra_only += 1
        self.code_items = Items(rows)

    # -- decoding --------------------------------------------------------------------------------------------------
    def decode(self):
        """Every relative branch of .text: (site, target, kind). Cached: it takes minutes of pure Python."""
        path = os.path.join(self.cache, 'reach_branches_%d_%d_%s.bin' % (
            os.path.getsize(self.pe.path), len(self.code_items), self.ghidra_source_tag))
        if os.path.exists(path):
            with open(path, 'rb') as f:
                n = struct.unpack('<I', f.read(4))[0]
                self.br_site, self.br_target, self.br_kind = array.array('I'), array.array('I'), array.array('B')
                self.br_site.fromfile(f, n)
                self.br_target.fromfile(f, n)
                self.br_kind.fromfile(f, n)
                self.decode_stats = json.loads(f.read().decode('utf-8'))
            log('branches from the cache: %d' % n)
            return
        t0 = time.time()
        pe = self.pe
        tva, tend, tfile, _, rawptr, _ = self.text
        code = pe.img.data[rawptr:rawptr + (tfile - tva)]
        insn = bytearray(len(code))          # 1 = an instruction starts here, 2 = inside one
        sites, targets, kinds = array.array('I'), array.array('I'), array.array('B')
        errors = collections.Counter()
        reloc = pe.reloc_set
        items = self.code_items

        def op_at(i):
            j = i
            while code[j] in PREFIXES:
                j += 1
            return j, code[j]

        def one(i):
            n, br = decode_one(code, i)
            if i + n > len(code):
                raise DecodeError('past .text')
            insn[i] = 1
            for k in range(i + 1, i + n):
                insn[k] = 2
            target = None
            if br:
                fo, sz = br
                disp = int.from_bytes(code[i + fo:i + fo + sz], 'little', signed=True)
                target = (tva + i + n + disp) & 0xffffffff
                j, op = op_at(i)
                k = 1 if op == 0xe8 else 2 if op == 0xe9 else 3 if op == 0xeb else 4 if op == 0x0f else \
                    5 if 0x70 <= op <= 0x7f else 6
                sites.append(tva + i)
                targets.append(target)
                kinds.append(k)
            return n, target
        # 1. Ghidra's code runs, linearly
        runs = 0
        for s, e, k in self.ghidra['coverage']:
            if k != 'code':
                continue
            s, e = int(s, 16), int(e, 16)
            if not (tva <= s < tfile):
                continue
            i, end = s - tva, min(e, tfile) - tva
            runs += 1
            while i < end:
                try:
                    n, _ = one(i)
                except DecodeError as x:
                    errors['in a Ghidra code run'] += 1
                    break
                i += n
        ghidra_bytes = len(code) - insn.count(0)
        # 2. recursive descent from every address known to be code that Ghidra left undecoded: item entries, branch
        #    targets, relocated code pointers held in data and in .text outside instructions (jump tables). Each path
        #    stays inside its item; a call's target is never followed in its place (it is an edge).
        dinput = DINPUT
        seeds = [r[0] for r in items.rows if tva <= r[0] < tfile]
        seeds += [t for t in targets]
        for site in pe.relocs:
            if pe.in_data(site) or (tva <= site < tfile and insn[site - tva] == 0):
                v = pe.u32(site)
                if v is not None and tva <= v < tfile and not (dinput[0] <= v < dinput[1]):
                    seeds.append(v)
        rd_insns = rd_paths = 0
        work = [a for a in seeds if tva <= a < tfile and insn[a - tva] == 0]
        while work:
            a = work.pop()
            k = items.at(a)
            if k < 0:
                continue
            s, e = items.rows[k][0], items.rows[k][1]
            if insn[a - tva]:
                continue
            rd_paths += 1
            while s <= a < e:
                i = a - tva
                if insn[i] == 1:
                    break
                if insn[i] == 2:
                    errors['descent: into the middle of an instruction'] += 1
                    break
                if code[i] == 0xcc:
                    break
                try:
                    n, target = one(i)
                except DecodeError as x:
                    errors['descent: ' + str(x).split(' ')[0]] += 1
                    break
                rd_insns += 1
                j, op = op_at(i)
                if target is not None and tva <= target < tfile and insn[target - tva] == 0:
                    work.append(target)
                if op in (0xc3, 0xc2, 0xcb, 0xca, 0xe9, 0xeb):
                    break
                if op == 0xff and (code[j + 1] >> 3) & 7 in (4, 5):
                    # jmp [table + reg*4]: the table's relocated entries are code
                    for f in range(j + 1, i + n - 3):
                        if tva + f in reloc:
                            p = int.from_bytes(code[f:f + 4], 'little')
                            while p in reloc and tva <= p < tfile:
                                v = int.from_bytes(code[p - tva:p - tva + 4], 'little')
                                if not (s <= v < e):
                                    break
                                if insn[v - tva] == 0:
                                    work.append(v)
                                p += 4
                    break
                a += n
        st = dict(ghidra_code_runs=runs, ghidra_code_bytes=ghidra_bytes, descent_paths=rd_paths,
                  descent_instructions=rd_insns, decoded_bytes=len(code) - insn.count(0),
                  errors=dict(errors), seconds=round(time.time() - t0))
        # listed bytes left undecoded (jump and byte tables inside functions, padding)
        und = 0
        for a, (size, sym, unit) in self.listed.items():
            und += insn[a - tva:a - tva + size].count(0)
        st['listed_bytes_undecoded'] = und
        self.br_site, self.br_target, self.br_kind = sites, targets, kinds
        self.decode_stats = st
        with open(path, 'wb') as f:
            f.write(struct.pack('<I', len(sites)))
            sites.tofile(f)
            targets.tofile(f)
            kinds.tofile(f)
            f.write(json.dumps(st).encode('utf-8'))
        log('decoded: %s' % st)

    # -- data items ------------------------------------------------------------------------------------------------
    def build_data_items(self):
        pe = self.pe
        rdata = pe.sec('.rdata')
        named = {}          # start -> why
        for n, at in self.unit_names.items():
            for a in at:
                if pe.in_data(a):
                    named.setdefault(a, 'unit name')
        gm = json.load(open(os.path.join(self.snapshot, 'tools_out', 'link_globals_map.json'), encoding='utf-8'))
        for n, v in gm['symbols'].items():
            a = int(v['address'], 16)
            if pe.in_data(a):
                named.setdefault(a, 'globals.obj name')
        for isl in gm['islands']:
            a = int(isl['start'], 16)
            if pe.in_data(a):
                named.setdefault(a, 'globals.obj island')
        iat_rva, iat_size = pe.img.dir('IAT')
        self.iat = (pe.base + iat_rva, pe.base + iat_rva + iat_size)
        for a in range(self.iat[0], self.iat[1], 4):
            named[a] = 'iat'
        # vftables: the worklist's, the recipe's ??_7 names, and every slot run after a valid complete-object locator
        self.vftables = {}
        wl = json.load(open(os.path.join(self.snapshot, 'tools_out', 'rtti_worklist.json'), encoding='utf-8'))
        self.worklist = wl
        for c in wl['classes']:
            self.vftables[int(c['vftable'], 16)] = 'worklist'
        for n, at in self.unit_names.items():
            if n.startswith('??_7'):
                for a in at:
                    if pe.in_data(a):
                        self.vftables.setdefault(a, 'recipe ??_7')
        valid = {}
        self.locator_of = {}            # vftable -> its locator
        for site in pe.relocs:
            if not (rdata[0] <= site < rdata[2]):
                continue
            v = site + 4
            if v not in pe.reloc_set or not pe.is_code(pe.u32(v) or 0):
                continue
            col = pe.u32(site)
            if col not in valid:
                valid[col] = self.valid_locator(col)
            if valid[col]:
                self.locator_of[v] = col
                self.vftables.setdefault(v, 'locator scan')
        self.rtti_records = set()
        for col in set(self.locator_of.values()):
            self.rtti_records |= self.rtti_of(col)
        for a in self.rtti_records:
            if pe.in_data(a):
                named[a] = 'rtti'
        # vftable runs: from the locator slot to the end of the run of relocated code pointers; the next vftable
        # (or its locator slot) ends it
        vstarts = sorted(self.vftables)
        self.vft_runs = {}
        for k, v in enumerate(vstarts):
            nxt = vstarts[k + 1] if k + 1 < len(vstarts) else 1 << 32
            if v + 4 < nxt and (nxt - 4) in self.locator_slots():
                nxt = nxt - 4
            p = v
            while p < nxt and p in pe.reloc_set and pe.is_code(pe.u32(p) or 0):
                p += 4
            self.vft_runs[v] = max(p, v + 4)
        for k, (s, e) in self.init_tables.items():
            named[s] = 'inittab'
        self.tls_cbs, tls_dir = pe.tls()
        if tls_dir:
            named.setdefault(tls_dir, 'tls directory')
        for s in pe.secs:
            if s[3] in DATA_SECTIONS:
                named.setdefault(s[0], 'section start')
        # protected ranges: a vftable run and an initialiser table are one item each; names inside cut nothing
        prot = [(self.vft_slot0(v), e) for v, e in self.vft_runs.items()]
        prot += [(s, e + 4) for s, e in self.init_tables.values()]
        prot.sort()
        ps = [p[0] for p in prot]
        self.cut_inside = 0
        for a in list(named):
            k = bisect.bisect_right(ps, a) - 1
            if k >= 0 and prot[k][0] < a < prot[k][1]:
                del named[a]
                self.cut_inside += 1
        self.reloc_targets_in_data = {t for t in (pe.u32(s) for s in pe.relocs) if t is not None and pe.in_data(t)}
        self.eh_data_slots = self.eh_records(prot, ps)
        if self.fine:
            for t in self.reloc_targets_in_data:
                k = bisect.bisect_right(ps, t) - 1
                if not (k >= 0 and prot[k][0] < t < prot[k][1]):
                    named.setdefault(t, 'relocation target')
        self.named = named
        log('data: %d named starts (%d inside a vftable run or table dropped), %d relocation targets in data, '
            '%d vftables (%s), %d locators, %d RTTI records' % (
                len(named), self.cut_inside, len(self.reloc_targets_in_data), len(self.vftables),
                dict(collections.Counter(self.vftables.values())), len(set(self.locator_of.values())),
                len(self.rtti_records)))

    def eh_records(self, prot, ps):
        """The code pointers of the compiler's C++ EH metadata: every FuncInfo (magic 0x1993052x at a relocation
        target), its unwind map's actions and its catch handlers. They point at a function's own funclets and are
        reached through that function (its __ehhandler stub loads the FuncInfo), so they are not roots."""
        pe = self.pe
        slots = set()
        self.funcinfos = 0
        for t in self.reloc_targets_in_data:
            v = pe.u32(t)
            if v not in (0x19930520, 0x19930521, 0x19930522) or not pe.file_backed(t, 28):
                continue
            magic, max_state, unwind, ntry, trymap, nip, ipmap = struct.unpack('<IIIIIII', pe.bytes_at(t, 28))
            if max_state > 4096 or ntry > 1024 or (max_state and (t + 8) not in pe.reloc_set):
                continue
            self.funcinfos += 1
            for k in range(max_state):
                if unwind + 8 * k + 4 in pe.reloc_set:
                    slots.add(unwind + 8 * k + 4)
            if ntry and (t + 16) in pe.reloc_set:
                for k in range(ntry):
                    rec = trymap + 20 * k
                    if not pe.file_backed(rec, 20):
                        break
                    lo, hi, chi, ncatch, harr = struct.unpack('<IIIII', pe.bytes_at(rec, 20))
                    if ncatch > 256 or (rec + 16) not in pe.reloc_set:
                        continue
                    for c in range(ncatch):
                        if harr + 16 * c + 12 in pe.reloc_set:
                            slots.add(harr + 16 * c + 12)
        return slots

    def locator_slots(self):
        if not hasattr(self, '_locslots'):
            self._locslots = {v - 4 for v in self.locator_of}
        return self._locslots

    def vft_slot0(self, v):
        """Where a vftable's item starts: its locator slot when it has one."""
        return v - 4 if v in self.locator_of else v

    def valid_locator(self, col):
        """A complete-object locator: signature 0, type descriptor and hierarchy relocated, the hierarchy's
        signature 0 with a relocated base class array."""
        pe = self.pe
        if col is None or not pe.in_data(col) or not pe.file_backed(col, 20):
            return False
        sig, off, cdoff, td, chd = struct.unpack('<IIIII', pe.bytes_at(col, 20))
        if sig != 0 or (col + 12) not in pe.reloc_set or (col + 16) not in pe.reloc_set:
            return False
        if not pe.file_backed(td, 8) or not pe.file_backed(chd, 16):
            return False
        hs, attr, nb, bca = struct.unpack('<IIII', pe.bytes_at(chd, 16))
        return hs == 0 and (chd + 12) in pe.reloc_set and 0 < nb < 256

    def rtti_of(self, col):
        pe = self.pe
        out = {col}
        sig, off, cdoff, td, chd = struct.unpack('<IIIII', pe.bytes_at(col, 20))
        out |= {td, chd}
        hs, attr, nb, bca = struct.unpack('<IIII', pe.bytes_at(chd, 16))
        out.add(bca)
        for k in range(nb):
            bcd = pe.u32(bca + 4 * k)
            if bcd is None:
                break
            out.add(bcd)
            t2 = pe.u32(bcd)
            if t2:
                out.add(t2)
            if (bcd + 24) in pe.reloc_set:
                h2 = pe.u32(bcd + 24)
                if h2:
                    out.add(h2)
        return out

    # -- all items and the edges between them ----------------------------------------------------------------------
    def build_edges(self):
        pe = self.pe
        rows = list(self.code_items.rows)
        starts = sorted(self.named)
        tables = {s: (k, e) for k, (s, e) in self.init_tables.items()}
        for k, a in enumerate(starts):
            sec = pe.section(a)
            nxt = starts[k + 1] if k + 1 < len(starts) else sec[1]
            end = min(nxt, sec[1])
            why = self.named[a]
            if a in self.vft_runs:
                rows.append((self.vft_slot0(a), self.vft_runs[a], 'vftable', hx(a), self.vftables[a]))
                if self.vft_runs[a] < end:                       # what follows the run up to the next name
                    rows.append((self.vft_runs[a], end, 'data', 'after a vftable', None))
                continue
            if a + 4 in self.vft_runs and a == self.vft_slot0(a + 4):
                continue                                         # a locator slot: inside its vftable's item
            if a in tables:
                rows.append((a, tables[a][1] + 4, 'inittab', tables[a][0], None))
                if tables[a][1] + 4 < end:
                    rows.append((tables[a][1] + 4, end, 'data', 'after a table', None))
                continue
            kind = {'rtti': 'rtti', 'iat': 'iat', 'tls directory': 'tls'}.get(why, 'data')
            rows.append((a, end, kind, why, None))
        # vftables whose start nothing else names
        for v, e in self.vft_runs.items():
            if v not in self.named:
                rows.append((self.vft_slot0(v), e, 'vftable', hx(v), self.vftables[v]))
        it = Items(rows)
        self.items = it
        n = len(it)
        out = [None] * n            # item -> {target item: (site, how)}
        raw = collections.Counter()
        uniq = collections.Counter()

        def add(src, dst, site, how):
            raw[how] += 1
            if src < 0 or dst < 0 or src == dst:
                return
            d = out[src]
            if d is None:
                d = out[src] = {}
            if dst not in d:
                d[dst] = (site, how)
                uniq[how] += 1
        at = it.at
        for site, target, k in zip(self.br_site, self.br_target, self.br_kind):
            s = at(site)
            t = at(target)
            if s >= 0 and s == t:
                continue                                         # inside its item
            add(s, t, site, BRANCH_KINDS[k])
        self.outside = 0
        for site in pe.relocs:
            v = pe.u32(site)
            if v is None:
                continue
            how = '%s holds a pointer to %s' % ('code' if pe.is_code(site) else 'data', 'code' if pe.is_code(v) else 'data')
            s, t = at(site), at(v)
            if t < 0:
                self.outside += 1
            add(s, t, site, how)
        # Ghidra's own memory references (W3's export): what its analysis knows that the relocations and branches
        # do not (computed jumps and calls, references through data flow); counted, and added as edges on request
        self.ghidra_ref_stats = collections.Counter()
        refs = os.path.join(self.ghidra_export, 'refs.tsv') if self.ghidra_export else None
        if refs and os.path.exists(refs):
            names = {'c': 'call', 'C': 'computed call', 'j': 'jump', 'J': 'computed jump', 'r': 'read', 'w': 'write',
                     'x': 'read+write', 'd': 'address taken'}
            with open(refs, encoding='utf-8') as f:
                for line in f:
                    p = line.split('\t')
                    if len(p) < 3:
                        continue
                    frm, to = int(p[0], 16), int(p[1], 16)
                    s, t = at(frm), at(to)
                    if s < 0 or t < 0 or s == t:
                        continue
                    known = out[s] is not None and t in out[s]
                    kind = names.get(p[2], p[2])
                    self.ghidra_ref_stats[('known' if known else 'new', kind)] += 1
                    if not known and self.ghidra_refs:
                        add(s, t, frm, 'Ghidra: ' + kind)
        self.out = out
        self.edge_raw = raw
        self.edge_counts = uniq
        self.inn = [None] * n
        for s, d in enumerate(out):
            if d:
                for t, (site, how) in d.items():
                    lst = self.inn[t]
                    if lst is None:
                        lst = self.inn[t] = []
                    lst.append((s, site, how))
        log('items: %d %s; item-to-item edges: %d' % (n, dict(collections.Counter(r[2] for r in it.rows)),
                                                      sum(uniq.values())))

    # -- roots and the two walks -----------------------------------------------------------------------------------
    def roots(self):
        """([(kind, slot or None, target item)] strict, [...] slots): entry, TLS, initialiser tables; then slots."""
        pe, it = self.pe, self.items
        strict, slots = [('entry', None, it.at(self.entry))], []
        for cb in self.tls_cbs:
            strict.append(('tls callback', None, it.at(cb)))
        inittab_sites = set()
        for k, (s, e) in self.init_tables.items():
            for p in range(s, e + 4, 4):
                inittab_sites.add(p)
                v = pe.u32(p)
                if v and p in pe.reloc_set:
                    strict.append(('initialiser table (%s)' % k, p, it.at(v)))
        vft_slot = set()
        for v, end in self.vft_runs.items():
            vft_slot.update(range(v, end, 4))
        self.not_roots = collections.Counter()
        for site in pe.relocs:
            if pe.is_code(site) or site in inittab_sites:
                continue
            v = pe.u32(site)
            if v is None or not pe.is_code(v):
                continue
            t = it.at(v)
            if site in self.eh_data_slots:
                self.not_roots['C++ EH metadata (unwind actions, catch handlers)'] += 1
                continue
            d = it.at(site)
            if d in self.scope_tables and t in self.scope_tables[d]:
                self.not_roots["SEH scope tables (filters and handlers of the function that pushes them)"] += 1
                continue
            slots.append(('vftable slot' if site in vft_slot else 'table slot', site, t))
        return strict, slots

    def find_scope_tables(self):
        """SEH scope tables: data a function pushes as `push -1/-2; push offset table; push offset handler`
        (_except_handler3/4's frame); the table's filters and handlers point back into that function."""
        pe, it = self.pe, self.items
        tva, tend, tfile, _, rawptr, _ = self.text
        self.scope_tables = collections.defaultdict(set)     # data item -> the code items it belongs to
        # libcmt's own frames go through __SEH_prolog4: `push size; push offset table; call __SEH_prolog4[_GS]`
        prologs = set()
        for i in self.inventory['items']:
            if i['cls'] == 'library' and any(n in ('__SEH_prolog4', '__SEH_prolog4_GS') for n in i.get('names', [])):
                prologs.add(int(i['start'], 16))
        for site in pe.relocs:
            if not (tva + 3 <= site < tfile - 9):
                continue
            b = pe.bytes_at(site - 3, 12)
            seh = b[2] == 0x68 and b[0] == 0x6a and b[1] in (0xfe, 0xff) and b[7] == 0x68 and (site + 5) in pe.reloc_set
            if not seh and b[2] == 0x68 and b[7] == 0xe8:
                seh = (site + 9 + struct.unpack('<i', b[8:12])[0]) & 0xffffffff in prologs
            if seh:
                d = it.at(pe.u32(site))
                f = it.at(site)
                if d >= 0 and f >= 0:
                    self.scope_tables[d].add(f)

    def walk(self):
        """BFS from the strict roots, then from the slots. Per item: (root index, parent item, site, how)."""
        self.find_scope_tables()
        strict, slots = self.roots()
        self.root_list = strict + slots
        n = len(self.items)
        self.reach = [None] * n
        self.strict = bytearray(n)
        q = collections.deque()
        for ri, (kind, slot, t) in enumerate(strict):
            if t >= 0 and self.reach[t] is None:
                self.reach[t] = (ri, -1, slot, kind)
                self.strict[t] = 1
                q.append(t)
        self._bfs(q, True)
        for ri, (kind, slot, t) in enumerate(slots, start=len(strict)):
            if t >= 0 and self.reach[t] is None:
                self.reach[t] = (ri, -1, slot, kind)
                q.append(t)
        self._bfs(q, False)
        self.root_counts = collections.Counter(k for k, s, t in self.root_list)

    def _bfs(self, q, strict):
        out, reach = self.out, self.reach
        while q:
            s = q.popleft()
            ri = reach[s][0]
            d = out[s]
            if not d:
                continue
            for t, (site, how) in d.items():
                if reach[t] is None:
                    reach[t] = (ri, s, site, how)
                    if strict:
                        self.strict[t] = 1
                    q.append(t)

    def path(self, i, limit=60):
        """The walk's chain from the root to item i: [(item, site, how)], root first."""
        chain = []
        while i >= 0 and len(chain) < limit:
            r = self.reach[i]
            if r is None:
                break
            chain.append((i, r[2], r[3]))
            i = r[1]
        return chain[::-1]

    def stats(self):
        it = self.items
        code_kinds = collections.Counter()
        reached = collections.Counter()
        strict = collections.Counter()
        for i, r in enumerate(it.rows):
            code_kinds[r[2]] += 1
            if self.reach[i] is not None:
                reached[r[2]] += 1
            if self.strict[i]:
                strict[r[2]] += 1
        return dict(items=dict(code_kinds), reached=dict(reached), strict=dict(strict))


# ---------------------------------------------------------------------------------------------------------------
# The relink (the snapshot)

class Relink:
    """The snapshot's executable and map: which original items it holds, where, and the original address any of its
    addresses stands for. A listed function, a code island and a globals.obj island keep the original's bytes and
    layout, so an offset inside one is the same offset in the relink (the probe's rule, tools/launch_probe.py)."""
    LINE = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(i\s+)?(\S+)\s*$', re.I)
    SEC = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+(\S+)\s+(CODE|DATA)\s*$', re.I)
    FNV = re.compile(r'\$fnv([0-9a-f]{8})$')
    OWN = re.compile(r'^[?_]*(?:_fnv_code|_fnv_data|fnv_code|fnv_data)_([0-9a-f]{8})(?:@|$)')

    def __init__(self, snapshot, orig):
        t0 = time.time()
        self.snapshot = snapshot
        self.o = orig
        self.pe = PE(os.path.join(snapshot, 'FalloutNV_relink.exe'))
        self.contrib = collections.defaultdict(list)     # section contribution name -> [(va, size)]
        self.rows = []                                   # (va, name, object, static)
        static = False
        secbase = {}
        for k, s in enumerate(self.pe.img.sections, start=1):
            secbase[k] = self.pe.base + s['rva']
        with open(os.path.join(snapshot, 'FalloutNV_relink.map'), encoding='latin-1') as f:
            for line in f:
                if line.startswith(' Static symbols'):
                    static = True
                    continue
                m = self.SEC.match(line)
                if m:
                    va = secbase.get(int(m.group(1), 16), 0) + int(m.group(2), 16)
                    self.contrib[m.group(4)].append((va, int(m.group(3), 16)))
                    continue
                m = self.LINE.match(line)
                if m and int(m.group(1), 16):
                    self.rows.append((int(m.group(4), 16), m.group(3), m.group(7), static))
        self.rows.sort()
        self.names = collections.defaultdict(list)
        for va, n, obj, st in self.rows:
            self.names[n].append((va, obj, st))
        self.row_starts = [r[0] for r in self.rows]
        self.unreachable = self.names.get('_fnv_unreachable', [(None,)])[0][0]
        with open(os.path.join(snapshot, 'tools_out', 'code_islands.json'), encoding='utf-8') as f:
            self.code_islands = json.load(f)
        with open(os.path.join(snapshot, 'tools_out', 'link_globals_map.json'), encoding='utf-8') as f:
            self.gmap = json.load(f)
        self.build_pieces()
        log('relink: %d map rows, %d contributions, %d pieces, _fnv_unreachable at %s (%.0f s)' % (
            len(self.rows), len(self.contrib), len(self.pieces), hx(self.unreachable or 0), time.time() - t0))

    def obj_of_unit(self, unit):
        return os.path.basename(os.path.splitext(unit)[0]) + '.obj'

    def listed_at(self, a):
        """(relink address, the name that placed it) of the listed function at original a, or None."""
        size, sym, unit = self.o.listed[a]
        for n in (sym + '$fnv%08x' % a, sym):
            hits = self.names.get(n)
            if not hits:
                continue
            own = [h for h in hits if h[1] == self.obj_of_unit(unit)]
            pub = [h for h in hits if not h[2]]
            h = (own or pub or hits)[0]
            return h[0], n
        return None

    def build_pieces(self):
        """Every place of the relink that stands for an original range: (orig start, size, relink va, how)."""
        o = self.o
        pieces = []
        self.listed_here = {}
        for a, (size, sym, unit) in o.listed.items():
            h = self.listed_at(a)
            if h:
                self.listed_here[a] = h
                pieces.append((a, size, h[0], 'listed'))
        # islands are placed through their names (a section contribution can start before an island's first byte:
        # .rdata$G01011834 is 1,316 bytes for an island of 1,312); the contribution is the fallback
        self.island_cover = []
        self.placement = collections.Counter()
        for isl in self.code_islands['islands']:
            s, e, base = int(isl['start'], 16), int(isl['end'], 16), int(isl.get('island', isl['start']), 16)
            va = None
            for n in isl.get('exports', []):
                m = re.search(r'([0-9a-f]{8})$', n)
                if n in self.names and m:
                    va = self.names[n][0][0] - (int(m.group(1), 16) - s)
                    self.placement['code island by name'] += 1
                    break
            if va is None:
                secs = self.contrib.get('.text$fnv%08x' % base)
                if secs:
                    va = secs[0][0] + (s - base)
                    self.placement['code island by contribution'] += 1
            if va is not None:
                pieces.append((s, e - s, va, 'code island'))
                self.island_cover.append((s, e))
        self.island_cover.sort()
        gnamed = sorted((int(v['address'], 16), self.names[n][0][0]) for n, v in self.gmap['symbols'].items()
                        if n in self.names and self.names[n][0][1] == 'globals.obj')
        gstarts = [g[0] for g in gnamed]
        self.data_islands = []
        for isl in self.gmap['islands']:
            s, e = int(isl['start'], 16), int(isl['end'], 16)
            va = None
            k = bisect.bisect_left(gstarts, s)
            if k < len(gnamed) and gnamed[k][0] < e:
                va = gnamed[k][1] - (gnamed[k][0] - s)
                self.placement['data island by name'] += 1
            else:
                for prefix in ('.rdata$G', '.data$G', '.bss$G', '.tls$G', 'CONST$G'):
                    secs = self.contrib.get('%s%08x' % (prefix, s))
                    if secs:
                        va = secs[0][0] + max(0, secs[0][1] - (e - s))
                        self.placement['data island by contribution'] += 1
                        break
            if va is not None:
                pieces.append((s, e - s, va, 'globals.obj island'))
                self.data_islands.append((s, e, va))
        self.data_islands.sort()
        # runtime library sections: the inventory names them; the relink links the same stock members. A section
        # with several names is anchored by a name whose original address a unit's map gives (the names' order
        # says nothing about their offsets); a section of one name starts at it
        self.library_here = {}
        for i in o.inventory['items']:
            if i['cls'] != 'library':
                continue
            s, e = int(i['start'], 16), int(i['end'], 16)
            lib, member = re.match(r'^(.*?)\.lib\((.*)\)$', i['provider']).groups()
            names = i.get('names', [])
            for n in names:
                hits = [h for h in self.names.get(n, []) if h[1] == '%s:%s' % (lib, member)]
                if not hits:
                    continue
                at = [a for a in o.unit_names.get(n, ()) if s <= a < e]
                if at:
                    va = hits[0][0] - (at[0] - s)
                elif len(names) == 1:
                    va = hits[0][0]
                else:
                    continue
                pieces.append((s, e - s, va, 'library'))
                self.library_here[s] = va
                break
        # names of objects' data that stand for one original address (the units' maps, _fnv_data_ names)
        gsyms = self.gmap['symbols']
        for va, n, obj, st in self.rows:
            if obj == 'globals.obj' or obj == 'code.obj':
                continue
            if n in o.listed_names:
                continue
            at = o.unit_names.get(n)
            if at and len(at) == 1:
                a = next(iter(at))
                if o.pe.in_data(a):
                    pieces.append((a, 1, va, 'object data'))
                continue
            m = self.OWN.match(n)
            if m:
                pieces.append((int(m.group(1), 16), 1, va, 'object data'))
        for n, v in gsyms.items():
            if n in self.names:
                pieces.append((int(v['address'], 16), v.get('size') or 1, self.names[n][0][0], 'globals.obj name'))
        pieces.sort()
        self.pieces = pieces
        self.p_starts = [p[0] for p in pieces]
        by_here = sorted((p[2], p[1], p[0], p[3]) for p in pieces)
        self.h_starts = [p[0] for p in by_here]
        self.by_here = by_here

    def here(self, a):
        """(relink address, how) of original address a, or (None, None)."""
        i = bisect.bisect_right(self.p_starts, a) - 1
        best = None
        for j in range(i, max(i - 64, -1), -1):
            o0, size, va, how = self.pieces[j]
            if o0 <= a < o0 + max(size, 1):
                if best is None or size > best[0]:
                    best = (size, va + a - o0, how)
        return (best[1], best[2]) if best else (None, None)

    def original(self, va):
        """(original address, how) a relink address stands for, or (None, None)."""
        i = bisect.bisect_right(self.h_starts, va) - 1
        best = None
        for j in range(i, max(i - 64, -1), -1):
            r, size, o0, how = self.by_here[j]
            if r <= va < r + max(size, 1):
                if best is None or size > best[0]:
                    best = (size, o0 + va - r, how)
        return (best[1], best[2]) if best else (None, None)

    def name_at(self, va):
        i = bisect.bisect_right(self.row_starts, va) - 1
        if i < 0:
            return None
        r = self.rows[i]
        return '%s+0x%x' % (r[1], va - r[0]) if va != r[0] else r[1]

    def object_at(self, va):
        i = bisect.bisect_right(self.row_starts, va) - 1
        return self.rows[i][2] if i >= 0 else None

    def target_at(self, site, how):
        """What the relink's copy of an original reference holds: (relink site, relink target or None, why).
        site is the original's: an instruction start for a branch, the field for a pointer."""
        s2, via = self.here(site)
        if s2 is None:
            return None, None, 'no copy of the referencing item'
        pe = self.pe
        if how in BRANCH_KINDS.values():
            code = pe.bytes_at(s2, 16)
            try:
                n, br = decode_one(code, 0)
            except DecodeError:
                return s2, None, 'the relink has no instruction there'
            if not br:
                return s2, None, 'the relink has no branch there'
            fo, sz = br
            disp = int.from_bytes(code[fo:fo + sz], 'little', signed=True)
            return s2, (s2 + n + disp) & 0xffffffff, via
        v = pe.u32(s2)
        if v is None:
            return s2, None, 'no file bytes there'
        if s2 not in pe.reloc_set:
            return s2, v, 'not relocated'
        return s2, v, via


# ---------------------------------------------------------------------------------------------------------------
# Stage 2: the comparison

CODE_KINDS = ('listed', 'eh_tail', 'eh', 'library', 'initializer', 'atexit', 'unknown', 'import-thunk', 'third-party',
              'ghidra')
RUNTIME_OWNED = (0x00eccf00, 0x00ece2f0)        # listed, but link.py gives their address to libcmt (docs/link.md)


class Compare:
    """Align the relink to the original item by item, then class every item the original reaches.

    An item is *mapped* when the relink holds a copy with the original's bytes and layout: a listed function by its
    name, a code island, a globals.obj island, a runtime section by its name, or a twin found through a reference: the
    relink's copy of an original reference points at code whose bytes equal the original target's (relocated and
    branch fields masked), such as an EH funclet an object compiles the same, or a runtime function. A copy with other
    bytes that stands for an original address by its name (an object's own vftable) is an *object copy*; its slots
    are compared one by one. Every reference out of a mapped item is then read in the relink at the same offset."""

    def __init__(self, o, r):
        self.o, self.r = o, r
        self.it = o.items
        self.at_relink = {}                     # item -> relink start (the original's bytes and layout)
        self.how = {}                           # item -> how it was mapped
        self.objcopy = collections.defaultdict(set)     # item -> relink starts of copies with other bytes
        self.rev = {}                           # relink start -> item, for every mapped item
        self.edge_class = {}                    # (src item, dst item) -> (class, why, relink target)
        self.slot_findings = collections.defaultdict(list)   # data item -> [(slot, class, why, relink target)]
        self.stored_by = collections.defaultdict(list)       # (data item, copy) -> [(mapped item, original site)]
        self.twin_tests = collections.Counter()
        self.seed()
        self.align()
        self.compare_slots()
        self.traps()

    # -- mapping -------------------------------------------------------------------------------------------------
    def seed(self):
        o, r, it = self.o, self.r, self.it
        lib_by_name = {}
        for va, n, obj, st in r.rows:
            if obj.startswith('libcmt:') or obj.startswith('libcpmt:'):
                lib_by_name.setdefault(n, va)
        for i, row in enumerate(it.rows):
            s, e, kind = row[0], row[1], row[2]
            if kind == 'listed':
                h = r.listed_here.get(s)
                if h:
                    self.put(i, h[0], 'listed')
                elif s in RUNTIME_OWNED:
                    pass                                         # found through its callers (a twin in libcmt)
                continue
            # a vftable is placed through its first slot: its locator slot can be the end of the island before it
            a = int(row[3], 16) if kind == 'vftable' else s
            va, how = r.here(a)
            if va is None:
                continue
            base = va - (a - s)
            if how in ('code island', 'library'):
                self.put(i, base, how)
            elif how in ('globals.obj island', 'globals.obj name'):
                first, h1 = r.here(s)
                end, h2 = r.here(e - 1)
                if end is not None and end - va == e - 1 - a and first == base:
                    self.put(i, base, 'globals.obj island')
                else:
                    self.objcopy[i].add(base)
            elif how == 'object data':
                self.objcopy[i].add(base)
        log('seeded: %s; object copies %d' % (dict(collections.Counter(self.how.values())), len(self.objcopy)))

    def put(self, i, va, how):
        if i in self.at_relink:
            return False
        self.at_relink[i] = va
        self.how[i] = how
        self.rev.setdefault(va, i)
        return True

    def relink_site(self, i, site):
        return self.at_relink[i] + site - self.it.rows[i][0]

    def orig_target(self, site, how):
        pe = self.o.pe
        if how in BRANCH_KINDS.values():
            code = pe.bytes_at(site, 16)
            n, br = decode_one(code, 0)
            fo, sz = br
            return (site + n + int.from_bytes(code[fo:fo + sz], 'little', signed=True)) & 0xffffffff
        return pe.u32(site)

    def relink_value(self, s2, how):
        """(target, why) the relink holds at relink address s2 for a reference of this kind."""
        rpe = self.r.pe
        if how in BRANCH_KINDS.values():
            code = rpe.bytes_at(s2, 16)
            try:
                n, br = decode_one(code, 0)
            except DecodeError:
                return None, 'no instruction there'
            if not br:
                return None, 'no branch there'
            fo, sz = br
            return (s2 + n + int.from_bytes(code[fo:fo + sz], 'little', signed=True)) & 0xffffffff, 'branch'
        v = rpe.u32(s2)
        if v is None:
            return None, 'no file bytes there'
        if s2 not in rpe.reloc_set:
            return v, 'not relocated'
        return v, 'pointer'

    def to_original(self, t2):
        """(item, offset) of the original a relink address stands for, or (None, None)."""
        i = self.rev.get(t2)
        if i is not None:
            return i, 0
        ot, how = self.r.original(t2)
        if ot is None:
            return None, None
        j = self.it.at(ot)
        if j < 0:
            return None, None
        return j, ot - self.it.rows[j][0]

    def same_code(self, j, cand, T=None, t2=None):
        """The relink's bytes equal original item j's, relocated fields and branch displacements masked: the whole
        item from cand, or (EH pieces, entered at T) the block from T to its first ret or jmp, at t2."""
        o, r = self.o, self.r
        s, e = self.it.rows[j][0], self.it.rows[j][1]
        if T is not None and T != s:
            s, cand = T, t2
        size = e - s
        ob, rb = o.pe.bytes_at(s, size), r.pe.bytes_at(cand, size)
        if len(ob) != size or len(rb) != size or size == 0:
            return False
        mask = bytearray(size)
        for pe, base in ((o.pe, s), (r.pe, cand)):
            k = bisect.bisect_left(pe.relocs, base - 3)
            while k < len(pe.relocs) and pe.relocs[k] < base + size:
                p = pe.relocs[k] - base
                for q in range(max(p, 0), min(p + 4, size)):
                    mask[q] = 1
                k += 1
        i = 0
        block = self.it.rows[j][2] in ('eh', 'eh_tail')
        while i < size:
            try:
                n, br = decode_one(ob, i)
            except DecodeError:
                break
            if br and br[1] == 4:
                for q in range(i + br[0], min(i + br[0] + 4, size)):
                    mask[q] = 1
            i += n
            if block and ob[i - n] in (0xc3, 0xc2, 0xe9, 0xeb):
                size = i
                break
        if not all(ob[q] == rb[q] for q in range(size) if not mask[q]):
            return False
        if ob[:2] == b'\xff\x25' and size <= 8:
            # an import thunk is all relocated field: the same thunk is one through a slot of the same import
            return self.import_at(o.pe, struct.unpack('<I', ob[2:6])[0]) == self.import_at(
                r.pe, struct.unpack('<I', rb[2:6])[0]) is not None
        return True

    def import_at(self, pe, slot):
        if not hasattr(pe, 'slot_names'):
            from pe_info import imports
            pe.slot_names = {int(f['iat'], 16): '%s!%s' % (d['dll'].lower(), f.get('name') or '#%d' % f.get('ordinal'))
                             for d in imports(pe.img) for f in d['functions']}
        return pe.slot_names.get(slot)

    def identity(self, i, T, t2, T2):
        """Why a reference that reaches other code is still the same declared function, or None: the runtime's
        own copy of a template or library function the original took from game code (the original's linker saw
        the game's COMDAT first), or code under a name a unit gives the original target (another compile of it)."""
        names = self.exact_name(t2)
        obj = self.r.object_at(t2) or ''
        runtime = obj.split(':')[0] in ('libcmt', 'libcpmt')
        caller_runtime = i is not None and self.it.rows[i][2] == 'library'
        if runtime and caller_runtime and self.it.rows[self.it.at(T)][2] == 'library':
            return 'runtime internals (the stock library on both sides; its layout is not compared)'
        if runtime and (caller_runtime or any('@std@@' in n for n in names)):
            return "the runtime's own copy (%s, %s) where the original reaches the game's" % (
                sorted(names)[0] if names else '?', obj)
        at_t = self.unit_names_at(T)
        adj_o, adj_r = self.adjustor(self.o.pe, T), self.adjustor(self.r.pe, t2)
        if adj_o is not None and adj_o == adj_r:
            return "an adjustor thunk with the same this-adjustment (%s), the decomp's own (%s)" % (
                adj_o, sorted(names)[0] if names else '?')
        if names & at_t:
            return 'other bytes under a name a unit gives this address (%s)' % sorted(names & at_t)[0]
        if T2 is not None and at_t & self.unit_names_at(T2):
            return 'the same declared function at another original address %s (%s)' % (
                hx(T2), sorted(at_t & self.unit_names_at(T2))[0])
        return None

    @staticmethod
    def adjustor(pe, a):
        """The this-adjustment of an adjustor thunk at a (`sub ecx, n` or `add ecx, n`, then `jmp`), or None."""
        b = pe.bytes_at(a, 12)
        if len(b) >= 4 and b[0] == 0x83 and b[1] in (0xe9, 0xc1) and b[3] == 0xe9:
            return ('-' if b[1] == 0xe9 else '+') + hx(b[2])
        if len(b) >= 7 and b[0] == 0x81 and b[1] in (0xe9, 0xc1) and b[6] == 0xe9:
            return ('-' if b[1] == 0xe9 else '+') + hx(struct.unpack('<I', b[2:6])[0])
        return None

    def unit_names_at(self, a):
        """Every name a unit binds to original address a, and the listed function's own."""
        if not hasattr(self, '_names_at'):
            self._names_at = collections.defaultdict(set)
            for n, at in self.o.unit_names.items():
                for x in at:
                    self._names_at[x].add(n)
            for x, (size, sym, unit) in self.o.listed.items():
                self._names_at[x].add(sym)
            for i in self.o.inventory['items']:          # the runtime's names for its sections (A1.3)
                if i['cls'] == 'library' and len(i.get('names', [])) == 1:
                    self._names_at[int(i['start'], 16)].add(i['names'][0])
        return self._names_at.get(a, set())

    def exact_name(self, va):
        """The map's names at exactly va."""
        i = bisect.bisect_left(self.r.row_starts, va)
        out = set()
        while i < len(self.r.rows) and self.r.rows[i][0] == va:
            out.add(self.r.rows[i][1])
            i += 1
        return out

    def align(self):
        """Read every reference of every mapped item in the relink; a target the map does not name is tried as a
        twin (same bytes at the same offset), which maps it and puts it in the queue in its turn."""
        o, it = self.o, self.it
        q = collections.deque(sorted(self.at_relink))
        done = set()
        counts = collections.Counter()
        while q:
            i = q.popleft()
            if i in done:
                continue
            done.add(i)
            d = o.out[i]
            if not d:
                continue
            for j, (site, how) in d.items():
                cls, why, t2 = self.edge(i, j, site, how)
                self.edge_class[(i, j)] = (cls, why, t2)
                counts[cls] += 1
                if j in self.at_relink and j not in done:
                    q.append(j)
        self.edge_counts = counts
        log('aligned: %d items mapped (%s), %d with object copies; edges %s; twin tests %s' % (
            len(self.at_relink), dict(collections.Counter(self.how.values())), len(self.objcopy), dict(counts),
            dict(self.twin_tests)))

    def edge(self, i, j, site, how):
        o, r, it = self.o, self.r, self.it
        s2 = self.relink_site(i, site)
        try:
            T = self.orig_target(site, how)
        except (DecodeError, TypeError):
            return 'X', 'the original reference could not be read', None
        t2, why = self.relink_value(s2, how)
        if t2 is None:
            return 'B', why, None
        if t2 == r.unreachable:
            return 'D', '_fnv_unreachable where the original has %s' % hx(T), t2
        if why == 'not relocated':
            return 'B', 'a number where the original has an address', t2
        if t2 == 0:
            return 'D', '0 where the original has %s' % hx(T), t2
        jrow = it.rows[j]
        off = T - jrow[0]
        if self.at_relink.get(j) == t2 - off:
            return 'OK', 'same', t2                              # also when /OPT:ICF folded j with another item
        code = jrow[2] in CODE_KINDS
        whole = off == 0 or jrow[2] in ('eh', 'eh_tail')
        j2, off2 = self.to_original(t2)
        if j2 is not None:
            if j2 == j and off2 == off:
                return 'OK', 'same', t2
            if code and whole and self.same_code(j, t2 - off, T, t2):
                self.twin_tests['other item, same bytes'] += 1
                return 'OK', 'another original item with the same bytes (%s, folded)' % hx(it.rows[j2][0]), t2
            if not code and self.same_data(T, t2, self.literal_size(t2, jrow[1] - T)):
                return 'OK', 'another original item with the same bytes (%s)' % hx(it.rows[j2][0] + off2), t2
            if j2 == j:
                return 'C', 'another offset in the same item', t2
            if code:
                why = self.identity(i, T, t2, it.rows[j2][0] + off2)
                if why:
                    return 'C', why, t2
            return 'C', 'another original item: %s' % hx(it.rows[j2][0] + off2), t2
        cand = t2 - off
        if code:
            if whole and self.same_code(j, cand, T, t2):
                self.twin_tests['twin'] += 1
                if j not in self.at_relink and off == 0:
                    self.put(j, cand, 'twin')
                return 'OK', 'twin', t2
            self.twin_tests['other bytes'] += 1
            why = self.identity(i, T, t2, None)
            if why:
                return 'C', why, t2
            names = self.exact_name(t2)
            return 'C', 'code of other bytes (%s)' % (sorted(names)[0] if names else r.name_at(t2) or '?'), t2
        # data the map does not name: an object's copy (vftables and tables are compared slot by slot below)
        self.objcopy[j].add(cand)
        self.stored_by[(j, cand)].append((i, site))
        if jrow[2] == 'vftable':
            return self.vftable_copy(j, cand, t2)
        return 'OK', 'object copy', t2

    def vftable_copy(self, j, cand, t2):
        """A reference that reaches a copy of vftable j other than the original's: its run and slots."""
        o, rpe, row = self.o, self.r.pe, self.it.rows[j]
        v = int(row[3], 16)
        n = (o.vft_runs[v] - v) // 4
        p = cand + v - row[0]
        run = 0
        while run < n and (p + 4 * run) in rpe.reloc_set and rpe.is_code(rpe.u32(p + 4 * run) or 0):
            run += 1
        if run < n:
            return 'A', "a copy of %d slots where the original's vftable has %d (relink %s)" % (run, n, hx(p)), t2
        bad = [k for k in range(n) if self.slot(o.pe.u32(v + 4 * k), p + 4 * k)[0] != 'OK']
        if bad:
            return 'C', 'a copy whose slots %s hold other code (relink %s)' % (bad[:6], hx(p)), t2
        return 'OK', 'object copy with the same slots', t2

    def literal_size(self, t2, extent):
        """The bytes a literal the relink names at t2 holds: a __real@ constant its own size, a string literal up
        to its terminator; anything else the original item's extent."""
        for n in self.exact_name(t2):
            m = re.match(r'^__real@([0-9a-f]+)$', n)
            if m:
                return len(m.group(1)) // 2
            if n.startswith('??_C@'):
                b = self.r.pe.bytes_at(t2, 256)
                return (b.find(b'\0') + 1) if b'\0' in b else extent
        return extent

    def same_data(self, T, t2, n):
        # equal bytes stand for the same item only where nothing writes them: in a writable section two zero-filled
        # variables are equal and still two storages
        s = self.o.pe.section(T)
        if s is None or s[3] != '.rdata':
            return False
        n = max(1, min(n, 64))
        ob, rb = self.o.pe.bytes_at(T, n), self.r.pe.bytes_at(t2, n)
        if len(ob) != n or len(rb) != n:
            return False
        for pe, base in ((self.o.pe, T), (self.r.pe, t2)):
            k = bisect.bisect_left(pe.relocs, base - 3)
            if k < len(pe.relocs) and pe.relocs[k] < base + n:
                return False                                    # pointers: compared as references, not bytes
        return ob == rb

    # -- slots of vftables and tables ----------------------------------------------------------------------------
    def compare_slots(self):
        """Every relocated code pointer of every reached vftable or table, against each relink copy: the copy with
        the original's layout, and the copies objects define under the name of the original's address."""
        o, r, it = self.o, self.r, self.it
        rpe = r.pe
        self.slot_counts = collections.Counter()
        self.copy_runs = {}
        for i, row in enumerate(it.rows):
            if row[2] not in ('vftable', 'data') or o.reach[i] is None:
                continue
            slots = []
            k = bisect.bisect_left(o.pe.relocs, row[0])
            while k < len(o.pe.relocs) and o.pe.relocs[k] < row[1]:
                site = o.pe.relocs[k]
                v = o.pe.u32(site)
                if v is not None and o.pe.is_code(v):
                    slots.append(site)
                k += 1
            if not slots:
                continue
            copies = []
            if i in self.at_relink:
                copies.append(self.at_relink[i])
            copies += sorted(self.objcopy.get(i, set()) - set(copies))
            if not copies:
                continue
            v0 = int(row[3], 16) if row[2] == 'vftable' else row[0]
            for c in copies:
                used = (c == self.at_relink.get(i)) or self.referenced(c + v0 - row[0], c + row[1] - row[0])
                run = 0
                if row[2] == 'vftable':
                    p = c + (v0 - row[0])
                    while (p + 4 * run) in rpe.reloc_set and rpe.is_code(rpe.u32(p + 4 * run) or 0):
                        run += 1
                    self.copy_runs[(i, c)] = run
                for site in slots:
                    s2 = c + site - row[0]
                    T = o.pe.u32(site)
                    cls, why, t2 = self.slot(T, s2)
                    if not used:
                        cls, why = 'unused ' + cls, why + '; a copy nothing in the relink points at'
                    self.slot_counts[(row[2], cls)] += 1
                    self.slot_findings[i].append((site, c, cls, why, t2))
        log('slots compared: %s' % dict(self.slot_counts))

    def slot(self, T, s2):
        """Class of a relink slot s2 that stands for an original slot holding code address T."""
        o, r, it, rpe = self.o, self.r, self.it, self.r.pe
        j = it.at(T)
        if s2 not in rpe.reloc_set:
            return 'A', 'the copy holds no pointer where the original has code (it is shorter)', rpe.u32(s2)
        t2 = rpe.u32(s2)
        if t2 == r.unreachable:
            return 'D', '_fnv_unreachable where the original has code', t2
        if t2 is None or not rpe.is_code(t2):
            return 'A', 'data where the original has code (the copy is shorter)', t2
        if j < 0:
            return 'X', 'the original slot points at no item', t2
        off = T - it.rows[j][0]
        if self.at_relink.get(j) == t2 - off:
            return 'OK', 'same', t2
        j2, off2 = self.to_original(t2)
        if j2 == j and off2 == off:
            return 'OK', 'same', t2
        if it.rows[j][2] in CODE_KINDS and off == 0 and self.same_code(j, t2):
            if j not in self.at_relink:
                self.put(j, t2, 'twin')
            return 'OK', 'twin' if j2 is None else 'the same bytes (folded with %s)' % hx(it.rows[j2][0]), t2
        why = self.identity(None, T, t2, it.rows[j2][0] + off2 if j2 is not None else None)
        if why:
            return 'C', why, t2
        names = self.exact_name(t2)
        if j2 is not None:
            return 'C', 'another original item: %s' % hx(it.rows[j2][0] + off2), t2
        return 'C', 'code of other bytes (%s)' % (sorted(names)[0] if names else r.name_at(t2) or '?'), t2

    def referenced(self, lo, hi):
        """Some relocated pointer of the relink points into [lo, hi)."""
        if not hasattr(self, '_rrefs'):
            rpe = self.r.pe
            self._rrefs = sorted({v for v in (rpe.u32(s) for s in rpe.relocs) if v is not None})
        k = bisect.bisect_left(self._rrefs, lo)
        return k < len(self._rrefs) and self._rrefs[k] < hi

    # -- traps ---------------------------------------------------------------------------------------------------
    def traps(self):
        """Every relocated pointer of the relink to _fnv_unreachable, with what the original has at that place."""
        o, r, it = self.o, self.r, self.it
        rpe = r.pe
        spans = []                      # relink copies of data items: (relink start, relink end, item)
        for i, c in self.at_relink.items():
            if it.rows[i][2] not in CODE_KINDS:
                spans.append((c, c + it.rows[i][1] - it.rows[i][0], i))
        for i, cs in self.objcopy.items():
            for c in cs:
                run = self.copy_runs.get((i, c), 0)
                lead = int(it.rows[i][3], 16) - it.rows[i][0] if it.rows[i][2] == 'vftable' else 0
                span = max(it.rows[i][1] - it.rows[i][0], 4 * run + lead)
                spans.append((c, c + span + 8, i))         # a trap the link put just past a short copy counts
        spans.sort()
        starts = [s[0] for s in spans]
        self.trap_rows = []
        for s2 in rpe.relocs:
            if rpe.u32(s2) != r.unreachable:
                continue
            k = bisect.bisect_right(starts, s2) - 1
            hit = None
            while k >= 0 and k > bisect.bisect_right(starts, s2) - 16:
                if spans[k][0] <= s2 < spans[k][1] and (hit is None or spans[k][0] > hit[0]):
                    hit = spans[k]
                k -= 1
            if hit is None:
                self.trap_rows.append((s2, None, None, 'no original place known'))
                continue
            i = hit[2]
            ot = it.rows[i][0] + s2 - hit[0]
            v = o.pe.u32(ot)
            used = self.referenced(hit[0], hit[1])
            if ot < it.rows[i][1] and ot in o.pe.reloc_set and v is not None and o.pe.is_code(v):
                self.trap_rows.append((s2, ot, i, 'the original has code there (%s)%s' % (
                    hx(v), '' if used else '; a copy nothing points at')))
            else:
                self.trap_rows.append((s2, ot, i, 'past the original item'))
        log('traps: %d references to _fnv_unreachable (%s)' % (
            len(self.trap_rows), dict(collections.Counter(w.split(' (')[0] for s, ot, i, w in self.trap_rows))))

    def mapped(self, i):
        return i in self.at_relink or bool(self.objcopy.get(i))


# ---------------------------------------------------------------------------------------------------------------
# Classing every item the original has

SPEC_KIND = {'listed': 'function', 'eh_tail': 'function', 'eh': 'function', 'library': 'function',
             'initializer': 'function', 'atexit': 'function', 'unknown': 'function', 'import-thunk': 'function',
             'third-party': 'function', 'ghidra': 'function', 'vftable': 'vftable', 'rtti': 'rtti', 'iat': 'iat',
             'inittab': 'inittab', 'tls': 'tls', 'data': 'data'}
RANK = {'OK': 0, 'B': 1, 'C': 2, 'F': 3, 'A': 4, 'D': 5}


class Report:
    """One row per original item (functions, code pieces, vftables, tables, IAT slots, initialiser tables) and
    the counts. Severity: stop = a place the original's run-time reach goes through (the strict walk) where the
    relink reads or calls something else; note = everything else."""

    def __init__(self, o, r, c):
        self.o, self.r, self.c = o, r, c
        self.it = o.items
        self.rows = []
        self.frontiers = collections.Counter()
        t0 = time.time()
        # the built objects' nonzero addends (tools/image_diff/reach_records.py): which differing data references
        # keep the original's symbol + addend
        self.addend_recs, self.addend_counts = {}, {}
        try:
            import reach_records
            res = reach_records.addends(o, r)
            self.addend_counts = res['counts']
            self.addend_recs = {int(x['site'], 16): x for x in res['other']}
        except Exception as e:                          # the objects are the user's build; without them, skip
            log('addend records not read: %s' % e)
        self.addend_by_function = collections.defaultdict(list)
        for x in self.addend_recs.values():
            self.addend_by_function[int(x['function'], 16)].append(x)
        self.inittab_rows()             # first: it finds the runtime's initialisers by their bytes
        self.code_rows()
        self.table_rows()
        self.iat_rows()
        self.counts = collections.Counter(x['class'] for x in self.rows)
        self.acceptance = self.acceptance_checks()
        log('report: %d rows %s (%.0f s)' % (len(self.rows), dict(self.counts), time.time() - t0))

    def acceptance_checks(self):
        """Spec acceptance 1, as this method sees it: the four fixed stops."""
        o, r, c, it = self.o, self.r, self.c, self.it
        out = {}
        # s_TaskletManager: every reference into the original's 0x878 bytes reaches one relink storage at the
        # same offset
        at = sorted(a for n, s in o.unit_names.items() if n.startswith('?s_TaskletManager@') for a in s
                    if o.pe.in_data(a))
        if at:
            a = at[0]
            seen = collections.Counter()
            for s0, d in enumerate(o.out):
                if not d or s0 not in c.at_relink:
                    continue
                for j, (site, how) in d.items():
                    row = it.rows[j]
                    if not (a <= row[0] < a + 0x878 or row[0] <= a < row[1]):
                        continue
                    T = c.orig_target(site, how)
                    if not (a <= T < a + 0x878):
                        continue
                    t2 = c.relink_value(c.relink_site(s0, site), how)[0]
                    seen[(t2 - (T - a)) if t2 is not None else None] += 1
            here = r.here(a)
            span = r.here(a + 0x877)
            out['s_TaskletManager'] = dict(address=hx(a), references=sum(seen.values()),
                                           relink_storages=[hx(x) if x is not None else None for x in seen],
                                           whole_0x878_in_one_island=bool(here[0] and span[0] and
                                                                          span[0] - here[0] == 0x877))
        # hkpBvTreeStreamAgent: every relink copy of the 14-slot vftable and who stores it
        v = 0x010ce838
        i = it.at(v)
        copies = []
        for cc in sorted(set(c.objcopy.get(i, ())) | ({c.at_relink[i]} if i in c.at_relink else set())):
            fs = [kl for site, c2, kl, why, t2 in c.slot_findings.get(i, ()) if c2 == cc]
            copies.append(dict(copy=hx(cc + v - it.rows[i][0]), slots=c.copy_runs.get((i, cc)),
                               classes=dict(collections.Counter(fs))))
        out['hkpBvTreeStreamAgent'] = copies
        # the descriptor at 0x01183fd0: the relink storages every reference from a mapped item reaches
        j = it.at(0x01183fd0)
        targets = collections.Counter()
        for (s0, j2), (kl, why, t2) in c.edge_class.items():
            if j2 == j and t2 is not None:
                targets[(hx(t2), kl)] += 1
        out['descriptor_01183fd0'] = {'%s %s' % k: n for k, n in targets.items()}
        # every relocated pointer of the original's code to a slot past the first of a vftable run: the relink's
        # copy of that reference reaches the same slot of a copy of that vftable, inside the copy's run
        inside = collections.Counter()
        tv = sorted((int(row[3], 16), k) for k, row in enumerate(it.rows) if row[2] == 'vftable')
        tvs = [x[0] for x in tv]
        for site in o.pe.relocs:
            if not o.pe.is_code(site):
                continue
            T = o.pe.u32(site)
            k = bisect.bisect_right(tvs, T) - 1
            if k < 0:
                continue
            v, j = tv[k]
            if not (v < T < it.rows[j][1]):
                continue
            s0 = it.at(site)
            if s0 not in c.at_relink:
                inside['in code the relink has no copy of'] += 1
                continue
            t2 = c.relink_value(c.relink_site(s0, site), 'pointer')[0]
            ok = False
            for cc in set(c.objcopy.get(j, ())) | ({c.at_relink[j]} if j in c.at_relink else set()):
                p = cc + v - it.rows[j][0]
                run = c.copy_runs.get((j, cc), 0)
                if t2 == p + (T - v) and (T - v) // 4 < run:
                    ok = True
            inside['the same slot, inside the copy' if ok else 'elsewhere'] += 1
        out['code_references_to_vftable_slots_past_the_first'] = dict(inside)
        return out

    def name_of(self, i):
        row = self.it.rows[i]
        if row[2] == 'vftable':
            return self.vftable_name(int(row[3], 16))
        return row[3] if row[3] else None

    def vftable_name(self, v):
        """The class from the original's RTTI (its type descriptor's decorated name), else a unit's ??_7 name."""
        o = self.o
        col = o.locator_of.get(v)
        if col:
            td = o.pe.u32(col + 12)
            if td:
                b = o.pe.bytes_at(td + 8, 160).split(b'\0')[0].decode('latin-1')
                if b:
                    return "vftable of %s" % b
        for n in self.c.unit_names_at(v):
            if n.startswith('??_7'):
                return n
        return 'vftable %s' % hx(v)

    def unit_of(self, i):
        row = self.it.rows[i]
        if row[2] == 'listed':
            return row[4]
        if row[2] == 'eh_tail':
            return row[4]
        return None

    def add(self, i, cls, detail, severity, relink_addr=None, relink_size=None, orig=None, kind=None, name=None,
            extra=None):
        row = self.it.rows[i]
        a = orig if orig is not None else (int(row[3], 16) if row[2] == 'vftable' else row[0])
        self.rows.append(dict(orig=hx(a), name=name or self.name_of(i), kind=kind or SPEC_KIND.get(row[2], 'data'),
                              unit=self.unit_of(i), orig_size=row[1] - (a if row[2] == 'vftable' else row[0]),
                              relink_addr=hx(relink_addr) if relink_addr is not None else None,
                              relink_size=relink_size, **{'class': cls}, detail=detail, severity=severity,
                              **(extra or {})))

    def root_live(self, i):
        """The gate's keys for an F item: `root`, the kind of reference by which the original's walk reaches it
        (entry or inittab: it is that root's own target; vftable or table: a slot; direct: a call, a jump or an
        address in code), and `live`, true when the strict walk from the entry point and the initialiser tables
        reaches it, false when only a vftable or table root does."""
        o, it = self.o, self.it
        live = bool(o.strict[i])
        chain = o.path(i)
        if len(chain) <= 1:
            kind = o.root_list[o.reach[i][0]][0] if o.reach[i] else ''
            root = ('entry' if kind == 'entry' else 'inittab' if kind.startswith('initialiser') else
                    'vftable' if kind == 'vftable slot' else 'table' if kind == 'table slot' else 'direct')
        else:
            src = it.rows[chain[-2][0]][2]
            root = ('vftable' if src == 'vftable' else 'inittab' if src == 'inittab' else
                    'direct' if src in CODE_KINDS else 'table')
        return dict(root=root, live=live)

    def where(self, i):
        """'strict' when the original's walk from its entry point and initialiser tables reaches item i."""
        o = self.o
        if o.reach[i] is None:
            return 'dead'
        return 'strict' if o.strict[i] else 'slot'

    def root_text(self, i):
        o, it = self.o, self.it
        ri = o.reach[i][0]
        kind, slot, t = o.root_list[ri]
        return '%s%s' % (kind, ' ' + hx(slot) if slot is not None else '')

    def frontier(self, i):
        """The first edge on the original's walk to item i that leaves what the relink has, and its class."""
        o, c, it = self.o, self.c, self.it
        chain = o.path(i)
        k = 0                                           # from the root: the first item the relink lacks
        while k < len(chain) and (c.mapped(chain[k][0]) or self.eh_present(chain[k][0])):
            k += 1
        if k == 0:
            return None, chain[0] if chain else None, 'its root is absent'
        if k >= len(chain):
            return None, None, 'the whole walk is present'
        par = chain[k - 1][0]
        head, site, how = chain[k]
        cls = c.edge_class.get((par, head))
        if cls is None:
            for s2, cc, kl, why, t2 in c.slot_findings.get(par, ()):
                if s2 == site:
                    cls = (kl, why, t2)
                    break
        return par, (head, site, how), cls

    def eh_present(self, i):
        row = self.it.rows[i]
        if row[2] not in ('eh', 'eh_tail'):
            return False
        p = self.o.parent_of.get(row[0])
        if p is None:
            return False
        j = self.it.by_start.get(p, -1)
        return j >= 0 and self.c.mapped(j)

    def code_rows(self):
        o, r, c, it = self.o, self.r, self.c, self.it
        for i, row in enumerate(it.rows):
            if row[2] not in CODE_KINDS:
                continue
            w = self.where(i)
            here = c.at_relink.get(i)
            if w == 'dead':
                if here is not None:
                    self.add(i, 'OK', 'the original cannot reach it; the relink has it (%s)' % c.how[i], 'note', here,
                             row[1] - row[0])
                else:
                    self.add(i, 'OK', 'the original cannot reach it either (dead in the original); absent', 'note')
                continue
            if here is None and not c.objcopy.get(i):
                if self.eh_present(i):
                    self.add(i, 'OK', "an EH piece of a function the relink has (the object's own EH)", 'note')
                    continue
                if row[2] == 'listed' and row[0] in RUNTIME_OWNED:
                    self.add(i, 'OK', "runtime code the link gives to libcmt (docs/link.md)", 'note')
                    continue
                if row[2] == 'library':
                    srcs = [s for s, site, how in (o.inn[i] or []) if o.reach[s] is not None]
                    if all(it.rows[s][2] in ('library', 'inittab') for s in srcs):
                        self.add(i, 'OK', 'runtime internals: reached only by runtime code or its initialiser '
                                 'entry (the stock library on both sides)', 'note')
                        continue
                par, head, cls = self.frontier(i)
                self.f_row(i, w, par, head, cls)
                continue
            # present: the worst of its references, and every place of it where the built object's symbol + addend
            # reaches an original address the relink has no storage for (reach_records.py; the edge comparison reads
            # one place per pair of items)
            worst, ex, n, ex_T = 'OK', None, 0, None
            for rec in self.addend_by_function.get(row[0], ()):
                if 'no storage' in rec.get('why', ''):
                    j = it.at(int(rec['original_field'], 16))
                    if j >= 0 and RANK['A'] > RANK.get(worst, 0) and here is not None:
                        site = int(rec['site'], 16)
                        worst, ex_T = 'A', int(rec['original_field'], 16)
                        ex = (site, j, ('A', "the relink has no storage at the original's %s: %s %+d is kept and "
                              "lands past the end of that symbol's globals.obj storage" % (
                                  rec['original_field'], rec['symbol'], rec['addend']),
                              r.pe.u32(here + site - row[0])))
                    n += 1
            for j, (site, how) in (o.out[i] or {}).items():
                e = c.edge_class.get((i, j))
                if e is None or e[0] == 'OK':
                    continue
                rec = self.addend_recs.get(site)
                if rec and e[0] == 'C' and 'biased base' in rec.get('why', ''):
                    continue                    # symbol + addend kept: an indexed base outside the symbol, in both
                if rec and e[0] == 'C' and 'no storage' in rec.get('why', ''):
                    e = ('A', "the relink has no storage at the original's %s: %s %+d is kept and lands in the next "
                         "storage" % (rec['original_field'], rec['symbol'], rec['addend']), e[2])
                    c.edge_class[(i, j)] = e
                n += 1
                if RANK.get(e[0], 1) > RANK.get(worst, 0):
                    worst, ex, ex_T = e[0], (site, j, e), None
            if worst == 'OK':
                self.add(i, 'OK', 'the same references (%s)' % c.how.get(i, 'object copy'), 'note', here,
                         row[1] - row[0])
                continue
            site, j, (cls, why, t2) = ex
            sev = self.severity(cls, why, w)
            binds = ''
            if cls == 'C' and sev == 'stop' and t2:
                for nm in sorted(c.exact_name(t2)):
                    at = sorted(o.unit_names.get(nm, ()))
                    if at:
                        binds = '; units bind %s to %s' % (nm, ', '.join(hx(x) for x in at[:4]))
                        break
            T = ex_T if ex_T is not None else (c.orig_target(*o.out[i][j]) if j in (o.out[i] or {}) else it.rows[j][0])
            self.add(i, cls, '%d reference(s) differ; e.g. at %s the original reaches %s (%s), the relink %s %s: %s%s' % (
                n, hx(site), hx(T or it.rows[j][0]), (self.name_of(j) or '')[:60],
                hx(t2 or 0), (r.name_at(t2) or '')[:60] if t2 else '', why, binds), sev, here, row[1] - row[0])

    def severity(self, cls, why, w):
        if w != 'strict':
            return 'note'
        if cls in ('A', 'D'):
            return 'stop'
        if cls == 'C' and ('code of other bytes' in why or 'another original item' in why):
            return 'stop'
        return 'note'

    def f_row(self, i, w, par, head, cls):
        o, r, it = self.o, self.r, self.it
        row = it.rows[i]
        root = self.root_text(i)
        thunk = row[2] in ('listed', 'import-thunk') and o.pe.bytes_at(row[0], 2) == b'\xff\x25'
        if thunk:
            self.frontiers['import thunk listed as a function'] += 1
            self.add(i, 'F', 'an import thunk; the relink calls its import library thunk for the same import '
                     '(reached by %s)' % root, 'note', extra=self.root_live(i))
            return
        if w == 'slot':
            self.frontiers['reached only as a %s nothing reachable stores' % root.split(' 0x')[0]] += 1
            self.add(i, 'F', 'reached only by %s; the original has no strict path to it, the relink lacks it' % root,
                     'note', extra=self.root_live(i))
            return
        if par is None:
            self.frontiers['root absent'] += 1
            self.add(i, 'F', 'reached by %s; %s' % (root, cls), 'note', extra=self.root_live(i))
            return
        h, site, how = head
        prow = it.rows[par]
        kl = cls[0] if cls else '?'
        why = cls[1] if cls else 'no reading of that reference'
        sev = 'stop' if kl in ('A', 'D') or (kl == 'C' and ('code of other bytes' in why or 'another original item' in why)) else 'note'
        if it.rows[h][2] == 'library' and prow[2] != 'listed':
            sev, why = 'note', why + '; runtime internals (the stock library on both sides)'
        key = '%s %s -> %s by %s: %s' % (kl, prow[2], it.rows[h][2], how, why.split(' (')[0].split(':')[0][:60])
        self.frontiers[key] += 1
        self.add(i, 'F', 'reached by %s; the walk leaves the relink at %s %s (%s) -> %s by %s: %s %s' % (
            root, prow[2], hx(prow[0] if prow[2] != 'vftable' else int(prow[3], 16)), (self.name_of(par) or '')[:50],
            hx(it.rows[h][0]), how, kl, why), sev, extra=self.root_live(i))

    def table_rows(self):
        """Vftables and tables (data holding code pointers) the original reaches: their relink copies."""
        o, r, c, it = self.o, self.r, self.c, self.it
        self.vft_summary = collections.Counter()
        eh_items = {it.at(s) for s in o.eh_data_slots} | set(o.scope_tables)
        self.eh_metadata_items = len(eh_items)
        into = collections.defaultdict(list)            # data item -> [(mapped item, original site, relink value)]
        for (s, j), (kl, why, t2) in c.edge_class.items():
            if t2 is not None:
                into[j].append((s, (o.out[s] or {}).get(j, (None,))[0], t2))
        for i, row in enumerate(it.rows):
            if row[2] not in ('vftable', 'data'):
                continue
            if i in eh_items:
                continue                # compiler EH metadata: the relink's objects compile their own, with the code
            slots = c.slot_findings.get(i)
            if row[2] == 'data' and not slots and not self.has_code_pointers(i):
                continue
            w = self.where(i)
            v = int(row[3], 16) if row[2] == 'vftable' else row[0]
            kind = 'vftable' if row[2] == 'vftable' else 'table'
            no_rtti = row[2] == 'vftable' and v not in o.locator_of
            if w == 'dead':
                self.add(i, 'OK', 'the original cannot reach it (no reachable code stores it)', 'note', kind=kind)
                continue
            copies = sorted(set(c.objcopy.get(i, ())) | ({c.at_relink[i]} if i in c.at_relink else set()))
            if not copies:
                stored = [s for s, site, how in (o.inn[i] or []) if c.mapped(s) and o.reach[s] is not None]
                if row[2] == 'data' and not stored:
                    continue                    # a table only data reaches, with no relink copy found: not judged
                self.add(i, 'F', 'no relink copy found%s' % (
                    '; stored by %d mapped item(s), e.g. %s' % (len(stored), hx(it.rows[stored[0]][0])) if stored else ''),
                    'stop' if (stored and w == 'strict') else 'note', kind=kind, extra=self.root_live(i))
                continue
            worst, detail, sev, raddr = 'OK', None, 'note', copies[0] + (v - row[0])
            for cc in copies:
                users = [(s, site) for s, site, t2 in into.get(i, ()) if cc <= t2 < cc + row[1] - row[0]]
                mapped_users = [(s, site) for s, site in users if o.reach[s] is not None]
                game_users = [(s, site) for s, site in mapped_users if it.rows[s][2] != 'library']
                primary = cc == c.at_relink.get(i)
                fs = [(site, kl, why) for site, c2, kl, why, t2 in slots or () if c2 == cc and kl not in ('OK',)
                      and not kl.startswith('unused')]
                if not fs:
                    continue
                kl = max((f[1] for f in fs), key=lambda k: RANK.get(k, 1))
                run = c.copy_runs.get((i, cc))
                n = (o.vft_runs[v] - v) // 4 if row[2] == 'vftable' else None
                who = ('stored by %s' % ', '.join('%s at %s' % (hx(it.rows[s][0]), hx(site)) for s, site in mapped_users[:3])
                       if mapped_users else ('the copy with the original layout' if primary else
                                             'referenced only by code without an original place'))
                d = 'relink copy %s (%s): %s%s; %d slot(s) differ, e.g. %s: %s; %s' % (
                    hx(cc + v - row[0]), r.object_at(cc + v - row[0]) or '?',
                    ('%d of %d slots' % (run, n)) if n is not None else 'table', '' if not no_rtti else ', no RTTI locator',
                    len(fs), hx(fs[0][0]), fs[0][2], who)
                stop_why = kl in ('A', 'D') or (kl == 'C' and any(
                    'code of other bytes' in f[2] or 'another original item' in f[2] for f in fs))
                s2 = 'stop' if (w == 'strict' and (game_users or (primary and not mapped_users)) and stop_why) else 'note'
                if RANK.get(kl, 1) > RANK.get(worst, 0) or (RANK.get(kl, 1) == RANK.get(worst, 0) and s2 == 'stop'):
                    worst, detail, sev, raddr = kl, d, s2, cc + v - row[0]
            if worst == 'OK':
                if no_rtti:
                    self.add(i, 'D', 'no RTTI locator at slot -1 in the original (a class compiled without RTTI); '
                             'the slots read the same in the relink', 'debt', raddr, kind=kind)
                else:
                    self.add(i, 'OK', 'every slot the same in %d relink cop%s' % (len(copies), 'y' if len(copies) == 1
                                                                                     else 'ies'), 'note', raddr, kind=kind)
                continue
            self.vft_summary[(kind, worst, sev)] += 1
            self.add(i, worst, detail, sev, raddr, kind=kind)

    def has_code_pointers(self, i):
        o = self.o
        row = self.it.rows[i]
        k = bisect.bisect_left(o.pe.relocs, row[0])
        while k < len(o.pe.relocs) and o.pe.relocs[k] < row[1]:
            v = o.pe.u32(o.pe.relocs[k])
            if v is not None and o.pe.is_code(v):
                return True
            k += 1
        return False

    def iat_rows(self):
        from pe_info import imports
        o, r, it = self.o, self.r, self.it
        rel = {(d['dll'].lower(), f.get('name') or '#%d' % f.get('ordinal')) for d in imports(r.pe.img)
               for f in d['functions']}
        for d in imports(o.pe.img):
            for f in d['functions']:
                a = int(f['iat'], 16)
                i = it.at(a)
                key = (d['dll'].lower(), f.get('name') or '#%d' % f.get('ordinal'))
                name = '%s!%s' % (d['dll'], key[1])
                w = self.where(i) if i >= 0 else 'dead'
                if key in rel:
                    self.add(i, 'OK', 'imported by the relink', 'note', kind='iat', name=name, orig=a)
                elif w == 'dead':
                    callers = sorted({hx(it.rows[s][0]) + ' ' + (self.name_of(s) or '')[:40]
                                      for s, site, how in (o.inn[i] or [])})
                    self.add(i, 'OK', 'dead in both: not imported by the relink; the original uses it only from code '
                             'it cannot reach: %s' % ', '.join(callers[:4]), 'note', kind='iat', name=name, orig=a)
                else:
                    self.add(i, 'D', 'not imported by the relink; reached in the original (%s)' % self.root_text(i),
                             'stop' if w == 'strict' else 'note', kind='iat', name=name, orig=a)

    def inittab_rows(self):
        """Each initialiser table entry: its function is in the relink and the relink's table points at it."""
        o, r, c, it = self.o, self.r, self.c, self.it
        rpe = r.pe
        lo = r.names.get('___xc_a', [(None,)])[0][0]
        hi = r.names.get('___xc_z', [(None,)])[0][0]
        entries = set()
        for name_a, name_z in (('___xc_a', '___xc_z'), ('___xi_a', '___xi_z'), ('___xp_a', '___xp_z'),
                               ('___xt_a', '___xt_z')):
            a = r.names.get(name_a, [(None,)])[0][0]
            z = r.names.get(name_z, [(None,)])[0][0]
            if a is None or z is None:
                continue
            for p in range(a, z + 4, 4):
                if p in rpe.reloc_set:
                    entries.add(rpe.u32(p))
        self.inittab = collections.Counter()
        loose = [e for e in entries if e is not None and c.to_original(e)[0] is None]   # the runtime's initialisers
        for kind, (s, e) in o.init_tables.items():
            i = it.at(s)
            bad = []
            for p in range(s, e + 4, 4):
                v = o.pe.u32(p)
                if not v or p not in o.pe.reloc_set:
                    continue
                j = it.at(v)
                here = c.at_relink.get(j) if j >= 0 else None
                if here is None and j >= 0 and it.rows[j][2] == 'library':
                    hit = next((x for x in loose if c.same_code(j, x - (v - it.rows[j][0]))), None)
                    if hit is not None:
                        c.put(j, hit - (v - it.rows[j][0]), 'twin')
                        self.inittab['entry present (a runtime initialiser, found by its bytes)'] += 1
                        continue
                if here is None:
                    self.inittab['entry whose function the relink lacks'] += 1
                    bad.append((p, v, 'function absent'))
                elif here + v - it.rows[j][0] not in entries:
                    self.inittab["function present, not in the relink's tables"] += 1
                    bad.append((p, v, 'not in the relink tables'))
                else:
                    self.inittab['entry present'] += 1
            if bad:
                self.add(i, 'D', '%d entr%s of the %s table not run by the relink, e.g. slot %s -> %s: %s' % (
                    len(bad), 'y' if len(bad) == 1 else 'ies', kind, hx(bad[0][0]), hx(bad[0][1]), bad[0][2]),
                    'stop', kind='inittab', name=kind, orig=s)
            else:
                self.add(i, 'OK', 'every entry of the %s table is in the relink tables' % kind, 'note',
                         kind='inittab', name=kind, orig=s)


def snapshot_info(snapshot):
    info = dict(commit=None, relink_sha256=None, image_sha256=None)
    with open(os.path.join(snapshot, 'SNAPSHOT.txt'), encoding='utf-8') as f:
        for line in f:
            m = re.search(r'last changed in commit: (\w+)', line)
            if m:
                info['commit'] = m.group(1)
            m = re.match(r'sha256 relink: ([0-9a-f]{64})', line)
            if m:
                info['relink_sha256'] = m.group(1)
            m = re.match(r'sha256 original .*: ([0-9a-f]{64})', line)
            if m:
                info['image_sha256'] = m.group(1)
    return info


def stage1(o, r):
    """The gate: the original's graph and the listed functions the relink does not have, with the reason."""
    it = o.items
    listed_present = set(r.listed_here)
    missing = [a for a in o.listed if a not in listed_present and a not in RUNTIME_OWNED]
    dead = [a for a in missing if o.reach[it.by_start[a]] is None]
    present_dead = [a for a in o.listed if a in listed_present and o.reach[it.by_start[a]] is None]
    return dict(listed=len(o.listed), listed_rows=o.listed_rows, runtime_owned=len(RUNTIME_OWNED),
                listed_in_map=len(listed_present), missing=len(missing),
                missing_dead_in_original=len(dead), missing_bytes_dead=sum(o.listed[a][0] for a in dead),
                missing_reached_in_original=len(missing) - len(dead),
                present_but_dead_in_original=len(present_dead))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--stage', type=int, default=2, help='1: the graph and the gate numbers; 2: the comparison '
                    'and the JSON (default)')
    ap.add_argument('--snapshot', default=SNAPSHOT)
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--cache', default=os.environ.get('REACH_CACHE', os.path.join(ROOT, 'tools', 'out')),
                    help='where the decoded branches are cached (scratch; gitignored under tools/out)')
    ap.add_argument('--coarse', action='store_true', help='data items end at names only, not at every relocation '
                    'target (an over-approximation of what data reaches; for comparison)')
    ap.add_argument('--ghidra-export', default=GHIDRA_EXPORT if os.path.isdir(GHIDRA_EXPORT) else None,
                    help="W3's export of the original analysed as Visual Studio code (default when present; "
                    "'none' for A1.3's ghidra_functions.json)")
    ap.add_argument('--ghidra-refs', action='store_true', help="also add Ghidra's memory references (refs.tsv) "
                    'that the relocations and the decoded branches do not give as edges')
    ap.add_argument('--out', default=OUT)
    args = ap.parse_args()
    export = None if args.ghidra_export in (None, 'none') else args.ghidra_export
    o = Original(args.image, args.cache, args.snapshot, fine=not args.coarse, ghidra_export=export,
                 ghidra_refs=args.ghidra_refs)
    o.walk()
    graph = dict(ghidra=export or 'A1.3 tools/out/ghidra_functions.json', decode=o.decode_stats,
                 references=dict(o.edge_raw), item_edges=dict(o.edge_counts), roots=dict(o.root_counts),
                 not_roots=dict(o.not_roots), funcinfos=o.funcinfos, scope_tables=len(o.scope_tables),
                 pointers_to_no_item=o.outside,
                 ghidra_references={' '.join(k): v for k, v in sorted(o.ghidra_ref_stats.items())}, **o.stats())
    r = Relink(args.snapshot, o)
    gate = stage1(o, r)
    print(json.dumps(dict(graph=graph, gate=gate), indent=1))
    if args.stage < 2:
        return 0
    c = Compare(o, r)
    rep = Report(o, r, c)
    counts = {k: rep.counts.get(k, 0) for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')}
    out = dict(method='reach', snapshot=snapshot_info(args.snapshot), counts=counts,
               items=sorted(rep.rows, key=lambda x: (x['orig'], x['kind'])))
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8', newline='') as f:
        json.dump(out, f, indent=None, separators=(',', ':'))
        f.write('\n')
    sev = collections.Counter((x['class'], x['kind'], x['severity']) for x in rep.rows if x['class'] != 'OK')
    print(json.dumps(dict(counts=counts, by_class_kind_severity={' '.join(k): v for k, v in sorted(sev.items())},
                          frontiers=dict(rep.frontiers.most_common()), inittab=dict(rep.inittab),
                          vftables_and_tables=({' '.join(k): v for k, v in sorted(rep.vft_summary.items())}),
                          edges=dict(c.edge_counts), slots={' '.join(k): v for k, v in sorted(c.slot_counts.items())},
                          twin_tests=dict(c.twin_tests), acceptance=rep.acceptance,
                          traps=dict(collections.Counter(w.split(' (')[0] for s, ot, i, w in c.trap_rows))), indent=1))
    log('wrote %s (%d items)' % (args.out, len(rep.rows)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
