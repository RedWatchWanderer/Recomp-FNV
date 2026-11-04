#!/usr/bin/env python3
"""Static check W2 "symbols" (docs/image_diff/spec.md): what the decomp declares against what the original has.

The method is the declared sizes. Every data symbol every built object defines has a declared extent (its COFF
symbol and section: the bytes up to the next symbol of its section, a string up to its terminator, a fundamental
type at its size). The recipe binds most of them to an original address (the unit's `symbols` map in
fnv_decomp/build/units.json, else the one address every unit agrees on, else a DAT_ name that spells it). The
original's item at that address runs to the next address the original is known to start something at: an address
any unit names, a target of the original's own base relocations, a complete-object locator slot before a vftable, a
section or directory edge. A declaration shorter than that is class A in the spec's terms; whether the relink still
lays it out short is read off the snapshot's link map (stage 2).

Stage 1 (the gate) measures and lists; it classifies nothing yet:
  - one row per (object, defined data symbol): unit, name, storage, section kind, COMDAT, declared extent, the
    original address and where it comes from, the original's region and extent there;
  - coverage counts: rows with an address (by source), without one (by reason), names the objects only reference
    (declared size unknown: a COFF reference carries no size);
  - the four cases milestone 2 found by launches, read off the raw table with their numbers.

Inputs, all read-only: the recipe (through the fnv_decomp junction), the objects tools/build_objs.py built
(C:/fnv-toolchain/obj, objs.json says which unit each is), the original image, the snapshot of the link
(C:/fnv-toolchain/image_diff/snapshot). Outputs: tools/out/image_diff_symbols_table.json (stage 1's table) and,
from stage 2 on, tools/out/image_diff_symbols.json (the spec's format). Addresses, sizes and names only: nothing
of the game's bytes is written. Python 3.8, standard library.

usage: python tools/image_diff/symbols.py [--stage 1] [--units ...] [--objs ...] [--image ...] [--snapshot ...]
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import coff_lib                     # noqa: E402  (the COFF parser the other tools use)
from out_of_scope import Program    # noqa: E402  (the PE reader: sections, base relocations, IAT)

TOOLCHAIN = 'C:/fnv-toolchain'
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
OBJS = TOOLCHAIN + '/obj'
SNAPSHOT = TOOLCHAIN + '/image_diff/snapshot'
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OUT = os.path.join(ROOT, 'tools', 'out')

MEM_WRITE = 0x80000000
DATA_REGIONS = ('rdata', 'data', 'bss', 'tls', 'const')
# A Ghidra-style name spells its own address (DAT_xxxxxxxx), also inside a namespace (?DAT_01183fec@fnv_00434620@@3DA)
DAT_NAME = re.compile(r'^(?:__imp_)?[?_]?DAT_([0-9a-f]{8})(?:@|$)')
STRING = re.compile(r'^(\$SG\d+$|\?\?_C@)')
# sizeof a fundamental type from a mangled variable name (?name@scope@@3<type>...); MSVC mangles a global array as a
# pointer to its element, so pointers say nothing about the extent and are left out
FUNDAMENTAL = {'C': 1, 'D': 1, 'E': 1, 'F': 2, 'G': 2, 'H': 4, 'I': 4, 'J': 4, 'K': 4, 'M': 4, 'N': 8, 'O': 8,
               '_N': 1, '_J': 8, '_K': 8, '_W': 2, 'W4': 4}
MANGLED_VARIABLE = re.compile(r'@@[0-3](_[NJKW]|W4|[C-O])')
LOCAL_STATIC = re.compile(r'@\?[0-9A-P]+@?\?\?')     # ?name@?1??Function@@...: a function-local static
EH_RECORD = re.compile(r'^(__ehfuncinfo\$|__unwindtable\$|__tryblocktable\$|__catchsym\$|__TI\d|__CTA\d|__CT\?\?|'
                       r'__ehhandler\$|__unwindfunclet\$)')


def hx(a):
    return None if a is None else '0x%08x' % a


def mangled_size(name):
    m = MANGLED_VARIABLE.search(name) if name.startswith('?') else None
    return FUNDAMENTAL.get(m.group(1)) if m else None


def section_kind(sec):
    if sec.flags & (coff_lib.IMAGE_SCN_LNK_INFO | coff_lib.IMAGE_SCN_LNK_REMOVE) or sec.name.startswith('.debug'):
        return 'other'
    if sec.name.startswith('.tls'):
        return 'tls'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_CODE:
        return 'code'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
        return 'bss'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_INITIALIZED_DATA:
        return 'data' if sec.flags & MEM_WRITE else 'rdata'
    return 'other'


def what_kind(name, storage, comdat):
    """What a declaration is, from its name: (the spec's kind, a finer word for the tables)."""
    if name.startswith('??_7'):
        return 'vftable', 'vftable'
    if name.startswith('??_R0'):
        return 'descriptor', 'type descriptor'
    if name.startswith('??_R'):
        return 'rtti', 'RTTI record'
    if STRING.match(name):
        return 'string', 'string literal'
    if name.startswith(('__real@', '__xmm@', '__mask@')):
        return 'data', 'constant'
    if EH_RECORD.match(name):
        return 'table', 'EH record'
    if name.startswith('??_B'):
        return 'static', 'guard flag'
    if LOCAL_STATIC.search(name):
        return 'static', 'static of an inline function' if storage == 2 else 'function-local static'
    if storage == 2 and comdat and '?$' in name:
        return 'static', 'template static member'
    if storage == 3:
        return 'static', 'static variable'
    return 'data', 'variable'


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# -- the recipe ------------------------------------------------------------------------------------------------------
class Recipe:
    """Every unit's names-to-addresses map: which original address each name stands for."""

    def __init__(self, path):
        with open(path, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        self.raddr = collections.defaultdict(collections.Counter)    # name -> {address: units binding it}
        self.names_at = collections.defaultdict(set)                 # address -> every name any unit binds there
        for u in self.units:
            for k, v in u['symbols'].items():
                a = int(v, 16)
                self.raddr[k][a] += 1
                self.names_at[a].add(k)
            for fn in u['functions']:
                a = int(fn['address'], 16)
                self.raddr[fn['symbol']][a] += 1
                self.names_at[a].add(fn['symbol'])

    def address(self, umap, name, storage):
        """(address, source) of a name one unit defines: its own map, else (an external) the address every unit
        agrees on, else the address a DAT_ name spells. A static is private to its object: only its unit's map."""
        v = umap.get(name)
        if v is not None:
            return int(v, 16), 'unit'
        if storage == 2:
            at = self.raddr.get(name)
            if at and len(at) == 1:
                return next(iter(at)), 'consensus'
            if at:
                return None, 'conflict'
        m = DAT_NAME.match(name)
        if m:
            return int(m.group(1), 16), 'name'
        return None, 'none'


# -- the original ----------------------------------------------------------------------------------------------------
class Original:
    """The plain image: regions, base relocations and the boundaries of its items."""

    def __init__(self, path, recipe, defined_at):
        self.prog = prog = Program(path)
        img = prog.img
        self.regions = []
        for s in img.sections:
            lo = img.base + s['rva']
            hi = lo + max(s['vsize'], s['rawsize'])
            name = s['name']
            if name == '.data':         # the zero-filled tail of .data is the original's .bss
                raw_end = lo + min(s['rawsize'], s['vsize'])
                self.regions += [(lo, raw_end, 'data'), (raw_end, hi, 'bss')]
            else:
                self.regions.append((lo, hi, {'.text': 'text', '.rdata': 'rdata', '.tls': 'tls',
                                              'CONST': 'const'}.get(name, 'other:' + name)))
        self.regions.sort()
        self.region_starts = [r[0] for r in self.regions]
        sites = prog.site_set
        text_lo, text_hi = prog.lo, prog.hi

        def is_code(v):
            return v is not None and text_lo <= v < text_hi

        # Runs of code pointers: consecutive relocated dwords in data, each pointing into .text. A vftable is one
        # (a class compiled with RTTI has its complete-object locator pointer, into .rdata, before slot 0, so the
        # run stops there); so is a table of function pointers, and adjacent vftables of classes without RTTI.
        self.runs = []
        prev = None
        for s in prog.sites:
            if self.region(s) not in DATA_REGIONS or not is_code(prog.u32(s)):
                continue
            if prev is not None and s == prev[1]:
                prev[1] = s + 4
            else:
                if prev is not None:
                    self.runs.append(tuple(prev))
                prev = [s, s + 4]
        if prev is not None:
            self.runs.append(tuple(prev))
        self.run_starts = [r[0] for r in self.runs]
        # complete-object locator slots: V-4 before a vftable V, a relocated pointer into .rdata
        vft_starts = set(self.run_starts) | {a for a, ns in recipe.names_at.items() if any(n.startswith('??_7') for n in ns)}
        self.col_slots = {v - 4 for v in vft_starts if v - 4 in sites and self.region(prog.u32(v - 4)) == 'rdata'}

        # A slot inside a run is no item of its own when the original's code points at it (`call [0x010c4660]`:
        # slot 37 of a vftable of 49, launch 63) or a unit names it without any object defining it (an extern
        # `DAT_010c4cec` the decomp calls through): the run is one item. A slot that starts a vftable (a `??_7` name)
        # or that an object defines (a placement) stays a boundary, and so does an address data points at.
        named = {a for a in recipe.names_at if self.region(a) in DATA_REGIONS}
        vft_named = {a for a, ns in recipe.names_at.items() if any(n.startswith('??_7') for n in ns)}
        self.interior = {}               # address inside a run -> (run start, 'code', 'name' or 'code+name')
        candidates = {t for t, srcs in prog.refs.items() if all(is_code(s) for s in srcs)} | named
        for t in candidates:
            run = self.run_at(t)
            if run is None or run[0] == t or t in defined_at or t in vft_named:
                continue
            srcs = prog.refs.get(t, ())
            if srcs and not all(is_code(s) for s in srcs):
                continue
            how = '+'.join(w for w, ok in (('code', bool(srcs)), ('name', t in named)) if ok)
            self.interior[t] = (run[0], how)

        # Boundaries. Coarse: what names say (any unit's map, in a data region) and what the image's structure says
        # (section edges, the IAT and the directories, locator slots). Fine: coarse plus every relocation target in a
        # data region. Neither has the interior slots of a run.
        coarse = set()
        for lo, hi, kind in self.regions:
            coarse.update((lo, hi))
        coarse |= named
        coarse |= self.col_slots
        coarse.update(prog.iat)
        if prog.iat:
            coarse.add(max(prog.iat) + 4)
        for d in ('IMPORT', 'DEBUG', 'TLS', 'LOAD_CONFIG', 'EXCEPTION', 'IAT'):
            rva, size = img.dir(d)
            if rva:
                coarse.update((img.base + rva, img.base + rva + size))
        fine = coarse | {t for t in prog.refs if self.region(t) in DATA_REGIONS}
        self.coarse = sorted(coarse - set(self.interior))
        self.fine = sorted(fine - set(self.interior))
        self.named = named
        # vftables as the image shows them: a run that a locator pointer precedes, or that a `??_7` name starts
        self.vftable_starts = {r0 for r0, r1 in self.runs if r0 - 4 in self.col_slots} | \
            {a for a in vft_named if self.run_at(a)}

    def region(self, a):
        i = bisect.bisect_right(self.region_starts, a) - 1
        if i >= 0 and self.regions[i][0] <= a < self.regions[i][1]:
            return self.regions[i][2]
        return 'outside'

    def run_at(self, a):
        i = bisect.bisect_right(self.run_starts, a) - 1
        if i >= 0 and self.runs[i][0] <= a < self.runs[i][1]:
            return self.runs[i]
        return None

    def next_boundary(self, a, fine=True):
        b = self.fine if fine else self.coarse
        i = bisect.bisect_right(b, a)
        return b[i] if i < len(b) else None

    def extent(self, a, fine=True):
        """(bytes from a to the next boundary, the vftable run's bytes from a when a starts or sits in one)."""
        nb = self.next_boundary(a, fine)
        gap = nb - a if nb is not None else None
        run = self.run_at(a)
        return gap, (min(run[1], nb) - a if run is not None and nb is not None else None)

    def item_extent(self, a, fine=True):
        """The original's item at a: a vftable runs as far as its slots do, anything else to the next boundary."""
        gap, run = self.extent(a, fine)
        if a in self.vftable_starts and run is not None:
            return run
        return gap

    def zero(self, start, end):
        """The original's bytes [start, end) are all zero (the .bss tail reads as zeros)."""
        if end <= start:
            return True
        b = self.prog.read(start, end - start)
        return b is not None and not any(b)


# -- the objects -----------------------------------------------------------------------------------------------------
class Objects:
    """One row per (object, defined data symbol) with its declared extent; the names objects only reference."""

    def __init__(self, objdir, recipe, log):
        self.objdir = objdir
        with open(os.path.join(objdir, 'objs.json'), encoding='utf-8') as f:
            self.manifest = json.load(f)['units']
        bad = [e['object'] for e in self.manifest if e['status'] != 'ok']
        if bad:
            raise SystemExit('%d objects missing or failed (first: %s); run tools/build_objs.py' % (len(bad), bad[0]))
        self.rows = []
        self.referenced = collections.defaultdict(set)   # name -> oids that reference it without defining it
        self.defined = set()                             # every name an object defines (any section)
        self.commons = []
        self.sections_seen = collections.Counter()
        t0 = time.time()
        for oid, e in enumerate(self.manifest):
            unit = recipe.units[e['unit']]
            with open(os.path.join(objdir, e['object']), 'rb') as f:
                o = coff_lib.CoffObject(f.read(), e['object'])
            self.scan(oid, e, unit, o, recipe)
            if oid and oid % 500 == 0:
                log('  %d objects [%.0fs]' % (oid, time.time() - t0))
        # names some object defines are no "referenced only" names
        for n in list(self.referenced):
            if n in self.defined:
                del self.referenced[n]

    def scan(self, oid, e, unit, o, recipe):
        umap = unit['symbols']
        for s in o.symbols.values():
            if s.storage == 2 and s.section == 0:
                if s.value:                     # a COMMON symbol: the linker allocates value bytes in .bss
                    self.commons.append((oid, s.name, s.value))
                    self.defined.add(s.name)
                elif not s.type & 0x20:
                    self.referenced[s.name].add(oid)
            elif s.section > 0 and s.storage == 2:
                self.defined.add(s.name)
        for sec in o.sections[1:]:
            kind = section_kind(sec)
            if kind not in ('data', 'rdata', 'bss', 'tls'):
                continue
            syms = [s for s in sec.symbols if s.storage in (2, 3) and s.name != sec.name]
            if not syms:
                continue
            self.sections_seen[kind] += 1
            for i, s in enumerate(syms):
                nxt = next((t.value for t in syms[i + 1:] if t.value > s.value), len(sec.data))
                raw = nxt - s.value
                size = raw
                if STRING.match(s.name) and kind != 'bss':
                    body = bytes(sec.data[s.value:nxt]).rstrip(b'\0')
                    wide = s.name.startswith('??_C@_1') or (len(body) >= 2 and not any(body[1::2]))
                    size = min(raw, len(body) + ((len(body) & 1) + 2 if wide else 1))
                exact = mangled_size(s.name)
                if exact:
                    size = min(size, exact)
                a, source = recipe.address(umap, s.name, s.storage)
                spec_kind, what = what_kind(s.name, s.storage, sec.is_comdat)
                self.rows.append({
                    'oid': oid, 'name': s.name, 'storage': 'external' if s.storage == 2 else 'static',
                    'section': kind, 'comdat': sec.comdat_selection if sec.is_comdat else None,
                    'raw': raw, 'declared': size, 'orig': a, 'source': source, 'kind': spec_kind, 'what': what,
                    'relocated': sum(1 for off, _, _ in sec.relocs if s.value <= off < nxt)})


# -- stage 1 ---------------------------------------------------------------------------------------------------------
def stage1(args, log):
    t0 = time.time()
    recipe = Recipe(args.units)
    log('recipe: %d units, %d names, %d addresses [%.0fs]' % (len(recipe.units), len(recipe.raddr),
                                                               len(recipe.names_at), time.time() - t0))
    objs = Objects(args.objs, recipe, log)
    log('objects: %d, %d data symbols defined, %d COMMON, %d names referenced and defined nowhere [%.0fs]' % (
        len(objs.manifest), len(objs.rows), len(objs.commons), len(objs.referenced), time.time() - t0))
    defined_at = {r['orig'] for r in objs.rows if r['orig'] is not None}
    orig = Original(args.image, recipe, defined_at)
    log('original: %d relocation sites, %d targets, %d code-pointer runs (%d vftables), %d locator slots, %d coarse '
        'and %d fine boundaries, %d interior slots [%.0fs]' % (
            len(orig.prog.sites), len(orig.prog.refs), len(orig.runs), len(orig.vftable_starts), len(orig.col_slots),
            len(orig.coarse), len(orig.fine), len(orig.interior), time.time() - t0))

    units = recipe.units
    manifest = objs.manifest
    for r in objs.rows:
        a = r['orig']
        if a is None:
            r['region'] = None
            continue
        r['region'] = orig.region(a)
        if r['region'] in DATA_REGIONS:
            gap, run = orig.extent(a)
            r['orig_gap'] = gap
            r['orig_gap_coarse'] = orig.extent(a, fine=False)[0]
            r['orig_run'] = run
            r['orig_size'] = orig.item_extent(a)
            r['orig_size_coarse'] = orig.item_extent(a, fine=False)

    # declared against original, once per (name, address): shorter (beyond alignment padding), padding, equal, longer
    def compare(declared, size, a):
        if size is None:
            return 'unknown'
        if declared == size:
            return 'equal'
        if declared > size:
            return 'longer'
        if size - declared < 4 and (a + size) % 4 == 0 and orig.zero(a + declared, a + size):
            return 'padding'
        return 'shorter'

    cmp_fine, cmp_coarse = collections.Counter(), collections.Counter()
    disagree = collections.Counter()
    seen = {}
    for r in objs.rows:
        if r.get('orig_size') is None and r.get('orig_size_coarse') is None:
            continue
        key = (r['name'], r['orig'])
        if key in seen:
            continue
        seen[key] = r
        f = compare(r['declared'], r['orig_size'], r['orig'])
        c = compare(r['declared'], r['orig_size_coarse'], r['orig'])
        r['cmp'], r['cmp_coarse'] = f, c
        cmp_fine['%s: %s' % (r['what'], f)] += 1
        cmp_fine['all: %s' % f] += 1
        cmp_coarse['all: %s' % c] += 1
        if (f == 'shorter') != (c == 'shorter'):
            disagree['shorter by %s only' % ('the coarse bound' if c == 'shorter' else 'the fine bound')] += 1

    # coverage
    cov = collections.Counter()
    for r in objs.rows:
        cov['rows'] += 1
        cov['with an address: %s' % r['source']] += r['orig'] is not None
        if r['orig'] is None:
            cov['without an address: %s' % ('conflict (bound to several addresses)' if r['source'] == 'conflict' else
                                             'compiler record (RTTI, vftable, EH)' if r['kind'] in ('rtti', 'descriptor', 'vftable', 'table') else
                                             'string literal' if r['kind'] == 'string' else
                                             'constant' if r['what'] == 'constant' else 'other')] += 1
        else:
            cov['address in region: %s' % r['region']] += 1
    names_with_addr = {(r['name'], r['orig']) for r in objs.rows if r['orig'] is not None}
    ref_only = collections.Counter()
    for n in objs.referenced:
        at = recipe.raddr.get(n)
        m = DAT_NAME.match(n)
        if at and len(at) == 1:
            ref_only['with an address'] += 1
            ref_only['with an address, size from the mangled type'] += bool(mangled_size(n))
        elif at:
            ref_only['bound to several addresses'] += 1
        elif m:
            ref_only['address from a DAT_ name'] += 1
        else:
            ref_only['no address'] += 1
    per_unit = collections.defaultdict(lambda: collections.Counter())
    for r in objs.rows:
        u = manifest[r['oid']]['unit']
        per_unit[u]['data symbols'] += 1
        per_unit[u]['with an address'] += r['orig'] is not None
        per_unit[u]['in a data region'] += r.get('region') in DATA_REGIONS
        per_unit[u]['declared shorter than the original\'s gap'] += bool(
            r.get('orig_gap') is not None and r['declared'] < r['orig_gap'])

    known = known_cases(objs, orig, recipe, manifest)
    table = {
        'note': 'tools/image_diff/symbols.py stage 1: declared extents of every data symbol the built objects define, '
                'at the original address the recipe binds; addresses, sizes and names only (gitignored).',
        'inputs': inputs(args),
        'coverage': dict(sorted(cov.items())),
        'names_referenced_only': dict(sorted(ref_only.items())),
        'unique (name, address)': len(names_with_addr),
        'common_symbols': len(objs.commons),
        'original': {'relocation sites': len(orig.prog.sites), 'targets': len(orig.prog.refs),
                     'code-pointer runs': len(orig.runs), 'vftables (locator before the run, or a ??_7 name)':
                     len(orig.vftable_starts), 'locator slots': len(orig.col_slots),
                     'coarse boundaries': len(orig.coarse), 'fine boundaries': len(orig.fine),
                     'interior slots of runs': dict(collections.Counter(h for _, h in orig.interior.values()))},
        'known_cases': known,
        'declared against original (once per name and address; fine bound)': dict(sorted(cmp_fine.items())),
        'declared against original (coarse bound)': dict(sorted(cmp_coarse.items())),
        'fine and coarse disagree on shorter': dict(disagree),
        'units': [{'unit': units[u]['source'], **dict(c)} for u, c in sorted(per_unit.items())],
        'columns': ['unit', 'name', 'storage', 'section', 'comdat', 'raw', 'declared', 'orig', 'source', 'kind',
                    'what', 'relocated', 'region', 'orig_gap', 'orig_gap_coarse', 'orig_run', 'orig_size',
                    'orig_size_coarse', 'cmp', 'cmp_coarse'],
        'rows': [[units[manifest[r['oid']]['unit']]['source'], r['name'], r['storage'], r['section'], r['comdat'],
                  r['raw'], r['declared'], hx(r['orig']), r['source'], r['kind'], r['what'], r['relocated'],
                  r.get('region'), r.get('orig_gap'), r.get('orig_gap_coarse'), r.get('orig_run'),
                  r.get('orig_size'), r.get('orig_size_coarse'), r.get('cmp'), r.get('cmp_coarse')]
                 for r in objs.rows],
    }
    os.makedirs(os.path.dirname(args.table), exist_ok=True)
    with open(args.table, 'w', encoding='utf-8') as f:
        json.dump(table, f, separators=(',', ':'))
    log('wrote %s (%d rows) [%.0fs]' % (args.table, len(table['rows']), time.time() - t0))
    return table


def known_cases(objs, orig, recipe, manifest):
    """The four stops of milestone 2, as the raw table shows them."""
    units = recipe.units

    def rows_named(pred):
        out = []
        for r in objs.rows:
            if pred(r['name']):
                out.append({'unit': units[manifest[r['oid']]['unit']]['source'], 'name': r['name'],
                            'storage': r['storage'], 'section': r['section'], 'comdat': r['comdat'],
                            'declared': r['declared'], 'raw': r['raw'], 'orig': hx(r['orig']), 'source': r['source'],
                            'orig_gap': r.get('orig_gap'), 'orig_run': r.get('orig_run')})
        return out

    tm = rows_named(lambda n: n.startswith('?s_TaskletManager@?1??GetTaskletManager@@'))
    agent = rows_named(lambda n: 'g_vtblAgent' in n)
    world = rows_named(lambda n: n.startswith(('??_R0?AVTESWorldSpace@@', '??_R0?AUTESWorldSpace@@')))
    names_0x01183fd0 = sorted(recipe.names_at.get(0x01183fd0, ()))
    interior = sorted(a for a, (r0, how) in orig.interior.items() if 'code' in how)
    in_vft = [a for a in interior if orig.interior[a][0] in orig.vftable_starts]
    return {
        's_TaskletManager': {'rows': tm, 'original gap at 0x011f8270': orig.extent(0x011f8270)[0]},
        'g_vtblAgent': {'rows': agent, 'original gap at 0x010ce838': orig.extent(0x010ce838)[0],
                        'original run at 0x010ce838': orig.extent(0x010ce838)[1]},
        'TESWorldSpace descriptor': {'rows': world, 'names any unit binds to 0x01183fd0': names_0x01183fd0,
                                     'original gap at 0x01183fd0': orig.extent(0x01183fd0)[0]},
        'vftable slots the original\'s code points at': {
            'inside a code-pointer run': len(interior), 'of them inside a vftable': len(in_vft),
            'runs': len({orig.interior[a][0] for a in interior}),
            'interior slots a unit names without defining': sum(1 for h in orig.interior.values() if 'name' in h[1]),
            'example 0x010c4660': {'interior': 0x010c4660 in orig.interior,
                                   'run': [hx(x) for x in (orig.run_at(0x010c4660) or ())],
                                   'original extent of the vftable at 0x010c45cc': orig.extent(0x010c45cc)},
            'first': [hx(a) for a in interior[:5]]},
    }


def inputs(args):
    snap = {}
    p = os.path.join(args.snapshot, 'SNAPSHOT.txt')
    if os.path.exists(p):
        for line in open(p, encoding='utf-8'):
            if line.startswith('tools/link.py last changed in commit:'):
                snap['commit'] = line.split(':', 1)[1].split()[0]
            elif line.startswith('sha256 relink:'):
                snap['relink_sha256'] = line.split(':', 1)[1].strip()
            elif line.startswith('sha256 original'):
                snap['image_sha256'] = line.rsplit(':', 1)[1].strip()
    return {'snapshot': snap, 'units_json': args.units, 'objs': args.objs,
            'objs_json_mtime': time.strftime('%Y-%m-%d %H:%M:%S',
                                             time.localtime(os.path.getmtime(os.path.join(args.objs, 'objs.json'))))}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--stage', type=int, default=1, choices=(1,))
    ap.add_argument('--units', default=UNITS)
    ap.add_argument('--objs', default=OBJS)
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--snapshot', default=SNAPSHOT)
    ap.add_argument('--table', default=os.path.join(OUT, 'image_diff_symbols_table.json'))
    args = ap.parse_args()
    t = stage1(args, print)
    print(json.dumps({k: t[k] for k in ('coverage', 'names_referenced_only', 'unique (name, address)',
                                        'common_symbols', 'original',
                                        'declared against original (once per name and address; fine bound)',
                                        'declared against original (coarse bound)',
                                        'fine and coarse disagree on shorter')}, indent=1))
    print(json.dumps(t['known_cases'], indent=1))


if __name__ == '__main__':
    main()
