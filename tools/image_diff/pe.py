#!/usr/bin/env python3
"""Static check W7 "pe" (docs/image_diff/spec.md): the executable's structure, the exception tables, the start-up order.

Everything the Windows loader and the C runtime read before and around the program's own code, compared field by
field between the snapshot's relink and your plain image, and the tables the compiler emits for exceptions, which
no launch exercises until something throws:

  headers   the file and optional headers, the 16 data directories, the section table
  imports   the DLLs, the functions per DLL, every IAT slot and the slots' order, the import descriptors' order (the
            order the loader loads the DLLs in), and the callers in the original of every import the relink lacks
  resources every resource leaf, by size and SHA-256
  tls       the TLS directory: template, index variable, callbacks
  startup   the C runtime's start-up code from the entry point, walked in lockstep in both images
  inittab   the initialiser tables (__xi, __xc, __xp, __xt) entry by entry through the translation, in order, and the
            destructor each initialiser registers with atexit
  eh        every FuncInfo of x86 C++ exception handling (its __ehhandler$ stub, unwind map and funclets, try blocks,
            catch handlers and the type descriptors their clauses name), the SEH4 scope tables of __try functions,
            and the throw infos of throw sites with their catchable types

Both address spaces are tied by T, the translation tools/launch_probe.py's Symbols builds from the snapshot's map,
its globals map and the recipe (listed functions and globals.obj's islands keep the original's layout, so an offset
inside one is the same offset), extended here with code.obj's islands (tools_out/code_islands.json) and with the
runtime functions the two images call from the same call sites. Only Symbols is imported from launch_probe; the
probe itself is never run.

Classes (spec): D a slot the original fills is empty, trapped or missing; C another target; A another order or size;
B other differences; F the original has the item and the relink does not place its parent. Writes
tools/out/image_diff_pe.json (addresses and names only; gitignored).

usage: python tools/image_diff/pe.py [--stage 1] [--out tools/out/image_diff_pe.json]
"""
import argparse
import bisect
import collections
import difflib
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import pe_info          # noqa: E402
import x86_len          # noqa: E402
import launch_probe     # noqa: E402  (for its Symbols class only)

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAP = TOOLCHAIN + '/image_diff/snapshot'
RELINK = SNAP + '/FalloutNV_relink.exe'
ORIGINAL = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
ORIGINAL_OEP = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain_oep.exe'       # the same image, the real entry point
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_pe.json')

RUNTIME_SPAN = (0x00ec3093, 0x00ee6d86)      # the original's libcpmt and libcmt members (findings section 11)
REAL_ENTRY = 0x00ecc4db                      # libcmt's _WinMainCRTStartup in the original (findings 11)
XC_BOUNDS = (0x00fdf4a4, 0x010113c0)         # the original's __xc_a, __xc_z (findings 11; checked against __cinit)
EH_MAGIC = (0x19930520, 0x19930521, 0x19930522)
SEVERITY_RANK = {'stop': 3, 'debt': 2, 'note': 1}
CLASS_ORDER = 'DCAFBE'


def hx(a):
    return '0x%08x' % a


# ---------------------------------------------------------------------------------------------------------------
# One executable


class Side:
    """An executable: pe_info's parser, its base relocation sites (every dword the loader fixes up: each one is a
    pointer the linker wrote) and the sections, all by virtual address."""

    def __init__(self, path):
        self.path = path
        self.img = pe_info.Image(path)
        self.base = self.img.base
        self.data = self.img.data
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.secs = [(self.base + s['rva'], self.base + s['rva'] + max(s['vsize'], s['rawsize']), s['name'], s)
                     for s in self.img.sections]
        self.sec_starts = [s[0] for s in self.secs]
        text = self.sec('.text')
        self.text = (text[0], text[0] + text[3]['vsize'])
        self.reloc_list = self._relocs()
        self.relocs = set(self.reloc_list)
        self._code_refs = None

    def _relocs(self):
        rva, size = self.img.dir('BASERELOC')
        out = []
        end = rva + size
        while rva < end:
            page, block = struct.unpack_from('<II', self.data, self.img.off(rva))
            if block < 8:
                break
            o = self.img.off(rva) + 8
            for k in range((block - 8) // 2):
                e, = struct.unpack_from('<H', self.data, o + 2 * k)
                if e >> 12 == 3:
                    out.append(self.base + page + (e & 0xfff))
            rva += block
        out.sort()
        return out

    def sec(self, name):
        return next(s for s in self.secs if s[2] == name)

    def section(self, va):
        i = bisect.bisect_right(self.sec_starts, va) - 1
        if i >= 0 and self.secs[i][0] <= va < self.secs[i][1]:
            return self.secs[i][2]
        return None

    def in_text(self, va):
        return self.text[0] <= va < self.text[1]

    def file_backed(self, va):
        try:
            self.img.off(va - self.base)
            return True
        except ValueError:
            return False

    def bytes(self, va, n):
        """n bytes at va; zeros past a section's file-backed part (.bss)."""
        out = bytearray()
        while n > 0:
            s = self.img.section_of(va - self.base)
            if s is None:
                raise ValueError('0x%08x not in the image' % va)
            rel = va - self.base - s['rva']
            avail = max(s['vsize'], s['rawsize']) - rel
            take = min(n, avail)
            raw = max(0, min(take, s['rawsize'] - rel))
            if raw:
                o = s['rawptr'] + rel
                out += self.data[o:o + raw]
            out += b'\0' * (take - raw)
            va += take
            n -= take
        return bytes(out)

    def u32(self, va):
        return struct.unpack('<I', self.bytes(va, 4))[0]

    def i32(self, va):
        return struct.unpack('<i', self.bytes(va, 4))[0]

    def u8(self, va):
        return self.bytes(va, 1)[0]

    def cstr(self, va, limit=256):
        """The C string at va (at most `limit` bytes; '' where va is not in the image)."""
        s = self.section(va)
        if s is None:
            return ''
        lo, hi = next((x[0], x[1]) for x in self.secs if x[2] == s and x[0] <= va < x[1])
        b = self.bytes(va, min(limit, hi - va))
        end = b.find(b'\0')
        return b[:end if end >= 0 else len(b)].decode('latin-1')

    def ref_count(self):
        """{value: number of relocated dwords holding it}: how many pointers the image has to each address."""
        if getattr(self, '_ref_count', None) is None:
            self._ref_count = collections.Counter(self.u32(s) for s in self.reloc_list)
        return self._ref_count

    def code_refs(self):
        """{code address: [relocation sites in .text that hold it]}: who points at a piece of code."""
        if self._code_refs is None:
            refs = collections.defaultdict(list)
            lo, hi = self.text
            for s in self.reloc_list:
                if lo <= s < hi:
                    v = self.u32(s)
                    if lo <= v < hi:
                        refs[v].append(s)
            self._code_refs = refs
        return self._code_refs

    def reloc_sites_in(self, lo, hi):
        i = bisect.bisect_left(self.reloc_list, lo)
        out = []
        while i < len(self.reloc_list) and self.reloc_list[i] < hi:
            out.append(self.reloc_list[i])
            i += 1
        return out


# ---------------------------------------------------------------------------------------------------------------
# The translation T


class Translation:
    """Original address <-> relink address. Sources, in order: launch_probe.Symbols (listed functions with their
    sizes, globals.obj's names and islands, $fnv/_fnv_code_/_fnv_data_ names, names every unit binds to one
    address), code.obj's islands from tools_out/code_islands.json (each laid out as the original's), and pairs this
    tool proves itself (runtime functions called from the same call site, start-up code walked in lockstep)."""

    def __init__(self, rel, org):
        launch_probe.GLOBALS_MAP = SNAP + '/tools_out/link_globals_map.json'
        self.syms = launch_probe.Symbols(RELINK, relink=True)
        self.syms.pieces()
        self.rel, self.org = rel, org
        self.by_name = self.syms.by_name
        self.recipe_rows = self.syms.recipe_rows                     # (original address, size, symbol, unit)
        self.recipe_starts = [r[0] for r in self.recipe_rows]
        with open(SNAP + '/tools_out/code_islands.json', encoding='utf-8') as f:
            ci = json.load(f)
        pieces = []
        for it in ci['islands']:
            s, e = int(it['start'], 16), int(it['end'], 16)
            for x in it.get('exports', []):
                m = re.search(r'([0-9a-f]{8})$', x)
                a = self.by_name.get(x)
                if m and a is not None:
                    pieces.append((s, e, a - (int(m.group(1), 16) - s), it))
                    break
        pieces.sort(key=lambda p: p[0])
        self.islands = pieces
        self.island_starts = [p[0] for p in pieces]
        self.islands_here = sorted((p[2], p[2] + p[1] - p[0], p[0]) for p in pieces)
        self.islands_here_starts = [p[0] for p in self.islands_here]
        self.pairs_o2r, self.pairs_r2o = {}, {}
        self.ranges = []                     # (original start, relink start, size): runtime code proven equal here
        self.learned, self.learned_o = {}, {}   # runtime data met in equal code: relink -> original and back
        self.proved = {}                         # (relink, original) runtime functions: proven equal in lockstep
        self.unreachable = self.by_name.get('_fnv_unreachable')

    def add_pair(self, o, r):
        self.pairs_o2r.setdefault(o, r)
        self.pairs_r2o.setdefault(r, o)

    def checkpoint(self):
        """What this tool has proven so far, to put back after a comparison that is only a candidate."""
        return (dict(self.pairs_o2r), dict(self.pairs_r2o), list(self.ranges), dict(self.learned),
                dict(self.learned_o), dict(self.proved))

    def rollback(self, cp):
        self.pairs_o2r, self.pairs_r2o, self.ranges, self.learned, self.learned_o, self.proved = (
            dict(cp[0]), dict(cp[1]), list(cp[2]), dict(cp[3]), dict(cp[4]), dict(cp[5]))
        self._ro = self._rr = None

    def add_range(self, o, r, size):
        """A runtime function whose code this tool compared equal in both images: every offset inside it pairs."""
        self.add_pair(o, r)
        if size > 1:
            self.ranges.append((o, r, size))
            self._ro = self._rr = None

    def _range_tables(self):
        if getattr(self, '_ro', None) is None:
            self._ro = sorted(self.ranges)
            self._ro_starts = [x[0] for x in self._ro]
            self._rr = sorted((r, o, s) for o, r, s in self.ranges)
            self._rr_starts = [x[0] for x in self._rr]

    def here(self, o):
        r = self.syms.here(o)
        if r is not None:
            return r
        i = bisect.bisect_right(self.island_starts, o) - 1
        if i >= 0 and self.islands[i][0] <= o < self.islands[i][1]:
            return self.islands[i][2] + o - self.islands[i][0]
        if o in self.pairs_o2r:
            return self.pairs_o2r[o]
        if self.ranges:
            self._range_tables()
            i = bisect.bisect_right(self._ro_starts, o) - 1
            if i >= 0 and self._ro[i][0] <= o < self._ro[i][0] + self._ro[i][2]:
                return self._ro[i][1] + o - self._ro[i][0]
        return None

    def orig(self, r):
        o = self.syms.original(r)
        if o is not None:
            return o
        i = bisect.bisect_right(self.islands_here_starts, r) - 1
        if i >= 0 and self.islands_here[i][0] <= r < self.islands_here[i][1]:
            return self.islands_here[i][2] + r - self.islands_here[i][0]
        if r in self.pairs_r2o:
            return self.pairs_r2o[r]
        if self.ranges:
            self._range_tables()
            i = bisect.bisect_right(self._rr_starts, r) - 1
            if i >= 0 and self._rr[i][0] <= r < self._rr[i][0] + self._rr[i][2]:
                return self._rr[i][1] + r - self._rr[i][0]
        return None

    def name(self, r):
        w = self.syms.at(r)
        if not w:
            return None
        return w['symbol'] + ('+0x%x' % w['offset'] if w['offset'] else '')

    def obj(self, r):
        w = self.syms.at(r)
        return w['object'] if w else None

    def listed(self, o):
        """The recipe row (address, size, symbol, unit) whose function holds original address o, or None."""
        i = bisect.bisect_right(self.recipe_starts, o) - 1
        for j in range(i, max(i - 8, -1), -1):
            a, size, sym, unit = self.recipe_rows[j]
            if a <= o < a + size:
                return self.recipe_rows[j]
        return None

    def island(self, o):
        i = bisect.bisect_right(self.island_starts, o) - 1
        if i >= 0 and self.islands[i][0] <= o < self.islands[i][1]:
            return self.islands[i]
        return None

    def recipe_name(self, o):
        """The recipe's symbol for the listed function that starts at o, or None."""
        row = self.listed(o)
        return row[2] if row and row[0] == o else None

    def owner(self, o):
        """(name, unit, placed) of the code holding original address o: a listed function, a code island, or None."""
        row = self.listed(o)
        if row:
            return row[2], row[3], self.here(row[0]) is not None
        isl = self.island(o)
        if isl:
            return 'code.obj island 0x%08x (%s)' % (isl[0], isl[3].get('cls')), None, True
        return None

    def runtime_object(self, r):
        o = self.obj(r) or ''
        return o.startswith(('libcmt:', 'libcpmt:', 'LIBCMT:', 'LIBCPMT:'))


# ---------------------------------------------------------------------------------------------------------------
# Code compared through T


def insn_at(side, va):
    """(length, branch field or None, first opcode byte) of the instruction at va."""
    c = side.bytes(va, 16)
    n, br = x86_len.decode_one(c, 0)
    return n, br, c


def compare_code(rel, org, a_r, a_o, length=None, stop='jmp', limit=4096):
    """The instructions at a_r (relink) and a_o (original) one by one: the same lengths and bytes outside relocated
    fields and branch displacements. stop: 'jmp' ends after the first unconditional transfer (jmp, ret, jmp [m]),
    'ret' after the first ret, 'func' at the first such transfer no branch of the code seen so far jumps past (a
    function's end, by linear sweep), or `length` bytes. Returns (equal, pairs, why, size), pairs being
    [(kind, offset, value in the relink, value in the original)] for every 'abs' relocated dword and 'rel' branch."""
    pairs = []
    i = 0
    reach = 0                                   # the farthest forward branch target inside the code, as an offset
    end = length if length is not None else limit
    while i < end:
        if a_r + i in rel.relocs and a_o + i in org.relocs:
            # a relocated dword where an instruction would start, in both: a jump table inside the code (memcpy's)
            vr, vo = rel.u32(a_r + i), org.u32(a_o + i)
            pairs.append(('abs', i, vr, vo))
            if vr - a_r == vo - a_o and i < vr - a_r < limit and rel.in_text(vr):
                reach = max(reach, vr - a_r)
            i += 4
            continue
        if length is None and rel.u8(a_r + i) == 0xcc and org.u8(a_o + i) == 0xcc and reach <= i:
            break                               # padding after a call that does not return (ExitProcess)
        try:
            nr, br, cr = insn_at(rel, a_r + i)
            no, bo, co = insn_at(org, a_o + i)
        except (x86_len.DecodeError, ValueError) as e:
            return False, pairs, 'decode at +0x%x: %s' % (i, e), i
        if nr != no or br != bo:
            return False, pairs, 'instruction at +0x%x differs' % i, i
        mask = set()
        if br:
            fo, fs = br
            mask |= set(range(fo, fo + fs))
            fmt = '<i' if fs == 4 else '<b'
            tr = a_r + i + nr + struct.unpack_from(fmt, cr, fo)[0]
            to = a_o + i + no + struct.unpack_from(fmt, co, fo)[0]
            pairs.append(('rel', i, tr, to))
            if tr - a_r == to - a_o and i < tr - a_r < limit:
                reach = max(reach, tr - a_r)
        for k in range(nr - 3):
            sr, so = a_r + i + k in rel.relocs, a_o + i + k in org.relocs
            if sr != so:
                return False, pairs, 'a relocated field at +0x%x in one image only' % (i + k), i
            if sr:
                mask |= set(range(k, k + 4))
                vr, vo = struct.unpack_from('<I', cr, k)[0], struct.unpack_from('<I', co, k)[0]
                pairs.append(('abs', i + k, vr, vo))
                # (only a pointer into .text can extend the code: since milestone 3, stage 3b2, the IAT stands at its
                # original address in both images, right after the original's .text, and a call through a slot there
                # had read as a branch past the function's ret)
                if vr - a_r == vo - a_o and i < vr - a_r < limit and rel.in_text(vr):
                    reach = max(reach, vr - a_r)
        for k in range(nr):
            if k not in mask and cr[k] != co[k]:
                return False, pairs, 'byte at +0x%x differs' % (i + k), i
        op = cr[0]
        while op in x86_len.PREFIXES and len(cr) > 1:
            cr = cr[1:]
            op = cr[0]
        i += nr
        if length is None:
            transfer = op in (0xc3, 0xc2) or (stop != 'ret' and (op in (0xe9, 0xeb) or (
                op == 0xff and (cr[1] >> 3) & 7 in (4, 5))))
            if transfer and (stop != 'func' or reach < i):
                break
    return True, pairs, '', i


def judge_pairs(T, pairs, inside=None):
    """Each pair of a code comparison through T: 'ok' when the relink's value stands for the original's, 'other'
    when it stands for another original address (or the original's value has a relink address that is not the
    relink's value), 'unknown' when T knows neither. `inside` = (relink start, original start, size): a target
    inside the compared range itself must sit at the same offset. judge_code refines 'other' and 'unknown'."""
    out = []
    for kind, off, vr, vo in pairs:
        if inside and inside[0] <= vr < inside[0] + inside[2] and vr - inside[0] == vo - inside[1]:
            out.append(('ok', kind, off, vr, vo))
            continue
        tr = T.orig(vr)
        if tr == vo:
            out.append(('ok', kind, off, vr, vo))
            continue
        h = T.here(vo)
        if h is not None and h == vr:
            out.append(('ok', kind, off, vr, vo))
        elif tr is not None or h is not None:
            out.append(('other', kind, off, vr, vo))
        else:
            out.append(('unknown', kind, off, vr, vo))
    return out


def refine_pair(rel, org, T, verdict, kind, vr, vo, depth):
    """A pair judge_pairs could not prove, looked at by what both values point at. Returns (verdict, why):
    'ok' with the reason it is the same thing, or the verdict unchanged.
      - code at both: the same code (a callee /OPT:ICF folded into another, or the library's own copy of a
        function the game's object also had: another address, the same instructions);
      - a ThrowInfo at both: the same thrown types by name;
      - the same C string at both;
      - runtime data (the relink's value inside a libcmt/libcpmt object): the runtime keeps its own variables; the
        pair is learned and must stay consistent (one relink storage for one original address); if T places a
        storage of its own at the original's address, nothing in the relink may reference that storage."""
    if rel.in_text(vr) and org.in_text(vo):
        if T.runtime_object(vr) and RUNTIME_SPAN[0] <= vo < RUNTIME_SPAN[1] and prove_runtime(rel, org, T, vr, vo):
            return 'ok', 'the runtime function, proven in lockstep'
        if empty_function(rel, vr) and empty_function(org, vo) and empty_function(rel, vr) == empty_function(org, vo):
            return 'ok', 'a function that does nothing, in both'
        if depth > 0:
            c, w, s, sv = judge_code(rel, org, T, vr, vo, 'func', depth - 1)
            if c == 'OK':
                return 'ok', 'same code'
        if T.runtime_object(vr) and '@std@@' in (T.name(vr) or '') and not RUNTIME_SPAN[0] <= vo < RUNTIME_SPAN[1]:
            return 'library', 'the runtime library\'s own %s, where the original reaches the game\'s instantiation ' \
                              '0x%08x: equivalent by name and source, other bytes' % (T.name(vr), vo)
        return verdict, None
    if kind != 'abs':
        return verdict, None
    tio, tir = throw_info(org, vo), throw_info(rel, vr)
    if tio and tir:
        no = [org.cstr(c['ptype'] + 8) for c in tio['cts']]
        nr = [rel.cstr(c['ptype'] + 8) for c in tir['cts']]
        return ('ok', 'a ThrowInfo of the same types') if no == nr else (verdict, None)
    if rel.section(vr) in ('.rdata', '.data') and org.section(vo) in ('.rdata', '.data'):
        so, sr = org.cstr(vo, 64), rel.cstr(vr, 64)
        if len(so) >= 4 and so == sr and all(32 <= ord(ch) < 127 for ch in so):
            return 'ok', 'the same string'
    if T.runtime_object(vr) or T.obj(vr) == '<common>':
        h = T.here(vo)
        if h is not None and h != vr and rel.ref_count().get(h, 0):
            return 'other', 'T\'s storage for the original address is referenced too: two storages'
        prev = T.learned.setdefault(vr, vo)
        if prev == vo and T.learned_o.setdefault(vo, vr) == vr:
            return 'ok', 'the runtime\'s own variable'
        return 'other', 'the runtime variable meets two original addresses'
    return verdict, None


def empty_function(side, a):
    """The stack adjustment of a function that does nothing but return (`ret`, or the frame of an unoptimised
    compile around it: push ebp / mov ebp, esp / pop ebp, mov edi, edi), or None."""
    i = 0
    for k in range(6):
        b = side.bytes(a + i, 3)
        if b[0] == 0xc3:
            return 'ret'
        if b[0] == 0xc2:
            return 'ret %d' % struct.unpack('<H', b[1:3])[0]
        if b[0] in (0x55, 0x5d):
            i += 1
        elif b[:2] in (b'\x8b\xec', b'\x8b\xff'):
            i += 2
        else:
            return None
    return None


def prove_runtime(rel, org, T, vr, vo):
    """A runtime function pair proven equal with everything it calls (the start-up walk from (vr, vo)); cached.
    Proven only when every function the walk reaches compares equal and every data pair it meets is one-to-one and
    agrees with T: equal instructions alone prove little for a thunk (`mov ecx, offset obj; jmp dtor` has the same
    bytes for every object). Nothing is learned from a pair that is not proven."""
    if (vr, vo) not in T.proved:
        T.proved[(vr, vo)] = False                   # in progress: a cycle counts as not proven
        cp = T.checkpoint()
        order, data = startup_walk(rel, org, T, [(vr, vo)])
        ok = all(rec[2] for rec in order) and all(
            j[0] == 'ok' or refine_pair(rel, org, T, j[0], j[1], j[3], j[4], 0)[0] == 'ok'
            for rec in order for j in rec[5])
        if not ok:
            T.rollback(cp)
        T.proved[(vr, vo)] = bool(ok)
    return T.proved[(vr, vo)]


# ---------------------------------------------------------------------------------------------------------------
# Results


class Results:
    def __init__(self, T):
        self.T = T
        self.items = {}
        self.extra = collections.OrderedDict()          # counts and lists outside the item universe, for the doc

    def add(self, orig, name, kind, cls, detail, severity='note', unit=None, orig_size=None, relink_addr=None,
            relink_size=None):
        it = {'orig': hx(orig), 'name': name, 'kind': kind, 'unit': unit, 'orig_size': orig_size,
              'relink_addr': hx(relink_addr) if relink_addr is not None else None, 'relink_size': relink_size,
              'class': cls, 'detail': detail, 'severity': severity if cls != 'OK' else 'note'}
        old = self.items.get(orig)
        if old is None:
            self.items[orig] = it
            return
        old.setdefault('also', 0)
        old['also'] += 1
        worse = (cls != 'OK' and old['class'] == 'OK') or (
            cls != 'OK' and SEVERITY_RANK[it['severity']] > SEVERITY_RANK[old['severity']])
        if worse:
            it['also'] = old['also']
            self.items[orig] = it

    def counts(self):
        c = collections.Counter(i['class'] for i in self.items.values())
        return {k: c.get(k, 0) for k in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')}


# ---------------------------------------------------------------------------------------------------------------
# Readers shared by stage 1 and stage 2


def import_table(side):
    """[(dll, descriptor VA, [(name or '#ordinal', hint, IAT slot VA)])] in descriptor order."""
    out = []
    for d in pe_info.imports(side.img):
        fns = [(f.get('name') or '#%d' % f['ordinal'], f.get('hint'), int(f['iat'], 16)) for f in d['functions']]
        out.append((d['dll'], d, fns))
    rva, size = side.img.dir('IMPORT')
    for k, (dll, d, fns) in enumerate(out):
        out[k] = (dll, side.base + rva + 20 * k, fns)
    return out


def resource_leaves(side):
    """{(type, name, language): (data VA, size, codepage, sha256)} over the whole resource tree."""
    rva, size = side.img.dir('RESOURCE')
    root = side.base + rva
    out = {}

    def walk(dir_va, path):
        nnamed, nid = struct.unpack('<HH', side.bytes(dir_va + 12, 4))
        for k in range(nnamed + nid):
            ident, off = struct.unpack('<II', side.bytes(dir_va + 16 + 8 * k, 8))
            if ident & 0x80000000:
                p = root + (ident & 0x7fffffff)
                n = struct.unpack('<H', side.bytes(p, 2))[0]
                lab = side.bytes(p + 2, 2 * n).decode('utf-16-le', errors='replace')
            else:
                lab = pe_info.RESOURCE_TYPES.get(ident, ident) if not path else ident
            if off & 0x80000000:
                walk(root + (off & 0x7fffffff), path + (lab,))
            else:
                data_rva, dsize, cp, _ = struct.unpack('<IIII', side.bytes(root + off, 16))
                blob = side.bytes(side.base + data_rva, dsize)
                out[path + (lab,)] = (side.base + data_rva, dsize, cp, hashlib.sha256(blob).hexdigest())

    walk(root, ())
    return out


def tls_directory(side):
    rva, size = side.img.dir('TLS')
    start, end, index, callbacks, zero_fill, chars = struct.unpack('<IIIIII', side.bytes(side.base + rva, 24))
    cbs = []
    p = callbacks
    while callbacks and len(cbs) < 64:
        v = side.u32(p)
        if not v:
            break
        cbs.append(v)
        p += 4
    return dict(va=side.base + rva, start=start, end=end, index=index, callbacks_table=callbacks, callbacks=cbs,
                zero_fill=zero_fill, characteristics=chars)


def eh_stubs(side):
    """{FuncInfo: [(stub start, load site, jmp target)]} for every `mov eax, offset FuncInfo; jmp handler` in .text
    whose operand is a relocated pointer to an EH magic number. The stub's start is the nearest address at most 64
    bytes before the load that other code points at (the parent's `push offset __ehhandler$...`)."""
    refs = side.code_refs()
    lo, hi = side.text
    out = collections.defaultdict(list)
    for s in side.reloc_list:
        if not lo < s < hi or side.u8(s - 1) != 0xb8 or side.u8(s + 4) != 0xe9:
            continue
        fi = side.u32(s)
        if side.section(fi) != '.rdata' or side.u32(fi) not in EH_MAGIC:
            continue
        start = s - 1
        for v in range(s - 1, s - 65, -1):
            if any(not v <= r < s + 4 for r in refs.get(v, ())):
                start = v
                break
        out[fi].append((start, s, s + 9 + side.i32(s + 5)))
    return out


def funcinfo(side, fi):
    """The FuncInfo at fi and its tables (VC9: magic 0x19930522, 9 dwords)."""
    magic, max_state, unwind, ntry, trymap, nip, ip2state, estypes, flags = struct.unpack('<9I', side.bytes(fi, 36))
    f = dict(va=fi, magic=magic, max_state=max_state, unwind=unwind, ntry=ntry, trymap=trymap, nip=nip,
             ip2state=ip2state, estypes=estypes if magic >= 0x19930521 else 0, flags=flags if magic >= 0x19930522 else 0,
             states=[], tries=[])
    for k in range(min(max_state, 4096)):
        f['states'].append(struct.unpack('<iI', side.bytes(unwind + 8 * k, 8)))
    for k in range(min(ntry, 1024)):
        low, high, catch_high, ncatch, harr = struct.unpack('<iiiiI', side.bytes(trymap + 20 * k, 20))
        handlers = [struct.unpack('<IIiI', side.bytes(harr + 16 * c, 16)) for c in range(min(max(ncatch, 0), 64))]
        f['tries'].append(dict(low=low, high=high, catch_high=catch_high, ncatch=ncatch, harr=harr, handlers=handlers))
    return f


def calls_to(side, target, lo=None, hi=None):
    """Sites of `call rel32` (E8) in .text whose target is `target` (a raw scan; checked by the callers)."""
    lo = lo or side.text[0]
    hi = hi or side.text[1]
    s = side.sec('.text')[3]
    data = side.data[s['rawptr']:s['rawptr'] + s['rawsize']]
    base = side.base + s['rva']
    out = []
    pos = lo - base
    while True:
        j = data.find(b'\xe8', pos, hi - base)
        if j < 0:
            break
        pos = j + 1
        if j + 5 <= len(data) and base + j + 5 + struct.unpack_from('<i', data, j + 1)[0] == target:
            out.append(base + j)
    return out


def table_entries(side, a, z):
    """[(slot VA, value)] of an initialiser table from a (the __x?_a slot itself) to z (the __x?_z slot)."""
    return [(p, side.u32(p)) for p in range(a, z + 4, 4)]


def pair_iat(T, rel, org):
    """T learns every IAT slot: the relink's slot of a (DLL, function) stands for the original's slot of it."""
    rmap = {}
    for dll, dva, fns in import_table(rel):
        for name, hint, slot in fns:
            rmap[(dll.lower(), name)] = slot
    for dll, dva, fns in import_table(org):
        for name, hint, slot in fns:
            r = rmap.get((dll.lower(), name))
            if r is not None:
                T.add_pair(slot, r)


def startup_walk(rel, org, T, roots):
    """The C runtime's start-up code walked in lockstep from (relink, original) roots: each function compared
    instruction by instruction (compare_code 'func'), every call or jump out of it followed into the next pair while
    the relink's target is runtime code. Every pair it proves goes into T. Returns
    [(relink, original, equal, why, size, judged pairs)] in visit order, and the 'abs' pairs seen (data the runtime
    names: the initialiser tables' bounds, the security cookie, the TLS index)."""
    seen, order, data = set(), [], []
    queue = list(roots)
    while queue:
        r, o = queue.pop(0)
        if (r, o) in seen or len(seen) > 600:
            continue
        seen.add((r, o))
        eq, pairs, why, size = compare_code(rel, org, r, o, stop='func')
        if eq:
            T.add_range(o, r, size)
        for kind, off, vr, vo in pairs:
            if kind == 'rel' and not (0 <= vr - r < size and vr - r == vo - o):
                if T.runtime_object(vr) and rel.in_text(vr) and org.in_text(vo):
                    queue.append((vr, vo))
            elif kind == 'abs':
                data.append((r, off, vr, vo))
        order.append([r, o, eq, why, size, pairs])
    # the runtime's own data, named by the code both images share: a relink value that always meets the same
    # original value (and that T does not know otherwise) stands for it
    seen_data = collections.defaultdict(set)
    for r, off, vr, vo in data:
        seen_data[vr].add(vo)
    for vr, vos in seen_data.items():
        if len(vos) == 1 and T.orig(vr) is None and T.here(next(iter(vos))) is None:
            T.add_pair(next(iter(vos)), vr)
    for rec in order:
        rec[5] = judge_pairs(T, rec[5], inside=(rec[0], rec[1], rec[4])) if rec[2] else []
    return order, data


# ---------------------------------------------------------------------------------------------------------------
# Stage 1: both files' directories parsed, counts side by side


def stage1(rel, org, oep, T):
    rows = []

    def row(what, r, o):
        rows.append((what, r, o))

    row('file size', len(rel.data), len(org.data))
    row('sections', '%d: %s' % (len(rel.secs), ' '.join(s[2] for s in rel.secs)),
        '%d: %s' % (len(org.secs), ' '.join(s[2] for s in org.secs)))
    for name in ('.text', '.rdata', '.data', '.tls', 'CONST', '.rsrc', '.reloc', '.bind'):
        r = next((s[3] for s in rel.secs if s[2] == name), None)
        o = next((s[3] for s in org.secs if s[2] == name), None)
        row('  %s virtual/raw' % name, '%d/%d' % (r['vsize'], r['rawsize']) if r else '-',
            '%d/%d' % (o['vsize'], o['rawsize']) if o else '-')
    entry = int(rel.img.optional_header['entry_point'], 16)
    row('entry point', '%s %s' % (hx(entry), T.name(entry)),
        '%s (header: %s, the Steam stub in .bind)' % (oep.img.optional_header['entry_point'], org.img.optional_header['entry_point']))
    dirs = lambda s: ' '.join('%s' % n for n, rva, size in s.img.directories if rva or size)
    row('data directories', dirs(rel), dirs(org))
    row('base relocations (HIGHLOW)', len(rel.reloc_list), len(org.reloc_list))
    ri, oi = import_table(rel), import_table(org)
    row('imports: DLLs / functions', '%d / %d' % (len(ri), sum(len(f) for d, v, f in ri)),
        '%d / %d' % (len(oi), sum(len(f) for d, v, f in oi)))
    rmap = {d.lower(): f for d, v, f in ri}
    for d, v, f in sorted(oi, key=lambda x: x[0].lower()):
        row('  %s' % d, len(rmap.get(d.lower(), [])), len(f))
    for d, v, f in ri:
        if d.lower() not in {x[0].lower() for x in oi}:
            row('  %s (relink only)' % d, len(f), 0)
    row('exports', pe_info.exports(rel.img)['count'], pe_info.exports(org.img)['count'])
    rr, orr = resource_leaves(rel), resource_leaves(org)
    row('resource leaves', len(rr), len(orr))
    rt, ot = tls_directory(rel), tls_directory(org)
    row('TLS template bytes', rt['end'] - rt['start'], ot['end'] - ot['start'])
    row('TLS callbacks / zero fill', '%d / %d' % (len(rt['callbacks']), rt['zero_fill']),
        '%d / %d' % (len(ot['callbacks']), ot['zero_fill']))
    row('load config / debug directories', '%s / %s' % (bool(rel.img.dir('LOAD_CONFIG')[0]), bool(rel.img.dir('DEBUG')[0])),
        '%s / %s' % (bool(org.img.dir('LOAD_CONFIG')[0]), bool(org.img.dir('DEBUG')[0])))
    rs, os_ = eh_stubs(rel), eh_stubs(org)
    row('EH: FuncInfos (distinct) / stubs', '%d / %d' % (len(rs), sum(len(v) for v in rs.values())),
        '%d / %d' % (len(os_), sum(len(v) for v in os_.values())))
    for side, stubs, key in ((rel, rs, 'r'), (org, os_, 'o')):
        fis = [funcinfo(side, fi) for fi in stubs]
        side.fis = fis
    row('EH: unwind states', sum(f['max_state'] for f in rel.fis), sum(f['max_state'] for f in org.fis))
    row('EH: try blocks / catch handlers', '%d / %d' % (sum(f['ntry'] for f in rel.fis), sum(len(t['handlers']) for f in rel.fis for t in f['tries'])),
        '%d / %d' % (sum(f['ntry'] for f in org.fis), sum(len(t['handlers']) for f in org.fis for t in f['tries'])))
    rt_o = sum(1 for fi, v in os_.items() if any(RUNTIME_SPAN[0] <= st < RUNTIME_SPAN[1] or any(RUNTIME_SPAN[0] <= p < RUNTIME_SPAN[1] for p in org.code_refs().get(st, ())) for st, s, j in v))
    row('EH: FuncInfos whose stub or parent is runtime code', sum(1 for fi, v in rs.items() if any(T.runtime_object(st) for st, s, j in v)), rt_o)
    thr_r = calls_to(rel, T.by_name['__CxxThrowException@8'])
    thr_o = calls_to(org, 0x00ec7894)
    row('throw sites: call __CxxThrowException (raw)', len(thr_r), len(thr_o))
    walk, data = startup(rel, org, T)
    row('start-up code walked in lockstep: functions / equal', '%d / %d' % (len(walk), sum(1 for w in walk if w[2])), '')
    p4 = T.by_name['__SEH_prolog4']
    row('SEH4 sites (push __except_handler4, call __SEH_prolog4)',
        len(seh4_sites(rel, T.by_name['__except_handler4'], p4)),
        len(seh4_sites(org, T.orig(T.by_name['__except_handler4']), T.orig(p4))))
    for (a, z), (oa, oz) in table_bounds(T).items():
        ra, rz = T.by_name[a], T.by_name[z]
        e = table_entries(rel, ra, rz)
        eo = table_entries(org, oa, oz) if oa and oz else []
        row('%s..%s slots / entries' % (a, z), '%d / %d (%s..%s)' % (len(e), sum(1 for p, v in e if v), hx(ra), hx(rz)),
            '%d / %d (%s..%s)' % (len(eo), sum(1 for p, v in eo if v), hx(oa or 0), hx(oz or 0)))
    return rows


TABLES = (('___xi_a', '___xi_z'), ('___xc_a', '___xc_z'), ('___xp_a', '___xp_z'), ('___xt_a', '___xt_z'))


def startup(rel, org, T):
    """IAT pairs into T, then the start-up walk from both entry points (the relink's header entry point and the
    original's real one, the Steam stub aside)."""
    if not getattr(T, 'walk', None):
        pair_iat(T, rel, org)
        entry = int(rel.img.optional_header['entry_point'], 16)
        T.walk = startup_walk(rel, org, T, [(entry, REAL_ENTRY)])
    return T.walk


def table_bounds(T):
    """{(first, last): (original first, original last)} for the four initialiser tables: the original's bounds are
    the values its start-up code holds where the relink's names them (T learned them in the walk)."""
    return {(a, z): (T.orig(T.by_name[a]), T.orig(T.by_name[z])) for a, z in TABLES}


# ---------------------------------------------------------------------------------------------------------------
# Stage 2, part 1: headers, sections, directories, imports, resources, TLS

FILE_FIELDS = [('Machine', 0, 'H'), ('NumberOfSections', 2, 'H'), ('TimeDateStamp', 4, 'I'),
               ('PointerToSymbolTable', 8, 'I'), ('NumberOfSymbols', 12, 'I'), ('SizeOfOptionalHeader', 16, 'H'),
               ('Characteristics', 18, 'H')]
OPT_FIELDS = [('Magic', 0, 'H'), ('MajorLinkerVersion', 2, 'B'), ('MinorLinkerVersion', 3, 'B'),
              ('SizeOfCode', 4, 'I'), ('SizeOfInitializedData', 8, 'I'), ('SizeOfUninitializedData', 12, 'I'),
              ('AddressOfEntryPoint', 16, 'I'), ('BaseOfCode', 20, 'I'), ('BaseOfData', 24, 'I'),
              ('ImageBase', 28, 'I'), ('SectionAlignment', 32, 'I'), ('FileAlignment', 36, 'I'),
              ('MajorOperatingSystemVersion', 40, 'H'), ('MinorOperatingSystemVersion', 42, 'H'),
              ('MajorImageVersion', 44, 'H'), ('MinorImageVersion', 46, 'H'), ('MajorSubsystemVersion', 48, 'H'),
              ('MinorSubsystemVersion', 50, 'H'), ('Win32VersionValue', 52, 'I'), ('SizeOfImage', 56, 'I'),
              ('SizeOfHeaders', 60, 'I'), ('CheckSum', 64, 'I'), ('Subsystem', 68, 'H'),
              ('DllCharacteristics', 70, 'H'), ('SizeOfStackReserve', 72, 'I'), ('SizeOfStackCommit', 76, 'I'),
              ('SizeOfHeapReserve', 80, 'I'), ('SizeOfHeapCommit', 84, 'I'), ('LoaderFlags', 88, 'I'),
              ('NumberOfRvaAndSizes', 92, 'I')]
LAYOUT_FIELDS = {'NumberOfSections', 'SizeOfCode', 'SizeOfInitializedData', 'BaseOfData', 'SizeOfImage'}
NEW_LINK_FIELDS = {'TimeDateStamp', 'CheckSum'}


def rich_header(side):
    """[(product id, build, count)] of the linker's "Rich" record between the DOS stub and the PE header: one row per
    tool (compiler, assembler, linker, import library) and build that produced the objects linked."""
    pe = struct.unpack_from('<I', side.data, 0x3c)[0]
    end = side.data.find(b'Rich', 0x40, pe)
    if end < 0:
        return []
    key = struct.unpack_from('<I', side.data, end + 4)[0]
    rows = []
    p = end - 8
    while p >= 0x40:
        a, b = (struct.unpack_from('<I', side.data, p)[0] ^ key), (struct.unpack_from('<I', side.data, p + 4)[0] ^ key)
        if a == 0x536e6144:                                 # 'DanS'
            break
        if a or b:
            rows.append((a >> 16, a & 0xffff, b))
        p -= 8
    return sorted(rows)


def check_headers(rel, org, T, res):
    pe_o = struct.unpack_from('<I', org.data, 0x3c)[0]
    pe_r = struct.unpack_from('<I', rel.data, 0x3c)[0]
    for hdr, base_off, fields in (('file header', 4, FILE_FIELDS), ('optional header', 24, OPT_FIELDS)):
        for name, off, fmt in fields:
            vo = struct.unpack_from('<' + fmt, org.data, pe_o + base_off + off)[0]
            vr = struct.unpack_from('<' + fmt, rel.data, pe_r + base_off + off)[0]
            va = org.base + pe_o + base_off + off
            label = 'PE %s %s' % (hdr, name)
            if name == 'AddressOfEntryPoint':
                er = rel.base + vr
                ok = T.orig(er) == REAL_ENTRY and compare_code(rel, org, er, REAL_ENTRY, stop='func')[0]
                res.add(va, label, 'data', 'OK' if ok else 'C',
                        'the relink enters at %s (%s), the same code as the original\'s real entry point %s; the '
                        'plain image\'s header holds 0x%08x, the Steam stub in .bind' % (
                            hx(er), T.name(er), hx(REAL_ENTRY), org.base + vo), 'stop', relink_addr=er)
            elif vo == vr:
                res.add(va, label, 'data', 'OK', 'equal: 0x%x' % vo)
            elif name in NEW_LINK_FIELDS:
                res.add(va, label, 'data', 'B', 'a new link\'s value (0x%x against 0x%x)' % (vr, vo), 'note')
            elif name in LAYOUT_FIELDS:
                res.add(va, label, 'data', 'A', 'follows the relink\'s layout (0x%x against 0x%x)' % (vr, vo), 'note')
            else:
                res.add(va, label, 'data', 'B', '0x%x against 0x%x' % (vr, vo), 'note')
    ro, rr = rich_header(org), rich_header(rel)
    only_o = sorted(set((p, b) for p, b, c in ro) - set((p, b) for p, b, c in rr))
    only_r = sorted(set((p, b) for p, b, c in rr) - set((p, b) for p, b, c in ro))
    res.add(org.base + 0x80, 'Rich header (tools that built the objects)', 'data', 'OK' if ro == rr else 'B',
            '%d tool rows against %d; product.build only in the original: %s; only in the relink: %s' % (
                len(rr), len(ro), ', '.join('%d.%d' % x for x in only_o) or 'none',
                ', '.join('%d.%d' % x for x in only_r) or 'none'), 'note')
    res.extra['rich header'] = {'original': ['%d.%d x%d' % r for r in ro], 'relink': ['%d.%d x%d' % r for r in rr]}


def check_sections(rel, org, T, res):
    pe_o = struct.unpack_from('<I', org.data, 0x3c)[0]
    optsize = struct.unpack_from('<H', org.data, pe_o + 20)[0]
    for k, (lo, hi, name, s) in enumerate(org.secs):
        va = org.base + pe_o + 24 + optsize + 40 * k     # the section's entry in the header: its VA is an IAT slot's
        if name == '.bind':
            res.extra['not in the universe'] = res.extra.get('not in the universe', []) + [
                'section .bind (0x%08x, %d bytes): the Steam wrapper\'s, not part of the game\'s link' % (lo, s['vsize'])]
            continue
        r = next((x for x in rel.secs if x[2] == name), None)
        if r is None:
            with open(SNAP + '/tools_out/link_globals_map.json', encoding='utf-8') as f:
                gm = json.load(f)
            const = [i for i in gm['islands'] if i['kind'] == 'const']
            if const:
                o0 = int(const[0]['start'], 16)
                h = T.here(o0)
                ok = h is not None and rel.bytes(h, s['vsize']) == org.bytes(lo, s['vsize'])
                res.add(va, 'section %s' % name, 'data', 'A' if ok else 'D',
                        'no section of its own: its %d bytes (NVAPI\'s nvapi.dll and nvapi_QueryInterface strings) are a '
                        'globals.obj island at %s in %s%s' % (s['vsize'], hx(h) if h else '?', rel.section(h) if h else '?',
                                                            ', the original\'s bytes' if ok else ', NOT the original\'s bytes'),
                        'note' if ok else 'stop', orig_size=s['vsize'], relink_addr=h, relink_size=s['vsize'] if ok else None)
            else:
                res.add(va, 'section %s' % name, 'data', 'D', 'missing in the relink', 'stop', orig_size=s['vsize'])
            continue
        rs = r[3]
        diffs = []
        cls, sev = 'OK', 'note'
        if rs['characteristics'] != s['characteristics']:
            diffs.append('characteristics 0x%08x against 0x%08x' % (rs['characteristics'], s['characteristics']))
            cls = 'B'
        if rs['vsize'] != s['vsize'] or rs['rawsize'] != s['rawsize']:
            diffs.append('%d bytes (%d in the file) against %d (%d)' % (rs['vsize'], rs['rawsize'], s['vsize'], s['rawsize']))
            cls = 'A' if cls == 'OK' else cls
            if name == '.tls':
                sev = 'note'
        detail = '; '.join(diffs) if diffs else 'equal size and characteristics'
        if name == '.tls' and cls != 'OK':
            detail += ' (docs/link.md Hazards: every object that defines the decomp\'s TLS block adds its copy)'
        elif name == '.text' and cls != 'OK':
            detail += ' (the relink places what it reaches; docs/link.md "Reached")'
        res.add(va, 'section %s' % name, 'data', cls, detail, sev, orig_size=s['vsize'], relink_addr=r[0],
                relink_size=rs['vsize'])
    for lo, hi, name, s in rel.secs:
        if not any(x[2] == name for x in org.secs):
            res.extra.setdefault('relink-only sections', []).append(name)


def check_directories(rel, org, T, res):
    pe_o = struct.unpack_from('<I', org.data, 0x3c)[0]
    for k, (name, rva, size) in enumerate(org.img.directories):
        va = org.base + pe_o + 24 + 96 + 8 * k
        rname, rrva, rsize = rel.img.directories[k]
        label = 'data directory %s' % name
        if name == 'SECURITY':
            res.extra.setdefault('not in the universe', []).append(
                'directory SECURITY: the original\'s points at file offset 0x%x + %d, past the end of the file (the '
                'stripped Authenticode signature of the pre-wrap build); the relink has none' % (rva, size))
            continue
        if not rva and not size and not rrva and not rsize:
            res.add(va, label, 'data', 'OK', 'absent in both')
        elif (rva or size) and not (rrva or rsize):
            what = {'DEBUG': 'the CodeView record naming the original\'s PDB; nothing reads it at run time',
                    'LOAD_CONFIG': 'the load config'}.get(name, '')
            res.add(va, label, 'data', 'D', 'the original has it (%d bytes), the relink not: %s' % (size, what), 'note')
        elif not (rva or size):
            res.add(va, label, 'data', 'B', 'only the relink has it', 'note')
        elif size == rsize:
            res.add(va, label, 'data', 'OK', 'present in both, %d bytes' % size)
        else:
            sev = 'debt' if name == 'IAT' else 'note'
            why = {'IAT': '9 imports fewer (the IAT items)', 'BASERELOC': 'the relink\'s own relocations',
                   'RESOURCE': 'the rebuilt .res (each resource compared by its bytes)'}.get(name, '')
            res.add(va, label, 'data', 'A', '%d bytes against %d: %s' % (rsize, size, why), sev, orig_size=size,
                    relink_size=rsize)
    lc = org.img.dir('LOAD_CONFIG')
    res.extra['load config'] = (
        'neither file has a load config directory: no SafeSEH handler table (both linked /SAFESEH:NO; the relink '
        'passes the option, the original\'s link evidently did too or the wrapper dropped it, findings section 10) '
        'and no /GS cookie address registered for the loader; the cookie itself is a variable of both (item below)')


def check_cookie(rel, org, T, res):
    """___security_cookie: the variable both images' /GS code reads; the same initial value (the loader does not
    know it without a load config: libcmt's __security_init_cookie randomises it at start-up)."""
    r = T.by_name['___security_cookie']
    o = T.orig(r)
    if o is None:
        res.add(0, '___security_cookie', 'data', 'D', 'no original address for the relink\'s cookie', 'stop')
        return
    vr, vo = rel.u32(r), org.u32(o)
    rc, oc = rel.u32(T.by_name['___security_cookie_complement']), org.u32(o + 4)
    ok = vr == vo and rc == oc
    res.add(o, '___security_cookie', 'data', 'OK' if ok else 'B',
            'the same initial value and complement in both (libcmt\'s default; __security_init_cookie replaces it at '
            'start-up)' if ok else 'another initial value or complement', 'stop', orig_size=8, relink_addr=r,
            relink_size=8)


def callers_in_original(org, T, slot):
    """The functions of the original that use an IAT slot: [(site, (address, size, symbol, unit) or island or None,
    placed in the relink?)], through one import thunk (`jmp [slot]`) when the use is one."""
    out = []
    for s in org.reloc_list:
        if not org.in_text(s) or org.u32(s) != slot:
            continue
        sites = [s]
        if org.bytes(s - 2, 2) == b'\xff\x25':                      # an import thunk: who calls the thunk
            sites = calls_to(org, s - 2) + [x for x in org.code_refs().get(s - 2, [])]
            if not sites:
                out.append((s, ('thunk', s - 2), T.here(s - 2) is not None))
                continue
        for x in sites:
            row = T.listed(x)
            if row:
                out.append((x, row, T.here(row[0]) is not None))
            elif RUNTIME_SPAN[0] <= x < RUNTIME_SPAN[1]:
                out.append((x, ('runtime code', x), T.here(x) is not None))
            else:
                isl = T.island(x)
                out.append((x, ('island', isl[0]) if isl else None, isl is not None))
    return out


def check_imports(rel, org, T, res):
    ri, oi = import_table(rel), import_table(org)
    rdlls = [d.lower() for d, v, f in ri]
    odlls = [d.lower() for d, v, f in oi]
    rfns = {d.lower(): f for d, v, f in ri}
    for pos, (dll, dva, fns) in enumerate(oi):
        rpos = rdlls.index(dll.lower()) if dll.lower() in rdlls else None
        if rpos is None:
            res.add(dva, 'import descriptor %s' % dll, 'iat', 'D', 'the relink does not import this DLL', 'stop')
        else:
            same = rpos == pos
            res.add(dva, 'import descriptor %s' % dll, 'iat', 'OK' if same else 'A',
                    'descriptor %d of %d in both' % (pos + 1, len(oi)) if same else
                    'descriptor %d of %d in the relink, %d in the original: the loader loads and initialises the '
                    'DLLs in descriptor order (%s here, %s there)' % (rpos + 1, len(ri), pos + 1,
                                                                    ' '.join(d for d, v, f in ri[:4]) + ' ...',
                                                                    ' '.join(d for d, v, f in oi[:4]) + ' ...'),
                    'note', relink_addr=rel.base + rel.img.dir('IMPORT')[0] + 20 * rpos)
        rnames = [n for n, h, s in rfns.get(dll.lower(), [])]
        rslot = {n: (h, s) for n, h, s in rfns.get(dll.lower(), [])}
        common_o = [n for n, h, s in fns if n in rslot]
        common_r = [n for n in rnames if n in set(common_o)]
        order_same = common_o == common_r
        for k, (name, hint, slot) in enumerate(fns):
            label = '%s!%s' % (dll, name)
            if name not in rslot:
                callers = callers_in_original(org, T, slot)
                placed = [c for c in callers if c[2]]
                desc = []
                for site, row, pl in callers[:6]:
                    if row and row[0] in ('island', 'thunk', 'runtime code'):
                        desc.append('%s 0x%08x%s' % (row[0], row[1], ' (placed)' if pl else ' (pruned: the relink does not link it)'))
                    elif row:
                        desc.append('%s 0x%08x%s' % (row[2], row[0], ' (placed)' if pl else ' (pruned)'))
                    else:
                        desc.append('0x%08x (no function known)' % site)
                res.add(slot, label, 'iat', 'D',
                        'not imported by the relink; the original uses it from %d site(s): %s%s' % (
                            len(callers), '; '.join(desc), ' ...' if len(callers) > 6 else ''),
                        'stop' if placed else 'debt', orig_size=4)
                res.extra.setdefault('missing imports', []).append(
                    {'import': label, 'slot': hx(slot), 'callers': [
                        {'site': hx(site), 'function': (row[2] if row and row[0] not in ('island', 'thunk', 'runtime code') else
                                                        (row[0] + ' ' + hx(row[1]) if row else None)),
                         'address': hx(row[0]) if row and row[0] not in ('island', 'thunk', 'runtime code') else None,
                         'placed': pl} for site, row, pl in callers]})
                continue
            rh, rs = rslot[name]
            notes = []
            cls = 'OK'
            if rh != hint and hint is not None:
                notes.append('hint %s against %s (the import library\'s guess, a loader speed-up)' % (rh, hint))
                cls = 'B'
            if not order_same:
                ko, kr = common_o.index(name), common_r.index(name)
                if ko != kr:
                    notes.append('slot %d of the DLL\'s run in the relink, %d in the original' % (kr + 1, ko + 1))
                    cls = 'A' if cls == 'OK' else cls
            res.add(slot, label, 'iat', cls, '; '.join(notes) or 'imported, slot at %s' % hx(rs), 'note',
                    orig_size=4, relink_addr=rs, relink_size=4)
    for dll, dva, fns in ri:
        onames = {n for d, v, f in oi if d.lower() == dll.lower() for n, h, s in f}
        extra = [n for n, h, s in fns if n not in onames]
        if extra:
            res.extra.setdefault('relink-only imports', []).extend('%s!%s' % (dll, n) for n in extra)


def check_resources(rel, org, T, res):
    ro, rr = resource_leaves(org), resource_leaves(rel)
    for key, (va, size, cp, sha) in sorted(ro.items(), key=lambda kv: kv[1][0]):
        label = 'resource %s' % '/'.join(str(x) for x in key)
        r = rr.get(key)
        if r is None:
            res.add(va, label, 'data', 'D', 'missing in the relink', 'note', orig_size=size)
        elif r[1] == size and r[3] == sha and r[2] == cp:
            res.add(va, label, 'data', 'OK', '%d bytes, the same SHA-256' % size, orig_size=size, relink_addr=r[0],
                    relink_size=r[1])
        elif r[1] == size and r[3] == sha:
            res.add(va, label, 'data', 'B', 'the same %d bytes (SHA-256); the data entry\'s codepage is %d against %d '
                    '(the resource compiler writes 0; Windows ignores the field)' % (size, r[2], cp), 'note',
                    orig_size=size, relink_addr=r[0], relink_size=r[1])
        else:
            res.add(va, label, 'data', 'B' if r[1] == size else 'A', '%d bytes against %d, other bytes' % (r[1], size),
                    'note', orig_size=size, relink_addr=r[0], relink_size=r[1])
    extra = sorted(set(rr) - set(ro))
    if extra:
        res.extra['relink-only resources'] = ['/'.join(str(x) for x in k) for k in extra]


def check_tls(rel, org, T, res):
    to, tr = tls_directory(org), tls_directory(rel)
    so, sr = to['end'] - to['start'], tr['end'] - tr['start']
    # who brings the relink's template: every map name in .tls with the bytes to the next name, summed per object
    first = {}
    for a, n, o in sorted(T.syms.rows):
        if tr['start'] <= a < tr['end']:
            first.setdefault(a, o)                  # several names at one address: the bytes count once
    starts = sorted(first) + [tr['end']]
    per_obj = collections.Counter()
    for k, a in enumerate(starts[:-1]):
        per_obj[first[a]] += starts[k + 1] - a
    top = ', '.join('%s %d' % kv for kv in per_obj.most_common(6))
    res.add(to['start'], 'TLS template', 'tls', 'OK' if so == sr else 'A',
            '%d bytes against %d, from %d objects (largest: %s): every object that defines the decomp\'s TLS block '
            'brings its own copy; the loader gives every thread a block of the template\'s size and copies the '
            'template into it' % (sr, so, len(per_obj), top), 'note', orig_size=so, relink_addr=tr['start'],
            relink_size=sr)
    ir = tr['index']
    io = T.orig(ir)
    res.add(to['index'], 'TLS index variable (__tls_index)', 'tls', 'OK' if io == to['index'] else 'C',
            'the loader writes the slot index at %s (%s), which stands for the original\'s %s' % (
                hx(ir), T.name(ir), hx(to['index'])) if io == to['index'] else
            'the relink\'s index variable %s (%s) stands for %s, not the original\'s %s' % (
                hx(ir), T.name(ir), hx(io) if io else 'no original address', hx(to['index'])), 'stop',
            orig_size=4, relink_addr=ir, relink_size=4)
    same_cb = to['callbacks'] == [] and tr['callbacks'] == []
    res.add(to['callbacks_table'], 'TLS callbacks (__xl_a..__xl_z)', 'tls', 'OK' if same_cb else 'C',
            'an empty list in both' if same_cb else '%d callbacks against %d' % (len(tr['callbacks']), len(to['callbacks'])),
            'stop', relink_addr=tr['callbacks_table'])
    res.add(to['va'], 'TLS directory', 'tls', 'OK' if (to['zero_fill'], to['characteristics']) == (
        tr['zero_fill'], tr['characteristics']) else 'B',
            'zero fill %d and characteristics 0x%x in both; template, index and callbacks: the items at their own '
            'addresses' % (to['zero_fill'], to['characteristics']), 'note', orig_size=24, relink_addr=tr['va'],
            relink_size=24)
    # the template's variables as the code uses them: every TLS offset a placed listed function reads or writes
    # (`mov reg, fs:[2Ch]`, the thread's block from __tls_index, then [reg + offset]: the offset is a SECREL fixup,
    # a number in the linked code, so it is where the two images' bytes of a listed function differ), the relink's
    # offset for each original one: one copy per variable, and the copy's initial bytes equal to the original's
    uses, sites = tls_uses(rel, org, T, so, sr)
    offs = sorted(uses)
    storages = {}
    for k, vo in enumerate(offs):
        rs = uses[vo]
        w = T.tls_widths[vo] or 4
        oa = to['start'] + vo
        names = ', '.join('%s (+0x%x, %d uses in %d units)' % (T.name(tr['start'] + vr) if vr < sr else
                                                               'past the end', vr, c, len(T.tls_users[vo][vr]))
                          for vr, c in rs.most_common(4))
        init_o = org.bytes(oa, w)
        diff = [vr for vr in rs if vr >= sr or rel.bytes(tr['start'] + vr, w) != init_o]
        init = 'nonzero' if any(init_o) else 'zero'
        storages['0x%x' % vo] = [
            {'relink offset': '0x%x' % vr, 'name': T.name(tr['start'] + vr) if vr < sr else None, 'uses': c,
             'units': sorted(T.tls_users[vo][vr]),
             'initial bytes': ('past the template\'s end' if vr >= sr else
                               'the original\'s' if rel.bytes(tr['start'] + vr, w) == init_o else 'other'),
             'how': sorted(set(h for s, u, h in T.tls_funcs.get((vo, vr), ())))}
            for vr, c in rs.most_common()]
        past = [vr for vr in rs if vr >= sr]
        if past:
            fn = sorted(set(s for s, u, h in T.tls_funcs.get((vo, past[0]), ())))
            res.add(oa, T.name(tr['start'] + rs.most_common(1)[0][0]), 'tls', 'D',
                    'the original\'s per-thread variable at offset 0x%x has no storage in the relink\'s template: %s '
                    'reaches offset 0x%x, past its end (0x%x), so it reads and writes the heap after every thread\'s '
                    'TLS block; %d storages in all: %s' % (vo, ', '.join(fn[:3]), past[0], sr, len(rs), names), 'stop',
                    orig_size=w, relink_addr=tr['start'] + past[0])
            continue
        if len(rs) > 1:
            res.add(oa, T.name(tr['start'] + rs.most_common(1)[0][0]), 'tls', 'C',
                    'the original\'s per-thread variable at offset 0x%x (%d bytes, %s initially) is %d storages in the '
                    'relink\'s template, so code in different units reads and writes different variables: %s%s; '
                    '%d of the %d copies start with other initial bytes' % (
                        vo, w, init, len(rs), names, ' ...' if len(rs) > 4 else '', len(diff), len(rs)),
                    'stop', orig_size=w, relink_addr=tr['start'] + rs.most_common(1)[0][0], relink_size=w)
        elif diff:
            vr = diff[0]
            res.add(oa, T.name(tr['start'] + vr), 'tls', 'B',
                    'offset 0x%x (%s initially), at 0x%x in the relink\'s template (%s): each thread starts with other '
                    'initial bytes' % (vo, init, vr, names), 'stop', orig_size=w, relink_addr=tr['start'] + vr,
                    relink_size=w)
        else:
            vr = next(iter(rs))
            res.add(oa, T.name(tr['start'] + vr), 'tls', 'OK', 'offset 0x%x, one storage at 0x%x in the relink\'s '
                    'template (%d uses), the same initial bytes' % (vo, vr, rs[vr]), orig_size=w,
                    relink_addr=tr['start'] + vr, relink_size=w)
    nz = [k for k, b in enumerate(org.bytes(to['start'], so)) if b]
    res.extra['tls'] = {'original template': [hx(to['start']), hx(to['end'])],
                        'relink template': [hx(tr['start']), hx(tr['end'])],
                        'template bytes per object': dict(per_obj.most_common()),
                        'functions using TLS compared': sites, 'original offsets used': len(uses),
                        'accesses': sum(sum(c.values()) for c in uses.values()),
                        'original template offsets with nonzero initial bytes': ['0x%x' % k for k in nz],
                        'storages per original offset': storages}


TLS_LOAD = re.compile(rb'\x64(?:\xa1|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])\x2c\x00\x00\x00')


BYTE_OPS = {0x00, 0x02, 0x08, 0x0a, 0x10, 0x12, 0x18, 0x1a, 0x20, 0x22, 0x28, 0x2a, 0x30, 0x32, 0x38, 0x3a, 0x80,
            0x84, 0x86, 0x88, 0x8a, 0xc0, 0xc6, 0xd0, 0xd2, 0xf6, 0xfe}


def disp32_field(code):
    """(offset, operand width) of the 32-bit displacement of a [register + disp32] memory operand (ModRM mod 2), or
    None. The width is what the instruction reads or writes there: 1, 2, 4 or 8 bytes."""
    i = 0
    word = False
    while code[i] in x86_len.PREFIXES:
        if code[i] == 0x67:
            return None
        word |= code[i] == 0x66
        i += 1
    op = code[i]
    i += 1
    width = 2 if word else 4
    if op == 0x0f:
        op2 = code[i]
        i += 1
        spec = 'm' if op2 in (0x38, 0x3a) else x86_len.TWO.get(op2)
        if op2 in (0x38, 0x3a):
            i += 1
        if op2 in (0xb6, 0xbe) or 0x90 <= op2 <= 0x9f:
            width = 1
        elif op2 in (0xb7, 0xbf):
            width = 2
    else:
        spec = x86_len.ONE.get(op)
        if op in BYTE_OPS:
            width = 1
        elif op in (0xdd, 0xdc):
            width = 8
    if not spec or spec[0] not in 'mgG':
        return None
    m = code[i]
    if m >> 6 != 2:
        return None
    return (i + 2 if m & 7 == 4 else i + 1), width


def tls_uses(rel, org, T, size_o, size_r):
    """{original TLS offset: Counter(relink TLS offset)} over every placed listed function that loads the thread's
    TLS array: instruction by instruction, a [reg + disp32] whose displacements differ, the original's inside its
    template and the relink's inside its own, is a TLS offset. Returns (uses, functions compared)."""
    uses = collections.defaultdict(collections.Counter)
    widths = collections.defaultdict(int)
    users = collections.defaultdict(lambda: collections.defaultdict(set))
    T.tls_funcs = {}
    T.tls_sites = []                     # (original instruction, relink instruction, field offset, vo, vr, how)
    n = 0
    pieces = [(a, size, sym, unit, False) for a, size, sym, unit in T.recipe_rows] + [
        (s, e - s, 'code.obj island', 'code.obj', True) for s, e, r, it in T.islands]
    for a, size, sym, unit, island in pieces:
        if size < 8:
            continue
        ob = org.bytes(a, size)
        if not TLS_LOAD.search(ob):
            continue
        r = T.here(a)
        if r is None:
            continue
        rb = rel.bytes(r, size)
        n += 1
        i = 0
        blocks = set()                      # registers holding the thread's TLS block (code copied from the image)
        array = None
        while i < size:
            try:
                ln, br = x86_len.decode_one(ob, i)
            except x86_len.DecodeError:
                break
            insn = ob[i:i + ln]
            if island:
                # code.obj keeps the image's bytes, so a TLS offset it did not rebind is the same number in both:
                # follow `mov rA, fs:[2Ch]`, `mov rB, [rA + rI*4]`, then [rB + disp32] is a TLS access
                if TLS_LOAD.match(insn):
                    array = 0 if insn[1] == 0xa1 else (insn[2] >> 3) & 7
                elif len(insn) == 3 and insn[0] == 0x8b and insn[1] & 0xc7 == 0x04 and insn[2] >> 6 == 2 \
                        and array is not None and insn[2] & 7 == array:
                    blocks.add((insn[1] >> 3) & 7)
                fw = disp32_field(ob[i:i + ln + 4])
                if fw is not None and fw[0] + 4 <= ln and (insn[fw[0] - 1] & 7) in blocks and (
                        insn[fw[0] - 1] >> 6) == 2:
                    vo = struct.unpack_from('<I', ob, i + fw[0])[0]
                    vr = struct.unpack_from('<I', rb, i + fw[0])[0]
                    if vo < size_o and vr < size_r + 0x10000:
                        uses[vo][vr] += 1
                        widths[vo] = max(widths[vo], fw[1])
                        users[vo][vr].add('code.obj 0x%08x' % a)
                        T.tls_funcs.setdefault((vo, vr), set()).add(('code.obj island 0x%08x' % a, 'code.obj', 'disp'))
                        T.tls_sites.append((a + i, r + i, fw[0], vo, vr, 'disp'))
                i += ln
                continue
            if ob[i:i + ln] != rb[i:i + ln]:
                # the differing bytes, relocated fields and the branch displacement aside, are one SECREL field: a
                # [reg + disp32] displacement, or an immediate (`add eax, offset tls_var` computes an address)
                masked = set()
                for k in range(max(0, i - 3), i + ln):
                    if a + k in org.relocs:
                        masked |= set(range(k - i, k - i + 4))
                if br:
                    masked |= set(range(br[0], br[0] + br[1]))
                diff = [k for k in range(ln) if ob[i + k] != rb[i + k] and k not in masked]
                fw = disp32_field(ob[i:i + ln + 4])
                windows = ([(fw[0], fw[1], 'disp')] if fw is not None and fw[0] + 4 <= ln else []) + [
                    (ln - 4, 4, 'imm')]
                for f, width, how in windows:
                    if not diff or not all(f <= k < f + 4 for k in diff) or any(k in masked for k in range(f, f + 4)):
                        continue
                    vo = struct.unpack_from('<I', ob, i + f)[0]
                    vr = struct.unpack_from('<I', rb, i + f)[0]
                    if vo != vr and vo < size_o and vr < size_r + 0x10000:
                        uses[vo][vr] += 1
                        widths[vo] = max(widths[vo], width if how == 'disp' else 0)
                        users[vo][vr].add(unit)
                        T.tls_funcs.setdefault((vo, vr), set()).add((sym, unit, how))
                        T.tls_sites.append((a + i, r + i, f, vo, vr, how))
                        break
            i += ln
    T.tls_widths, T.tls_users = widths, users
    return uses, n


# ---------------------------------------------------------------------------------------------------------------
# Stage 2, part 2: start-up code, initialiser tables, atexit registrations


def judge_code(rel, org, T, r, o, stop='func', depth=1):
    """Is the code at relink r the original's code at o? (class, why, size, severity). By comparing the code, each
    call or pointer in it judged through T and, where T cannot say, by what both point at (refine_pair). A call
    that reaches the runtime library's own implementation of a std:: function where the original's reaches the
    game's instantiation is C with severity note; any other difference is a stop."""
    if r == 0:
        return 'D', 'empty (0) where the original has code', 0, 'stop'
    if T.unreachable is not None and r == T.unreachable:
        return 'D', 'points at _fnv_unreachable (INT3)', 0, 'stop'
    if not rel.in_text(r):
        return 'D', 'points outside .text (%s)' % rel.section(r), 0, 'stop'
    eq, pairs, why, size = compare_code(rel, org, r, o, stop=stop)
    if not eq:
        trap = rel.u8(r + size) == 0xcc and org.u8(o + size) != 0xcc
        return ('D' if trap else 'B'), ('INT3 at +0x%x where the original has code' % size if trap else why), size, \
            'stop'
    bad, tags = [], collections.Counter()
    for verdict, kind, off, vr, vo in judge_pairs(T, pairs, inside=(r, o, size)):
        if verdict == 'ok':
            continue
        v2, tag = refine_pair(rel, org, T, verdict, kind, vr, vo, depth)
        if v2 == 'ok':
            tags[tag] += 1
            continue
        bad.append((v2, kind, off, vr, vo, tag))
    if not bad:
        return 'OK', 'the same code' + (' (T: the original\'s own copy)' if T.orig(r) == o else '') + (
            '; %s' % ', '.join('%s %d' % kv for kv in sorted(tags.items())) if tags else ''), size, 'note'
    bad.sort(key=lambda b: b[0] == 'library')
    v, kind, off, vr, vo, tag = bad[0]
    sev = 'note' if all(b[0] == 'library' for b in bad) else 'stop'
    return 'C', '%s at +0x%x reaches %s (%s), where the original\'s reaches 0x%08x%s%s' % (
        'call/jump' if kind == 'rel' else 'pointer', off, hx(vr), T.name(vr), vo,
        ' (%s)' % tag if tag else ('' if v == 'other' else ' (T knows neither)'),
        ' and %d more' % (len(bad) - 1) if len(bad) > 1 else ''), size, sev


def check_startup(rel, org, T, res):
    walk, data = startup(rel, org, T)
    for r, o, eq, why, size, judged in walk:
        name = T.name(r)
        if not eq:
            res.add(o, name, 'function', 'B', 'start-up code: %s' % why, 'stop', relink_addr=r)
            continue
        bad = [j for j in judged if j[0] != 'ok']
        if bad:
            v, kind, off, vr, vo = bad[0]
            res.add(o, name, 'function', 'C', 'start-up code: %s at +0x%x reaches %s (%s) where the original has 0x%08x' % (
                kind, off, hx(vr), T.name(vr), vo), 'stop', orig_size=size, relink_addr=r, relink_size=size)
        else:
            res.add(o, name, 'function', 'OK', 'start-up code, walked in lockstep from the entry point: the same '
                    'instructions, every call and pointer through T (%d)' % len(judged), orig_size=size,
                    relink_addr=r, relink_size=size)
    res.extra['start-up walk'] = {'functions': len(walk), 'equal': sum(1 for w in walk if w[2])}


def runtime_label(T, r):
    n = T.name(r) or hx(r)
    o = T.obj(r) or ''
    return '%s (%s)' % (n, o.split(':')[-1]) if o else n


def atexit_registrations(org, o, pairs, atexit_o):
    """[(destructor in the relink, destructor in the original)] from a comparison of the code at original o: each
    `call _atexit` and the code address the nearest `push offset` before it pushed (the compiler may put another
    instruction between, `mov [guard], 1` say)."""
    out = []
    for k, (kind, off, vr, vo) in enumerate(pairs):
        if kind != 'rel' or vo != atexit_o:
            continue
        for kind2, off2, vr2, vo2 in reversed(pairs[:k]):
            if kind2 == 'abs' and org.u8(o + off2 - 1) == 0x68 and org.in_text(vo2):
                out.append((vr2, vo2))
                break
    return out


def storage_users(org, T, init_o, o_entries, span=0x60):
    """Who in the original uses what the initialiser at init_o constructs: every pointer it holds into data names a
    storage; the functions whose code points into [storage, storage + span), each classed as an initialiser (an
    entry of the table), a destructor (a code address an initialiser pushes), runtime code, or game code. When no
    game code uses the object, a relink that never constructs it changes nothing until something starts to."""
    entries = set(v for p, v in o_entries)
    eq, pairs, why, size = compare_code(org, org, init_o, init_o, stop='func')
    stores = [vo for kind, off, vr, vo in pairs if kind == 'abs' and org.section(vo) == '.data']
    dtors = set(vo for kind, off, vr, vo in pairs if kind == 'abs' and org.in_text(vo))
    out = {}
    for st in stores:
        for s in org.reloc_list:
            v = org.u32(s)
            if not st <= v < st + span or not org.in_text(s):
                continue
            row = T.listed(s)
            f = row[0] if row else (T.island(s)[0] if T.island(s) else s)
            if RUNTIME_SPAN[0] <= s < RUNTIME_SPAN[1]:
                out[f] = 'runtime'
            elif f in entries or s == init_o or init_o <= s < init_o + size:
                out[f] = 'initialiser'
            elif any(d <= s < d + 16 for d in dtors) or (row and row[2].startswith('??__F')):
                out[f] = 'destructor'
            elif T.island(s) and T.island(s)[3].get('cls') == 'unknown' and org.u8(f) in (0xb9, 0x68):
                out[f] = 'destructor'
            else:
                out[f] = 'game code'
    return out


def check_inittab(rel, org, T, res):
    atexit_o = T.orig(T.by_name['_atexit'])
    registered = []
    for (a, z), (oa, oz) in table_bounds(T).items():
        ra, rz = T.by_name[a], T.by_name[z]
        tname = '%s..%s' % (a.lstrip('_'), z.lstrip('_'))
        r_entries = [(p, v) for p, v in table_entries(rel, ra, rz) if v]
        o_entries = [(p, v) for p, v in table_entries(org, oa, oz) if v]
        r_orig = [T.orig(v) for p, v in r_entries]
        # entries T cannot translate (runtime initialisers): paired by their code, in table order among equals
        how = {}
        free_r = [k for k, x in enumerate(r_orig) if x is None]
        for p, v in o_entries:
            if T.here(v) is not None:
                continue
            fits = []
            for k in free_r:
                cp = T.checkpoint()             # a candidate only: what its comparison learns is put back
                c, why, size, sv = judge_code(rel, org, T, r_entries[k][1], v)
                T.rollback(cp)
                if c == 'C' and sv == 'note':
                    c = 'OK'                # only the library's own copy of a std:: function in it: see the detail
                if c in ('OK', 'C'):
                    fits.append((0 if c == 'OK' else 1, k, c, why))
            if fits:
                fits.sort()
                best = [f for f in fits if f[0] == fits[0][0]]
                k = best[0][1]
                judge_code(rel, org, T, r_entries[k][1], v)       # the chosen pair: now it may teach T
                r_orig[k] = v
                free_r.remove(k)
                how[v] = (k, len(best), best[0][2], best[0][3])
        o_seq = [v for p, v in o_entries]
        r_seq = [x if x is not None else ('relink only', k) for k, x in enumerate(r_orig)]
        sm = difflib.SequenceMatcher(None, o_seq, r_seq, autojunk=False)
        in_order = set()
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == 'equal':
                in_order.update(range(i1, i2))
        r_index = {x: k for k, x in enumerate(r_seq)}
        moved = 0
        for i, (p, v) in enumerate(o_entries):
            k = r_index.get(v)
            if k is not None:
                rp, rv = r_entries[k]
                label = T.name(rv)
                if T.runtime_object(rv):
                    label = runtime_label(T, rv)
                shape = ''
                if v in how:
                    shape = ' (a runtime initialiser T does not know, paired by its code%s)' % (
                        ', in table order among %d that fit' % how[v][1] if how[v][1] > 1 else '')
                if v in how and how[v][2] == 'C':
                    users = storage_users(org, T, v, o_entries)
                    quiet = users and all(u in ('initialiser', 'destructor', 'runtime') for u in users.values())
                    res.add(p, 'runtime initialiser 0x%08x (nearest in the relink: %s)' % (v, label), 'inittab', 'C',
                            '%s entry %d of %d: no relink initialiser runs this code over the original\'s storage; the '
                            'nearest, %s (entry %d of %d), runs the same instructions, but its %s; in the original that '
                            'storage and the object built on it are used by %s' % (
                                tname, i + 1, len(o_entries), label, k + 1, len(r_entries), how[v][3],
                                ', '.join('%s (%s)' % (hx(a), u) for a, u in sorted(users.items())[:8]) or 'nothing'),
                            'note' if quiet else 'stop', relink_addr=rp)
                    continue
                if i in in_order:
                    res.add(p, label, 'inittab', 'OK', '%s entry %d of %d, in the original\'s order%s' % (
                        tname, i + 1, len(o_entries), shape), relink_addr=rp)
                else:
                    moved += 1
                    res.add(p, label, 'inittab', 'A', '%s entry %d of %d in the original, %d of %d in the relink: it '
                            'runs at another point of start-up%s' % (tname, i + 1, len(o_entries), k + 1, len(r_entries),
                                                                     shape),
                            'note' if T.runtime_object(rv) else 'stop', relink_addr=rp)
                eq, pairs, w2, s2 = compare_code(rel, org, rv, v, stop='func')
                if eq:
                    registered += [(d_r, d_o, v, rv) for d_r, d_o in atexit_registrations(org, v, pairs, atexit_o)]
            else:
                h = T.here(v)
                res.add(p, (T.recipe_name(v) or hx(v)), 'inittab', 'D', '%s entry %d of %d: the relink\'s table does '
                        'not hold it%s' % (tname, i + 1, len(o_entries),
                                           ' (its code is at %s)' % hx(h) if h is not None else ' (no relink code for it)'),
                        'stop')
        extra = [r_entries[k] for k, x in enumerate(r_seq) if isinstance(x, tuple)]
        n_same = len(o_entries) == len(r_entries)
        detail = '%d entries in %d slots against %d in %d' % (len(r_entries), (rz - ra) // 4 + 1, len(o_entries),
                                                              (oz - oa) // 4 + 1)
        if extra:
            names = collections.Counter(runtime_label(T, v) for p, v in extra)
            detail += '; %d run in the relink only: %s' % (len(extra), ', '.join(
                n + (' x%d' % c if c > 1 else '') for n, c in names.items()))
        if moved:
            detail += '; %d of the original\'s run at another point' % moved
        res.add(oa, '%s (the table)' % tname, 'inittab', 'OK' if n_same and not extra and not moved else 'A', detail,
                'note', orig_size=oz - oa + 4, relink_addr=ra, relink_size=rz - ra + 4)
        res.extra.setdefault('initialiser tables', {})[tname] = {
            'original': [hx(oa), hx(oz), len(o_entries)], 'relink': [hx(ra), hx(rz), len(r_entries)],
            'relink only': [runtime_label(T, v) for p, v in extra], 'moved': moved}
    # the destructors the C++ initialisers register with atexit, in the original and through T in the relink
    for d_r, d_o, init_o, init_r in registered:
        cls, why, size, sev = judge_code(rel, org, T, d_r, d_o)
        res.add(d_o, T.name(d_r), 'function', cls, 'the destructor initialiser 0x%08x registers with atexit: %s' % (
            init_o, why), sev, orig_size=size or None, relink_addr=d_r, relink_size=size or None)
    res.extra['atexit registrations compared'] = len(registered)


# ---------------------------------------------------------------------------------------------------------------
# Stage 2, part 3: exception handling


def pair_runtime_sites(rel, org, T, o_sites, r_sites):
    """Sites inside runtime code T cannot translate: each original site is paired with the relink site whose
    function (the map's symbol around it, the same offset back in the original) compares equal; the function's
    whole extent then pairs in T. Returns {original site: relink site}."""
    out = {}
    for so in o_sites:
        if T.here(so) is not None:
            continue
        hits = []
        for sr in r_sites:
            w = T.syms.at(sr)
            if not w or sr in out.values():
                continue
            k = w['offset']
            eq, pairs, why, size = compare_code(rel, org, sr - k, so - k, stop='func')
            if eq and size > k:
                hits.append((sr, k, size))
        if len(hits) == 1:                          # several functions of the same code: no pairing by shape
            sr, k, size = hits[0]
            T.add_range(so - k, sr - k, size)
            out[so] = sr
    return out


def stub_funcinfo(side, st):
    """(FuncInfo, load site) of the __ehhandler$ stub that starts at st, or None."""
    for x in range(st, st + 64):
        if side.u8(x) == 0xb8 and x + 1 in side.relocs and side.u8(x + 5) == 0xe9:
            fi = side.u32(x + 1)
            if side.section(fi) == '.rdata' and side.u32(fi) in EH_MAGIC:
                return fi, x + 1
    return None


def check_descriptor(rel, org, T, res, d_o, d_r, where):
    """A type descriptor a catch clause or a catchable type names: the relink's pointer must reach the storage at the
    descriptor's original address (the one every reference reaches: RTTI identity is the address), carrying the
    original's class name and the runtime's type_info vftable."""
    if d_o == 0 and d_r == 0:
        return 'OK', 'note'
    if d_o == 0 or d_r == 0:
        res.add(d_o or 0, 'catch (...)' if not d_o else org.cstr(d_o + 8), 'descriptor', 'C',
                '%s: one image catches everything (no type), the other a type' % where, 'stop', relink_addr=d_r)
        return 'C', 'stop'
    name_o, name_r = org.cstr(d_o + 8), rel.cstr(d_r + 8)
    h = T.here(d_o)
    vo, vr = org.u32(d_o), rel.u32(d_r)
    vft_ok = T.orig(vr) == vo
    sev = 'stop'
    if name_o != name_r:
        cls, why = 'C', 'reaches a descriptor of another class, %s at %s (%s): catch and dynamic_cast match a type by ' \
                        'address, then by name, so this one matches neither' % (name_r, hx(d_r), T.obj(d_r))
    elif not vft_ok:
        cls, why = 'C', 'the descriptor\'s first field is not the runtime\'s type_info vftable'
    elif h == d_r or T.orig(d_r) == d_o:
        cls, why = 'OK', 'the descriptor at its original address, with the original\'s class name'
    elif h is None and T.runtime_object(d_r):
        cls, why = 'OK', 'the runtime\'s own descriptor (%s), with the original\'s class name' % T.obj(d_r)
    else:
        cls, sev = 'C', 'note'
        why = 'another storage of the same class name, %s (%s), not the descriptor at the original address (%s): ' \
              'catch and dynamic_cast compare names after addresses, so it still matches' % (
                  hx(d_r), T.obj(d_r), hx(h) if h is not None else 'none')
    res.add(d_o, name_o, 'descriptor', cls, '%s: %s' % (where, why), sev, orig_size=8 + len(name_o) + 1,
            relink_addr=d_r, relink_size=8 + len(name_r) + 1)
    return cls, sev


def worst(classes):
    for c in CLASS_ORDER:
        if c in classes:
            return c
    return 'OK'


class Issues:
    """What one table item differs in: (class, severity, text) each; the item takes the worst class and the highest
    severity."""

    def __init__(self):
        self.rows = []

    def add(self, cls, text, sev='stop'):
        if cls != 'OK':
            self.rows.append((cls, sev, text))

    def cls(self):
        return worst([c for c, s, t in self.rows])

    def sev(self):
        return max((s for c, s, t in self.rows), key=SEVERITY_RANK.get, default='note')

    def text(self, ok):
        return '; '.join(t for c, s, t in self.rows) or ok


def compare_funcinfo(rel, org, T, res, fi_o, st_o, fi_r, st_r, owner, unit, stats):
    """One function's C++ EH, the original's against the relink's: stub, FuncInfo, unwind map and funclets, try
    blocks, catch handlers and the type descriptors they name."""
    # the stub: `mov eax, offset FuncInfo; jmp ___CxxFrameHandler3`, after the /GS cookie checks
    eq, pairs, why, size = compare_code(rel, org, st_r, st_o, stop='jmp')
    if not eq:
        res.add(st_o, '__ehhandler$%s' % owner, 'function', 'B', 'the stub differs: %s' % why, 'stop', unit,
                relink_addr=st_r)
    else:
        bad = []
        for j in judge_pairs(T, [p for p in pairs if not (p[0] == 'abs' and p[3] == fi_o)]):
            if j[0] != 'ok' and refine_pair(rel, org, T, j[0], j[1], j[3], j[4], 1)[0] != 'ok':
                bad.append(j)
        res.add(st_o, '__ehhandler$%s' % owner, 'function', 'C' if bad else 'OK',
                'the stub: %s' % ('%s at +0x%x reaches %s, the original\'s 0x%08x' % (
                    bad[0][1], bad[0][2], T.name(bad[0][3]), bad[0][4]) if bad else
                    'the same cookie checks and jump to ___CxxFrameHandler3'), 'stop', unit, orig_size=size,
                relink_addr=st_r, relink_size=size)
    fo, fr = funcinfo(org, fi_o), funcinfo(rel, fi_r)
    copy = T.orig(fi_r) == fi_o
    stats['copies'] += copy
    fi = Issues()
    for key in ('magic', 'flags', 'nip', 'ip2state'):
        if fo[key] != fr[key]:
            fi.add('B', '%s 0x%x against 0x%x' % (key, fr[key], fo[key]))
    for key, what in (('max_state', 'unwind states'), ('ntry', 'try blocks')):
        if fo[key] != fr[key]:
            fi.add('A', '%d %s against %d' % (fr[key], what, fo[key]))
    if bool(fo['estypes']) != bool(fr['estypes']):
        fi.add('B', 'exception specification list in one image only')
    res.add(fi_o, 'FuncInfo %s' % owner, 'table', fi.cls(), fi.text(
        '%d unwind states, %d try blocks%s' % (fo['max_state'], fo['ntry'], ', the original\'s copy (globals.obj)'
                                               if copy else '')), fi.sev(), unit, orig_size=36, relink_addr=fi_r,
            relink_size=36)
    # unwind map and funclets
    if fo['max_state']:
        um = Issues()
        for k in range(min(fo['max_state'], fr['max_state'])):
            (to_o, ao), (to_r, ar) = fo['states'][k], fr['states'][k]
            if to_o != to_r:
                um.add('B', 'state %d unwinds to %d against %d' % (k, to_r, to_o))
            if not ao and not ar:
                continue
            if ao and not ar:
                um.add('D', 'state %d has no funclet' % k)
                continue
            if ar and not ao:
                um.add('B', 'state %d has a funclet the original lacks' % k)
                continue
            key = (ar, ao)
            if key not in stats['funclets']:
                stats['funclets'][key] = judge_code(rel, org, T, ar, ao)
                cls, why, fsize, fsev = stats['funclets'][key]
                res.add(ao, 'unwind funclet of %s' % owner, 'function', cls, why, fsev, unit,
                        orig_size=fsize or None, relink_addr=ar, relink_size=fsize or None)
            if stats['funclets'][key][0] == 'D':
                um.add('D', 'state %d: %s' % (k, stats['funclets'][key][1]))
        if fo['max_state'] != fr['max_state']:
            um.add('A', '%d entries against %d' % (fr['max_state'], fo['max_state']))
        res.add(fo['unwind'], 'unwind map of %s' % owner, 'table', um.cls(), um.text(
            '%d states, the same unwind targets, every funclet slot filled' % fo['max_state']), um.sev(), unit,
                orig_size=8 * fo['max_state'], relink_addr=fr['unwind'], relink_size=8 * fr['max_state'])
    # try blocks, catch handlers, catch types
    if fo['ntry']:
        tm = Issues()
        for k in range(min(fo['ntry'], fr['ntry'])):
            to_, tr_ = fo['tries'][k], fr['tries'][k]
            for key in ('low', 'high', 'catch_high'):
                if to_[key] != tr_[key]:
                    tm.add('B', 'try %d %s %d against %d' % (k, key, tr_[key], to_[key]))
            if to_['ncatch'] != tr_['ncatch']:
                tm.add('A', 'try %d has %d catch clauses against %d' % (k, tr_['ncatch'], to_['ncatch']))
            ha = Issues()
            for c in range(min(len(to_['handlers']), len(tr_['handlers']))):
                (adj_o, ty_o, disp_o, h_o), (adj_r, ty_r, disp_r, h_r) = to_['handlers'][c], tr_['handlers'][c]
                if adj_o != adj_r or disp_o != disp_r:
                    ha.add('B', 'clause %d: adjectives 0x%x/disp %d against 0x%x/%d' % (c, adj_r, disp_r, adj_o, disp_o))
                dc, dsev = check_descriptor(rel, org, T, res, ty_o, ty_r, 'catch clause %d of try %d in %s' % (c, k, owner))
                stats['catch types'][(dc, dsev)] += 1
                ha.add(dc, 'clause %d catches %s where the original catches %s' % (
                    c, rel.cstr(ty_r + 8) if ty_r else '...', org.cstr(ty_o + 8) if ty_o else '...'), dsev)
                cls, why, hsize, hsev = judge_code(rel, org, T, h_r, h_o)
                res.add(h_o, 'catch block of %s' % owner, 'function', cls, why, hsev, unit, orig_size=hsize or None,
                        relink_addr=h_r, relink_size=hsize or None)
                stats['catch blocks'][cls] += 1
                if cls == 'D':
                    ha.add('D', 'clause %d: %s' % (c, why))
            res.add(to_['harr'], 'catch clauses of try %d in %s' % (k, owner), 'table', ha.cls(), ha.text(
                '%d clauses: the same types, adjectives and handlers' % to_['ncatch']), ha.sev(), unit,
                    orig_size=16 * to_['ncatch'], relink_addr=tr_['harr'], relink_size=16 * tr_['ncatch'])
        if fo['ntry'] != fr['ntry']:
            tm.add('A', '%d try blocks against %d' % (fr['ntry'], fo['ntry']))
        res.add(fo['trymap'], 'try blocks of %s' % owner, 'table', tm.cls(), tm.text(
            '%d try blocks with the same state ranges' % fo['ntry']), tm.sev(), unit, orig_size=20 * fo['ntry'],
                relink_addr=fr['trymap'], relink_size=20 * fr['ntry'])


def check_eh(rel, org, T, res):
    os_, rs = eh_stubs(org), eh_stubs(rel)
    orefs = org.code_refs()
    r_fi_of_stub = {st: fi for fi, v in rs.items() for st, s, j in v}
    stats = {'funclets': {}, 'catch types': collections.Counter(), 'catch blocks': collections.Counter(),
             'copies': 0, 'paired': 0, 'not placed': 0, 'runtime': 0}
    # parents of original FuncInfos in runtime code T cannot translate: paired by their function's code
    o_rt = []
    for fi_o, stubs in os_.items():
        st_o = stubs[0][0]
        for p in orefs.get(st_o, ()):
            if not T.owner(p) and T.here(p) is None and not st_o <= p < stubs[0][1] + 9:
                o_rt.append(p)
    r_rt = [p for fi, v in rs.items() for st, s, j in v for p in rel.code_refs().get(st, ())
            if T.runtime_object(p) and not st <= p < s + 9]
    pair_runtime_sites(rel, org, T, o_rt, r_rt)
    paired_r = set()
    for fi_o in sorted(os_):
        st_o, s_o, j_o = os_[fi_o][0]
        parents = [p for p in orefs.get(st_o, ()) if not st_o <= p < s_o + 9]
        found, why_not = None, None
        owner, unit = None, None
        for p in parents:
            ow = T.owner(p)
            if ow:
                owner, unit = ow[0], ow[1]
            pr = T.here(p)
            if pr is None:
                why_not = why_not or ('F', 'pruned: the parent %s is not placed in the relink' % ow[0] if ow else
                                      'pruned: its parent is runtime code at 0x%08x that no relink runtime function matches '
                                      'by its code (the relink does not link that member)' % p)
                continue
            owner = owner or runtime_label(T, pr)
            if pr not in rel.relocs:
                why_not = ('D', 'the relink\'s %s holds no relocated pointer at +0x%x where the original points at '
                           'its EH stub' % (T.name(pr), p - st_o))
                continue
            st_r = rel.u32(pr)
            sf = (r_fi_of_stub[st_r], None) if st_r in r_fi_of_stub else stub_funcinfo(rel, st_r)
            if not sf:
                why_not = ('D', 'the relink\'s pointer there reaches %s, not an EH stub' % (T.name(st_r) or hx(st_r)))
                continue
            found = (sf[0], st_r)
            break
        if not parents:
            why_not = ('F', 'no code of the original points at its stub')
        owner = owner or hx(st_o)
        if found is None:
            cls, why = why_not or ('D', 'no relink counterpart')
            stats['not placed' if cls == 'F' else 'missing'] = stats.get('not placed' if cls == 'F' else 'missing', 0) + 1
            res.add(fi_o, 'FuncInfo %s' % owner, 'table', cls, why, 'note' if cls == 'F' else 'stop', unit, orig_size=36)
            continue
        fi_r, st_r = found
        paired_r.add(fi_r)
        stats['paired'] += 1
        compare_funcinfo(rel, org, T, res, fi_o, st_o, fi_r, st_r, owner, unit, stats)
        # a catch clause of another type: what can its function see thrown?
        fo = funcinfo(org, fi_o)
        row = next((T.listed(p) for p in parents if T.listed(p)), None)
        for t in fo['tries']:
            it = res.items.get(t['harr'])
            if it and it['class'] == 'C' and it['severity'] == 'stop' and row:
                if not hasattr(T, 'o_throw_sites'):
                    T.o_throw_sites = throw_sites(org, T.orig(T.by_name['__CxxThrowException@8']))
                seen = reachable_throws(org, T, row[0], row[1], T.o_throw_sites)
                it['detail'] += '; its function reaches, by direct calls 4 deep, throws of %s' % (
                    ', '.join('%s (in %s)' % (k, ', '.join(sorted(v)[:2])) for k, v in sorted(seen.items())) or 'none')
                stats.setdefault('catch C reachable', {})[owner] = {k: sorted(v) for k, v in seen.items()}
    unpaired = [fi for fi in rs if fi not in paired_r]
    by_obj = collections.Counter()
    twins = collections.Counter()
    twin_examples = []
    listed_names = {r[2]: r[0] for r in T.recipe_rows}
    o_fi_of_parent = {}
    for fi_o, v in os_.items():
        for p in orefs.get(v[0][0], ()):
            row = T.listed(p)
            if row:
                o_fi_of_parent[row[0]] = fi_o
    for fi in unpaired:
        st = rs[fi][0][0]
        parents = [p for p in rel.code_refs().get(st, ()) if not st <= p < rs[fi][0][1] + 9]
        by_obj['runtime' if parents and T.runtime_object(parents[0]) else
               ('no original address (decomp-only or unlisted code)' if parents and T.orig(parents[0]) is None else
                'other')] += 1
        if not parents or T.runtime_object(parents[0]):
            continue
        w = T.syms.at(parents[0])
        name = w['symbol'] if w else ''
        m = re.search(r'FUN_([0-9a-f]{8})', name)
        twin = listed_names.get(name)
        if twin is None and m:
            twin = int(m.group(1), 16)
        kind = 'decomp-only code'
        if twin is not None and twin in o_fi_of_parent:
            fr, fo = funcinfo(rel, fi), funcinfo(org, o_fi_of_parent[twin])
            same = (fr['max_state'], fr['ntry'], [t['ncatch'] for t in fr['tries']]) == (
                fo['max_state'], fo['ntry'], [t['ncatch'] for t in fo['tries']])
            kind = 'a second compile of a function the original has (%s EH shape)' % ('the same' if same else 'another')
            if len(twin_examples) < 8:
                twin_examples.append('%s in %s for 0x%08x' % (name, T.obj(parents[0]), twin))
            fo_addr = o_fi_of_parent[twin]
            old = res.items.get(fo_addr)
            res.add(fo_addr, old['name'] if old else 'FuncInfo of 0x%08x' % twin, 'table', 'B',
                    'the relink also places a second compile of this function, %s (%s), with its own FuncInfo at %s '
                    '(%s EH shape): a duplicate record, layout debt for milestone 3; the copy T places: %s' % (
                        name, T.obj(parents[0]), hx(fi), 'the same' if same else 'another',
                        old['detail'] if old else 'not placed'), 'note', old['unit'] if old else None, orig_size=36,
                    relink_addr=int(old['relink_addr'], 16) if old and old['relink_addr'] else None)
        twins[kind] += 1
    # where the original's try blocks and catch clauses are, against the relink's
    acc = collections.Counter()
    for fi_o in os_:
        f = funcinfo(org, fi_o)
        it = res.items.get(fi_o)
        key = 'paired' if it and it['class'] != 'F' else 'not placed'
        acc[('original', key, 'try blocks')] += f['ntry']
        acc[('original', key, 'catch clauses')] += sum(len(t['handlers']) for t in f['tries'])
    for fi in rs:
        f = funcinfo(rel, fi)
        key = 'paired' if fi in paired_r else 'no original counterpart'
        acc[('relink', key, 'try blocks')] += f['ntry']
        acc[('relink', key, 'catch clauses')] += sum(len(t['handlers']) for t in f['tries'])
    shared = collections.Counter()
    for fi_o in os_:
        it = res.items.get(fi_o)
        if it and it['class'] != 'F' and it.get('relink_addr'):
            shared[it['relink_addr']] += 1
    res.extra['eh'] = {'original FuncInfos': len(os_), 'relink FuncInfos': len(rs), 'paired': stats['paired'],
                       'original\'s copies (globals.obj)': stats['copies'],
                       'not placed (F)': stats.get('not placed', 0), 'missing (D)': stats.get('missing', 0),
                       'funclets compared': len(stats['funclets']),
                       'funclet classes': dict(collections.Counter(v[0] for v in stats['funclets'].values())),
                       'catch types': {'%s/%s' % k: v for k, v in stats['catch types'].items()},
                       'catch blocks': dict(stats['catch blocks']),
                       'relink FuncInfos with no original counterpart': dict(by_obj),
                       'relink FuncInfos with no original counterpart, by parent': dict(twins),
                       'second compiles, examples': twin_examples,
                       'try blocks and catch clauses': {' / '.join(k): v for k, v in sorted(acc.items())},
                       'catch clauses of another type, what their functions can see thrown':
                           stats.get('catch C reachable', {}),
                       'relink FuncInfos serving two or more original ones': sum(1 for v in shared.values() if v > 1),
                       'original FuncInfos sharing a relink one': sum(v for v in shared.values() if v > 1)}


def seh4_sites(side, handler4, prolog4):
    """[(site, scope table)]: `push offset table; push offset __except_handler4` and `push offset table; call
    __SEH_prolog4`, the two ways VC9 code enters a __try frame."""
    out = []
    for s in side.reloc_list:
        if side.in_text(s) and side.u32(s) == handler4 and side.u8(s - 1) == 0x68 and side.u8(s - 6) == 0x68 \
                and s - 5 in side.relocs:
            out.append((s - 5, side.u32(s - 5)))
    if prolog4:
        for c in calls_to(side, prolog4):
            if side.u8(c - 5) == 0x68 and c - 4 in side.relocs:
                out.append((c - 4, side.u32(c - 4)))
    return out


def seh4_records(side, t):
    """The scope records of an SEH4 table: (enclosing level, filter, handler) while they look like records."""
    out = []
    for k in range(32):
        a = t + 16 + 12 * k
        enc, filt, hnd = struct.unpack('<iII', side.bytes(a, 12))
        if not (a + 8 in side.relocs and side.in_text(hnd)) or not (filt == 0 or (a + 4 in side.relocs and side.in_text(filt))):
            break
        if not (enc == -2 or 0 <= enc < k):
            break
        out.append((enc, filt, hnd))
    return out


def check_seh4(rel, org, T, res):
    p4r, p4o = T.by_name.get('__SEH_prolog4'), T.orig(T.by_name.get('__SEH_prolog4', 0))
    o_sites = seh4_sites(org, T.orig(T.by_name['__except_handler4']), p4o)
    r_sites = seh4_sites(rel, T.by_name['__except_handler4'], p4r)
    r_by_site = dict(r_sites)
    pair_runtime_sites(rel, org, T, [s for s, t in o_sites], [s for s, t in r_sites])
    n = collections.Counter()
    for s_o, t_o in o_sites:
        s_r = T.here(s_o)
        ow = T.owner(s_o)
        owner = ow[0] if ow else (runtime_label(T, s_r) if s_r else hx(s_o))
        if s_r is None:
            res.add(t_o, 'SEH4 scope table of %s' % owner, 'table', 'F', 'pruned: its function is not placed' if ow else
                    'pruned: its function is runtime code that no relink runtime function matches by its code (the relink does '
                    'not link that member)', 'note')
            n['F'] += 1
            continue
        t_r = r_by_site.get(s_r)
        if t_r is None:
            res.add(t_o, 'SEH4 scope table of %s' % owner, 'table', 'D', 'the relink\'s function enters no __try frame '
                    'there', 'stop')
            n['D'] += 1
            continue
        ho, hr = struct.unpack('<iIiI', org.bytes(t_o, 16)), struct.unpack('<iIiI', rel.bytes(t_r, 16))
        ro_, rr_ = seh4_records(org, t_o), seh4_records(rel, t_r)
        st = Issues()
        if ho != hr:
            st.add('B', 'cookie offsets %s against %s' % (hr, ho))
        if len(ro_) != len(rr_):
            st.add('A', '%d scope records against %d' % (len(rr_), len(ro_)))
        for k, ((eo, fo_, hdo), (er, fr_, hdr)) in enumerate(zip(ro_, rr_)):
            if eo != er:
                st.add('B', 'record %d encloses %d against %d' % (k, er, eo))
            for what, vr, vo in (('filter', fr_, fo_), ('handler', hdr, hdo)):
                if not vo and not vr:
                    continue
                cls, why, size, sev = judge_code(rel, org, T, vr, vo)
                res.add(vo, '__try %s %d of %s' % (what, k, owner), 'function', cls, why, sev, ow[1] if ow else None,
                        orig_size=size or None, relink_addr=vr, relink_size=size or None)
                st.add(cls, 'record %d %s: %s' % (k, what, why), sev)
        n[(st.cls(), st.sev())] += 1
        res.add(t_o, 'SEH4 scope table of %s' % owner, 'table', st.cls(), st.text(
            '%d scope records, the same cookie offsets, filters and handlers' % len(ro_)), st.sev(),
                ow[1] if ow else None, orig_size=16 + 12 * len(ro_), relink_addr=t_r, relink_size=16 + 12 * len(rr_))
    res.extra['seh4'] = {'original sites': len(o_sites), 'relink sites': len(r_sites),
                         'classes': {'%s/%s' % k if isinstance(k, tuple) else k: v for k, v in n.items()}}


def throw_info(side, ti):
    """A ThrowInfo and its catchable types, or None when ti does not look like one."""
    try:
        attributes, unwind, fwd, cta = struct.unpack('<4I', side.bytes(ti, 16))
        if attributes > 0xf or side.section(cta) != '.rdata' or ti + 12 not in side.relocs:
            return None
        n = side.u32(cta)
        if not 0 < n <= 64:
            return None
        cts = []
        for k in range(n):
            ct = side.u32(cta + 4 + 4 * k)
            props, ptype, mdisp, pdisp, vdisp, size, copy = struct.unpack('<IIiiiiI', side.bytes(ct, 28))
            cts.append(dict(va=ct, props=props, ptype=ptype, disp=(mdisp, pdisp, vdisp), size=size, copy=copy))
        return dict(va=ti, attributes=attributes, unwind=unwind, fwd=fwd, cta=cta, cts=cts)
    except ValueError:
        return None


def throw_sites(side, cxx_throw):
    """{call site: ThrowInfo or None}: every `call __CxxThrowException` and the ThrowInfo pushed in the 16 bytes
    before it (None for `throw;`, which pushes 0)."""
    out = {}
    for c in calls_to(side, cxx_throw):
        ti = None
        for x in range(c - 5, c - 17, -1):
            if side.u8(x) == 0x68 and x + 1 in side.relocs:
                t = throw_info(side, side.u32(x + 1))
                if t:
                    ti = t
                    break
        out[c] = ti
    return out


def check_function_ref(rel, org, T, res, vo, vr, label, unit):
    """A function a ThrowInfo or CatchableType names (the thrown object's destructor, its copy constructor):
    (class, severity). Another implementation by the runtime library (libcpmt's own copy of a std:: member where the
    original's table names the game's instantiation) is B with severity note: the same source, compiled apart."""
    if not vo and not vr:
        return 'OK', 'note'
    if not vo or not vr:
        res.add(vo or 0, label, 'function', 'D' if vo else 'B', 'set in one image only', 'stop', unit, relink_addr=vr)
        return ('D' if vo else 'B'), 'stop'
    if T.orig(vr) == vo:
        res.add(vo, label, 'function', 'OK', 'T: the same function', 'stop', unit, relink_addr=vr)
        return 'OK', 'note'
    cls, why, size, sev = judge_code(rel, org, T, vr, vo)
    if cls == 'B' and T.runtime_object(vr):
        sev = 'note'
        why = 'the runtime library\'s own %s (%s), where the original names the game\'s instantiation (T: %s); ' \
              'other code: %s' % (T.name(vr), T.obj(vr), hx(T.here(vo)) if T.here(vo) else 'not placed', why)
    res.add(vo, label, 'function', cls, why, sev, unit, orig_size=size or None, relink_addr=vr,
            relink_size=size or None)
    return cls, sev


def reachable_throws(org, T, a, size, sites, depth=4):
    """{thrown type name: [throwing function]} for the throw sites the code at original a (size bytes) reaches
    through direct calls, depth calls deep: what a catch clause there can see, as far as static calls tell (calls
    through pointers and vftables are not followed)."""
    seen, out = set(), collections.defaultdict(set)
    frontier = [(a, size)]
    for d in range(depth + 1):
        nxt = []
        for f, n in frontier:
            if f in seen:
                continue
            seen.add(f)
            code = org.bytes(f, n)
            i = 0
            while i < n:
                try:
                    ln, br = x86_len.decode_one(code, i)
                except x86_len.DecodeError:
                    break
                if code[i] == 0xe8 and br:
                    t = f + i + ln + struct.unpack_from('<i', code, i + 1)[0]
                    ti = sites.get(f + i)
                    if f + i in sites and ti:
                        name = org.cstr(ti['cts'][0]['ptype'] + 8) if ti['cts'] else '?'
                        out[name].add(T.recipe_name(f) or T.listed(f + i) and T.listed(f + i)[2] or hx(f))
                    elif org.in_text(t):
                        row = T.listed(t)
                        if row and row[0] == t:
                            nxt.append((t, row[1]))
                        elif RUNTIME_SPAN[0] <= t < RUNTIME_SPAN[1]:
                            nxt.append((t, function_extent(org, t)))
                i += ln
        frontier = nxt
    return out


def function_extent(side, a, limit=0x800):
    """The bytes of the function at a by linear sweep: up to the first return or jump no branch seen passes."""
    i = reach = 0
    while i < limit:
        try:
            n, br, c = insn_at(side, a + i)
        except (x86_len.DecodeError, ValueError):
            break
        if br:
            t = i + n + struct.unpack_from('<i' if br[1] == 4 else '<b', c, br[0])[0]
            if i < t < limit:
                reach = max(reach, t)
        i += n
        op = c[0]
        if (op in (0xc3, 0xc2, 0xe9, 0xeb) or (op == 0xff and (c[1] >> 3) & 7 in (4, 5))) and reach < i:
            break
    return i


def check_throws(rel, org, T, res):
    cxx_r = T.by_name['__CxxThrowException@8']
    o_sites, r_sites = throw_sites(org, T.orig(cxx_r)), throw_sites(rel, cxx_r)
    pair_runtime_sites(rel, org, T, list(o_sites), list(r_sites))
    n = collections.Counter()
    for c_o, ti_o in sorted(o_sites.items()):
        c_r = T.here(c_o)
        ow = T.owner(c_o)
        owner = ow[0] if ow else (runtime_label(T, c_r) if c_r else hx(c_o))
        unit = ow[1] if ow else None
        if ti_o is None:
            n['rethrow'] += 1
            continue
        if c_r is None:
            res.add(ti_o['va'], 'ThrowInfo thrown by %s' % owner, 'table', 'F', 'pruned: the throwing function is not placed',
                    'note', unit)
            n['F'] += 1
            continue
        if c_r not in r_sites:
            res.add(ti_o['va'], 'ThrowInfo thrown by %s' % owner, 'table', 'D', 'the relink does not call '
                    '__CxxThrowException there', 'stop', unit)
            n['D'] += 1
            continue
        ti_r = r_sites[c_r]
        if ti_r is None:
            res.add(ti_o['va'], 'ThrowInfo thrown by %s' % owner, 'table', 'D', 'the relink throws no ThrowInfo there',
                    'stop', unit)
            n['D'] += 1
            continue
        copy = T.orig(ti_r['va']) == ti_o['va']
        ti = Issues()
        if ti_o['attributes'] != ti_r['attributes'] or ti_o['fwd'] != ti_r['fwd']:
            ti.add('B', 'attributes 0x%x against 0x%x' % (ti_r['attributes'], ti_o['attributes']))
        uc, us = check_function_ref(rel, org, T, res, ti_o['unwind'], ti_r['unwind'],
                                    'destructor of the object %s throws' % owner, unit)
        ti.add(uc, 'the thrown object\'s destructor: %s' % uc, us)
        cta = Issues()
        if len(ti_o['cts']) != len(ti_r['cts']):
            cta.add('A', '%d catchable types against %d' % (len(ti_r['cts']), len(ti_o['cts'])))
        for k, (co, cr) in enumerate(zip(ti_o['cts'], ti_r['cts'])):
            ct = Issues()
            tname = org.cstr(co['ptype'] + 8) if co['ptype'] else '?'
            if (co['props'], co['disp'], co['size']) != (cr['props'], cr['disp'], cr['size']):
                ct.add('B', 'properties/displacement/size %s against %s' % (
                    (cr['props'], cr['disp'], cr['size']), (co['props'], co['disp'], co['size'])))
            dc, dsev = check_descriptor(rel, org, T, res, co['ptype'], cr['ptype'],
                                        'catchable type %d of a throw in %s' % (k, owner))
            ct.add(dc, 'its type descriptor: %s' % dc, dsev)
            cc, csev = check_function_ref(rel, org, T, res, co['copy'], cr['copy'],
                                          'copy constructor of a thrown %s' % tname, unit)
            ct.add(cc, 'its copy constructor: %s' % cc, csev)
            res.add(co['va'], 'CatchableType %s' % tname, 'table', ct.cls(), ct.text(
                'the same type, displacement, size and copy constructor'), ct.sev(), unit, orig_size=28,
                    relink_addr=cr['va'], relink_size=28)
            cta.add(ct.cls(), 'type %d (%s): %s' % (k, tname, ct.cls()), ct.sev())
        res.add(ti_o['cta'], 'CatchableTypeArray of a throw in %s' % owner, 'table', cta.cls(), cta.text(
            '%d catchable types, each the original\'s' % len(ti_o['cts'])), cta.sev(), unit,
                orig_size=4 + 4 * len(ti_o['cts']), relink_addr=ti_r['cta'], relink_size=4 + 4 * len(ti_r['cts']))
        ti.add(cta.cls(), 'catchable types: %s' % cta.text(''), cta.sev())
        n[(ti.cls(), ti.sev())] += 1
        res.add(ti_o['va'], 'ThrowInfo thrown by %s' % owner, 'table', ti.cls(), ti.text(
            'the same throw: %d catchable types%s' % (len(ti_o['cts']), ', the original\'s copy' if copy else '')),
                ti.sev(), unit, orig_size=16, relink_addr=ti_r['va'], relink_size=16)
    res.extra['throws'] = {'original sites': len(o_sites), 'relink sites': len(r_sites),
                           'classes': {'%s/%s' % k if isinstance(k, tuple) else k: v for k, v in n.items()}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--stage', type=int, default=2)
    ap.add_argument('--out', default=OUT)
    args = ap.parse_args()
    rel, org, oep = Side(RELINK), Side(ORIGINAL), Side(ORIGINAL_OEP)
    with open(SNAP + '/SNAPSHOT.txt', encoding='utf-8') as f:
        snap = f.read()
    for side, key in ((rel, 'sha256 relink'), (org, 'sha256 original')):
        m = re.search(re.escape(key) + r'.*: ([0-9a-f]{64})', snap)
        if not m or m.group(1) != side.sha256:
            print('%s: SHA-256 %s is not the snapshot\'s' % (side.path, side.sha256))
            return 2
    T = Translation(rel, org)
    if args.stage == 1:
        rows = stage1(rel, org, oep, T)
        w = max(len(r[0]) for r in rows)
        print('%-*s  %-40s %s' % (w, '', 'relink (snapshot)', 'original (plain image)'))
        for what, r, o in rows:
            print('%-*s  %-40s %s' % (w, what, r, o))
        return 0
    res = Results(T)
    startup(rel, org, T)
    steps = [('headers', check_headers), ('sections', check_sections), ('directories', check_directories),
             ('cookie', check_cookie), ('imports', check_imports), ('resources', check_resources), ('tls', check_tls),
             ('startup', check_startup), ('inittab', check_inittab), ('eh', check_eh), ('seh4', check_seh4),
             ('throws', check_throws)]
    for name, fn in steps:
        before = len(res.items)
        fn(rel, org, T, res)
        c = collections.Counter(i['class'] for i in list(res.items.values())[before:])
        print('%-12s %6d items  %s' % (name, len(res.items) - before, ' '.join('%s %d' % kv for kv in sorted(c.items()))))
    commit = re.search(r'changed in commit: (\w+)', snap)
    items = sorted(res.items.values(), key=lambda i: int(i['orig'], 16))
    for i in items:
        i.pop('also', None)
    out = {'method': 'pe', 'snapshot': {'commit': commit.group(1) if commit else None, 'relink_sha256': rel.sha256,
                                        'image_sha256': org.sha256},
           'counts': res.counts(), 'items': items, 'extra': res.extra}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(out, f, indent=0)
    c = res.counts()
    print('counts: %s' % ' '.join('%s %d' % (k, v) for k, v in c.items()))
    sev = collections.Counter((i['class'], i['severity']) for i in items if i['class'] != 'OK')
    print('not OK by class and severity: %s' % ', '.join('%s/%s %d' % (k[0], k[1], v) for k, v in sorted(sev.items())))
    print('wrote %s (%d items)' % (args.out, len(items)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
