#!/usr/bin/env python3
"""Plan A1.3: what the original .text holds that fnv_decomp/build/units.json does not list, and what provides it.

The recipe lists 68,657 functions and 1,954 EH tails. Every other byte of .text is either alignment fill or code
(and a little data) that no unit compiles. This tool carves those bytes into items and attributes each one from
evidence, in this order:

  1. Library code, by byte comparison. Every code section of the MSVC 2008 SP1 static libraries (libcmt.lib,
     libcpmt.lib, ...) is compared with the image where it would have to sit, with the bytes its relocations patch
     masked out. A placement is accepted only when every relocation agrees with every other placement and every
     import reference names the right import-table slot. Placement starts with a search for each section's longest
     fixed byte run in the unexplained bytes, then follows each placed section's relocations to the sections they
     reach, then places small sections through their relocation targets. The recipe's own symbol maps
     (`symbols` in build/units.json) are used only as hints: they are names the decomp gave to whatever the original
     calls, and some are wrong (the recipe's `_memmove` is libcmt's memcpy).
  2. Import thunks: `jmp dword ptr [IAT slot]` (FF 25 + slot), named from the import table.
  3. Third-party static code that is not in the VC++ toolchain, recognised by structure: NVAPI's lazily bound stubs
     (`jmp [slot]` through .data slots, resolved through nvapi_QueryInterface) and DirectInput's predefined data
     formats (DIOBJECTDATAFORMAT arrays that the DIDATAFORMAT structures in .rdata point at).
  4. EH code (.text$x): every FuncInfo the image's base relocations reach. A parent pushes its __ehhandler$ stub, the
     stub loads its FuncInfo (`mov eax, offset`), the FuncInfo's unwind map and try map point at the funclets.
  5. Initialisers: the .CRT$XCU (C++) and .CRT$XIC (C) tables between __xc_a/__xc_z and __xi_a/__xi_z, bound when
     libcmt's __cinit is placed, and the atexit destructors those initialisers register.
  6. Whatever is left is cut at Ghidra's function entries (tools/ghidra/analyze_image.ps1) and described by every
     reference to it (base relocations, rel32 branches, vftables found through RTTI).

Inputs: the owner's plain image (read only, never copied), the recipe, the SP1 libraries, optionally the Ghidra
export. Outputs: tools/out/out_of_scope.json (every item; gitignored, it is derived from the owner's image) and, with
--doc, the generated part of docs/out_of_scope.md (between the GENERATED markers). Neither holds bytes or disassembly
of the game: only addresses, sizes, names and attributions. Python 3.8.

usage: python tools/out_of_scope.py [--image C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe]
           [--units fnv_decomp/build/units.json] [--ghidra tools/out/ghidra_functions.json]
           [--msvc-root C:/fnv-toolchain/sp1] [--out tools/out/out_of_scope.json] [--doc docs/out_of_scope.md]
"""
import argparse
import bisect
import collections
import json
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import coff_lib                                    # noqa: E402
from pe_info import Image, imports as pe_imports   # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')

# Static libraries a /MT release link can take code from, in tie-break order. Debug (libcmtd), /clr (msvcmrt, ptrust)
# and DLL-runtime (msvcrt, msvcprt) libraries cannot be in this link: every unit is compiled /MT.
LIBRARIES = [
    'VC/lib/libcmt.lib', 'VC/lib/libcpmt.lib', 'VC/lib/comsupp.lib', 'VC/lib/comsuppw.lib', 'VC/lib/delayimp.lib',
    'VC/lib/chkstk.obj', 'VC/lib/fp10.obj', 'VC/lib/loosefpmath.obj', 'VC/lib/nothrownew.obj',
    'VC/lib/invalidcontinue.obj', 'VC/lib/smalheap.obj', 'VC/lib/noarg.obj', 'VC/lib/noenv.obj', 'VC/lib/setargv.obj',
    'VC/lib/wsetargv.obj', 'SDK/Lib/strsafe.lib', 'SDK/Lib/MiniDump.Lib',
]
# Import library of each imported DLL that the Windows SDK 6.0A (shipped with VC++ 2008) does not provide.
IMPORT_LIBRARIES = {
    'd3dx9_38.dll': ('d3dx9.lib', 'DirectX SDK, March 2008 (D3DX 38)'),
    'dinput8.dll': ('dinput8.lib', 'DirectX SDK'),
    'dsound.dll': ('dsound.lib', 'DirectX SDK'),
    'steam_api.dll': ('steam_api.lib', 'Steamworks SDK'),
    'binkw32.dll': ('binkw32.lib', 'RAD Bink SDK'),
    'libvorbisfile.dll': ('libvorbisfile.lib', 'Xiph vorbisfile, built by the developer'),
}
DIRECTINPUT_FORMATS = {(256, 256): 'c_dfDIKeyboard', (7, 16): 'c_dfDIMouse', (11, 20): 'c_dfDIMouse2',
                       (44, 80): 'c_dfDIJoystick', (164, 272): 'c_dfDIJoystick2'}
REL32, DIR32, DIR32NB = coff_lib.REL32, coff_lib.DIR32, coff_lib.DIR32NB
EH_MAGIC = (0x19930520, 0x19930521, 0x19930522)
PAD = 0xcc
INIT_TABLES = [('___xc_a', '___xc_z', 'C++ dynamic initializer'), ('___xi_a', '___xi_z', 'C initializer'),
               ('___xp_a', '___xp_z', 'C pre-terminator'), ('___xt_a', '___xt_z', 'C terminator')]


def hx(a):
    return '0x%08x' % a


class Interval:
    """Sorted, non-overlapping [start, end) ranges with a payload."""

    def __init__(self):
        self.starts, self.ends, self.items = [], [], []

    def add(self, start, end, item):
        i = bisect.bisect_left(self.starts, start)
        self.starts.insert(i, start)
        self.ends.insert(i, end)
        self.items.insert(i, item)

    def overlaps(self, start, end):
        i = bisect.bisect_right(self.starts, start) - 1
        if i >= 0 and self.ends[i] > start:
            return True
        return i + 1 < len(self.starts) and self.starts[i + 1] < end

    def at(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and a < self.ends[i]:
            return self.items[i]
        return None

    def next_start(self, a):
        i = bisect.bisect_left(self.starts, a)
        return self.starts[i] if i < len(self.starts) else None


class Program:
    """The plain image: .text bytes, every base relocation and the import table."""

    def __init__(self, path):
        self.img = img = Image(path)
        self.base = img.base
        text = next(s for s in img.sections if s['name'] == '.text')
        self.lo = img.base + text['rva']
        self.text = img.data[text['rawptr']:text['rawptr'] + min(text['vsize'], text['rawsize'])]
        self.hi = self.lo + len(self.text)
        self.sections = [(img.base + s['rva'], img.base + s['rva'] + max(s['vsize'], s['rawsize']), s['name'])
                         for s in img.sections]
        self.entry = int(img.optional_header['entry_point'], 16)
        self.iat = {}
        for dll in pe_imports(img):
            for f in dll['functions']:
                self.iat[int(f['iat'], 16)] = (dll['dll'], f.get('name') or '#%d' % f['ordinal'])
        self.sites = []      # every HIGHLOW base relocation (VA of the patched dword), sorted
        rva, size = img.dir('BASERELOC')
        end = rva + size
        while rva < end:
            page, block = struct.unpack_from('<II', img.data, img.off(rva))
            if block < 8:
                break
            o = img.off(rva) + 8
            for i in range((block - 8) // 2):
                e, = struct.unpack_from('<H', img.data, o + 2 * i)
                if e >> 12 == 3:
                    self.sites.append(img.base + page + (e & 0xfff))
            rva += block
        self.sites.sort()
        self.site_set = set(self.sites)
        self.refs = collections.defaultdict(list)   # target VA -> sites that hold it
        for s in self.sites:
            v = self.u32(s)
            if v is not None:
                self.refs[v].append(s)

    def section(self, va):
        for lo, hi, name in self.sections:
            if lo <= va < hi:
                return name
        return None

    def u32(self, va):
        if va is None:
            return None
        if self.lo <= va <= self.hi - 4:
            return struct.unpack_from('<I', self.text, va - self.lo)[0]
        try:
            return struct.unpack_from('<I', self.img.data, self.img.off(va - self.base))[0]
        except (ValueError, struct.error):
            return None

    def s32(self, va):
        return struct.unpack_from('<i', self.text, va - self.lo)[0]

    def read(self, va, n):
        """n bytes at va from the file; the zero-filled tail of a section reads as zeros; None outside sections."""
        for s in self.img.sections:
            lo = self.base + s['rva']
            if lo <= va and va + n <= lo + max(s['vsize'], s['rawsize']):
                o = va - lo
                raw = self.img.data[s['rawptr'] + o:s['rawptr'] + min(o + n, s['rawsize'])] if o < s['rawsize'] else b''
                return raw + bytes(n - len(raw))
        return None

    def cstr(self, va, limit=96):
        try:
            o = self.img.off(va - self.base)
        except ValueError:
            return None
        raw = self.img.data[o:o + limit].split(b'\0', 1)[0]
        if len(raw) >= 4 and all(32 <= c < 127 for c in raw):
            return raw.decode('ascii')
        return None

    def sites_in(self, start, end):
        i = bisect.bisect_left(self.sites, start)
        j = bisect.bisect_left(self.sites, end)
        return self.sites[i:j]


class Recipe:
    def __init__(self, path):
        with open(path, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        rows = []
        seen = collections.defaultdict(set)
        for ui, u in enumerate(self.units):
            for fn in u['functions']:
                a = int(fn['address'], 16)
                rows.append((a, a + fn['size'], 'function', ui, fn['symbol']))
                for n in [fn['symbol']] + fn.get('fold_aliases', []):
                    seen[n].add(a)
            for t in u.get('eh_tails', []):
                a = int(t['address'], 16)
                rows.append((a, a + t['size'], 'eh_tail', ui, t['parent']))
            for k, v in u.get('symbols', {}).items():
                seen[k].add(int(v, 0))
        rows.sort()
        self.rows = rows
        self.starts = [r[0] for r in rows]
        self.names = {k: next(iter(v)) for k, v in seen.items() if len(v) == 1}
        self.defined = {n for u in self.units for fn in u['functions'] for n in [fn['symbol']] + fn.get('fold_aliases', [])}
        merged = []
        for a, b, _, _, _ in rows:
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self.covered = merged

    def owner(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        for j in range(i, max(-1, i - 8), -1):
            r = self.rows[j]
            if r[0] <= va < r[1]:
                return r
        return None

    def source(self, row):
        return self.units[row[3]]['source']


class LibSection:
    __slots__ = ('id', 'lib', 'member', 'obj', 'index', 'name', 'data', 'align', 'runs', 'fixed', 'relocs', 'defs')


class Libraries:
    def __init__(self, root, libs):
        self.sections = []
        self.objects = []                           # obj id -> (library, member basename)
        self.defs = collections.defaultdict(list)   # global symbol -> [(LibSection, value)]
        self.by_key = {}                            # ('S', obj, section) -> LibSection (code sections only)
        self.data_by_key = {}                       # ('S', obj, section) -> (bytes, relocation mask) of data sections
        self.loaded = []
        for rel in libs:
            path = os.path.join(root, rel)
            if not os.path.exists(path):
                continue
            if path.lower().endswith('.obj'):
                with open(path, 'rb') as f:
                    members = [(os.path.basename(path), coff_lib.CoffObject(f.read(), path))]
            else:
                members = list(coff_lib.Archive(path).objects())
            lib = os.path.basename(path)
            self.loaded.append(lib)
            for member, obj in members:
                oid = len(self.objects)
                self.objects.append((lib, coff_lib.basename(member)))
                for sec in obj.sections[1:]:
                    if not sec.is_code and sec.data and not sec.flags & (coff_lib.IMAGE_SCN_LNK_REMOVE | coff_lib.IMAGE_SCN_LNK_INFO
                                                                         | coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA):
                        m = sec.mask()
                        self.data_by_key[('S', oid, sec.index)] = (sec.data, bytes(m))
                    if not sec.is_code or not sec.data:
                        continue
                    ls = LibSection()
                    ls.id, ls.lib, ls.member, ls.obj, ls.index, ls.name = (len(self.sections), lib, coff_lib.basename(member),
                                                                           oid, sec.index, sec.name)
                    ls.data = sec.data
                    al = (sec.flags >> 20) & 0xf
                    ls.align = 1 << (al - 1) if al else 16
                    mask = sec.mask()
                    runs, start = [], None
                    for i, m in enumerate(mask):
                        if not m and start is None:
                            start = i
                        elif m and start is not None:
                            runs.append((start, i))
                            start = None
                    if start is not None:
                        runs.append((start, len(mask)))
                    ls.runs = runs
                    ls.fixed = sum(e - s for s, e in runs)
                    ls.relocs = []
                    for off, si, typ in sec.relocs:
                        if typ not in (REL32, DIR32, DIR32NB):
                            continue
                        sym = obj.symbols[si]
                        if sym.section > 0:
                            key, val = ('S', oid, sym.section), sym.value
                        elif sym.section == 0:
                            key, val = ('G', sym.name), 0
                        else:
                            continue
                        addend = struct.unpack_from('<i' if typ == REL32 else '<I', sec.data, off)[0]
                        ls.relocs.append((off, typ, key, val, addend))
                    ls.defs = [(s.name, s.value) for s in sec.symbols if s.storage == 2]
                    for name, value in ls.defs:
                        self.defs[name].append((ls, value))
                    self.by_key[('S', oid, sec.index)] = ls
                    self.sections.append(ls)

    def label(self, ls):
        return '%s(%s)' % (ls.lib, ls.member)


def undecorate_import(name):
    n = name[len('__imp_'):]
    if n[:1] in ('_', '@'):
        n = n[1:]
    return re.sub(r'@\d+$', '', n)


class Placer:
    """Puts library sections where the image holds them, keeping every relocation target consistent."""

    def __init__(self, prog, recipe, libs, unexplained):
        self.prog, self.recipe, self.libs = prog, recipe, libs
        self.hints = {('G', n): a for n, a in recipe.names.items()}
        self.bind = {}          # key -> address, from accepted placements only
        self.placed = {}        # LibSection id -> address
        self.alias_of = {}      # LibSection id -> id of the placed identical copy (COMDAT duplicate or ICF fold)
        self.how = {}           # LibSection id -> how it was placed
        self.taken = Interval()
        self.unexplained = unexplained
        self.rejected = collections.Counter()

    def inside_unexplained(self, start, end):
        r = self.unexplained.at(start)
        return r is not None and end <= r[1]

    def check(self, ls, p):
        """None when a fixed byte differs; else (verified relocations, conflicts, new bindings)."""
        prog = self.prog
        off = p - prog.lo
        if off < 0 or off + len(ls.data) > len(prog.text):
            return None
        t, d = prog.text, ls.data
        for s, e in ls.runs:
            if t[off + s:off + e] != d[s:e]:
                return None
        verified, conflicts, new = 0, 0, {}
        for ro, typ, key, val, addend in ls.relocs:
            P = p + ro
            field, = struct.unpack_from('<I', t, off + ro)
            if typ == REL32:
                target = (prog.s32(P) + P + 4 - addend) & 0xffffffff
            elif typ == DIR32:
                target = (field - addend) & 0xffffffff
            else:
                target = (field + prog.base - addend) & 0xffffffff
            if typ == DIR32 and P not in prog.site_set:
                conflicts += 1      # an absolute address the image does not relocate cannot be this reference
                continue
            if key[0] == 'G' and key[1].startswith('__imp_'):
                hit = prog.iat.get(target)
                if hit and hit[1] == undecorate_import(key[1]):
                    verified += 1
                else:
                    conflicts += 1
                continue
            value = (target - val) & 0xffffffff
            known = self.bind.get(key, new.get(key))
            if known is None:
                # A section of this same object that defines no public symbol (a static function, a jump table)
                # cannot be satisfied by another object's copy: it must sit, byte for byte, where this points.
                other = self.libs.by_key.get(key) if key[0] == 'S' else None
                if other is not None and not other.defs and other is not ls:
                    if not self.bytes_match(other, value):
                        conflicts += 1
                        continue
                    verified += 1
                # Data of this object (a string literal, a table, EH tables): the image must hold the same bytes
                # there, relocated ones aside. This is what tells _Xlen ("string too long") from _Xran.
                data = self.libs.data_by_key.get(key) if key[0] == 'S' else None
                if data is not None:
                    have = self.prog.read(value, len(data[0]))
                    if have is None or any(not m and a != b for a, b, m in zip(data[0], have, data[1])):
                        conflicts += 1
                        continue
                    verified += 1
                new[key] = value
            elif known == value:
                verified += 1
            else:
                conflicts += 1
        return verified, conflicts, new

    def bytes_match(self, ls, p):
        off = p - self.prog.lo
        if off < 0 or off + len(ls.data) > len(self.prog.text):
            return False
        t, d = self.prog.text, ls.data
        return all(t[off + s:off + e] == d[s:e] for s, e in ls.runs)

    def observed(self, ls, p, imports_too=False):
        """(key, target) for each relocation of ls placed at p; imports that name the right slot give (None, slot)."""
        prog = self.prog
        off = p - prog.lo
        out = []
        for ro, typ, key, val, addend in ls.relocs:
            P = p + ro
            field, = struct.unpack_from('<I', prog.text, off + ro)
            if typ == REL32:
                target = (prog.s32(P) + P + 4 - addend) & 0xffffffff
            elif typ == DIR32:
                target = (field - addend) & 0xffffffff
            else:
                target = (field + prog.base - addend) & 0xffffffff
            if key[0] == 'G' and key[1].startswith('__imp_'):
                if imports_too:
                    hit = prog.iat.get(target)
                    out.append((None if hit and hit[1] == undecorate_import(key[1]) else key, target))
                continue
            out.append((key, (target - val) & 0xffffffff))
        return out

    def accept(self, ls, p, new, how):
        self.placed[ls.id] = p
        self.how[ls.id] = how
        self.taken.add(p, p + len(ls.data), ls.id)
        for k, v in new.items():
            self.bind.setdefault(k, v)
        self.bind.setdefault(('S', ls.obj, ls.index), p)
        for name, value in ls.defs:
            self.bind.setdefault(('G', name), p + value)

    def try_at(self, ls, p, how, via=False, need_evidence=False):
        if ls.id in self.placed or ls.id in self.alias_of or p % ls.align:
            return False
        if ls.name.startswith('.text$x') and how != 'follow':
            # A library's EH funclets can be byte-identical to a game function's (both unwind a std::_Lockit, say),
            # relocation targets included. Only the parent's own reference to its __ehhandler$ stub places them.
            return False
        end = p + len(ls.data)
        if not self.inside_unexplained(p, end):
            return False
        r = self.check(ls, p)
        if r is None:
            return False
        verified, conflicts, new = r
        if conflicts:
            self.rejected[ls.id] += 1
            return False
        if need_evidence and not verified and ls.fixed < 16:
            return False
        if self.taken.overlaps(p, end):
            other_id = self.taken.at(p)
            if other_id is not None and self.placed.get(other_id) == p:
                other = self.libs.sections[other_id]
                same = {n for n, _ in ls.defs} & {n for n, _ in other.defs}
                if len(other.data) == len(ls.data) and (same or via):
                    # a COMDAT another object also defines (one copy is linked) or an /OPT:ICF fold
                    self.alias_of[ls.id] = other_id
                    self.bind.setdefault(('S', ls.obj, ls.index), p)
                    for name, value in ls.defs:
                        self.bind.setdefault(('G', name), p + value)
            return False
        self.accept(ls, p, new, how)
        return True

    def follow(self, table, how, need_evidence=False):
        """Place every section a binding points at, until nothing new is bound."""
        done = set()
        placed = 0
        while True:
            todo = [(k, a) for k, a in list(table.items()) if k not in done]
            if not todo:
                break
            for key, addr in todo:
                done.add(key)
                if not self.prog.lo <= addr < self.prog.hi:
                    continue
                if key[0] == 'G':
                    for ls, value in self.libs.defs.get(key[1], ()):
                        if self.try_at(ls, addr - value, how, via=table is self.bind, need_evidence=need_evidence):
                            placed += 1
                else:
                    ls = self.libs.by_key.get(key)
                    if ls is not None and self.try_at(ls, addr, how, via=True, need_evidence=need_evidence):
                        placed += 1
            if table is not self.bind:
                break
        return placed

    def free_pieces(self):
        """(start, end) of every unexplained range part not taken by a placement."""
        out = []
        for i, s in enumerate(self.unexplained.starts):
            e = self.unexplained.ends[i]
            a = s
            while a < e:
                t = self.taken.at(a)
                if t is not None:
                    a = self.placed[t] + len(self.libs.sections[t].data)
                    continue
                b = self.taken.next_start(a)
                b = e if b is None else min(e, b)
                out.append((a, b))
                a = b
        return out

    def search(self, min_fixed):
        """Find unplaced sections in the still unexplained bytes by their longest fixed run."""
        prog = self.prog
        pieces = self.free_pieces()
        starts, buf = [], bytearray()
        for a, b in pieces:
            starts.append(len(buf))
            buf += prog.text[a - prog.lo:b - prog.lo]
        buf = bytes(buf)
        placed = 0
        order = sorted((ls for ls in self.libs.sections if ls.id not in self.placed and ls.id not in self.alias_of
                        and ls.fixed >= 6), key=lambda ls: -ls.fixed)
        for ls in order:
            if ls.id in self.placed:
                continue
            s, e = max(ls.runs, key=lambda r: r[1] - r[0])
            if e - s < 4:
                continue
            needle = ls.data[s:e]
            found = []
            i = buf.find(needle)
            while i >= 0 and len(found) < 64:
                k = bisect.bisect_right(starts, i) - 1
                p = pieces[k][0] + (i - starts[k]) - s
                if p % ls.align == 0 and self.inside_unexplained(p, p + len(ls.data)) \
                        and not self.taken.overlaps(p, p + len(ls.data)):
                    r = self.check(ls, p)
                    if r is not None and not r[1]:
                        found.append((r[0], p))
                i = buf.find(needle, i + 1)
            if not found:
                continue
            best = max(v for v, _ in found)
            top = [p for v, p in found if v == best]
            if len(top) == 1 and (best or ls.fixed >= min_fixed) and self.try_at(ls, top[0], 'search'):
                placed += 1
        return placed

    def through_references(self):
        """Place sections through a bound relocation target: find image fields in free bytes that hit it. All
        candidates are gathered first and accepted best-evidenced first, so a 10-byte `call; jmp` stub goes to the
        object whose relocations all agree (wincrt0's WinMainCRTStartup), not to the first that half-agrees."""
        prog = self.prog
        rel = collections.defaultdict(list)       # REL32 destination -> field addresses
        absolute = collections.defaultdict(list)  # DIR32 value -> field addresses
        for a, b in self.free_pieces():
            for q in range(a, b - 3):
                rel[(prog.s32(q) + q + 4) & 0xffffffff].append(q)
            for q in prog.sites_in(a, b - 3):
                absolute[prog.u32(q)].append(q)
        cands = []
        for ls in self.libs.sections:
            if ls.id in self.placed or ls.id in self.alias_of:
                continue
            seen = set()
            for ro, typ, key, val, addend in ls.relocs:
                target = self.bind.get(key)
                if target is None or (key[0] == 'G' and key[1].startswith('__imp_')):
                    continue
                if typ == REL32:
                    fields = rel.get((target + val + addend) & 0xffffffff, ())
                elif typ == DIR32:
                    fields = absolute.get((target + val + addend) & 0xffffffff, ())
                else:
                    continue
                for q in fields:
                    p = q - ro
                    if p in seen or p % ls.align or not self.inside_unexplained(p, p + len(ls.data))                             or self.taken.overlaps(p, p + len(ls.data)):
                        continue
                    seen.add(p)
                    r = self.check(ls, p)
                    if r is not None and not r[1] and r[0]:
                        cands.append((r[0], -len(r[2]), ls.fixed, ls.id, p))
        cands.sort(reverse=True)
        per_section = collections.Counter(c[3] for c in cands)
        placed = 0
        for verified, unbound, fixed, sid, p in cands:
            ls = self.libs.sections[sid]
            if per_section[sid] > 1:
                # the same section fits at several places: take it only if this one is strictly better evidenced
                alts = [c for c in cands if c[3] == sid]
                if sum(1 for c in alts if c[0] == verified and c[1] == unbound) > 1:
                    continue
            if self.try_at(ls, p, 'reference', need_evidence=True):
                placed += 1
        return placed

    def converge(self, min_fixed):
        rounds = []
        while True:
            n = (self.search(min_fixed), self.follow(self.bind, 'follow'), self.through_references(),
                 self.follow(self.bind, 'follow'))
            rounds.append(n)
            if not sum(n):
                return rounds

    def run(self):
        rounds = self.converge(min_fixed=32)
        # recipe names: the decomp's names for what the original calls; a hint, never a constraint
        rounds.append(('hints', self.follow(self.hints, 'recipe name', need_evidence=True)))
        rounds += self.converge(min_fixed=16)
        rounds.append(('chosen by evidence', self.disambiguate()))
        return rounds

    def evidence(self, ls, p):
        """How strongly the image says that p holds ls, from what ls's own relocations reach: +1 for each that reaches
        what it names (the import slot it names; a section, of its own object or of any member defining the global
        name, whose bytes are there; its own object's data, byte for byte), -1 for each that does not, and +10 for each
        public name of ls at p that the recipe gives p (the game's own call names it)."""
        prog, libs = self.prog, self.libs
        score = 0
        for key, value in self.observed(ls, p, imports_too=True):
            if key is None:
                score += 1                                  # the import slot it names
            elif key[0] == 'G' and key[1].startswith('__imp_'):
                score -= 1
            elif key[0] == 'S' and key in libs.by_key:
                score += 1 if self.bytes_match(libs.by_key[key], value) else -1
            elif key[0] == 'S' and key in libs.data_by_key:
                # its fixed bytes, and a base relocation of the image at each pointer it holds: a pointer alone
                # (_pwctype) matches anything without the second test, even the zeros of a .bss variable
                data, mask = libs.data_by_key[key]
                have = prog.read(value, len(data))
                ptrs, i = [], 0
                while i + 4 <= len(mask):
                    if all(mask[i:i + 4]):
                        ptrs.append(i)
                        i += 4
                    else:
                        i += 1
                ok = have is not None and all(m or a == b for a, b, m in zip(data, have, mask)) and \
                    all(value + i in prog.site_set for i in ptrs)
                score += 1 if ok else -1
            elif key[0] == 'G' and prog.lo <= value < prog.hi and libs.defs.get(key[1]):
                score += 1 if any(self.bytes_match(c, value - v) for c, v in libs.defs[key[1]]) else -1
        names = self.recipe_at.get(p, set())
        return score + 10 * sum(1 for n, v in ls.defs if v == 0 and n in names)

    def neighbours(self, start, end):
        """(address, section id) of the placed sections that end where start is (INT3 fill between allowed) or begin
        where end is."""
        out = []
        for sid, q in self.placed.items():
            e = q + len(self.libs.sections[sid].data)
            if start - 16 <= e <= start and self.prog.text[e - self.prog.lo:start - self.prog.lo].strip(bytes([PAD])) == b'':
                out.append((q, sid))
            elif end <= q <= end + 16 and self.prog.text[end - self.prog.lo:q - self.prog.lo].strip(bytes([PAD])) == b'':
                out.append((q, sid))
        return out

    def disambiguate(self):
        """Runtime functions that compile to the same bytes, relocated fields aside, fit the same place: _stricmp and
        _wcscoll (each calls its own helpers), _getcwd and _wgetcwd, printf and wprintf. The search keeps whichever it
        tried first, and the link binds the game's calls by address to that name (every _stricmp call of the relink
        ran _wcscoll, launch 13). So for each placed section with public names, every other unplaced section of
        other names whose bytes fit there is scored by evidence(); a strictly better one takes the place. A tie goes
        to the one alternative whose member owns a section right next to it (members are linked contiguously);
        other ties between sections of different names are recorded (ties[]) rather than decided."""
        recipe_at = collections.defaultdict(set)
        for n, a in self.recipe.names.items():
            recipe_at[a].add(n)
            m = re.match(r'^\?([A-Za-z_][A-Za-z0-9_]*)@', n)     # a C++ declaration of a runtime function: its C name
            if m:
                recipe_at[a].add('_' + m.group(1))
        self.recipe_at = recipe_at
        index = collections.defaultdict(list)
        for ls in self.libs.sections:
            if ls.defs:
                index[(len(ls.data), tuple(ls.runs))].append(ls)
        self.chosen, self.ties = {}, {}
        for _ in range(4):                  # again while a choice changes a neighbour (the tie-breaker reads them)
            if not self.disambiguate_pass(index):
                break
        return len(self.chosen)

    def disambiguate_pass(self, index):
        changed = 0
        self.ties = {}
        for sid, p in sorted(self.placed.items(), key=lambda kv: kv[1]):
            ls0 = self.libs.sections[sid]
            if not ls0.defs:
                continue
            mine = {n for n, _ in ls0.defs}
            alts = [ls for ls in index[(len(ls0.data), tuple(ls0.runs))] if ls is not ls0 and ls.id not in self.placed
                    and not {n for n, _ in ls.defs} & mine and self.bytes_match(ls, p)]
            if not alts:
                continue
            e0 = self.evidence(ls0, p)
            scored = sorted(((self.evidence(ls, p), ls.id) for ls in alts), reverse=True)
            best, bid = scored[0]
            if best == e0:
                # a tie: a member's sections are linked one after another, so the member of the section placed
                # right before or after p decides (_vprintf_helper sits just before vprintf.obj's _vprintf)
                near = {self.libs.label(self.libs.sections[i]) for q, i in self.neighbours(p, p + len(ls0.data))}
                mine_near = self.libs.label(ls0) in near
                tied = [i for e, i in scored if e == e0 and self.libs.label(self.libs.sections[i]) in near]
                if not mine_near and len(tied) == 1:
                    best, bid = e0 + 1, tied[0]
            if best > e0:
                del self.placed[sid]
                self.placed[bid] = p
                self.how[bid] = self.how.pop(sid)
                self.alias_of.pop(bid, None)
                for k, v in list(self.alias_of.items()):
                    if v == sid:
                        self.alias_of[k] = bid
                self.bind[('S', self.libs.sections[bid].obj, self.libs.sections[bid].index)] = p
                for name, value in self.libs.sections[bid].defs:
                    self.bind[('G', name)] = p + value
                self.chosen[bid] = self.chosen.pop(sid, (sid, e0, best))
                changed += 1
            else:
                tied = [i for e, i in scored if e == e0]
                if tied:
                    self.ties[sid] = tied
        return changed


def ghidra_index(path):
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding='utf-8') as f:
        g = json.load(f)
    entries = sorted((int(fn['entry'], 16), fn) for fn in g['functions'])
    cov = sorted((int(a, 16), int(b, 16), k) for a, b, k in g['coverage'])
    return {'entries': [e for e, _ in entries], 'functions': [fn for _, fn in entries],
            'cov_starts': [c[0] for c in cov], 'coverage': cov}


def ghidra_kind(gidx, start, end):
    """Bytes of [start, end) that Ghidra disassembled as code / defined as data / left undefined."""
    out = collections.Counter()
    if not gidx:
        return out
    i = max(0, bisect.bisect_right(gidx['cov_starts'], start) - 1)
    cov = gidx['coverage']
    while i < len(cov) and cov[i][0] < end:
        a, b, k = cov[i]
        n = min(b, end) - max(a, start)
        if n > 0:
            out[k.split(':')[0]] += n
        i += 1
    return out


def scan_branches(prog, targets):
    """Every E8/E9 rel32 in .text whose destination is in `targets`. Instruction boundaries are unknown, so a hit is
    a candidate; a hit inside a recipe function or placed library code is as good as a fact."""
    hits = collections.defaultdict(list)
    t = prog.text
    for op in (b'\xe8', b'\xe9'):
        i = t.find(op)
        while 0 <= i < len(t) - 4:
            dest = (prog.lo + i + 5 + struct.unpack_from('<i', t, i + 1)[0]) & 0xffffffff
            if dest in targets:
                hits[dest].append(prog.lo + i)
            i = t.find(op, i + 1)
    return hits


def rtti_class(prog, site):
    """If `site` (in .rdata) is a vftable slot, the class from the RTTI complete object locator before the table."""
    a = site
    for _ in range(1024):
        prev = a - 4
        v = prog.u32(prev)
        if v is None or not (prog.lo <= v < prog.hi) or prev not in prog.site_set:
            break
        a = prev
    col = prog.u32(a - 4)
    if col is None or prog.section(col) != '.rdata' or prog.u32(col) != 0:
        return None
    td = prog.u32(col + 12)
    if td is None or prog.section(td) != '.data':
        return None
    try:
        o = prog.img.off(td + 8 - prog.base)
    except ValueError:
        return None
    name = prog.img.data[o:o + 256].split(b'\0', 1)[0].decode('latin-1')
    return name if name.startswith('.?A') else None


def xor_chain(raw, key):
    """SteamStub's cipher: each dword is XORed with the previous ciphertext dword, the first with `key`."""
    out = []
    for k in range(0, len(raw) - 3, 4):
        c, = struct.unpack_from('<I', raw, k)
        out.append(c ^ key)
        key = c
    return out


def steam_stub(prog, oep):
    """How the Steam wrapper (SteamStub variant 2, x86) reaches the original entry point.

    The stub at the header entry point copies its header (an `mov [ebp+x], imm32` in the first instructions gives its
    address, `mov ecx, imm32` its size in dwords) to the stack and XOR-chain-decodes it with a key that is another
    `mov [ebp+x], imm32` immediate. The decoded header holds the payload's address and size (fields 9 and 10) and the
    payload's first dword (field 8). The payload, XOR-chained the same way, holds the original entry point."""
    out = {'header_entry_point': hx(prog.entry)}
    code = prog.img.data[prog.img.off(prog.entry - prog.base):prog.img.off(prog.entry - prog.base) + 0x60]
    imms = [struct.unpack_from('<I', code, i + 6)[0] for i in range(len(code) - 10) if code[i] == 0xc7 and code[i + 1] == 0x85]
    counts = [struct.unpack_from('<I', code, i + 1)[0] for i in range(len(code) - 5) if code[i] == 0xb9]
    if len(imms) < 2 or not counts or prog.section(imms[0]) != '.bind':
        out['error'] = 'stub prologue not recognised'
        return out
    header_va, key, ndw = imms[0], imms[1], counts[0]
    o = prog.img.off(header_va - prog.base)
    header = xor_chain(prog.img.data[o:o + 4 * ndw], key)
    payload_va, payload_size, payload_key = header[9], header[10], header[8]
    o = prog.img.off(payload_va - prog.base)
    payload = xor_chain(prog.img.data[o:o + payload_size], 0)
    out.update({'variant': 'SteamStub 2.x (x86)', 'header': hx(header_va), 'header_bytes': 4 * ndw, 'header_key': hx(key),
                'bind_section': hx(header[6]), 'steam_app_id': header[11], 'payload': hx(payload_va),
                'payload_bytes': payload_size, 'payload_first_dword_matches_header': payload[0] == payload_key,
                'oep_offsets_in_payload': [hx(4 * i) for i, v in enumerate(payload) if oep and v == oep]})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--image', default=TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe')
    ap.add_argument('--units', default=os.path.join('fnv_decomp', 'build', 'units.json'))
    ap.add_argument('--ghidra', default=os.path.join('tools', 'out', 'ghidra_functions.json'))
    ap.add_argument('--msvc-root', default=os.environ.get('FNV_MSVC9_ROOT', TOOLCHAIN + '/sp1'))
    ap.add_argument('--eh-check', default=os.path.join('tools', 'out', 'eh_check.json'),
                    help='results of tools/eh_check.py, if run (marks EH pieces the parents\' units already compile)')
    ap.add_argument('--out', default=os.path.join('tools', 'out', 'out_of_scope.json'))
    ap.add_argument('--doc', default=None, help='rewrite the generated part of this Markdown file')
    args = ap.parse_args()
    t0 = time.time()

    prog = Program(args.image)
    recipe = Recipe(args.units)
    libs = Libraries(args.msvc_root, LIBRARIES)
    gidx = ghidra_index(args.ghidra)
    print('image .text %s..%s, %d base relocations, %d IAT slots; recipe %d rows, %d names; %d library code sections '
          'from %s; ghidra %s [%.1fs]' % (hx(prog.lo), hx(prog.hi), len(prog.sites), len(prog.iat), len(recipe.rows),
                                          len(recipe.names), len(libs.sections), ', '.join(libs.loaded),
                                          '%d functions' % len(gidx['entries']) if gidx else 'not used', time.time() - t0))

    # Gaps: .text minus every recipe function and EH tail. Content gaps hold at least one byte that is not INT3 fill.
    gaps, cur = [], prog.lo
    for a, b in recipe.covered:
        if a > cur:
            gaps.append((cur, min(a, prog.hi)))
        cur = max(cur, b)
    if cur < prog.hi:
        gaps.append((cur, prog.hi))
    unexplained = Interval()
    for a, b in gaps:
        if prog.text[a - prog.lo:b - prog.lo].strip(bytes([PAD])):
            unexplained.add(a, b, (a, b))

    placer = Placer(prog, recipe, libs, unexplained)
    rounds = placer.run()
    print('library placement rounds (search, follow, through references, follow):', rounds, '[%.1fs]' % (time.time() - t0))

    items = []
    taken = Interval()

    def add_item(start, end, cls, provider, names=(), **detail):
        it = dict(start=start, end=end, cls=cls, provider=provider, names=[n for n in names if n], **detail)
        items.append(it)
        taken.add(start, end, it)
        return it

    def free(a):
        return unexplained.at(a) is not None and taken.at(a) is None

    aliases = collections.defaultdict(list)
    for sid, oid in placer.alias_of.items():
        aliases[oid].append(libs.label(libs.sections[sid]))
    for sid, p in sorted(placer.placed.items(), key=lambda kv: kv[1]):
        ls = libs.sections[sid]
        extra = {}
        if sid in placer.chosen:
            other, e0, e1 = placer.chosen[sid]
            extra['chosen_over'] = '%s %s (evidence %d against %d)' % (
                libs.label(libs.sections[other]), libs.sections[other].defs[0][0], e1, e0)
        if sid in placer.ties:
            extra['ties'] = ['%s %s' % (libs.label(libs.sections[i]), libs.sections[i].defs[0][0]) for i in placer.ties[sid]]
        add_item(p, p + len(ls.data), 'library', libs.label(ls), [n for n, _ in ls.defs] or ['(%s #%d)' % (ls.name, ls.index)],
                 section=ls.name, section_id=sid, relocations=len(ls.relocs), placed_by=placer.how[sid],
                 aliases=sorted(set(aliases[sid])), **extra)

    # Import thunks, and NVAPI-style stubs that jump through a .data slot holding a .text address.
    slot_stubs = []
    for i, s in enumerate(unexplained.starts):
        e = unexplained.ends[i]
        a = s
        while a + 6 <= e:
            o = a - prog.lo
            if prog.text[o] == 0xff and prog.text[o + 1] == 0x25 and free(a) and (a + 2) in prog.site_set:
                slot = prog.u32(a + 2)
                if slot in prog.iat:
                    dll, fn = prog.iat[slot]
                    lib = IMPORT_LIBRARIES.get(dll.lower(), (dll.rsplit('.', 1)[0].lower() + '.lib', 'Windows SDK 6.0A'))
                    add_item(a, a + 6, 'import-thunk', 'linker: import thunk, %s from %s (%s)' % (dll, lib[0], lib[1]),
                             [fn], dll=dll)
                    a += 6
                    continue
                init = prog.u32(slot)
                if prog.section(slot) == '.data' and init is not None and prog.lo <= init < prog.hi:
                    slot_stubs.append((a, slot, init))
                    a += 6
                    continue
            a += 1

    # Who resolves those slots: follow the initial targets (a resolver may itself be a jmp [slot]) and read the strings
    # the resolver code references.
    def strings_near(start, end):
        found = []
        for st in prog.sites_in(start, end):
            v = prog.u32(st)
            s = prog.cstr(v) if v is not None and prog.section(v) in ('.rdata', '.data', 'CONST') else None
            if s and s not in found:
                found.append(s)
        return found

    resolvers = collections.Counter(init for _, _, init in slot_stubs)
    for target, count in resolvers.items():
        chain, t = [target], target
        for _ in range(4):
            if prog.text[t - prog.lo:t - prog.lo + 2] == b'\xff\x25':
                nxt = prog.u32(prog.u32(t + 2))
                if nxt is None or not prog.lo <= nxt < prog.hi:
                    break
                chain.append(nxt)
                t = nxt
            else:
                break
        resolver = chain[-1]
        evidence = strings_near(resolver, resolver + 256)
        group = [x for x in slot_stubs if x[2] == target]
        lo_, hi_ = min(x[0] for x in group), max(x[0] for x in group) + 6
        nv = any('nvapi' in s.lower() for s in evidence)
        provider = ('nvapi.lib (NVIDIA NVAPI SDK): lazily bound NvAPI_* entry points' if nv
                    else 'unknown static library: stubs jumping through .data slots')
        for a, slot, init in group:
            add_item(a, a + 6, 'third-party', provider, [], slot=hx(slot), resolver=hx(resolver))
        if free(resolver):
            end = resolver
            while end < unexplained.at(resolver)[1] and taken.at(end) is None and prog.text[end - prog.lo] != PAD:
                end += 1
            add_item(resolver, end, 'third-party', provider.split(':')[0] + ': slot resolver (LoadLibraryA + GetProcAddress)',
                     evidence)
        print('slot stubs: %d jumping through .data slots resolved by %s (%s..%s), strings %s' % (
            len(group), hx(resolver), hx(lo_), hx(hi_), evidence))

    # DirectInput's predefined data formats: DIDATAFORMAT {24, 16, flags, dataSize, numObjs, rgodf} in .rdata pointing
    # at DIOBJECTDATAFORMAT arrays in .text.
    for s in prog.sites:
        if prog.section(s) != '.rdata':
            continue
        t = prog.u32(s)
        if t is None or not prog.lo <= t < prog.hi or not free(t):
            continue
        if prog.u32(s - 20) == 24 and prog.u32(s - 16) == 16:
            nobj, dsize = prog.u32(s - 4), prog.u32(s - 8)
            name = DIRECTINPUT_FORMATS.get((nobj, dsize), 'DIDATAFORMAT with %d objects' % nobj)
            add_item(t, t + 16 * nobj, 'third-party', 'dinput8.lib (DirectX SDK): %s object table (data in .text)' % name,
                     [name], didataformat=hx(s - 20))

    # EH: every FuncInfo that a `mov eax, offset FuncInfo` in .text loads.
    eh = []
    for site in prog.sites:
        if not prog.lo < site < prog.hi or prog.text[site - 1 - prog.lo] != 0xb8:
            continue
        fi = prog.u32(site)
        if fi is None or prog.section(fi) != '.rdata' or prog.u32(fi) not in EH_MAGIC:
            continue
        stub = None
        for a in range(site - 1, max(prog.lo, site - 49), -1):
            if any(prog.lo <= r < prog.hi and not a <= r < site + 4 for r in prog.refs.get(a, ())):
                stub = a
                break
        if stub is None:
            continue
        max_state, unwind, ntry, trymap = prog.u32(fi + 4), prog.u32(fi + 8), prog.u32(fi + 12), prog.u32(fi + 16)
        funclets, handlers = [], []
        for k in range(min(max_state or 0, 4096)):
            act = prog.u32(unwind + 8 * k + 4) if unwind else None
            if act and prog.lo <= act < prog.hi:
                funclets.append(act)
        for k in range(min(ntry or 0, 1024)):
            ncatch, harr = prog.u32(trymap + 20 * k + 12), prog.u32(trymap + 20 * k + 16)
            for c in range(min(ncatch or 0, 64)):
                h = prog.u32(harr + 16 * c + 12) if harr else None
                if h and prog.lo <= h < prog.hi:
                    handlers.append(h)
        parents = [r for r in prog.refs.get(stub, ()) if prog.lo <= r < prog.hi and not stub <= r < site + 4]
        eh.append(dict(funcinfo=fi, stub=stub, funclets=funclets, handlers=handlers, parents=parents))
    eh_anchor = {}
    for e in eh:
        for a, kind in [(e['stub'], '__ehhandler$ stub')] + [(f, 'unwind funclet') for f in e['funclets']] \
                + [(h, 'catch block') for h in e['handlers']]:
            if free(a):
                eh_anchor.setdefault(a, (kind, e))

    # Initialiser tables (bound when libcmt's __cinit was placed) and the atexit destructors their entries register.
    init_anchor = {}
    tables = {}
    for lo_name, hi_name, kind in INIT_TABLES:
        lo_, hi_ = placer.bind.get(('G', lo_name)), placer.bind.get(('G', hi_name))
        if not lo_ or not hi_ or hi_ <= lo_:
            continue
        entries = [prog.u32(x) for x in range(lo_, hi_, 4)]
        tables[kind] = (lo_, hi_, len([v for v in entries if v]))
        for k, v in enumerate(entries):
            if v and free(v):
                init_anchor.setdefault(v, (kind, k))
    initializers = set()
    for lo_name, hi_name, kind in INIT_TABLES[:1]:
        lo_, hi_ = placer.bind.get(('G', lo_name)), placer.bind.get(('G', hi_name))
        if lo_ and hi_:
            initializers = {prog.u32(x) for x in range(lo_, hi_, 4)} - {0, None}
    init_sorted = sorted(initializers)
    for v in init_sorted:
        row = recipe.owner(v)
        k = bisect.bisect_right(init_sorted, v)
        end = row[1] if row else min(v + 256, init_sorted[k] if k < len(init_sorted) else v + 256)
        for st in prog.sites_in(v, end):
            t = prog.u32(st)
            if t and prog.lo <= t < prog.hi and free(t) and t not in init_anchor and t not in eh_anchor:
                init_anchor[t] = ('atexit destructor', v)

    # Pieces of .text$x the parents' units compile (tools/eh_check.py) are cut points too: they give exact boundaries
    # where a FuncInfo walk cannot (a funclet no unwind map names, a stub shared by two entries).
    compiled = load_eh_check(args.eh_check)
    if compiled is not None:
        for unit, pieces_ in compiled.items():
            if unit is None:
                continue
            for s0, _, _ in pieces_:
                if free(s0) and s0 not in eh_anchor:
                    eh_anchor[s0] = ('compiled .text$x piece', {'funcinfo': None, 'parents': [], 'unit': unit})

    # Cut what is left at every anchor and Ghidra entry, then describe each piece by its references.
    g_entries = set(gidx['entries']) if gidx else set()
    pieces = []
    for i, s in enumerate(unexplained.starts):
        e = unexplained.ends[i]
        a = s
        while a < e:
            it = taken.at(a)
            if it is not None:
                a = it['end']
                continue
            b = taken.next_start(a)
            b = e if b is None else min(e, b)
            cuts = sorted({a, b} | {x for x in eh_anchor if a < x < b} | {x for x in init_anchor if a < x < b}
                          | {x for x in g_entries if a < x < b})
            pieces += list(zip(cuts, cuts[1:]))
            a = b
    starts = set()
    trimmed = []
    for c0, c1 in pieces:
        body = prog.text[c0 - prog.lo:c1 - prog.lo]
        lead = len(body) - len(body.lstrip(bytes([PAD])))
        core = body.strip(bytes([PAD]))
        if core:
            trimmed.append((c0 + lead, c0 + lead + len(core)))
            starts.add(c0 + lead)
    branches = scan_branches(prog, starts)

    def describe(site):
        row = recipe.owner(site)
        if row is not None:
            return recipe.source(row)
        it = taken.at(site)
        if it is not None:
            return it['provider'] if it['cls'] == 'library' else '%s item' % it['cls']
        sec = prog.section(site)
        if sec == '.rdata':
            c = rtti_class(prog, site)
            return '.rdata vftable %s' % c if c else '.rdata'
        return sec or '?'

    def parent_of(e):
        if e.get('unit'):
            return 'compiler: .text$x of a function in %s' % e['unit'], None, 'recipe'
        for r in e['parents']:
            row = recipe.owner(r)
            if row is not None and row[2] == 'function':
                return 'compiler: .text$x of %s in %s' % (hx(row[0]), recipe.source(row)), hx(row[0]), 'recipe'
        for r in e['parents']:
            it = taken.at(r)
            if it is not None and it['cls'] == 'library':
                return ('%s (.text$x of %s)' % (it['provider'], it['names'][0] if it['names'] else hx(it['start'])),
                        hx(it['start']), 'library')
            if it is not None:
                return ('compiler: .text$x of the unlisted %s at %s' % (it['cls'], hx(it['start'])), hx(it['start']),
                        it['cls'])
        if e['parents']:
            return 'compiler: .text$x of code at %s' % hx(e['parents'][0]), None, 'other'
        return 'compiler: .text$x, parent not found', None, 'none'

    def reference_kind(callers):
        keys = list(callers)
        if any(k.startswith('src/') for k in keys):
            return 'called from recipe code'
        if any(k.startswith('.rdata vftable') for k in keys):
            return 'virtual function (vftable)'
        if any('.lib(' in k for k in keys):
            return 'called from library code'
        if any(k.endswith(' item') for k in keys):
            return 'referenced from other unlisted code'
        if keys:
            return 'referenced from %s' % '/'.join(sorted(set(keys)))
        return 'no references'

    eh_items = []
    for c0, c1 in trimmed:
        absolute = list(prog.refs.get(c0, ()))
        relative = [s for s in branches.get(c0, ()) if not c0 <= s < c1]
        callers = collections.Counter(describe(s) for s in absolute + relative)
        gname = None
        if gidx:
            k = bisect.bisect_right(gidx['entries'], c0) - 1
            if k >= 0 and gidx['entries'][k] == c0:
                fn = gidx['functions'][k]
                if fn['fid']:
                    gname = 'FID: ' + fn['name']
                elif not fn['name'].startswith(('FUN_', 'thunk_FUN_')):
                    gname = 'Ghidra: ' + fn['name']
        kinds = ghidra_kind(gidx, c0, c1)
        if c0 in eh_anchor:
            kind, e = eh_anchor[c0]
            it = add_item(c0, c1, 'eh', None, [kind], funcinfo=hx(e['funcinfo']) if e['funcinfo'] else None)
            eh_items.append((it, e))
        elif c0 in init_anchor:
            kind, ref = init_anchor[c0]
            if kind == 'atexit destructor':
                row = recipe.owner(ref)
                by = recipe.source(row) if row else 'an unlisted initializer'
                add_item(c0, c1, 'atexit', 'compiler: atexit destructor registered by %s at %s' % (by, hx(ref)), [kind],
                         initializer=hx(ref), references=dict(callers.most_common(4)))
            else:
                add_item(c0, c1, 'initializer', 'compiler: %s, table slot %d' % (kind, ref), [kind], slot=ref,
                         references=dict(callers.most_common(4)), strings=strings_near(c0, c1)[:4])
        else:
            strings = strings_near(c0, c1)
            if any('nvapi' in x.lower() for x in strings):
                add_item(c0, c1, 'third-party', 'nvapi.lib (NVIDIA NVAPI SDK): loader (LoadLibraryA nvapi.dll, '
                         'GetProcAddress nvapi_QueryInterface)', strings[:2], references=dict(callers.most_common(4)))
                continue
            data_like = kinds.get('code', 0) == 0 and len(prog.sites_in(c0, c1)) * 16 >= (c1 - c0)
            add_item(c0, c1, 'unknown', 'unknown', [gname], ghidra=dict(kinds), data_like=data_like,
                     references=dict(callers.most_common(6)), kind=reference_kind(callers), strings=strings[:4])

    # EH parents last: a parent may be an unlisted initializer or function cut out above. Then, if tools/eh_check.py
    # has compiled the parents' units, whether each piece is already what the parent's unit compiles.
    for it, e in eh_items:
        it['provider'], it['parent'], it['parent_kind'] = parent_of(e)
    if compiled is not None:
        for it in items:
            if it['cls'] in ('atexit', 'initializer') and it['start'] in compiled[None]:
                size, same = compiled[None][it['start']]
                it['compiled'] = 'compiled-match' if same and size == it['end'] - it['start'] else 'compiled-differs'
    for it, _ in eh_items:
        if it['parent_kind'] != 'recipe':
            continue
        unit = it['provider'].split(' in ', 1)[1]
        it['compiled'] = eh_verdict(compiled, unit, it['start'], it['end']) if compiled is not None else 'not checked'

    # How well each library placement is confirmed: a relocation is confirmed when another placement defines or
    # references the same target at the same address, or when it names the right import-table slot.
    seen_by = collections.defaultdict(set)
    for sid, p in placer.placed.items():
        ls = libs.sections[sid]
        seen_by[(('S', ls.obj, ls.index), p)].add(sid)
        for n, v in ls.defs:
            seen_by[(('G', n), p + v)].add(sid)
        for key, value in placer.observed(ls, p):
            seen_by[(key, value)].add(sid)
    for it in items:
        if it['cls'] != 'library':
            continue
        sid = it['section_id']
        confirmed = 0
        for key, value in placer.observed(libs.sections[sid], it['start'], imports_too=True):
            if key is None or seen_by[(key, value)] - {sid}:
                confirmed += 1
        it['confirmed'] = confirmed

    # Every gap byte is either in an item or INT3 fill; check that.
    items.sort(key=lambda it: it['start'])
    covered_by_items = Interval()
    for it in items:
        covered_by_items.add(it['start'], it['end'], it)
    other_fill = collections.Counter()
    fill = 0
    for a, b in gaps:
        x = a
        while x < b:
            it = covered_by_items.at(x)
            if it is not None:
                x = it['end']
                continue
            nxt = covered_by_items.next_start(x)
            y = b if nxt is None else min(b, nxt)
            chunk = prog.text[x - prog.lo:y - prog.lo]
            fill += chunk.count(PAD)
            for c in set(chunk) - {PAD}:
                other_fill[c] += chunk.count(c)
            x = y
    if other_fill:
        print('WARNING: non-INT3 bytes outside every item:', dict(other_fill))

    by_class = collections.Counter()
    by_class_n = collections.Counter()
    for it in items:
        by_class[it['cls']] += it['end'] - it['start']
        by_class_n[it['cls']] += 1
    gap_bytes = sum(b - a for a, b in gaps)
    print('gaps: %d, %d bytes = items %d bytes + INT3 fill %d bytes; by class %s [%.1fs]' % (
        len(gaps), gap_bytes, sum(by_class.values()), fill, dict(by_class), time.time() - t0))

    # Library facts a relink needs.
    placed_names = {}
    for sid, p in placer.placed.items():
        for n, v in libs.sections[sid].defs:
            placed_names[n] = p + v
    for sid, oid in placer.alias_of.items():
        for n, v in libs.sections[sid].defs:
            placed_names.setdefault(n, placer.placed[oid] + v)

    def what_is_at(a):
        it = covered_by_items.at(a)
        if it is not None and it['cls'] == 'unknown':
            return 'unlisted game code (%s)' % it['kind']
        if it is not None:
            return '%s %s' % (it['provider'], (it['names'] or [''])[0])
        row = recipe.owner(a)
        if row is not None:
            return 'recipe %s in %s' % (row[4], recipe.source(row))
        return prog.section(a) or '?'

    disagree = sorted((n, recipe.names[n], a, what_is_at(recipe.names[n])) for n, a in placed_names.items()
                      if n in recipe.names and recipe.names[n] != a)
    game_named = []
    for n, a in sorted(recipe.names.items()):
        if n in placed_names or n not in libs.defs or not prog.lo <= a < prog.hi:
            continue
        row = recipe.owner(a)
        if row is None or row[0] != a or row[2] != 'function':
            continue
        ls, v = libs.defs[n][0]
        game_named.append((n, a, recipe.source(row), row[4], n in recipe.defined, libs.label(ls),
                           placer.bytes_match(ls, a - v)))
    members = collections.OrderedDict()
    for it in items:
        if it['cls'] == 'library':
            m = members.setdefault(it['provider'], {'bytes': 0, 'sections': 0, 'ranges': collections.OrderedDict()})
            m['bytes'] += it['end'] - it['start']
            m['sections'] += 1
            group = it['section'] if it['section'] != '.text' else '.text'
            r = m['ranges'].setdefault(group, [it['start'], it['end']])
            r[1] = max(r[1], it['end'])
    interleaved = 0
    lib_items = [it for it in items if it['cls'] == 'library']
    for prev, nxt in zip(lib_items, lib_items[1:]):
        pm = members[prev['provider']]['ranges']
        if nxt['provider'] != prev['provider'] and any(a < nxt['start'] < b for a, b in pm.values()):
            interleaved += 1
    oep = placed_names.get('_WinMainCRTStartup')
    stub = steam_stub(prog, oep)
    print('library: %d sections placed, %d identical copies; %d members (%d interleavings); %d recipe names disagree '
          'with the library, %d recipe functions carry a library name; WinMainCRTStartup %s; steam stub %s' % (
              len(placer.placed), len(placer.alias_of), len(members), interleaved, len(disagree), len(game_named),
              hx(oep) if oep else None, json.dumps(stub)))

    # Per range: every gap of 16 bytes or more, with what fills it.
    starts_of_items = [it['start'] for it in items]

    def items_in(a, b):
        i = bisect.bisect_left(starts_of_items, a)
        out = []
        while i < len(items) and items[i]['start'] < b:
            out.append(items[i])
            i += 1
        return out

    ranges = []
    for a, b in gaps:
        if b - a < 16:
            continue
        inside = items_in(a, b)
        ranges.append({'start': a, 'end': b, 'bytes': b - a, 'fill': b - a - sum(it['end'] - it['start'] for it in inside),
                       'contents': describe_range(inside)})

    report = {
        'text': [prog.lo, prog.hi], 'gaps': gaps, 'gap_bytes': gap_bytes, 'fill': fill, 'items': items,
        'by_class': by_class, 'by_class_n': by_class_n, 'members': members, 'ranges': ranges, 'disagree': disagree,
        'game_named': game_named, 'oep': oep, 'stub': stub, 'tables': tables, 'placer': placer, 'libs': libs,
        'recipe': recipe, 'interleaved': interleaved, 'compiled': compiled is not None,
    }
    out = {
        'note': 'Derived from the owner\'s plain image by tools/out_of_scope.py: addresses, sizes and attributions only. '
                'Gitignored; never commit.',
        'summary': {
            'text': [hx(prog.lo), hx(prog.hi)], 'gaps': len(gaps), 'gap_bytes': gap_bytes, 'int3_fill_bytes': fill,
            'gaps_16_or_more': len(ranges),
            'by_class': {k: {'items': by_class_n[k], 'bytes': v} for k, v in sorted(by_class.items())},
            'library_sections_placed': len(placer.placed), 'library_identical_copies': len(placer.alias_of),
            'library_members': len(members), 'init_tables': {k: [hx(a), hx(b), n] for k, (a, b, n) in tables.items()},
            'win_main_crt_startup': hx(oep) if oep else None, 'steam_stub': stub,
            'win_main': winmain_info(placer, recipe),
            'placement_rounds': rounds, 'libraries': libs.loaded,
        },
        'ranges_16_or_more': [dict(r, start=hx(r['start']), end=hx(r['end'])) for r in ranges],
        'items': [dict(it, start=hx(it['start']), end=hx(it['end']), bytes=it['end'] - it['start']) for it in items],
        'library_members': [{'member': k, 'bytes': v['bytes'], 'sections': v['sections'],
                             'ranges': {g: [hx(a), hx(b)] for g, (a, b) in v['ranges'].items()}} for k, v in members.items()],
        'recipe_names_that_disagree_with_the_library': [{'name': n, 'recipe': hx(r), 'library': hx(a), 'recipe_address_holds': w}
                                                        for n, r, a, w in disagree],
        'recipe_functions_with_library_names': [{'name': n, 'address': hx(a), 'unit': u, 'symbol': s, 'defined_by_recipe': d,
                                                 'library': l, 'bytes_match_library': m}
                                                for n, a, u, s, d, l, m in game_named],
        'gaps': [[hx(a), hx(b)] for a, b in gaps],
    }
    os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=1)
    print('wrote', args.out, '[%.1fs]' % (time.time() - t0))
    if args.doc:
        write_doc(args.doc, render(report))
        print('updated the generated part of', args.doc)
    return 0


def winmain_info(placer, recipe):
    """Where wincrt0's __tmainCRTStartup calls the game: the address its reference to _WinMain@16 holds."""
    a = placer.bind.get(('G', '_WinMain@16'))
    if a is None:
        return None
    row = recipe.owner(a)
    return {'address': hx(a), 'recipe_unit': recipe.source(row) if row else None, 'recipe_symbol': row[4] if row else None}


def load_eh_check(path):
    """{unit: [(start, end, matched)]} of compiled .text$x pieces; the .text$yc/.text$yd comparisons go under the
    key None as {address: (size, fixed bytes equal)}."""
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    pieces = collections.defaultdict(list)
    yd = {}
    for u in data['units']:
        for s, e, ok, _ in u.get('sections', []):
            pieces[u['source']].append((int(s, 16), int(e, 16), ok))
        for a, size, same, _ in u.get('yd', []):
            yd[int(a, 16)] = (size, same)
    for v in pieces.values():
        v.sort()
    pieces[None] = yd
    return pieces


def eh_verdict(compiled, unit, a, b):
    """compiled-match: every byte lies in a .text$x piece the unit compiles that matches the original;
    compiled-differs: the unit compiles a piece here but some byte differs or is not covered; not-emitted: nothing of
    the unit's object lands here."""
    ok_bytes, any_bytes = set(), set()
    for s, e, ok in compiled.get(unit, ()):
        if e <= a or s >= b:
            continue
        span = range(max(s, a), min(e, b))
        any_bytes.update(span)
        if ok:
            ok_bytes.update(span)
    if not any_bytes:
        return 'not-emitted'
    return 'compiled-match' if len(ok_bytes) == b - a else 'compiled-differs'


def short_unit(provider):
    return provider.split(' in ', 1)[1] if ' in ' in provider else provider


def describe_range(inside):
    """One line: what the items of a range are, grouped."""
    groups = collections.OrderedDict()
    for it in inside:
        cls = it['cls']
        if cls == 'library':
            key = it['provider'].split('(')[0]
        elif cls == 'third-party':
            key = it['provider'].split(':')[0].split(' (')[0]
            if 'dinput8' in key:
                key = 'dinput8.lib ' + it['names'][0]
        elif cls == 'eh':
            key = 'EH (.text$x)'
        else:
            key = {'import-thunk': 'import thunks', 'initializer': 'dynamic initializers', 'atexit': 'atexit destructors',
                   'unknown': 'unlisted code'}[cls]
        g = groups.setdefault(key, {'bytes': 0, 'n': 0, 'members': set(), 'detail': collections.Counter()})
        g['bytes'] += it['end'] - it['start']
        g['n'] += 1
        if cls == 'library':
            g['members'].add(it['provider'])
        elif cls == 'eh':
            g['detail'][it.get('compiled') or 'parent: unlisted %s' % it.get('parent_kind')] += 1
        elif cls == 'import-thunk':
            g['detail'][it.get('dll')] += 1
        elif cls == 'unknown':
            g['detail'][it.get('kind')] += 1
    parts = []
    for key, g in groups.items():
        if key in ('libcmt.lib', 'libcpmt.lib') or key.endswith('.lib') and g['members']:
            parts.append('%s %s B: %d sections of %d members' % (key, '{:,}'.format(g['bytes']), g['n'], len(g['members'])))
        elif g['detail']:
            parts.append('%s %s B (%s)' % (key, '{:,}'.format(g['bytes']),
                                            ', '.join('%d %s' % (n, k) for k, n in g['detail'].most_common())))
        else:
            parts.append('%s %s B (%d)' % (key, '{:,}'.format(g['bytes']), g['n']))
    return '; '.join(parts) if parts else 'INT3 fill only'


BEGIN = '<!-- BEGIN GENERATED by tools/out_of_scope.py; edit the script, not this part -->'
END = '<!-- END GENERATED -->'


def n_(v):
    return '{:,}'.format(v)


def render(r):
    items, by_class, by_class_n = r['items'], r['by_class'], r['by_class_n']
    eh = [it for it in items if it['cls'] == 'eh']
    L = [BEGIN, '']
    L += ['### Totals', '',
          'All counts are for `.text` %s..%s minus every recipe function and every listed EH tail.' % (hx(r['text'][0]), hx(r['text'][1])),
          '', '| class | items | bytes | provided in a relink by |', '|---|---:|---:|---|']

    eh_order = ['EH of recipe functions, compiled by the parent\'s unit and matching',
                'EH of recipe functions, compiled by the parent\'s unit but different',
                'EH of recipe functions, not emitted by the parent\'s unit',
                'EH of recipe functions (not compiled; run tools/eh_check.py)',
                'EH of library functions', 'EH of unlisted dynamic initializers', 'EH of unlisted atexit destructors',
                'EH of unlisted code', 'EH with no parent found']

    def eh_rows():
        rows = collections.OrderedDict((k, [0, 0]) for k in eh_order)
        for it in eh:
            if it['parent_kind'] == 'recipe':
                k = eh_order[{'compiled-match': 0, 'compiled-differs': 1, 'not-emitted': 2}.get(it.get('compiled'), 3)]
            else:
                k = {'library': eh_order[4], 'initializer': eh_order[5], 'atexit': eh_order[6],
                     'unknown': eh_order[7]}.get(it['parent_kind'], eh_order[8])
            rows[k][0] += 1
            rows[k][1] += it['end'] - it['start']
        return collections.OrderedDict((k, v) for k, v in rows.items() if v[0])

    provider = {
        'library': 'the same members of the SP1 static libraries (table below)',
        'import-thunk': 'the linker, from the import libraries',
        'third-party': 'static libraries outside the VC++ toolchain: `nvapi.lib` (NVAPI SDK), `dinput8.lib` (DirectX SDK)',
        'initializer': 'nothing yet: compiler-generated initialisers of globals no unit defines',
        'unknown': 'nothing yet: game code the recipe does not list (table below)',
    }
    for cls in ('library', 'import-thunk', 'third-party'):
        if by_class_n.get(cls):
            L.append('| %s | %s | %s | %s |' % (cls, n_(by_class_n[cls]), n_(by_class[cls]), provider[cls]))
    for k, (n, b) in eh_rows().items():
        how = ('already provided' if 'matching' in k else 'the parent\'s unit, once it matches' if 'different' in k
               else 'the parent\'s unit' if 'recipe' in k else 'the library member' if 'library' in k
               else 'the compiler, once the parent has source')
        L.append('| %s | %s | %s | %s |' % (k, n_(n), n_(b), how))
    if by_class_n.get('initializer'):
        L.append('| dynamic initializers (`.text$yc`) | %s | %s | %s |' % (
            n_(by_class_n['initializer']), n_(by_class['initializer']), provider['initializer']))
    ax = collections.OrderedDict([('compiled-differs', [0, 0]), ('compiled-match', [0, 0]), (None, [0, 0])])
    for it in items:
        if it['cls'] == 'atexit':
            k = it.get('compiled') if it.get('compiled') in ax else None
            ax[k][0] += 1
            ax[k][1] += it['end'] - it['start']
    for k, (n, b) in ax.items():
        if not n:
            continue
        label = {'compiled-differs': 'atexit destructors registered by listed initializers, compiled by their unit but different',
                 'compiled-match': 'atexit destructors registered by listed initializers, compiled by their unit and matching',
                 None: 'atexit destructors registered by unlisted initializers'}[k]
        how = {'compiled-differs': 'the registering unit, once it matches', 'compiled-match': 'already provided',
               None: 'nothing yet (as their initializers)'}[k]
        L.append('| %s | %s | %s | %s |' % (label, n_(n), n_(b), how))
    if by_class_n.get('unknown'):
        L.append('| unlisted code | %s | %s | %s |' % (n_(by_class_n['unknown']), n_(by_class['unknown']), provider['unknown']))
    L.append('| INT3 fill between items | | %s | the linker (section alignment) |' % n_(r['fill']))
    L.append('| **all unlisted bytes** | | **%s** | |' % n_(r['gap_bytes']))
    L.append('')

    # library summary
    per_lib = collections.OrderedDict()
    for m, v in r['members'].items():
        lib = m.split('(')[0]
        x = per_lib.setdefault(lib, [0, 0, 0])
        x[0] += 1
        x[1] += v['sections']
        x[2] += v['bytes']
    conf = collections.Counter()
    for it in items:
        if it['cls'] == 'library':
            n = it['relocations']
            conf['all relocations confirmed' if n and it['confirmed'] == n else 'some confirmed' if it['confirmed']
                 else 'no relocations' if not n else 'none confirmed'] += 1
    L += ['### Library code', '',
          '| library | members | sections | bytes |', '|---|---:|---:|---:|']
    for lib, (m, s, b) in per_lib.items():
        L.append('| `%s` | %s | %s | %s |' % (lib, n_(m), n_(s), n_(b)))
    L += ['', 'Placements: %s; %s more sections are identical copies (a COMDAT that several members define, or an '
          '`/OPT:ICF` fold) of a placed one. Relocation evidence per placed section: %s.' % (
              n_(len(r['placer'].placed)), n_(len(r['placer'].alias_of)),
              ', '.join('%s %s' % (n_(v), k) for k, v in conf.most_common())), '']

    # every range
    L += ['### Every unlisted range of 16 bytes or more (%d)' % len(r['ranges']), '',
          '| start | end | bytes | contents |', '|---|---|---:|---|']
    for g in r['ranges']:
        c = g['contents'] + ('; INT3 fill %s B' % n_(g['fill']) if g['fill'] and g['contents'] != 'INT3 fill only' else '')
        L.append('| %s | %s | %s | %s |' % (hx(g['start']), hx(g['end']), n_(g['bytes']), c))
    small = [(a, b) for a, b in r['gaps'] if b - a < 16]
    starts_ = [it['start'] for it in items]
    holding = collections.Counter()
    for a, b in small:
        k = bisect.bisect_left(starts_, a)
        while k < len(items) and items[k]['start'] < b:
            holding[items[k]['cls']] += 1
            k += 1
    L += ['', 'The other %s unlisted ranges are under 16 bytes (%s bytes in all). They are INT3 fill between '
          '16-byte-aligned functions, apart from %s small items they hold (%s).' % (
              n_(len(small)), n_(sum(b - a for a, b in small)), sum(holding.values()),
              ', '.join('%d %s' % (v, k) for k, v in holding.most_common()) or 'none'), '']

    # library members in image order
    L += ['### Library members in image order (%d)' % len(r['members']), '',
          'One row per object the original link pulled from a library, in the order it sits in `.text` (link order). '
          'Ranges are first..last byte of that member\'s sections; `.text$x`/`.text$yc`/`.text$yd` contributions sit in '
          'their own regions after all `.text`.', '',
          '| member | sections | bytes | ranges |', '|---|---:|---:|---|']
    for m, v in r['members'].items():
        L.append('| `%s` | %d | %s | %s |' % (m, v['sections'], n_(v['bytes']),
                                            ', '.join('%s %s..%s' % (g, hx(a), hx(b)) for g, (a, b) in v['ranges'].items())))
    L.append('')

    # unlisted code
    unk = sorted((it for it in items if it['cls'] == 'unknown'), key=lambda it: it['start'])
    L += ['### Unlisted code (%d items, %s bytes)' % (len(unk), n_(sum(it['end'] - it['start'] for it in unk))), '',
          'Code that no recipe unit compiles and no library provides: game functions the decomp has not listed. '
          '"References" counts base relocations and rel32 branches that reach the item\'s first byte, by where they come from.',
          '', '| start | bytes | kind | references | Ghidra |', '|---|---:|---|---|---|']
    for it in unk:
        refs = ', '.join('%s %d' % (k, v) for k, v in list(it['references'].items())[:3])
        L.append('| %s | %d | %s | %s | %s |' % (hx(it['start']), it['end'] - it['start'], it['kind'], refs or '-',
                                                (it['names'] or ['-'])[0]))
    L.append('')

    # recipe names
    L += ['### Recipe names a relink would resolve differently', '',
          'The recipe binds these library names to the addresses below, but the library code of that name sits elsewhere. '
          'A relink resolves the name to the library copy. The byte match cannot notice: it compares relocations '
          'through these very names.', '',
          '| name | recipe address | library copy | what the recipe address holds |', '|---|---|---|---|']
    for n, ra, la, w in r['disagree']:
        L.append('| `%s` | %s | %s | %s |' % (n, hx(ra), hx(la), w))
    L += ['', 'These library names are bound to game functions that the recipe lists under other names. In a relink '
          'such a name resolves to whichever object defines it first (a header instantiation in some unit, else a '
          'library), not to the game function.', '',
          '| library name | game function | unit listing it | the unit defines this name | a library defining it |',
          '|---|---|---|---|---|']
    for n, a, u, s, d, l, m in r['game_named']:
        L.append('| `%s` | %s | `%s` | %s | `%s`%s |' % (n, hx(a), u, 'yes' if d else 'no (referenced only)', l,
                                                        ' (identical bytes)' if m else ''))
    L += ['', END]
    return '\n'.join(L) + '\n'


def write_doc(path, text):
    with open(path, encoding='utf-8') as f:
        doc = f.read()
    if BEGIN not in doc or END not in doc:
        raise SystemExit('%s has no generated block (%s ... %s)' % (path, BEGIN, END))
    head, rest = doc.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(head + text.rstrip('\n') + tail)


if __name__ == '__main__':
    sys.exit(main())
