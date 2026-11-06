#!/usr/bin/env python3
"""Plan A1.4: every symbol the decomp's objects reference that nothing defines, and what can provide it.

Reads the COFF symbol table of every object tools/build_objs.py built, the SP1 runtime libraries a /MT link searches
(libcmt.lib, libcpmt.lib, oldnames.lib) and the import library of each DLL the original imports, and lists every
external symbol that is referenced but defined nowhere. Each is then placed and classified:

  address   where the original has it: the recipe's own binding (`symbols` maps and function lists in
            fnv_decomp/build/units.json), else the original vftable slot that holds it (a compiler-emitted vftable
            whose address the recipe knows; the slot's value is read from the image), else the address a
            `DAT_xxxxxxxx` name spells.
  kind      data or function: by the section the address is in, else by the declaration (COFF symbol type).
  resolution  what can provide it in a relink:
            data      `alias` (an object defines the same address under another name: the decomp declares one
                      variable under several names, types or namespaces), `storage` (nothing defines the address:
                      tools/gen_globals.py generates it from your image), `absolute` (a constant dressed as an
                      address: no reference to it from a listed function is relocated in the original),
                      `import-slot` (an IAT slot), `library-data`, `interior` (inside another object's variable),
                      `no-address`, `conflict` (the recipe binds the name to two addresses)
            function  `alias` (a unit defines the function at that address under another name), `library` (runtime
                      code the decomp calls by its own name), `import-thunk`, `unlisted` (game code no unit
                      compiles), `compiler-generated` (EH, initialisers, atexit destructors), `nvapi`,
                      `interior-code`, `no-address`, `conflict`, `absolute`

Why so many: the matcher compares relocations through the recipe's names-to-addresses map, so a unit may call or
read anything under a name of its own choosing; only the address has to be right. A linker resolves by name.

Outputs: tools/out/undefined.json (every symbol with its class; also the placements tools/gen_globals.py needs:
object-defined data with known addresses and runtime data the library code addresses) and, with --doc, the generated
part of docs/undefined_symbols.md (counts and the short lists). No bytes of the game are written anywhere: the image
is read for its section table, base relocations, import table and vftable slots. Python 3.8.

usage: python tools/undefined_symbols.py [--objs C:/fnv-toolchain/obj] [--image <plain exe>]
           [--msvc-root C:/fnv-toolchain/sp1] [--out tools/out/undefined.json] [--doc docs/undefined_symbols.md]
"""
import argparse
import bisect
import collections
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import coff_lib                                                   # noqa: E402
from out_of_scope import Program, Libraries, LIBRARIES, hx        # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
# The static libraries a /MT link of these objects searches: the objects' own /DEFAULTLIB directives (LIBCMT,
# OLDNAMES) plus libcpmt, which <yvals.h> asks for. Nothing else is searched by default.
RUNTIME_LIBS = ['VC/lib/libcmt.lib', 'VC/lib/libcpmt.lib', 'VC/lib/oldnames.lib']
# Import libraries the Windows SDK 6.0A (shipped with VC++ 2008) has for the DLLs the original imports. Its
# Xinput.lib is not XINPUT1_3's: it imports XINPUT9_1_0.dll by name, the original imports XINPUT1_3.dll (DirectX SDK)
# by ordinal, so XINPUT1_3 counts as a DLL the toolchain has no import library for.
SDK_IMPORT_LIBS = {'kernel32.dll': 'Kernel32.Lib', 'user32.dll': 'User32.Lib', 'gdi32.dll': 'Gdi32.Lib',
                   'advapi32.dll': 'AdvAPI32.Lib', 'shell32.dll': 'shell32.lib', 'ole32.dll': 'Ole32.Lib',
                   'comctl32.dll': 'ComCtl32.Lib', 'winmm.dll': 'WinMM.Lib', 'wsock32.dll': 'WSock32.Lib',
                   'd3d9.dll': 'd3d9.lib'}

TYPE_FUNCTION = 0x20
MEM_WRITE = 0x80000000
# Ghidra-style names spell their own address: DAT_xxxxxxxx (data), FUN_xxxxxxxx (code), also behind __imp_.
ADDRESS_NAME = re.compile(r'^(?:__imp_)?[?_]?(?:DAT|FUN)_([0-9a-f]{8})(?:@|$)')
DATA_REGIONS = ('rdata', 'data', 'bss', 'tls', 'const')
# Sizes of the fundamental types in a mangled variable name (?name@scope@@3<type>...); pointers are left out because
# MSVC mangles a global array as a pointer to its element type.
FUNDAMENTAL = {'C': 1, 'D': 1, 'E': 1, 'F': 2, 'G': 2, 'H': 4, 'I': 4, 'J': 4, 'K': 4, 'M': 4, 'N': 8, 'O': 8,
               '_N': 1, '_J': 8, '_K': 8, '_W': 2, 'W4': 4}
MANGLED_VARIABLE = re.compile(r'@@[0-3](_[NJKW]|W4|[C-O])')


def mangled_size(name):
    """sizeof a mangled variable of fundamental type, else None."""
    m = MANGLED_VARIABLE.search(name) if name.startswith('?') else None
    return FUNDAMENTAL.get(m.group(1)) if m else None


def effective_spans(placements):
    """[(start, end, name, external)] for placed data: the object's extent (it includes alignment padding), cut at
    the next placement and at the fundamental type's size when the mangled name gives one."""
    out = []
    starts = sorted({p[0] for p in placements})
    for a, size, name, external, _ in placements:
        if not size:
            continue
        i = bisect.bisect_right(starts, a)
        if i < len(starts):
            size = min(size, starts[i] - a)
        exact = mangled_size(name or '')
        if exact:
            size = min(size, exact)
        out.append((a, a + size, name, external))
    out.sort(key=lambda x: (x[0], x[1]))
    return out


def padding_after(start, a):
    """True when a looks like the next aligned variable after a byte-aligned one, not part of it."""
    return start % 4 != 0 and a % 4 == 0 and a - start < 4


def plain_name(n):
    """A function's name without decoration: _Foo@8, ?Foo@@YGHH@Z and Foo all give Foo."""
    n = n.lstrip('_?@')
    return n.split('@', 1)[0]


def section_kind(sec):
    if sec.name.startswith('.tls'):
        return 'tls'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_CODE:
        return 'code'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
        return 'bss'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_INITIALIZED_DATA and not sec.flags & coff_lib.IMAGE_SCN_LNK_INFO:
        return 'data' if sec.flags & MEM_WRITE else 'rdata'
    return 'other'


STRING_LITERAL = re.compile(r'^(\$SG\d+$|\?\?_C@)')


def extents(obj):
    """{symbol index: bytes up to the next symbol of the same section (or its end)} for data symbols. A string
    literal ends at its terminator: the compiler pads each to 4 bytes, the original packs them (the 92-byte message
    tesmodel.cpp places at 0x0101d020 is followed by the next string at 0x0101d07c, which a 96-byte extent cut to 4
    bytes in the relink)."""
    out = {}
    for sec in obj.sections[1:]:
        syms = [s for s in sec.symbols if s.storage in (2, 3)]
        for i, s in enumerate(syms):
            nxt = next((t.value for t in syms[i + 1:] if t.value > s.value), len(sec.data))
            n = nxt - s.value
            if STRING_LITERAL.match(s.name):
                body = bytes(sec.data[s.value:nxt]).rstrip(b'\0')
                wide = s.name.startswith('??_C@_1') or (len(body) >= 2 and not any(body[1::2]))
                n = min(n, len(body) + ((len(body) & 1) + 2 if wide else 1))
            out[s.index] = n
    return out


def piece_matches(prog, sec, start, end, a, region=None):
    """True when the section's bytes [start, end) are the original's at address a outside the fields its relocations
    patch (the matcher's comparison: relocated fields masked); for uninitialised data, when a lies in .data or .bss
    (region: Survey.region). tools/link.py's verified place."""
    if end <= start or end - start > 1 << 20:
        return False
    if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
        return region is not None and region(a) in ('bss', 'data')
    orig = prog.read(a, end - start)
    if orig is None:
        return False
    mask = sec.mask()
    data = sec.data
    return all(mask[i] or data[i] == orig[i - start] for i in range(start, end))


def changed_function(prog, sec, start, size, a):
    """True for a modified build's changed function: a listed function whose bytes are not the original's over the
    recipe's extent, outside its relocated fields (piece_matches), or whose section runs past the recipe's size with
    bytes that are not the original's fill there (tools/link.py's plan_keys test). None in the unmodified build: 68,667
    of 68,667 listed functions are the original's (docs/a3_modified_build.md, rule 1)."""
    if start + size > len(sec.data) or not piece_matches(prog, sec, start, start + size, a):
        return True
    n = len(sec.data)
    return start == 0 and n > size and bytes(sec.data[size:]) != prog.read(a + size, n - size)


def name_class(name):
    """Coarse class from the name alone (used for data names)."""
    if name.startswith('__imp_'):
        return 'import'
    if name.startswith('??_7'):
        return 'vftable'
    if name.startswith('??_R'):
        return 'rtti'
    if name.startswith(('??_C@', '__real@', '__xmm@', '$SG')):
        return 'literal'
    if 'DAT_' in name:
        return 'DAT_'
    return 'named'


def link_objects(manifest, units):
    """The objects a link takes: one per source. The recipe compiles ten sources twice (different flags, or a
    different function list); both objects define the same names, so a link keeps the compile that lists more
    functions. Returns manifest entries in recipe order."""
    best = {}
    for e in manifest:
        if e['status'] != 'ok':
            continue
        n = len(units[e['unit']]['functions'])
        if e['source'] not in best or n > best[e['source']][0]:
            best[e['source']] = (n, e['unit'])
    keep = {u for _, u in best.values()}
    return [e for e in manifest if e['unit'] in keep]


class Survey:
    def __init__(self, objdir, image, msvc_root, units_path=None, scope_path=None, log=print):
        t0 = time.time()
        self.objdir = objdir
        units_path = units_path or os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
        with open(units_path, encoding='utf-8') as f:
            self.units = json.load(f)['units']
        with open(os.path.join(objdir, 'objs.json'), encoding='utf-8') as f:
            self.manifest = json.load(f)['units']
        bad = [e['object'] for e in self.manifest if e['status'] != 'ok']
        if bad:
            raise SystemExit('%d objects are missing or failed to compile (first: %s); run tools/build_objs.py'
                             % (len(bad), bad[0]))
        self.prog = Program(image)
        self.msvc_root = msvc_root
        self._recipe()
        self._image()
        self._objects()
        self._propagate()
        log('%d objects: %d defined names, %d referenced names, %d weak externals; %d vftable/RTTI items placed through '
            'the original\'s pointers [%.0fs]' % (len(self.objects), len(self.defs), len(self.refs), len(self.weak),
                                                 len(self.rtti_placed), time.time() - t0))
        self._libraries(scope_path or os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'))
        log('libraries: %d names from %s; %d runtime code symbols and %d runtime data items placed [%.0fs]' % (
            len(self.libdefs), ', '.join(sorted(set(self.libdefs.values()))), len(self.lib_code_at),
            len(self.lib_data), time.time() - t0))

    # -- the recipe ------------------------------------------------------------------------------------------------
    def _recipe(self):
        self.raddr = collections.defaultdict(collections.Counter)    # name -> {address: units binding it}
        self.fn_names_at = collections.defaultdict(list)              # recipe function address -> its symbols
        spans = []
        for u in self.units:
            for k, v in u['symbols'].items():
                self.raddr[k][int(v, 16)] += 1
            for fn in u['functions']:
                a = int(fn['address'], 16)
                spans.append((a, a + fn['size'], fn['symbol']))
                for n in [fn['symbol']] + fn.get('fold_aliases', []):
                    self.raddr[n][a] += 1
                    self.fn_names_at[a].append(n)
        spans.sort()
        self.fn_spans = spans
        self.fn_starts = [s[0] for s in spans]

    def recipe_function_containing(self, a, bindable=False):
        """(start, symbol) of the recipe function whose bytes hold a; bindable: only a symbol a link can use for it."""
        i = bisect.bisect_right(self.fn_starts, a) - 1
        for j in range(i, max(-1, i - 8), -1):
            s, e, n = self.fn_spans[j]
            if s <= a < e and (not bindable or (len(self.raddr[n]) == 1 and n in self.defs)):
                return s, n
        return None

    def function_at(self, a):
        """A name an object defines for the recipe function at a, and that the recipe binds to a alone (some names
        stand for different functions in different units; a link keeps only one of them)."""
        return next((n for n in self.fn_names_at.get(a, []) if n in self.defs and len(self.raddr[n]) == 1), None)

    # -- the image ---------------------------------------------------------------------------------------------------
    def _image(self):
        img = self.prog.img
        self.regions = []
        for s in img.sections:
            lo = img.base + s['rva']
            name = s['name']
            if name == '.text':
                self.regions.append((lo, lo + max(s['vsize'], s['rawsize']), 'text'))
            elif name == '.rdata':
                self.regions.append((lo, lo + max(s['vsize'], s['rawsize']), 'rdata'))
            elif name == '.data':
                raw_end = lo + min(s['rawsize'], s['vsize'])
                self.regions.append((lo, raw_end, 'data'))
                self.regions.append((raw_end, lo + s['vsize'], 'bss'))
            elif name == '.tls':
                self.regions.append((lo, lo + max(s['vsize'], s['rawsize']), 'tls'))
            elif name == 'CONST':
                self.regions.append((lo, lo + max(s['vsize'], s['rawsize']), 'const'))
            else:
                self.regions.append((lo, lo + max(s['vsize'], s['rawsize']), 'other:' + name))
        self.regions.sort()
        self.iat = self.prog.iat                                     # slot -> (dll, name or '#ordinal')

    def region(self, a):
        for lo, hi, kind in self.regions:
            if lo <= a < hi:
                return kind
        return None

    # -- the objects -------------------------------------------------------------------------------------------------
    def _objects(self):
        self.objects = []                       # oid -> object path relative to objdir
        self.object_unit = []                   # oid -> recipe unit index
        self.defs = collections.defaultdict(list)    # name -> [(oid, kind, comdat selection or None, size)]
        self.refs = {}                          # name -> [set of oids, declared as function, declared as data]
        self.weak = {}                          # weak external name -> its default
        self.sites = collections.defaultdict(lambda: [0, 0, 0])   # name -> [DIR32 relocated, DIR32 not, REL32]
        self.changed = collections.Counter()    # a modified build's changed functions and the references not counted
        self.vft_targets = collections.defaultdict(set)           # name -> addresses its vftable slots hold
        self.static_data = []                   # (address, size, name, oid): statics a unit's own map places
        self.rtti_sections = []                 # ([(name, value)], [(offset, target name, addend)]) per vftable/RTTI section
        sites = self.prog.site_set
        for e in self.manifest:
            with open(os.path.join(self.objdir, e['object']), 'rb') as f:
                o = coff_lib.CoffObject(f.read(), e['object'])
            oid = len(self.objects)
            self.objects.append(e['object'])
            self.object_unit.append(e['unit'])
            unit = self.units[e['unit']]
            umap = unit['symbols']
            ext = extents(o)
            for s in o.symbols.values():
                if s.storage == 2:
                    if s.section > 0:
                        sec = o.sections[s.section]
                        self.defs[s.name].append((oid, section_kind(sec), sec.comdat_selection if sec.is_comdat else None,
                                                  ext.get(s.index, 0)))
                    elif s.section == -1:
                        self.defs[s.name].append((oid, 'absolute', None, 0))
                    elif s.section == 0:
                        r = self.refs.get(s.name)
                        if r is None:
                            r = self.refs[s.name] = [set(), False, False]
                        r[0].add(oid)
                        if s.type & TYPE_FUNCTION:
                            r[1] = True
                        else:
                            r[2] = True
                elif s.storage == 105 and len(s.aux) >= 4:
                    tag = int.from_bytes(s.aux[:4], 'little')
                    self.weak[s.name] = o.symbols[tag].name if tag in o.symbols else None
                elif s.storage == 3 and s.section > 0 and s.name in umap:
                    sec = o.sections[s.section]
                    if s.name != sec.name and section_kind(sec) in ('data', 'rdata', 'bss', 'tls'):
                        self.static_data.append((int(umap[s.name], 16), ext.get(s.index, 0), s.name, oid))
            # vftables and RTTI records: compiler-made layouts, so the original's copy can be read through them
            for sec in o.sections[1:]:
                names = [(s.name, s.value) for s in sec.symbols if s.storage == 2]
                if sec.relocs and section_kind(sec) in ('data', 'rdata') and any(n.startswith(('??_7', '??_R')) for n, _ in names):
                    relocs = []
                    for off, si, typ in sec.relocs:
                        t = o.symbols[si]
                        if typ == coff_lib.DIR32 and t.storage == 2:
                            relocs.append((off, t.name, int.from_bytes(sec.data[off:off + 4], 'little')))
                    self.rtti_sections.append((names, relocs))
            # every relocation of a listed function to an external: was the original's site relocated? (Not for a
            # modified build's changed function: past its first changed byte its offsets are not the original's, so
            # its references are evidence of nothing, and the four Settings only A3's change 1 names would have become
            # absolute symbols, their references without a base relocation. docs/a3_modified_build.md, rule 2; the
            # count taken out is self.changed, which tools/link.py records)
            for fn in unit['functions']:
                cands = [s for s in o.by_name.get(fn['symbol'], []) if s.section > 0]
                if len(cands) != 1:
                    continue
                s = cands[0]
                sec = o.sections[s.section]
                a0 = int(fn['address'], 16) - s.value
                changed = changed_function(self.prog, sec, s.value, fn['size'], a0 + s.value)
                if changed:
                    self.changed['changed functions'] += 1
                for off, si, typ in sec.relocs:
                    if s.value <= off < s.value + fn['size']:
                        t = o.symbols[si]
                        if t.storage == 2 and t.section == 0:
                            c = self.sites[t.name]
                            if changed and typ in (coff_lib.REL32, coff_lib.DIR32):
                                self.changed["references taken out of the survey's count"] += 1
                            elif typ == coff_lib.REL32:
                                c[2] += 1
                            elif typ == coff_lib.DIR32:
                                c[0 if a0 + off in sites else 1] += 1
            # compiler-emitted vftables at known addresses: the original's slots say what their entries are
            for s in o.symbols.values():
                if s.storage != 2 or s.section <= 0 or not s.name.startswith('??_7'):
                    continue
                at = self.raddr.get(s.name)
                if not at or len(at) != 1:
                    continue
                v = next(iter(at))
                sec = o.sections[s.section]
                end = s.value + ext.get(s.index, len(sec.data) - s.value)
                for off, si, typ in sec.relocs:
                    t = o.symbols[si]
                    if typ != coff_lib.DIR32 or not s.value <= off < end or t.section != 0:
                        continue
                    slot = v + off - s.value
                    target = self.prog.u32(slot) if slot in sites else None
                    # A decomp vftable can be longer than the original's: past its end the slots read whatever
                    # follows (the next vftable's locator, RTTI). Only code addresses are virtual functions.
                    if target is not None and self.region(target) == 'text':
                        self.vft_targets[t.name].add(target)

    def _propagate(self):
        """Place vftables and RTTI records the recipe never names. A section whose address is known (a vftable the
        recipe binds) holds pointers to the rest of its class's records (the complete-object locator before slot 0,
        whose pointers lead to the type descriptor and the class hierarchy): the original's value at each relocated
        slot, minus the addend, is where that record is. Repeated until nothing new is placed."""
        sites = self.prog.site_set
        known = {n: next(iter(at)) for n, at in self.raddr.items() if len(at) == 1 and n in self.defs}
        self.rtti_placed = {}

        def plausible(n, a):
            # MSVC puts type descriptors (??_R0) in .data and every other RTTI record and vftable in .rdata. A decomp
            # hierarchy array longer than the original's reads past its end; this keeps such reads out.
            region = self.region(a)
            if n.startswith('??_R0'):
                return region in ('data', 'bss')
            if n.startswith(('??_R', '??_7')):
                return region == 'rdata'
            return region in DATA_REGIONS

        changed = True
        while changed:
            changed = False
            for names, relocs in self.rtti_sections:
                base = next((known[n] - v for n, v in names if n in known), None)
                if base is None:
                    continue
                for n, v in names:
                    if n not in known and plausible(n, base + v):
                        known[n] = self.rtti_placed[n] = base + v
                        changed = True
                for off, n, addend in relocs:
                    if n in known or n not in self.defs or base + off not in sites:
                        continue
                    a = (self.prog.u32(base + off) - addend) & 0xffffffff
                    if plausible(n, a):
                        known[n] = self.rtti_placed[n] = a
                        changed = True
        del self.rtti_sections

    # -- the libraries ----------------------------------------------------------------------------------------------
    def _libraries(self, scope_path):
        root = self.msvc_root
        self.libdefs = {}
        for rel in RUNTIME_LIBS:
            lib = os.path.basename(rel)
            for n in coff_lib.Archive(os.path.join(root, rel)).symbol_index():
                self.libdefs.setdefault(n, lib)
        self.import_libs = {}       # dll (lower case) -> import library file name, or None when the toolchain has none
        self.import_records = {}    # defined name -> ImportRecord
        self.imp_by_slot_name = {}  # (dll lower, import name) -> ImportRecord
        for dll in sorted({d.lower() for d, _ in self.iat.values()}):
            lib = SDK_IMPORT_LIBS.get(dll)
            path = os.path.join(root, 'SDK', 'Lib', lib) if lib else None
            if not path or not os.path.exists(path):
                self.import_libs[dll] = None
                continue
            self.import_libs[dll] = lib
            for rec in coff_lib.Archive(path).imports():
                for n in rec.defines():
                    self.libdefs.setdefault(n, lib)
                    self.import_records.setdefault(n, rec)
                self.imp_by_slot_name.setdefault((dll, rec.import_name), rec)
        # Runtime code the A1.3 inventory placed, with each public symbol's address; and the runtime data that code
        # addresses (its DIR32 targets, read back from the image).
        self.lib_code_at = {}       # address -> library symbol
        self.lib_data = []          # (address, size or 0, name or None, member)
        self.thunk_at = {}          # import thunk address -> (dll, import name)
        self.scope_items = []
        if not os.path.exists(scope_path):
            raise SystemExit('%s is missing: run tools/out_of_scope.py first (plan A1.3)' % scope_path)
        with open(scope_path, encoding='utf-8') as f:
            scope = json.load(f)
        self.scope_summary = scope['summary']
        libs = Libraries(root, LIBRARIES)
        seen_data = set()
        for it in scope['items']:
            start, end = int(it['start'], 16), int(it['end'], 16)
            self.scope_items.append((start, end, it))
            if it['cls'] == 'import-thunk':
                slot = self.prog.u32(start + 2)
                if slot in self.iat:
                    self.thunk_at[start] = self.iat[slot]
            if it['cls'] != 'library':
                continue
            ls = libs.sections[it['section_id']]
            if ls.name != it['section'] or libs.label(ls) != it['provider']:
                raise SystemExit('out_of_scope.json does not match the libraries (section %d): re-run tools/out_of_scope.py'
                                 % it['section_id'])
            for name, value in ls.defs:
                self.lib_code_at.setdefault(start + value, name)
            for off, typ, key, val, addend in ls.relocs:
                if typ != coff_lib.DIR32:
                    continue
                v = self.prog.u32(start + off)
                if v is None or self.region(v) not in DATA_REGIONS:
                    continue
                if key[0] == 'G':
                    a = (v - addend) & 0xffffffff
                    if (a, key[1]) not in seen_data and key[1] not in libs.defs:   # data, not code
                        seen_data.add((a, key[1]))
                        self.lib_data.append((a, 0, key[1], it['provider']))
                else:
                    data = libs.data_by_key.get(key)
                    a = (v - val - addend) & 0xffffffff
                    if data and (a, key) not in seen_data:
                        seen_data.add((a, key))
                        self.lib_data.append((a, len(data[0]), None, it['provider']))
        self.scope_items.sort(key=lambda x: x[0])
        self.scope_starts = [x[0] for x in self.scope_items]

    def import_symbols(self):
        """IAT slot -> the __imp_ name a link resolves it by: the import library's own name when the toolchain has the
        library; else the name objects use for that slot if it spells the imported function; else one made from the
        imported name (the decomp's other names for the slot become aliases of it)."""
        if getattr(self, '_imp_names', None) is None:
            bound = collections.defaultdict(list)
            for n, at in self.raddr.items():
                if n.startswith('__imp_') and len(at) == 1 and n in self.refs:
                    a = next(iter(at))
                    if a in self.iat:
                        bound[a].append(n)
            out = {}
            for slot, (dll, imp) in self.iat.items():
                rec = self.imp_by_slot_name.get((dll.lower(), imp)) if self.import_libs.get(dll.lower()) else None
                spelled = [n for n in bound.get(slot, []) if plain_name(n[len('__imp_'):]) == plain_name(imp)]
                if rec:
                    out[slot] = '__imp_' + rec.symbol
                elif spelled:
                    out[slot] = max(sorted(spelled), key=lambda n: len(self.refs[n][0]))
                elif imp.startswith('#'):
                    out[slot] = '__imp__%s_%s' % (dll.split('.')[0], imp[1:])
                else:   # an export that is already decorated (binkw32's _BinkOpen@8) is its own symbol
                    out[slot] = '__imp_' + (imp if imp.startswith('_') and '@' in imp else '_' + imp)
            self._imp_names = out
        return self._imp_names

    def import_mismatches(self):
        """__imp_ names a library resolves that the recipe binds to an IAT slot importing something else: the link
        calls the library's function, the original called the slot's."""
        out = []
        for n in self.refs:
            at = self.raddr.get(n)
            if not n.startswith('__imp_') or n in self.defs or not at or len(at) != 1:
                continue
            slot = next(iter(at))
            rec = self.import_records.get(n)
            if slot in self.iat and rec and (rec.dll.lower(), rec.import_name) != tuple(x.lower() if i == 0 else x for i, x in enumerate(self.iat[slot])):
                out.append(dict(name=n, slot=hx(slot), original='%s!%s' % self.iat[slot],
                                library='%s!%s' % (rec.dll, rec.import_name)))
        return out

    def missing_imports(self):
        """{dll: [(symbol without __imp_, imported name or #ordinal)]} for each DLL whose import library the toolchain
        lacks: what an import library made for this link must define."""
        names = self.import_symbols()
        out = collections.defaultdict(list)
        for slot, (dll, imp) in sorted(self.iat.items()):
            if not self.import_libs.get(dll.lower()):
                out[dll].append((names[slot][len('__imp_'):], imp))
        return dict(out)

    def scope_item(self, a):
        i = bisect.bisect_right(self.scope_starts, a) - 1
        if i >= 0 and self.scope_items[i][0] <= a < self.scope_items[i][1]:
            return self.scope_items[i]
        return None

    # -- placements of what objects and libraries define -------------------------------------------------------------
    def data_placements(self):
        """Every data item whose original address is known: (address, size, name, external, where). Object-defined
        externals through the recipe's maps, object statics through their own unit's map, runtime data through the
        runtime code that addresses it."""
        out = []
        for name, ds in self.defs.items():
            at = self.raddr.get(name)
            if at and len(at) == 1:
                a = next(iter(at))
            elif name in self.rtti_placed:
                a = self.rtti_placed[name]
            else:
                continue
            for oid, kind, comdat, size in ds:
                if kind in ('data', 'rdata', 'bss', 'tls') and self.region(a) in DATA_REGIONS:
                    out.append((a, size, name, True, self.objects[oid]))
                    break
        for a, size, name, oid in self.static_data:
            if self.region(a) in DATA_REGIONS:
                out.append((a, size, name, False, self.objects[oid]))
        for a, size, name, member in self.lib_data:
            out.append((a, size, name, bool(name), member))
        out.sort(key=lambda x: (x[0], -x[1], x[2] or ''))
        return out

    # -- classification ----------------------------------------------------------------------------------------------
    def undefined(self):
        return sorted(n for n in self.refs if n not in self.defs and n not in self.weak and n not in self.libdefs)

    def classify(self):
        placements = self.data_placements()
        exact = collections.defaultdict(list)       # address -> [(name, external, size, where)]
        for a, size, name, external, where in placements:
            exact[a].append((name, external, size, where))
        spans = effective_spans(placements)
        span_starts = [s[0] for s in spans]

        def inside(a):
            i = bisect.bisect_right(span_starts, a) - 1
            for j in range(i, max(-1, i - 64), -1):
                s, e, name, external = spans[j]
                if s < a < e and not padding_after(s, a):
                    return s, name, external
            return None

        rows = []
        for name in self.undefined():
            oids, as_function, as_data = self.refs[name]
            row = dict(name=name, declared='function' if as_function else 'data', refs=len(oids),
                       example=self.objects[min(oids)])
            if as_function and as_data:
                row['declared'] = 'both'
            at = self.raddr.get(name)
            source = 'recipe'
            m = ADDRESS_NAME.match(name)
            own = int(m.group(1), 16) if m else None
            if not at and name in self.vft_targets:
                at, source = collections.Counter(self.vft_targets[name]), 'vftable'
            if not at and own is not None:
                at, source = collections.Counter([own]), 'name'
            if at and len(at) > 1:
                # Units bind this one name to different addresses: a link can honour only one of them.
                row['bindings'] = [hx(a) for a in sorted(at)]
                row['hazard'] = 'conflict'
                if own in at:
                    at = {own: 1}
                elif as_function:
                    row.update(kind='function', resolution='conflict', cls='function')
                    rows.append(row)
                    continue
                else:   # data: keep the binding most units use
                    at = {max(sorted(at), key=lambda a: at[a]): 1}
            if not at:
                if as_function:
                    row.update(kind='function', resolution='no-address', cls=self._cls(name, as_function))
                else:   # referenced only from code the recipe does not place: zero storage, nothing from the image
                    row.update(kind='data', resolution='placeholder', cls=name_class(name), size=mangled_size(name) or 64)
                rows.append(row)
                continue
            a = next(iter(at))
            row.update(address=hx(a), address_source=source)
            region = self.region(a)
            row['region'] = region
            site = self.sites.get(name)
            if site:
                row['sites'] = site
            if region is None or (site and site[0] == 0 and site[1] > 0 and site[2] == 0):
                row.update(kind='data' if as_data else 'function', resolution='absolute', cls=self._cls(name, as_function))
                rows.append(row)
                continue
            if region == 'text':
                self._classify_code(row, a, name, as_data)
            elif region in DATA_REGIONS:
                row['kind'] = 'data'
                row['cls'] = name_class(name)
                if a in self.iat:
                    dll, imp = self.iat[a]
                    row.update(resolution='import-slot', target=self.import_symbols()[a], dll=dll, import_name=imp)
                else:
                    ext = [x for x in exact.get(a, []) if x[1]]
                    loc = [x for x in exact.get(a, []) if not x[1]]
                    if ext:
                        lib = ext[0][3].endswith(')')    # runtime data is labelled lib(member)
                        row.update(resolution='library-data' if lib else 'alias', target=ext[0][0])
                    elif loc:
                        row.update(resolution='storage', hazard='static', owner=loc[0][0], owner_object=loc[0][3])
                    else:
                        inner = inside(a)
                        if inner:
                            row.update(resolution='storage', hazard='interior', owner=inner[1], offset=a - inner[0])
                        else:
                            row['resolution'] = 'storage'
            else:
                row.update(kind='data' if as_data else 'function', resolution='absolute', cls=self._cls(name, as_function))
            rows.append(row)
        return rows

    def _cls(self, name, as_function):
        return 'function' if as_function and not name.startswith('??_') else name_class(name)

    def _classify_code(self, row, a, name, as_data):
        self._resolve_code(row, a)
        # A variable declared at a code address (the decomp takes a function's address through a data name) is the
        # generator's to bind when something defines that code; otherwise it is missing code, A2's job.
        declared_data = as_data and row['declared'] != 'both'
        bound = row['resolution'] in ('alias', 'library', 'import-thunk') and row.get('target')
        row['kind'] = 'data' if declared_data and bound else 'function'
        row['cls'] = name_class(name) if row['kind'] == 'data' else 'function'

    def _resolve_code(self, row, a):
        defined = self.function_at(a)
        if defined:
            row.update(resolution='alias', target=defined)
            return
        if any(n in self.defs for n in self.fn_names_at.get(a, [])):
            row['resolution'] = 'alias-ambiguous'    # defined there only under names that also mean other functions
            return
        if a in self.lib_code_at:
            row.update(resolution='library', target=self.lib_code_at[a])
            return
        if a in self.thunk_at:
            dll, imp = self.thunk_at[a]
            rec = self.imp_by_slot_name.get((dll.lower(), imp))
            row.update(resolution='import-thunk', target=rec.symbol if rec else None, dll=dll, import_name=imp)
            return
        item = self.scope_item(a)
        if item:
            s, e, it = item
            cls = it['cls']
            if cls == 'unknown':
                res = 'unlisted' if a == s else 'interior-code'
            elif cls == 'third-party':
                res = 'nvapi' if 'nvapi' in it['provider'] else 'data-in-text'
            elif cls in ('eh', 'initializer', 'atexit'):
                res = 'compiler-generated'
            elif cls == 'library':
                res = 'library-interior'
            else:
                res = cls
            row.update(resolution=res, item='%s %s' % (hx(s), it['provider'][:80]))
            return
        inner = self.recipe_function_containing(a)
        if inner:
            row.update(resolution='interior-code', owner=inner[1], offset=a - inner[0])
            return
        row['resolution'] = 'unknown-code'

    # -- names the libraries resolve, and names resolved to other code than the recipe says --------------------------
    def library_resolved(self):
        by_lib = collections.Counter()
        for n in self.refs:
            if n not in self.defs and n not in self.weak and n in self.libdefs:
                by_lib[self.libdefs[n]] += 1
        return dict(by_lib)

    def misbound(self):
        """Names an object defines whose recipe binding elsewhere is another address: a link sends those references
        to the definition, not to what the original reached."""
        defined_at = {}
        for u in self.units:
            for fn in u['functions']:
                for n in [fn['symbol']] + fn.get('fold_aliases', []):
                    defined_at.setdefault(n, set()).add(int(fn['address'], 16))
        out = []
        for n, at in self.raddr.items():
            if len(at) > 1 and n in self.defs and n in self.refs:
                out.append(dict(name=n, addresses=[hx(a) for a in sorted(at)],
                                defined_at=[hx(a) for a in sorted(defined_at.get(n, ()))]))
        return out

    def split_classes(self):
        """Original vftables and type descriptors that units define under two or more names: one class of the original
        becomes several in a relink (each unit's own vftable and RTTI), and RTTI compares classes by name."""
        at = collections.defaultdict(set)
        for a, size, name, external, where in self.data_placements():
            if name and name.startswith(('??_7', '??_R0')):
                at[(name[:4] if name.startswith('??_7') else name[:5], a)].add(name)
        out = {}
        for kind, label in (('??_7', 'vftables'), ('??_R0', 'type_descriptors')):
            groups = [len(v) for (k, a), v in at.items() if k == kind]
            out[label] = dict(placed=len(groups), with_several_names=sum(1 for g in groups if g > 1),
                              most_names=max(groups) if groups else 0)
        return out

    def duplicate_definitions(self):
        """Names more than one linked object defines outside a COMDAT, or in a COMDAT that allows no duplicates
        (selection 1, which the compiler gives /Gy functions): the linker's LNK2005."""
        keep = {e['object'] for e in link_objects(self.manifest, self.units)}
        out = []
        for n, ds in self.defs.items():
            strong = [self.objects[oid] for oid, kind, comdat, _ in ds if comdat in (None, 1) and self.objects[oid] in keep]
            if len(strong) > 1:
                out.append(dict(name=n, objects=strong))
        return out


def summarize(rows):
    data = [r for r in rows if r['kind'] == 'data']
    func = [r for r in rows if r['kind'] == 'function']
    s = dict(total=len(rows), data=len(data), functions=len(func))
    s['data_by_class_and_resolution'] = {
        '%s|%s' % k: v for k, v in sorted(collections.Counter((r['cls'], r['resolution']) for r in data).items())}
    s['data_storage_addresses'] = len({r['address'] for r in data if r['resolution'] == 'storage'})
    s['data_hazards'] = dict(collections.Counter(r['hazard'] for r in data if r.get('hazard')))
    s['functions_by_resolution'] = dict(collections.Counter(r['resolution'] for r in func))
    s['function_addresses_by_resolution'] = {
        k: len({r['address'] for r in func if r['resolution'] == k and 'address' in r})
        for k in s['functions_by_resolution']}
    s['address_source'] = dict(collections.Counter(r.get('address_source', '-') for r in rows))
    return s


# ---------------------------------------------------------------------------------------------------------------------
BEGIN = '<!-- BEGIN GENERATED by tools/undefined_symbols.py; edit the script, not this part -->'
END = '<!-- END GENERATED -->'

DATA_RES = ['storage', 'alias', 'absolute', 'import-slot', 'library-data', 'placeholder']
DATA_CLS = ['DAT_', 'named', 'vftable', 'rtti', 'literal', 'import', 'function']
FUNC_RES = ['alias', 'alias-ambiguous', 'library', 'import-thunk', 'unlisted', 'compiler-generated', 'nvapi', 'data-in-text',
            'library-interior', 'interior-code', 'unknown-code', 'absolute', 'conflict', 'no-address']


def n_(v):
    return '{:,}'.format(v)


def render(out):
    rows, s = out['symbols'], out['summary']
    L = [BEGIN, '']
    L.append('Objects: %s (`%s`). Referenced names no object defines: **%s** — %s declared or placed as data, %s as '
             'functions. The runtime and import libraries resolve another %s names.' % (
                 n_(out['objects']), out['objdir'], n_(s['total']), n_(s['data']), n_(s['functions']),
                 n_(sum(out['library_resolved'].values()))))
    L += ['', '### Data', '',
          'One row per class of name, one column per way a relink can provide it (see the top of this page).', '',
          '| class | ' + ' | '.join(DATA_RES) + ' | total |', '|---|' + '---:|' * (len(DATA_RES) + 1)]
    data = [r for r in rows if r['kind'] == 'data']
    tab = collections.Counter((r['cls'], r['resolution']) for r in data)
    for c in DATA_CLS:
        tot = sum(v for (cc, _), v in tab.items() if cc == c)
        if tot:
            L.append('| %s | %s | %s |' % (c, ' | '.join(n_(tab[c, r]) if tab[c, r] else '' for r in DATA_RES), n_(tot)))
    L.append('| **all** | %s | **%s** |' % (' | '.join(n_(sum(v for (_, rr), v in tab.items() if rr == r)) for r in DATA_RES),
                                           n_(len(data))))
    st = [r for r in data if r['resolution'] == 'storage']
    by_region = collections.Counter(r['region'] for r in st)
    L += ['', '`storage` names occupy %s distinct addresses (%s). Hazards among them: %s.' % (
        n_(len({r['address'] for r in st})), ', '.join('%s %s' % (k, n_(v)) for k, v in sorted(by_region.items())),
        ', '.join('%s %s' % (k, n_(v)) for k, v in sorted(s['data_hazards'].items())) or 'none')]
    L += ['', '### Functions', '', '| resolution | names | addresses |', '|---|---:|---:|']
    func = [r for r in rows if r['kind'] == 'function']
    fc = collections.Counter(r['resolution'] for r in func)
    for r in FUNC_RES:
        if fc[r]:
            L.append('| %s | %s | %s |' % (r, n_(fc[r]), n_(len({x['address'] for x in func if x['resolution'] == r and 'address' in x}))))
    L.append('| **all** | **%s** | |' % n_(len(func)))
    src = collections.Counter(r.get('address_source', 'none') for r in rows)
    L += ['', 'Where the addresses come from: %s.' % ', '.join('%s %s' % (k, n_(v)) for k, v in sorted(src.items()))]
    # the functions that have no definition anywhere, by address
    missing = collections.defaultdict(list)
    for r in func:
        if r['resolution'] in ('unlisted', 'nvapi', 'compiler-generated', 'interior-code', 'unknown-code', 'library-interior'):
            missing[(r['resolution'], r['address'])].append(r['name'])
    L += ['', '### Functions with no definition at their address', '',
          'Every function name whose address no unit and no library defines (A2 work). `alias`, `library` and '
          '`import-thunk` names are not listed: they need only a name binding.', '',
          '| address | resolution | names | example |', '|---|---|---:|---|']
    for (res, a), names in sorted(missing.items(), key=lambda kv: kv[0][1]):
        L.append('| %s | %s | %d | `%s` |' % (a, res, len(names), sorted(names)[0]))
    nores = [r for r in rows if r['resolution'] in ('no-address', 'conflict')]
    L += ['', '### Names without a usable address', '',
          '%s function names have no recipe binding, no vftable slot and no `DAT_`/`FUN_` address (the data names in that '
          'state are the `placeholder` column); %s function names are bound to two or more addresses, none of which their '
          'own name spells.' % (
              n_(sum(1 for r in nores if r['resolution'] == 'no-address')), n_(sum(1 for r in nores if r['resolution'] == 'conflict')))]
    lr = out['library_resolved']
    L += ['', '### Resolved by the libraries', '',
          ', '.join('%s %s' % (k, n_(v)) for k, v in sorted(lr.items())) + '. Of the names the recipe binds to an '
          'address, %d disagree with where the library puts them (`docs/out_of_scope.md`, "Recipe names a relink would '
          'resolve differently").' % len(out['library_mismatch'])]
    conflicts = [r for r in rows if r.get('bindings')]
    L += ['', '### Link hazards the symbol tables show', '',
          'A link resolves each name once, so wherever the recipe lets one name mean two things, one of the meanings is '
          'lost without an error. None of these stops the link; each makes a relink run something the original did not.',
          '',
          '- %s names are defined by an object and bound by the recipe to more than one address: a link sends every '
          'reference to the definition.' % n_(len(out['misbound'])),
          '- %s undefined names are bound to two or more addresses (%s data, %s functions). The generator keeps the binding '
          'a `DAT_` name spells, else the one most units use.' % (
              n_(len(conflicts)), n_(sum(1 for r in conflicts if r['kind'] == 'data')),
              n_(sum(1 for r in conflicts if r['kind'] == 'function'))),
          '- %s names are defined by more than one linked object outside a COMDAT, or in a no-duplicates COMDAT '
          '(LNK2005).' % n_(len(out['duplicates'])),
          '- One class of the original is several classes in the objects: %s of %s placed vftables and %s of %s placed '
          'type descriptors carry two or more names (up to %s for one descriptor), each unit its own. A relink gives each '
          'name its own vftable and RTTI; RTTI compares classes by name, so a `dynamic_cast` or `catch` across units that '
          'named the class differently fails.' % (
              n_(out['split_classes']['vftables']['with_several_names']), n_(out['split_classes']['vftables']['placed']),
              n_(out['split_classes']['type_descriptors']['with_several_names']),
              n_(out['split_classes']['type_descriptors']['placed']),
              n_(out['split_classes']['type_descriptors']['most_names'])),
          '- Import libraries the toolchain lacks: %s.' % ', '.join(sorted(d for d, l in out['import_libs'].items() if not l)),
          '- %d import names a toolchain library resolves to another function than the IAT slot the recipe binds them to '
          '(the matcher compares the slot address, never the name):' % len(out['import_mismatches']), '',
          '| name | slot | the original imports | a link imports |', '|---|---|---|---|']
    for m in sorted(out['import_mismatches'], key=lambda m: m['slot']):
        L.append('| `%s` | %s | %s | %s |' % (m['name'], m['slot'], m['original'], m['library']))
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


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objs', default=TOOLCHAIN + '/obj')
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--msvc-root', default=os.environ.get('FNV_MSVC9_ROOT', TOOLCHAIN + '/sp1'))
    ap.add_argument('--scope', default=os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'))
    ap.add_argument('--out', default=os.path.join(ROOT, 'tools', 'out', 'undefined.json'))
    ap.add_argument('--doc', default=None, help='rewrite the generated part of this Markdown file')
    args = ap.parse_args()
    t0 = time.time()
    sv = Survey(args.objs, args.image, args.msvc_root, scope_path=args.scope)
    rows = sv.classify()
    with open(args.scope, encoding='utf-8') as f:
        scope = json.load(f)
    out = dict(note='tools/undefined_symbols.py: every name the objects reference that no object or library defines, '
                    'classified. Derived from the owner\'s image (addresses, no bytes); gitignored, never commit.',
               objdir=args.objs, objects=len(sv.objects), summary=summarize(rows),
               import_libs=sv.import_libs, library_resolved=sv.library_resolved(),
               library_mismatch=scope.get('recipe_names_that_disagree_with_the_library', []) +
               scope.get('recipe_functions_with_library_names', []),
               misbound=sv.misbound(), duplicates=sv.duplicate_definitions(),
               missing_imports=sv.missing_imports(), import_mismatches=sv.import_mismatches(),
               split_classes=sv.split_classes(),
               data_placements=[[hx(a), size, name, external, where] for a, size, name, external, where in sv.data_placements()],
               symbols=rows)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=0)
    s = out['summary']
    print('%d undefined names: %d data, %d functions [%.0fs]' % (s['total'], s['data'], s['functions'], time.time() - t0))
    for k, v in s['data_by_class_and_resolution'].items():
        print('  data %-28s %7d' % (k, v))
    print('  data storage addresses: %d; hazards %s' % (s['data_storage_addresses'], s['data_hazards']))
    for k, v in sorted(s['functions_by_resolution'].items(), key=lambda kv: -kv[1]):
        print('  function %-20s %7d names, %6d addresses' % (k, v, s['function_addresses_by_resolution'][k]))
    print('  address source', s['address_source'])
    print('  resolved by libraries', out['library_resolved'])
    print('  misbound %d, duplicate strong definitions %d' % (len(out['misbound']), len(out['duplicates'])))
    print('wrote', args.out)
    if args.doc:
        write_doc(args.doc, render(out))
        print('wrote', args.doc)
    return 0


if __name__ == '__main__':
    sys.exit(main())
