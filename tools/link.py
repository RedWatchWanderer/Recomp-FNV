#!/usr/bin/env python3
"""Plan A2.1, Track A milestone 1: link the decomp's objects into FalloutNV_relink.exe with nothing unresolved.

The decomp is checked by address, the linker binds by name (findings section 12). Every unit's `symbols` map in
fnv_decomp/build/units.json says which original address each name stands for in that unit, and units disagree: one
name means two functions in two units, one function has twenty names, a unit's own compile of a helper shadows the
matched copy another unit lists. This tool links by address instead, by rewriting copies of the objects before
link.exe sees them (tools/coff_edit.py; the objects in C:/fnv-toolchain/obj are never touched):

  owners       Every original address has one owner: the unit that lists the function there (the matcher proved
               its bytes), the runtime library A1.3 placed there (also for the two listed functions that are byte
               for byte libcmt's), an IAT slot or import thunk, the runtime's own variable, the data an object
               defines there, generated storage (tools/gen_globals.py), or generated code (tools/gen_code.py). A
               name two objects define (LNK2005) keeps the definition of the owner; the others are renamed out of the
               way and their own references follow the owner. A name two units list at different addresses is two
               functions: the second definition is renamed <name>$fnv<address>. Runtime names the recipe binds to
               game code the original links instead of the library's (operator new/delete, basic_string members)
               get the game's code: a second public name, or an "any" COMDAT thunk linked before the libraries.
  binding      Every relocation of every object gets the original address it stands for: from where the image
               itself has that relocation (a listed function, a vftable slot, an EH table or funclet, a throw info,
               a TLS offset: the piece's place in the original is known and verified byte for byte, and the original's
               pointer or rel32 is read back, up to the end of the original's item), else from the unit's own map,
               else from the one address all units agree on. When link.exe would resolve the name elsewhere, the
               relocation is pointed at the owner's name, plus an offset when the address lies inside a function or
               variable (COFF expresses symbol + addend). One variable defined under two names is one variable again.
               Names all units bind to one address get a COFF weak external (alias) to the owner instead.
  original's   Where an object's compiler-made piece is not what the original has (an EH table or funclet, an
  copies       atexit destructor, a throw info, a vftable every object emits shorter than the original's), the
               original's is used (code.obj, globals.obj). Vftable slots and table entries past the end of the
               original's item point at a trap (INT3): byte-identical code never reaches them.
  code         Code nothing defines comes from the image (tools/gen_code.py): code.obj, outside the repository,
               listed in tools/out/code_islands.json as debt. The original's C++ initialiser table is reproduced
               there slot for slot; the objects' own initialiser registrations are dropped.
  prune        link.exe reports unresolved names even from COMDATs /OPT:REF later discards (measured), so the tool
               computes what is reachable itself (weak externals and every copy of a mergeable COMDAT included):
               roots are every listed function, every non-COMDAT section, what the runtime libraries call, the
               generated objects' references and WinMain. Pieces of always-linked sections nothing live reaches are
               dead too. What is unreachable loses its relocations; afterwards every emptied section whose
               references all resolve gets them back, so whatever link.exe keeps on its own is intact.
  keys         Milestone 3, stage 3b1: every kept code section is named .text$<original address> and aligned so
               that link.exe, which sorts a section's contributions by the name after the $, lays the game's code
               out in the original's order with the original's gaps, shifted by K, the plain .text of the runtime
               before every key (docs/link.md, step 6). One owner per original address, folded EH included; a
               funclet section whose pieces stand apart in the original is split, one section per piece.
  runtime      Milestone 3, stage 3b2: the original's runtime members (the inventory's 318, and the members the
               original links for their data only) are extracted from your own SP1 libcmt.lib and libcpmt.lib at
               link time, each placed section keyed at its original address, under the kept set's rule (what the
               original's /OPT:REF pruned leaves; a placement given to one member where another holds the same bytes
               goes to the copy the original's code reaches), every relocation of a placed section bound by the
               original's pointer at its site (the original's linker read the objects first and folded identical
               COMDATs), and linked whole from archives of our own named as yours are, before your libraries, which
               then supply nothing (/VERBOSE counts it). NVAPI's stubs are generated, DirectInput's tables are code.
  headers      Milestone 3, stage 3e: the resource section is an object of our own in the original's layout
               (tools/gen_rsrc.py, in place of a .res through cvtres), and a /STUB of link.exe's own default stub,
               padded to a length computed from the Rich header link.exe will write (plan_stub), puts the PE header at
               the original's e_lfanew. After the link, post_link writes what Windows' resource updater wrote into the
               original's file after its link (the resource section's slack filled with its pattern) and recomputes
               the CheckSum as /RELEASE does.

After the link the executable is checked against the original (headers, imports per DLL, TLS, entry point) and the
map against the prune; tools/check_inittab.py checks the initialiser tables, tools/launch_probe.py runs it once.

Steps, each measured by its own run (`--step`), cumulative: baseline (tools/link_check.py's best configuration),
duplicates, bindings, code, final (prune, `_WinMain@16`, the executable). The table goes to tools/out/link.json and
docs/link.md.

Inputs: the objects (tools/build_objs.py), tools/out/out_of_scope.json (tools/out_of_scope.py) and your plain image.
Outputs, all outside the repository unless noted: C:/fnv-toolchain/link/FalloutNV_relink.exe (+ .map, .rsp, .log),
edited objects in C:/fnv-toolchain/link/obj, globals.obj, code.obj, aliases.obj, imports.obj, rsrc.obj, stub.bin
(import libraries before the final step);
tools/out/link.json and tools/out/code_islands.json (addresses and names only, gitignored). The executable, the
objects and everything generated from the image hold the game's bytes: never commit or share them.

A modified build (A3: docs/a3_modified_build.md, docs/a3_linker_pass2.md) is placed by one of two policies,
--placement: append (the default: a changed function's new code after every original piece, its original extent held
by a jmp to it, so every original piece keeps its address) or grow (a changed function grows in place).

usage: python tools/link.py [--step baseline|duplicates|bindings|code|final] [--image <plain exe>]
           [--objs C:/fnv-toolchain/obj] [--out-dir C:/fnv-toolchain/link] [--pdb] [--no-link] [--no-placeholders]
           [--game <your game folder>] [--system-dlls <Windows' 32-bit system folder>] [--hints-without-source]
           [--placement append|grow]
"""
import argparse
import bisect
import collections
import json
import os
import re
import shutil
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import coff_lib                                                                         # noqa: E402
from coff_edit import CoffEdit                                                          # noqa: E402
from gen_code import CodeIslands, code_name                                             # noqa: E402
from gen_globals import Generator, CoffWriter, SYM_ABSOLUTE                             # noqa: E402
from gen_rsrc import write_rsrc, fill_slack                                             # noqa: E402
from link_check import make_import_libs, parse, run_tool                                # noqa: E402
from out_of_scope import hx                                                             # noqa: E402
from pe_info import tls as tls_directory                                                # noqa: E402
from x86_len import decode, decode_fields, DecodeError, PREFIXES                        # noqa: E402
from undefined_symbols import (Survey, TOOLCHAIN, IMAGE, RUNTIME_LIBS, DATA_REGIONS, link_objects,   # noqa: E402
                               section_kind, changed_function, piece_matches)

STEPS = ['baseline', 'duplicates', 'bindings', 'code', 'final']
DIR32, REL32 = coff_lib.DIR32, coff_lib.REL32
EXE = 'FalloutNV_relink.exe'
LITERAL = re.compile(r'^(\$SG\d+$|\?\?_C@|__real@|__xmm@)')
GENERATED = re.compile(r'^_fnv_(code|data)_([0-9a-f]{8})$')
RTTI_RECORDS = ('??_R1', '??_R2', '??_R3', '??_R4')     # base class descriptor, array, hierarchy, object locator
ORPHAN = '__fnv_unused'         # what an undefined external no relocation uses any more is renamed to
WEAK_EXTERNAL, SEARCH_ALIAS = 105, 3
LABEL = 6                       # IMAGE_SYM_CLASS_LABEL: a code label ($LN33) inside a function or funclet
SKIP_SECTION = coff_lib.IMAGE_SCN_LNK_REMOVE | coff_lib.IMAGE_SCN_LNK_INFO
SCN_MEM_WRITE = 0x80000000                      # IMAGE_SCN_MEM_WRITE: a writable section
SCN_ALIGN_MASK, SCN_ALIGN_1 = 0x00F00000, 0x00100000    # IMAGE_SCN_ALIGN_*: the field, and 1-byte alignment
REMOVED_VALUE = 0x7fff0000      # a removed section's symbols' value: the map lists them past the image (Obj.write)
REMOVED_SECTION = '.fnvrm'      # a removed section's name: in no group of the image (Obj.write, stage 3c1)
# The original's CONST section: initialised data, readable and writable, as nvapi.lib's object made it (stage 3c2)
CONST_FLAGS = 0xC0000040        # IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE
# A3 pass 3: the two image sections a modified build adds after CONST (docs/a3_linker_pass3.md). link.exe places an image
# section by its characteristics' class (every CNT_CODE one right after .text, moving .rdata) and orders the rest after
# .data by their first naming on the line, .rsrc and .reloc last: .fnvx holds the appended code as executable initialised
# data (0x60000040, the characteristics of your image's .bind), .fnvd new initialised writable data (0xC0000040); an
# order object first on the line names .tls, CONST, .fnvx and .fnvd with empty contributions (write_order_object)
APPENDED_CODE_SECTION, APPENDED_DATA_SECTION = '.fnvx', '.fnvd'
# A3 pass 4: the binding rule rebinds a changed piece's references as its plain piece binds them (bind_as_plain); False
# only in a measuring copy, to count the drift without rebinding
BINDING_RULE = True
ORDER_SECTIONS = (('.tls', 0xC0000040), ('CONST', CONST_FLAGS), (APPENDED_CODE_SECTION, 0x60000040),
                  (APPENDED_DATA_SECTION, 0xC0000040))
# A3 pass 4 (docs/a3_linker_pass4.md, Part A): new read-only data past .rdata's slack goes to .fnvr (initialised data,
# read only), which the order object names after .fnvd when a build uses it; uninitialised data past .data's slack
# goes to .fnvu, merged into .fnvd on the line (/MERGE): an image section of uninitialised data only is laid right after
# .text, before .rdata, whatever the order object says (measured with synthetic objects), so it cannot be a section of
# its own; merged under a name that sorts after .fnvd it lies at .fnvd's tail, past its raw data, no file bytes. The
# merge costs one LNK4254, accepted by its exact text
READONLY_SECTION, READONLY_FLAGS = '.fnvr', 0x40000040
UNINIT_SECTION = '.fnvu'
MERGE_UNINIT = '/MERGE:%s=%s' % (UNINIT_SECTION, APPENDED_DATA_SECTION)
LNK4254_UNINIT = "section '%s' (C0000080) merged into '%s' (C0000040) with different attributes" % (
    UNINIT_SECTION, APPENDED_DATA_SECTION)


def key_flags(key, flags):
    """The characteristics a piece keyed `key` needs (A3 pass 3), from its section's own: a piece of .fnvx is executable
    initialised data (CNT_CODE off, CNT_INITIALIZED_DATA on, EXECUTE and READ kept: a CNT_CODE contribution would make
    link.exe lay .fnvx right after .text); a new read-only piece keyed .idata$~ takes the import sections' WRITE so that it
    joins their group (A3 pass 2); every other key keeps its section's."""
    if key.startswith(APPENDED_CODE_SECTION + '$'):
        return flags & ~coff_lib.IMAGE_SCN_CNT_CODE | coff_lib.IMAGE_SCN_CNT_INITIALIZED_DATA
    if key.startswith('.idata$~'):
        return flags | SCN_MEM_WRITE
    if key.startswith(READONLY_SECTION + '$'):     # (A3 pass 4: .fnvr is read only, never the import group's WRITE)
        return flags & ~SCN_MEM_WRITE
    return flags
# Stage 3c2: the DLLs the game ships in its own folder, whose export name tables give the hints of their imports (the
# other DLLs your toolchain has no import library for, d3dx9_38 and dinput8, are read in Windows' 32-bit system folder)
GAME_DLLS = ('binkw32.dll', 'libvorbisfile.dll', 'steam_api.dll')
# ... and the DLL whose own table is older than the import library the original was linked with: where its index is not
# the original's hint, the hint is your image's record, a number of the list of names (the manager's G1)
RECORD_HINT_DLLS = ('binkw32.dll',)
GAME = 'E:/SteamLibrary/steamapps/common/Fallout New Vegas'     # tools/launch_probe.py's default --game
SYSTEM_DLLS = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'SysWOW64')
if not os.path.isdir(SYSTEM_DLLS):     # (32-bit Windows: its own system folder holds the 32-bit DLLs)
    SYSTEM_DLLS = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'System32')
WINMAIN = '_WinMain@16'
# The original's /OPT: it was linked with /DEBUG and no /OPT (its CodeView record), so link.exe's defaults for /DEBUG,
# /OPT:NOREF,NOICF: it pruned nothing (every listed function is in it, 2,799 that nothing reaches) and folded nothing
# (1,101 byte-identical functions at distinct addresses). docs/milestone3_plan.md, Part 2. The kept set is link.py's
# (plan_kept_set): link.exe keeps every section it is given and only lays them out.
LINK_OPTIONS = ['/NOLOGO', '/MACHINE:X86', '/SUBSYSTEM:WINDOWS', '/BASE:0x400000', '/FIXED:NO', '/DYNAMICBASE:NO',
                '/NXCOMPAT:NO', '/LARGEADDRESSAWARE:NO', '/ENTRY:WinMainCRTStartup', '/SAFESEH:NO', '/INCREMENTAL:NO',
                '/OPT:NOREF', '/OPT:NOICF', '/RELEASE', '/MANIFEST:NO', '/VERBOSE']
ENTRY = '_WinMainCRTStartup'
# Milestone 3, stage 3b2: the original's runtime members (the inventory's library_members) come from your own SP1
# libraries, extracted at link time (extract_runtime_members), libcpmt's first as the original pulled them
RUNTIME_MEMBER_LIBS = ('VC/lib/libcpmt.lib', 'VC/lib/libcmt.lib')
UNNAMED_PLACE = re.compile(r'^\((\S+) #(\d+)\)$')     # the inventory's name of a section that defines no external name


def kind_of_section(sec):
    if sec.flags & coff_lib.IMAGE_SCN_CNT_CODE:
        return 'code'
    if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
        return 'bss'
    return 'data'


class Obj:
    """One object of the link and the edits planned for it (applied by write())."""

    def __init__(self, oid, entry, objdir, unit):
        self.oid, self.rel = oid, entry['object']
        self.path = os.path.join(objdir, entry['object'])
        self.unit_index, self.unit = entry['unit'], unit
        with open(self.path, 'rb') as f:
            data = f.read()
        self.coff = coff_lib.CoffObject(data, self.rel)
        self.nsyms, = struct.unpack_from('<I', data, 12)
        self.listed = {fn['symbol']: (int(fn['address'], 16), fn['size']) for fn in unit['functions']}
        self.umap = {k: int(v, 16) for k, v in unit['symbols'].items()}
        self.rename, self.undefine, self.promote = {}, set(), set()
        self.new_ext = {}               # name -> symbol index of an appended undefined external
        self.redirect = {}              # (section, relocation number) -> (symbol index, field delta)
        self.drop = set()               # sections whose relocations are all deleted
        self.drop_rel = collections.defaultdict(set)   # section -> numbers of relocations deleted (dead pieces)
        self.extra_defs = []            # (name, section, value, type): second public names of a definition
        self.selection = {}             # section -> new COMDAT selection
        self.added = collections.defaultdict(list)     # section -> [(offset, symbol index, type, field)] appended
        self.constants = {}             # (section, offset) -> the original's dword, for a deleted relocation
        self.section_names = {}         # section -> new name (the objects' thread-local sections: after the template)
        self.remove = set()             # sections that leave the image (IMAGE_SCN_LNK_REMOVE: the kept set's rule)
        self.keys = {}                  # code section -> (.text$<original address>, alignment): Linker.plan_keys
        self.splits = {}                # code section -> [[start, end, key or None (a dead piece: removed), alignment]]
        self.trims = {}                 # data section -> (lo, hi): the bytes it keeps (stage 3c1, Linker.data_shapes)
        self.late_defs = []             # (name, section, value): public names defined after the trims and splits
        self.values = {}                # symbol -> its new value (stage 3d: a COMMON variable's size 0, a reference)
        self.weak_default = {}          # weak external -> the symbol index its default becomes (Linker.plan_kept_set)
        self.flags = {}                 # section -> new characteristics (a modified build's .idata$~ piece: append)
        self.comdat_sym, self.assoc = {}, {}
        for s in self.coff.symbols.values():
            if s.section <= 0 or s.section >= len(self.coff.sections):
                continue
            sec = self.coff.sections[s.section]
            if s.storage == 3 and s.value == 0 and s.name == sec.name and s.aux:
                if sec.is_comdat and sec.comdat_selection == 5:
                    self.assoc[s.section], = struct.unpack_from('<H', s.aux, 12)
            elif sec.is_comdat and s.section not in self.comdat_sym:
                self.comdat_sym[s.section] = s.index
        self.places = collections.defaultdict(list)    # section -> [(start, end, original address, verified)]

    # -- the current state of a symbol (after planned edits) ---------------------------------------------------------
    def sym(self, si):
        return self.coff.symbols.get(si)

    def name_of(self, si):
        if si in self.rename:
            return self.rename[si]
        s = self.coff.symbols.get(si)
        if s is not None:
            return s.name
        return self.ext_name[si]

    def original_name(self, si):
        s = self.coff.symbols.get(si)
        return s.name if s is not None else self.ext_name[si]

    def storage_of(self, si):
        if si in self.promote:
            return 2
        s = self.coff.symbols.get(si)
        return s.storage if s is not None else 2

    def section_of(self, si):
        if si in self.undefine:
            return 0
        s = self.coff.symbols.get(si)
        return s.section if s is not None else 0

    def ext(self, name):
        if name not in self.new_ext:
            index = self.nsyms + len(self.new_ext)
            self.new_ext[name] = index
            self.ext_name = getattr(self, 'ext_name', {})
            self.ext_name[index] = name
        return self.new_ext[name]

    def target(self, sec, n):
        if (sec, n) in self.redirect:
            return self.redirect[(sec, n)]
        return self.coff.sections[sec].relocs[n][1], 0

    def site(self, sec, off):
        """(original address of this section offset, verified) when the section's place in the original is known."""
        for start, end, a, ok in self.places.get(sec, ()):
            if start <= off < end:
                return a + off - start, ok
        return None, False

    def names_reached(self, si):
        """External names a relocation to symbol si makes link.exe resolve: an undefined external's name; a weak
        external's name and its default's (MSVC references ??_E as a weak external defaulting to ??_G)."""
        st = self.storage_of(si)
        if st == 2:                     # defined here or not, link.exe resolves an external by name
            return [self.name_of(si)]
        if st == WEAK_EXTERNAL:
            s = self.sym(si)
            out = [s.name]
            if len(s.aux) >= 4:
                d = self.sym(struct.unpack_from('<I', s.aux)[0])
                if d is not None:
                    out.append(self.name_of(d.index))
            return out
        return []

    def weak_target(self, si):
        """The default of weak external si (its aux record's symbol, or what plan_kept_set made it)."""
        if si in self.weak_default:
            return self.weak_default[si]
        s = self.sym(si)
        return struct.unpack_from('<I', s.aux)[0] if s is not None and len(s.aux) >= 4 else None

    def orphans(self):
        """Undefined and weak externals no remaining relocation uses. link.exe resolves every external in an
        object's symbol table, used or not (it reports an undefined one, and it pulls a library member for either: a
        weak ??_E left by a removed section pulled libcpmt's cout.obj), so these are renamed to ORPHAN (an absolute
        symbol aliases.obj defines). A weak external's default (??_E -> ??_G) is used through it."""
        used = set()
        for sec in self.coff.sections[1:]:
            if sec.index in self.drop:
                continue
            for n in range(len(sec.relocs)):
                if n not in self.drop_rel.get(sec.index, ()):
                    used.add(self.target(sec.index, n)[0])
        work = [si for si in used if self.storage_of(si) == WEAK_EXTERNAL]
        while work:
            d = self.weak_target(work.pop())
            if d is not None and d not in used:
                used.add(d)
                if self.storage_of(d) == WEAK_EXTERNAL:
                    work.append(d)
        # (a runtime member's COMMON variable, an undefined external with a size, is a definition: it stays; stage
        # 3d: unless its size became 0, globals.obj's storage at the original address being the definition)
        common = getattr(self, 'label', None) is not None
        return [s.index for s in self.coff.symbols.values()
                if s.storage in (2, WEAK_EXTERNAL) and self.section_of(s.index) == 0 and s.index not in used
                and not (common and s.storage == 2 and self.values.get(s.index, s.value))] + \
            [i for i in self.new_ext.values() if i not in used]

    def add_relocation(self, sec, off, name, field):
        """A DIR32 relocation to name + field at off, which the compiler did not emit (the source holds an address
        as a number). It joins the section's list, so every later pass sees it as one of the object's own."""
        si = self.ext(name)
        s = self.coff.sections[sec]
        s.relocs.append((off, si, DIR32))
        s.data = s.data[:off] + struct.pack('<I', field & 0xffffffff) + s.data[off + 4:]
        self.added[sec].append((off, si, DIR32, field))

    def edited(self):
        return bool(self.rename or self.undefine or self.promote or self.new_ext or self.redirect or self.drop
                    or self.extra_defs or self.selection or any(self.drop_rel.values()) or self.added
                    or self.constants or self.section_names or self.remove or self.weak_default or self.keys
                    or self.splits or self.trims or self.late_defs or self.values or self.flags
                    or self.export_directives())

    def export_directives(self):
        """[(section, offset, length)] of the /EXPORT options in this object's .drectve sections. Upstream marks some
        functions `__declspec(dllexport) inline` so that the compiler emits them (11 objects, 18 options at 091be58e);
        the compiler then exports their local statics too (,DATA), which the link moves to globals.obj. The original
        has no export table, so the edited copy blanks every one (write)."""
        out = []
        for sec in self.coff.sections[1:]:
            if sec.name != '.drectve':
                continue
            text = sec.data.decode('latin-1')
            for m in re.finditer(r'\S+', text):
                if m.group().lower().startswith(('/export:', '-export:')):
                    out.append((sec.index, m.start(), len(m.group())))
        return out

    def write(self, path):
        with open(self.path, 'rb') as f:
            ed = CoffEdit(f.read(), self.rel)
        for sec, off, length in self.export_directives():      # spaces: the section keeps its size
            ed.patch(sec, off, b' ' * length)
        for name, index in sorted(self.new_ext.items(), key=lambda kv: kv[1]):
            if ed.add_external(name) != index:
                raise SystemExit('%s: appended symbol %s got another index' % (self.rel, name))
        for sec, entries in sorted(self.added.items()):     # first: they are numbered after the compiler's
            ed.add_relocations(sec, [(off, si, typ) for off, si, typ, field in entries])
            for off, si, typ, field in entries:
                ed.patch(sec, off, struct.pack('<I', field & 0xffffffff))
        for name, sec, value, typ in self.extra_defs:
            ed.add_definition(name, sec, value, typ)
        for sec, sel in self.selection.items():
            ed.set_selection(sec, sel)
        for si, name in self.rename.items():
            ed.rename(si, name)
        for si in self.undefine:
            ed.undefine(si)
        for si, target in sorted(self.weak_default.items()):
            ed.set_weak_default(si, target)
        for si, value in sorted(self.values.items()):  # (stage 3d: a COMMON variable becomes a plain reference)
            ed.set_value(si, value)
        for si in self.orphans():
            ed.rename(si, ORPHAN)
        for si in self.promote:
            ed.promote(si)
        for (sec, n), (si, delta) in self.redirect.items():
            if sec not in self.drop:
                ed.redirect(sec, n, si, delta)
        for sec in self.drop:
            ed.drop_relocations(sec)
        for sec, ns in self.drop_rel.items():
            if ns and sec not in self.drop:
                ed.drop_relocations(sec, set(range(len(self.coff.sections[sec].relocs))) - ns)
        for (sec, off), value in sorted(self.constants.items()):    # last: deleting a relocation zeroes its field
            ed.patch(sec, off, struct.pack('<I', value))
        for sec, name in sorted(self.section_names.items()):
            ed.set_section_name(sec, name)
        for sec in sorted(set(self.section_names) | self.remove):
            # the objects' thread-local sections, after the template (finish_tls): aligned 1, so that removed or
            # discarded they pad nothing (an emptied 8-aligned group moved _tls_end from 0x2c4 to 0x2c8)
            flags = self.coff.sections[sec].flags & ~SCN_ALIGN_MASK | SCN_ALIGN_1
            ed.set_flags(sec, flags | (coff_lib.IMAGE_SCN_LNK_REMOVE if sec in self.remove else 0))
            if sec in self.remove:
                # Stage 3c1: a removed section leaves its group by name too. link.exe gives a group the attributes of
                # the first contribution it meets, a removed one included: a removed .CRT$XCU met first made the
                # .CRT group "read, removed" (0x40000840), which link.exe then would not merge into .rdata, and the
                # CRT tables became an image section of their own after .data (LNK4254). Named REMOVED_SECTION, it is
                # in no group the image has
                ed.set_section_name(sec, REMOVED_SECTION)
        for sec, flags in sorted(self.flags.items()):   # (before the keys: set_alignment edits these flags' field)
            ed.set_flags(sec, flags)
        for sec, (name, align) in sorted(self.keys.items()):   # kept code only: never a TLS or removed section
            ed.set_section_name(sec, name)
            ed.set_alignment(sec, align)
        # link.exe lists a removed section's symbols in the map at section 0 with their offsets for addresses, so
        # that a tool reading the map finds them on the image's first page (0x00400000 + offset: the image base,
        # which start-up code addresses, became "__unwindfunclet$?xlen@Value31@@SAXXZ$0" for the static checks);
        # their values go past the image (the section is not in it: nothing reads them). Only definitions: a symbol
        # step 1 made a reference keeps value 0 (an undefined external with a value is a COMMON definition)
        for s in self.coff.symbols.values():
            if s.storage in (2, 3) and s.index not in self.undefine and self.section_of(s.index) in self.remove \
                    and s.name != self.coff.sections[s.section].name:
                ed.set_value(s.index, REMOVED_VALUE)
        # stage 3c1: a data section keeps only the original's item (Linker.data_shapes): a vftable's slot -1 that is
        # the end of the item before it in the original, slots past the original's run (the trap's referents)
        for sec, (lo, hi) in sorted(self.trims.items()):
            ed.trim_section(sec, lo, hi)
        # last, as it renumbers relocations: one section per piece (Linker.plan_keys). A dead piece leaves the image
        # as a removed section does (its relocations were deleted above, its symbols lie past the image, an external
        # definition in it defines nothing); every other piece takes its key
        piece_of = {}                   # (section, offset) of a split: its piece's section and offset
        for sec, rows in sorted(self.splits.items()):
            flags = self.coff.sections[sec].flags
            news = ed.split_section(sec, [lo for lo, hi, key, align in rows[1:]])
            piece_of[sec] = [(lo, hi, s) for (lo, hi, key, align), s in zip(rows, [sec] + news)]
            for (lo, hi, key, align), s in zip(rows, [sec] + news):
                if key is None:
                    ed.set_flags(s, flags & ~SCN_ALIGN_MASK | SCN_ALIGN_1 | coff_lib.IMAGE_SCN_LNK_REMOVE)
                    ed.set_section_name(s, REMOVED_SECTION)
                else:
                    if key_flags(key, flags) != flags:      # (A3 pass 3: a piece of .fnvx, a new .idata$~ piece)
                        ed.set_flags(s, key_flags(key, flags))
                    ed.set_section_name(s, key)
                    ed.set_alignment(s, align)
            for x in self.coff.sections[sec].symbols:
                row = next((r for r in rows if r[0] <= x.value < r[1]), rows[-1])
                # (not a name step 1 or plan_layout made a reference: an undefined external with a value is a COMMON
                # definition, and REMOVED_VALUE made one of 2 GB, LNK1248 in stage 3c1's first split of data)
                if row[2] is None and x.storage in (2, 3) and x.name != self.coff.sections[sec].name and \
                        x.index not in self.undefine:
                    i = ed.moved.get(x.index, x.index)          # (split_section moved it to a new record)
                    ed.set_value(i, REMOVED_VALUE)
                    if self.storage_of(x.index) == 2:
                        ed.rename(i, '%s$fnvrm%d_%d' % (self.name_of(x.index), self.oid, x.index))
        # stage 3c1: public names of a piece the link owns at its original address (the start's own name where it has
        # none; a name globals.obj stored there before), defined in the piece itself, after its trim or split
        for name, sec, value in self.late_defs:
            s, v = sec, value
            if sec in self.trims:
                v = value - self.trims[sec][0]
            elif sec in piece_of:
                lo, hi, s = next(p for p in piece_of[sec] if p[0] <= value < p[1])
                v = value - lo
            ed.add_definition(name, s, v, 0)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        ed.write(path)


class Globals(Generator):
    """tools/gen_globals.py's generator, with storage names added on demand and code pointers bound by the link."""

    def __init__(self, sv, rows, linker, log):
        super().__init__(sv, rows, log)
        self.linker = linker
        self.extra = {}

    def add_named(self, name, a):
        """A name an object defined, provided here at its original address instead (Linker.plan_layout)."""
        row = dict(name=name, kind='data', resolution='storage', address=hx(a), refs=0, moved=True)
        self.keep_row(row)
        self.rows.append(row)

    def add_storage(self, a, hole=None):
        if a not in self.extra:
            name = '_fnv_data_%08x' % a
            row = dict(name=name, kind='data', resolution='storage', address=hx(a), refs=0, pointer_root=True)
            if hole:
                row['hole'] = hole          # (stage 3c1: a row of the manager's G1 for a hole, hole_starts)
                self.__dict__.setdefault('hole_rows', {})[a] = hole
            self.extra[a] = name
            self.keep_row(row)
            self.rows.append(row)
        return self.extra[a]

    def hole_starts(self):
        """Stage 3c1, the manager's G1 rows: every run of the original's bytes in the keyed groups of .rdata (G, r, x)
        that no owned piece, island or runtime piece holds gets storage, so that the next round's islands hold it and
        nothing after it moves (zero displacement: a hole left the following pieces off their original addresses, and
        an aligned SSE load in hkRotation::set faulted at launch 113). A run's storage starts at its first byte the
        alignment rule cannot reach from the piece before (zeros before it it can reach are that rule's), and every
        address inside it something points at starts storage too, so the ranges touch and merge into one island, which
        also merges with an island it touches (an island extended back). A run of zeros only is the alignment rule's
        when the next piece's address allows it. Returns [(address, 'referenced' or 'identity')]: referenced when an
        original pointer names an address inside the run."""
        L, prog = self.linker, self.prog
        # (rule a, A3 pass 2: a changed function's original EH tables are no hole: held by fill under --placement
        # append, not held under grow, never your image's bytes; rule 3, pass 3: nor a changed data item's original
        # extent its fill holds)
        spans = sorted([(s, e) for s, e in getattr(self, 'owned', ())] +
                       [(i['start'], i['end']) for i in self.islands] + list(getattr(L, 'changed_eh_data', ())) +
                       L.data_fill_spans())
        starts = [s for s, e in spans]
        tried = self.__dict__.setdefault('hole_tried', set())
        out = []
        # (stage 3d: the parts of .data too, once the writable pieces are keyed: a hole of .data holds your image's
        # bytes, for identity, as .rdata's; a hole of .bss zeros, none of your bytes, which only the addresses after it
        # need: rows 'bss')
        groups = [g for g in L.data_groups() if g[2] in L.DATA_PREFIX]
        if getattr(L, 'hold_writable_holes', False):
            groups += L.writable_groups()
        for lo, hi, g in groups:
            i, at, gaps = max(0, bisect.bisect_right(starts, lo) - 1), lo, []
            while i < len(spans) and spans[i][0] < hi:
                s, e = spans[i]
                if e > at:
                    if s > at:
                        gaps.append((at, s))
                    at = e
                i += 1
            if at < hi:
                gaps.append((at, hi))
            for glo, ghi in gaps:
                data = prog.read(glo, ghi - glo) or bytes(ghi - glo)
                z = len(data) - len(data.lstrip(b'\0'))
                if z == len(data):
                    if ghi - glo < 16 and L.data_alignment(ghi, ghi - glo) is not None:
                        continue
                    start = glo
                else:
                    start = max(glo, (glo + z) & ~3)
                    if start > glo and L.data_alignment(start, start - glo) is None:
                        start = glo
                why = 'referenced' if any(v in prog.refs for v in range(start, ghi)) else 'identity'
                if g in ('D', 'B'):
                    why = 'bss' if g == 'B' else 'writable ' + why
                    # (stage 3d: each hole of .data and .bss, its bytes and whether they are zeros, for gate G1's rows)
                    if (start, ghi) not in tried:
                        self.__dict__.setdefault('hole_spans', []).append(
                            (start, ghi, why, bool((prog.read(start, ghi - start) or b'').strip(b'\0'))))
                j = bisect.bisect_right(self.fine_bounds, start)
                inner = []
                while j < len(self.fine_bounds) and self.fine_bounds[j] < ghi:
                    inner.append(self.fine_bounds[j])
                    j += 1
                for a in [start] + inner:
                    if (a, ghi) not in tried:
                        tried.add((a, ghi))
                        out.append((a, why))
        return out

    def keep_row(self, row):
        """A storage row joins the generator's, unless (stage 3c1) a piece an object or the runtime owns at its
        original address holds that address: then the name is that piece's, defined there (Linker.owned_moves)."""
        if hasattr(self, 'storage_all'):
            self.storage_all.append(row)
            if self.linker.owned_piece(int(row['address'], 16)) is not None:
                self.linker.owned_moves[row['name']] = int(row['address'], 16)
                return
        self.storage.append(row)

    def build(self):
        L = self.linker
        if L.level >= 4:
            if not hasattr(self, 'storage_all'):
                self.storage_all = list(self.storage)
            # Stage 3c1: a storage name inside the IAT or the CRT tables, groups link.exe lays out at the original's
            # places, is an absolute symbol at its address, not an island of its own outside them (two in stage 3b2's
            # link, neither referenced: ?DAT_00fdf1bc@@3P6GJPCJJJ@ZA, an IAT slot the decomp declares as a function
            # pointer, whose island held the slot's unbound file bytes; ?DAT_00ffffff@@3HA, the mask 0x00ffffff)
            inside = [r for r in self.storage_all if L.data_group(int(r['address'], 16)) in ('IAT', 'CRT')]
            for r in inside:
                self.absolutes[r['name']] = int(r['address'], 16)
                self.storage_all.remove(r)
            if inside:
                L.absolute_storage = sorted(set(getattr(L, 'absolute_storage', [])) | {r['name'] for r in inside})
            # Stage 3c1, one owner per address (the manager's order at G1: the runtime's own item, an object's verified
            # section, globals.obj's island): the pieces objects and the runtime own at their original addresses
            # (Linker.data_shapes) hold the original's bytes there, so no island copies them, and a storage name there
            # is that piece's (Linker.owned_moves; plan_data_keys defines it in the piece)
            owned = L.data_owned()
            self.owned = [(o[0], o[1]) for o in owned]
            L.owned_moves = {}
            self.storage = []
            for r in self.storage_all:
                a = int(r['address'], 16)
                if L.owned_piece(a) is not None:
                    L.owned_moves[r['name']] = a
                else:
                    self.storage.append(r)
        if L.level >= 2:
            # Rule 2 (slot -1): a copy of a vftable begins at its locator slot. RTTI reads vftable[-1] for typeid and
            # dynamic_cast, and an island that began at the vftable itself left 0 there, or the last dword of the
            # island before it (210 vftables the decomp declares as plain data: ?DAT_01011d68@@3HA,
            # ?kVtbl_ExtraDataList@@3PAPAXA, ...). The locator comes with the copy: the original's (data_target gives
            # no owner for option A's records), or an object's only where it has the original's bytes.
            for r in list(self.storage):
                a = int(r['address'], 16)
                if L.locator_before(a):
                    self.add_storage(a - 4)
        self._boundaries()
        self._attribution()
        if L.level == 0:                # the baseline links tools/gen_globals.py's own globals.obj
            return super().build()
        # A vftable every object emits too short ends early in the placements, which would cut the original's copy;
        # so does a literal a unit places where the original has other data (bind_literal), and any placement whose
        # bytes are not the original's (placement_false_ends): those ends are no boundary, unless an item starts
        # there.
        short = self.linker.short_vft | self.linker.fake_literal_at
        bogus = set(self.linker.false_ends) | self.linker.moved_ends
        for a, size, name, external, where in self.placements:
            if a in short and size:
                bogus.add(a + size)
        bogus -= self.linker.data_starts
        # (stage 3d: a region's edge is a wall, whatever ends there: the end of .data's raw data, past which the
        # original has only .bss, had been taken for the end of a moved variable, and the island before it ran 8 bytes
        # into .bss as initialised zeros, which moves the raw size)
        bogus -= {b for r in self.sv.regions for b in r[:2]}
        # Rule 2: no copy of a vftable ends inside the original's run, wherever a unit names a slot or declares a
        # shorter array (TrapEntry's 2 slots at 0x0104e3e8 were cut after the first by a 4-byte stub's end); only the
        # start of another vftable ends one
        inner = set()
        for a, n in self.linker.vft_extent_at.items():
            i = bisect.bisect_right(self.bounds, a)
            while i < len(self.bounds) and self.bounds[i] < a + n:
                if self.bounds[i] not in self.linker.vft_starts:
                    inner.add(self.bounds[i])
                i += 1
        self.bounds = [b for b in self.bounds if b not in bogus and b not in inner]
        # A copy made for a pointer stops at the next address anything points at, code included: an EH table of
        # generated code must not run on into the next function's tables (which code, not data, points at).
        fine = set(self.fine_bounds) - bogus - inner
        for s in self.prog.sites:
            v = self.prog.u32(s)
            if v is not None and self.sv.region(v) in DATA_REGIONS:
                fine.add(v)
        # ... except inside a vftable run, which is one item: the original's code calls some slots directly (a
        # destructor of FUN_00cabf50's class calls `[0x010c4660]`, slot 37 of 49), and a cut there dropped the slots
        # after it, so the decomp's reference to the same slot, written as vftable + 0x94, landed in the next island
        # and the game's exit called data (launch 63)
        inside = {v for v in fine if self.linker.inside_vft_run(v)}
        self.linker.log('vftable slots pointed at, not cutting the copy: %d' % len(inside))
        self.fine_bounds = sorted(fine - inside)
        rounds = 0
        while True:                     # (it always ends on a build: every storage row has its island)
            super().build()
            if self.linker.tls_island:
                self.one_tls_island()
            more = []
            if L.level >= 2:
                # (rule 2: an island a pointer started at a vftable gets its locator slot as well)
                late = [i['start'] for i in self.islands if L.locator_before(i['start'])
                        and self.island_containing(i['start'] - 4) is None]
                L.vft_islands_without_locator = len(late)
                more = [a - 4 for a in late] + [a for a in self.island_gaps() if a not in self.extra
                                                 and self.sv.region(a) in ('rdata', 'data', 'bss', 'const')]
                if not more:            # (the islands have settled: references past their name's island)
                    more = self.offset_references()
                if not more and getattr(L, 'hold_holes', False):    # (stage 3c1: then every hole held)
                    holes = self.hole_starts()
                    for a, why in holes:
                        self.add_storage(a, hole=why)
                    more = [a for a, why in holes]
            if not more:
                L.island_rounds = rounds
                break
            for a in more:
                self.add_storage(a)
            rounds += 1
            if rounds == 8:             # (a last build gives every row added so far its island)
                super().build()
                if self.linker.tls_island:
                    self.one_tls_island()
                L.island_rounds = rounds
                break
        return self.islands

    def offset_references(self):
        """Rule 4 for names globals.obj provides (Linker.bind_past_storage keeps them for here, where the islands are
        known): a reference written as name + offset whose target lies outside the island that holds the name, in no
        island or in another one (link.exe places each island on its own), now names its target's storage. A compare
        one past the island's end is a loop's bound and stays. Returns addresses that need storage (another round)."""
        L = self.linker
        out = []
        for obj, secn, n, si, a, v, field, off in getattr(L, 'offset_refs', ()):
            if (obj.oid, secn, n) in L.offset_done:
                continue
            i, j = self.island_containing(a), self.island_containing(v)
            if i is None or i == j or (v == self.islands[i]['end'] and
                                       L.compares_address(obj, obj.coff.sections[secn], off)):
                continue
            c = L.canon(v)
            if c is None:
                continue
            if LITERAL.match(c[0]):     # (rule 7: the original's bytes, never a literal that starts alike)
                c = (self.add_storage(v), 0)
            obj.redirect[(secn, n)] = (obj.ext(c[0]), (c[1] - field) & 0xffffffff)
            L.offset_done.add((obj.oid, secn, n))
            L.past_storage_sites.append((obj.rel, hx(a), hx(v), obj.name_of(si), c[0]))
            out.append(v)
        return [x for x in out if self.island_containing(x) is None]

    def claimed(self, lo, hi):
        """Something an object or the runtime places overlaps [lo, hi)."""
        if not hasattr(self, 'placement_spans'):
            self.placement_spans = sorted((a, a + max(size, 1)) for a, size, name, external, where in self.placements)
            self.placement_starts = [s for s, e in self.placement_spans]
        i = bisect.bisect_left(self.placement_starts, hi)
        return any(e > lo for s, e in self.placement_spans[max(0, i - 64):i])

    def island_gaps(self):
        """Rule 4 (R3, an item's whole extent): starts of the original's bytes islands should also cover. Two islands
        of one kind the original keeps 1 to 16 bytes apart, with nothing of anyone's in between, are one item: the
        relink placed the second at another distance (alignment padding), and code that walks the original's layout
        across the gap reached the wrong element (g_aQuadB, the water shader's light array declared as a pointer: its
        last element never written, W6). And an island that ends inside a table of records whose first dword points at
        one function, at a stride of 4 or 8, runs on to the table's end and its zero terminator: the NVAPI table, 360
        pairs of {stub, interface id} its loader walks to the zero pair, was copied only where something named an
        entry, and the loader stopped at the padding after the first pair, leaving every NvAPI call at the stub (W6)."""
        prog, sv = self.prog, self.sv
        out = []
        isl = [i for i in self.islands if i['kind'] != 'tls']
        for x, y in zip(isl, isl[1:]):
            g0, g1 = x['end'], y['start']
            if x['kind'] == y['kind'] and 0 < g1 - g0 <= 16 and sv.region(g0) == sv.region(g1 - 1) \
                    and not self.claimed(g0, g1):
                out.append(g0)
        for x in isl:
            e = x['end']
            for stride in (8, 4):
                t = prog.u32(e) if e in prog.site_set else None
                if t is None or (e - stride) not in prog.site_set or prog.u32(e - stride) != t or sv.region(t) != 'text':
                    continue
                r = e
                while r in prog.site_set and prog.u32(r) == t:
                    r += stride
                if prog.read(r, stride) == bytes(stride):
                    r += stride
                if not self.claimed(e, r):
                    out.extend(range(e, r, stride))
                break
        self.linker.island_gap_starts = len(out)
        return out

    def one_tls_island(self):
        """The original's thread-local template as one island (Linker.plan_tls): every per-thread variable at its
        original offset, with its initial value (0x3b at +0x2b4, -1 at +0x274 and +0x280, 3 at +0x29c and +0x2a4,
        1 at +0x298; the rest zeros), however the names in it are laid out."""
        lo, end = self.linker.tls_island
        bad = sorted(hx(int(r['address'], 16)) for r in self.storage if self.sv.region(int(r['address'], 16)) == 'tls'
                     and not lo <= int(r['address'], 16) < end)
        if bad:
            raise SystemExit('link.py: storage names in .tls outside the template\'s island [%s, %s): %s'
                             % (hx(lo), hx(end), ', '.join(bad[:5])))
        old = [i for i in self.islands if i['kind'] == 'tls']
        isl = dict(start=lo, end=end, kind='tls', origins=set().union({'template'}, *(i['origins'] for i in old)))
        self.islands = sorted([i for i in self.islands if i['kind'] != 'tls'] + [isl], key=lambda i: i['start'])
        self.island_starts = [x['start'] for x in self.islands]
        self.straddling = [hx(s) for x in self.islands for s in self.prog.sites_in(x['end'] - 3, x['end'])]

    def island_name(self, isl):
        """Stage 3c1: a read-only island's key carries the prefix of the group of .rdata the original has it in
        (Linker.plan_data_keys: .rdata$G, .rdata$r, .xdata$x), and CONST's island is named CONST."""
        key = getattr(self.linker, 'data_island_keys', {}).get(isl['start'])
        return key[0] if key else super().island_name(isl)

    def island_frame(self, isl):
        """The template's island starts at its own first byte, unaligned: right after tlssup.obj's 1-byte _tls_start,
        at offset 1 of .tls, so every variable keeps the original's offset (code.obj's copies of the original's code
        read some as plain numbers). Stage 3c1: a keyed read-only island starts at its own first byte too, aligned by
        the data rule (Linker.data_alignment), where the 16-byte frame's zeros before it would lie over the end of the
        original's item before it."""
        if isl['kind'] == 'tls' and self.linker.tls_island:
            return isl['start'], 1
        if isl['kind'] == 'text' and self.linker.level >= 4:   # DirectInput's tables: keyed and aligned as code is
            return isl['start'], self.linker.code_alignment(isl['start']) or 16
        key = getattr(self.linker, 'data_island_keys', {}).get(isl['start'])
        if key and isl['kind'] in ('rdata', 'data', 'bss'):     # (stage 3d: the writable islands too)
            return isl['start'], key[1]
        return super().island_frame(isl)

    def island_flags(self, isl):
        """Stage 3c2: CONST's island, the image section CONST's only contribution, is writable as the original's
        section is (link.exe gives an image section the characteristics of its contributions)."""
        key = getattr(self.linker, 'data_island_keys', {}).get(isl['start'])
        if key and key[0] == 'CONST':
            return CONST_FLAGS
        return super().island_flags(isl)

    def data_target(self, v):
        """As the generator's, except where an object's data is not the original's: a vftable every object emits
        too short, a literal standing in for other data, any address inside a run of vftables, and an address inside
        an object's item past the first byte that differs from the original's. The last: the decomp names classes
        its own way, so a type descriptor (.?AUFUN_00e3ed80@@ at 0x011bba44) can be longer than the original's, and
        the hkClass the original has right after it (0x011bba5c) became "descriptor + 0x18", inside the relink's own
        descriptor: Havok's class registration read its name from there (launch 20). A pointer there gets the
        original's bytes."""
        L = self.linker
        m = L.moved_item_at(v)      # (rule 3, A3 pass 3: a changed item larger than its original extent, appended)
        if m is not None:
            return m
        if L.level >= 4:            # (stage 3c1: a piece an object or the runtime owns there, Linker.data_shapes)
            o = L.owned_at(v)
            if o is not None:
                return o
        if L.level >= 1 and (v in L.short_vft or v in L.fake_literal_at or L.inside_vft_run(v)):
            return None
        if L.level >= 1 and v in L.lib_data_at and L.lib_data_at[v].startswith('??_R0'):
            return L.lib_data_at[v], 0      # a runtime class's descriptor: the runtime's (rule 3)
        if v in L.moved_at:                 # an external COMDAT variable given the original's layout (rule 6)
            return L.moved_at[v], 0
        if v in L.rtti_copy:            # the original's hierarchy of every placed class (plan_original_rtti)
            return None
        if L.level >= 1 and v == getattr(L, 'type_info_vftable', None):
            return '??_7type_info@@6B@', 0
        t = super().data_target(v)
        if L.level >= 1 and v in L.rtti_tds and t is None:
            L.rtti_td_copy.setdefault(v, 'no owner')
        if L.level >= 1 and t is not None and not t[1] and t[0].startswith('??_R0') and L.rtti_vftables and \
                L.descriptor_name_differs(t[0], v):
            L.rtti_td_copy[v] = 'owner of another name'
            return None
        if t is None or L.level < 1:
            return t
        if t[1] and not L.original_prefix(t[0], v - t[1], t[1]):
            L.inner_other.add(v)
            return None
        if not t[1] and t[0].startswith(RTTI_RECORDS):
            # An RTTI record placed by following the original's pointers from a vftable a unit binds under another
            # class's name (AED0Model's hierarchy, 1 base, at TESObject's, 3): BGSTextureSet's hierarchy then led
            # dynamic_cast past the end of a 1-entry base class array (launch 26). Such a record owns the address
            # only with the original's bytes over the original's extent; else another placement there that has
            # them, else the original's copy. (Type descriptors keep their owner: the decomp names classes its own
            # way, and RTTI identity is the descriptor's address.)
            if not L.original_whole(t[0], v):
                alt = next((n for n in L.placed_names_at.get(v, ()) if n != t[0] and L.original_whole(n, v)), None)
                L.rtti_other[v] = alt
                return (alt, 0) if alt else None
        return t

    def code_target(self, v):
        if self.linker.level == 0:      # the baseline links tools/gen_globals.py's own globals.obj
            return super().code_target(v)
        c = self.linker.canon(v, code_only=True)
        if c is None:
            name = self.linker.islands.need(v, 'pointer in generated data') if self.linker.islands else None
            c = (name or code_name(v), 0)
            self.code_targets[c[0]] = v
        return c


class Linker:
    def __init__(self, args, log=print):
        self.args, self.log = args, log
        self.level = STEPS.index(args.step)
        self.t0 = time.time()
        self.sv = sv = Survey(args.objs, args.image, args.msvc_root, log=log)
        self.prog, self.units = sv.prog, sv.units
        self.stats = collections.OrderedDict()
        objs = [Obj(oid, e, args.objs, self.units[e['unit']]) for oid, e in enumerate(sv.manifest)]
        self.survey_changed = self.unsurvey_changed_functions(sv, objs)
        self.rows = sv.classify()
        if self.level == 0:     # tools/link_check.py's configuration: one object per source
            keep = {e['object'] for e in link_objects(sv.manifest, self.units)}
            objs = [o for o in objs if o.rel in keep]
        self.objs = objs
        self.generator = Globals(sv, self.rows, self, log)
        self.islands = None
        self.missing = collections.defaultdict(set)        # original address -> objects that need it and found no owner
        self.piece_owner = collections.defaultdict(list)
        self.lib_twin, self.vft_cut, self.lib_data_at, self.short_vft = {}, {}, {}, set()
        self.data_cut, self.item_starts = collections.defaultdict(list), []
        self.vft_runs, self.vft_run_starts = [], []
        self.vft_run_refs = set()        # addresses bound inside an original vftable (measured)
        self.fake_literal_at = set()     # original addresses a literal stood in for (bind_literal)
        self.literal_places = collections.defaultdict(set)   # (oid, section) -> {(offset, original address)} of the
        #                                                      literals kept as the original's bytes (bind_literal)
        self.short_items = {}            # original address -> (name, its storage, the original's item): short_of_item
        self.literal_to_runtime = {}     # a units' literal -> the runtime's name of that item (plan_duplicates)
        self.runtime_literal_owner = {}  # ... its original address -> (the runtime's name, its bytes): the owner there
        self.gave_way = []               # object definitions at such an address that gave way to the runtime's
        self.gave_to = {}                # ... their names -> the runtime's name; A1.4 aliases onto them retargeted
        self.gave_aliases = 0
        self.owner_moves = collections.Counter()   # (kind of the owner) -> references of a name globals.obj stores
        self.fake_vftables = set()       # ... of them, vftables (their complete-object locator pointer comes too)
        self.inner_other = set()         # addresses inside an object's item past its original bytes (data_target)
        self.prefix_cache, self.moved_names = {}, set()
        self.objs_by_rel = collections.defaultdict(list)
        for o in objs:
            self.objs_by_rel[o.rel].append(o)
        self.placed_in = {(a, name): where for a, size, name, external, where in sv.data_placements() if name}
        self.placed_names_at = collections.defaultdict(list)
        for a, size, name, external, where in sv.data_placements():
            if name and external:
                self.placed_names_at[a].append(name)
        self.rtti_other = {}             # RTTI records whose placement is not the original's -> the one used instead
        self.vft_starts, self.vft_extent_at, self.vft_whole, self.vft_owner = set(), {}, {}, {}   # rule 2
        self.moved_at = {}               # original address -> the name an external COMDAT variable moved to (rule 6)
        self.tls_template = None         # the original's TLS template [start, end), from its TLS directory
        self.tls_island = None           # ... the part globals.obj provides (plan_tls)
        self.tls_names = {}              # names that resolve into the template -> original address
        self.changed_at = {}             # (a modified build) (oid, section) of a changed function -> (address, size, symbol)
        self.holds = []                  # ... its held extent under --placement append (plan_keys, plan_holds)
        self.writable_refused = []       # new initialised writable pieces --appended-section never refuses (plan_data_keys)
        self.changed_eh, self.changed_eh_code, self.changed_eh_data = [], [], []    # rule a: plan_changed_eh
        self.changed_eh_sections = set()
        self.log('%d objects loaded [%.0fs]' % (len(objs), time.time() - self.t0))

    # -- owners ------------------------------------------------------------------------------------------------------
    def definitions(self):
        """name -> [(obj, symbol index)] of every external definition, after the planned edits."""
        out = collections.defaultdict(list)
        for obj in self.objs:
            for s in obj.coff.symbols.values():
                if s.section > 0 and (s.storage == 2 or s.index in obj.promote) and s.index not in obj.undefine:
                    out[obj.name_of(s.index)].append((obj, s.index))
            for name, sec, value, typ in obj.extra_defs:
                owner = next(x for x in obj.coff.symbols.values() if x.section == sec and x.value == value
                             and x.storage in (2, 3) and x.name != obj.coff.sections[sec].name)
                out[name].append((obj, owner.index))
        return out

    def def_address(self, obj, si):
        """Where a definition of this object is in the original, when it is known: the unit lists the function, or
        the data is placed (the unit's own map, a binding all units share, the RTTI walk of A1.4)."""
        name = obj.original_name(si)
        if name in obj.listed:
            return obj.listed[name][0]
        s = obj.sym(si)
        if s is None or s.section <= 0:
            return None
        if kind_of_section(obj.coff.sections[s.section]) == 'code':
            return None
        if name in obj.umap:
            return obj.umap[name]
        at = self.sv.raddr.get(name)
        if at and len(at) == 1:
            return next(iter(at))
        return self.sv.rtti_placed.get(name)

    def runtime_literals_at(self):
        """{original address: (public name, bytes)} of the literals the original's runtime code reads there (A1.3's
        lib_data, the image's bytes). The survey names a literal a member references from another member; one the
        member defines itself it keys by section, without a name: that member's one literal COMDAT whose bytes are
        the image's there."""
        sv = self.sv
        named, own = {}, collections.defaultdict(list)
        for a, size, name, member in sv.lib_data:
            if name and LITERAL.match(name):
                named.setdefault(a, name)
            elif not name and size:
                own[member].append((a, size))
        found, by_name = {}, {}
        for rel in RUNTIME_LIBS:
            lib = os.path.basename(rel)
            for member, obj in coff_lib.Archive(os.path.join(self.args.msvc_root, rel)).objects():
                label = '%s(%s)' % (lib, coff_lib.basename(member))
                lits = [(s.name, bytes(obj.sections[s.section].data or b'')) for s in obj.symbols.values()
                        if s.storage == 2 and s.section > 0 and s.value == 0 and LITERAL.match(s.name)
                        and obj.sections[s.section].is_comdat]
                for n, d in lits:
                    by_name.setdefault(n, d)
                for a, size in own.get(label, ()):
                    image = self.prog.read(a, size)
                    hits = {n for n, d in lits if d == image}
                    if len(hits) == 1:
                        found.setdefault(a, (hits.pop(), image))
        for a, name in named.items():
            d = by_name.get(name)
            if d is not None and self.prog.read(a, len(d)) == d:
                found.setdefault(a, (name, d))
        return found

    def plan_duplicates(self):
        """Step 1: one definition per name. Returns counts."""
        sv = self.sv
        strong = collections.defaultdict(list)
        mergeable = collections.defaultdict(list)       # COMDATs the linker may merge (inline functions, ...)
        for obj in self.objs:
            for s in obj.coff.symbols.values():
                if s.storage == 2 and s.section > 0:
                    sec = obj.coff.sections[s.section]
                    if not sec.is_comdat or sec.comdat_selection == 1:
                        strong[s.name].append((obj, s))
                    elif sec.comdat_selection != 5:
                        mergeable[s.name].append((obj, s))
        listed_refs = {}
        stats = collections.Counter()
        self.duplicate_report = []
        runtime = {n for n, lib in sv.libdefs.items() if lib in ('libcmt.lib', 'libcpmt.lib')}
        groups = {}
        for name, ds in strong.items():     # a strict definition conflicts with every other one, mergeable or not
            if len(ds) + len(mergeable.get(name, ())) > 1:
                groups[name] = ds + mergeable.get(name, [])
        for name in runtime:                # and with the runtime library's own
            if name in strong or name in mergeable:
                groups[name] = strong.get(name, []) + mergeable.get(name, [])
        # Runtime names the recipe binds to game code, where the original holds no copy of the library's: the
        # original's linker took the game's definition (objects come before libraries), for the runtime's own calls
        # too (operator new and delete are the game's allocator, findings section 11). Two ways that happened:
        #   any     the library defines the name as an "any" COMDAT (inline template code): the first copy linked
        #           wins, so a game copy placed before the libraries stands for every caller;
        #   strict  the library's member was never linked (none of its names is in the original): the game's
        #           definition was the only one.
        # Otherwise (the member is in the original, e.g. sprintf.obj) the game function had another name.
        in_image = set(sv.lib_code_at.values())
        lib_defs, member_names = runtime_definitions(self.args.msvc_root)
        self.game_named = {}
        for name in runtime:
            at = sv.raddr.get(name)
            if not at or len(at) != 1 or name in in_image:
                continue
            a = next(iter(at))
            if sv.region(a) != 'text' or a in sv.lib_code_at:
                continue
            sels = {sel for member, sel in lib_defs.get(name, [])}
            if sels and sels <= {2}:
                self.game_named[name] = (a, 'any')
            elif not any(member_names[m] & in_image for m, sel in lib_defs.get(name, [])):
                self.game_named[name] = (a, 'strict')
        stats['runtime names the game defines'] = len(self.game_named)
        # A COMDAT name the objects define and a runtime library defines too: the original's linker read the objects
        # first, so the first copy it saw, the one every caller got, was the game's. Given to the library, such a name
        # pulled the member that defines it (libcmt's _bessel_.obj for __real@4000000000000000, libcpmt's wlocale.obj
        # for "true", undname.obj for ""), whole under /OPT:NOREF, and the members those pull in turn (stage 3a: 65
        # the original does not have). So the objects keep their copies, the kept set one of them: a literal or float
        # constant (named by its bytes; the runtime's code reads the game's copy by that name, as in the original),
        # and other data or code where no member of the original defines the name either; vftables, throw infos and
        # RTTI records of runtime classes the original took from its runtime members stay the library's (rules 2 and
        # 3 bind them by address).
        #
        # The original's linker also folded identical read-only COMDATs of different names (/OPT:ICF): where the
        # units place a literal at the one address the original's runtime code reads a literal of its own under
        # another name, with the same bytes, the two were one item. The units' __real@00000000 at 0x01011d78 is where
        # __crtLCMapStringA_stat and __crtGetStringTypeA_stat (a_map.obj, a_cmp.obj) read their L"\0", four zero
        # bytes. Under /OPT:NOICF that is two storages unless the game takes the runtime's name: every reference to
        # the units' name, at every site (the name stands for its bytes, the units agree on the address and the
        # runtime's bytes are the image's there), and the game's copies give way. Given to the library instead, the
        # units' name pulled a member the original does not have (_xmmi2_fp_emul_.obj for __real@00000000).
        self.literal_to_runtime = {}
        lit_at = self.runtime_literals_at()
        for name, ds in sorted(mergeable.items()):
            at = sv.raddr.get(name)
            if not LITERAL.match(name) or name in strong or not at or len(at) != 1:
                continue
            r = lit_at.get(next(iter(at)))
            obj, s = ds[0]
            if r is not None and r[0] != name and s.value == 0 and \
                    bytes(obj.coff.sections[s.section].data or b'') == r[1]:
                self.literal_to_runtime[name] = r[0]
                self.runtime_literal_owner[next(iter(at))] = r
        for name, own in sorted(self.literal_to_runtime.items()):
            groups.pop(name, None)
            for obj in self.objs:
                syms = {s.index for s in obj.coff.by_name.get(name, ())}
                if not syms:
                    continue
                for sn, sec in enumerate(obj.coff.sections):
                    for n, (off, si, typ) in enumerate(sec.relocs if sn else ()):
                        if si in syms and (sn, n) not in obj.redirect:
                            obj.redirect[(sn, n)] = (obj.ext(own), 0)
                            stats['references of a literal the runtime holds under another name: the runtime\'s'] += 1
                for si in syms:
                    if obj.coff.symbols[si].section > 0:
                        obj.rename[si] = '%s$fnvdup%d' % (name, obj.oid)
            self.duplicate_report.append(dict(name=name, owner='the runtime, as %s' % own, killed=[]))
        stats['literals the runtime holds under another name'] = len(self.literal_to_runtime)

        # Stage 3b2 links the original's members as objects (plan_runtime_members), so a name stays the library's
        # only where the original's runtime holds its own definition: code the inventory places, or a definition that
        # is no COMDAT in one of the original's members (link.exe takes a strict definition over any COMDAT). Every
        # other COMDAT name the objects define keeps the game's copy, as the original's linker, which read the objects
        # first, kept it: the vftables and throw infos of std::bad_alloc, runtime_error, out_of_range and their kin,
        # whose members' copies reach library code the original does not hold (stage 3a's four items among them)
        originals = set()
        if self.level >= 4:
            with open(os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'), encoding='utf-8') as f:
                originals = {m['member'].lower() for m in json.load(f)['library_members']}

        def game_copy(name, ds):
            if not all(o.coff.sections[s.section].is_comdat and o.coff.sections[s.section].comdat_selection not in
                       (1, 5) for o, s in ds) or name in self.game_named:
                return False
            if originals and not LITERAL.match(name):
                return name not in in_image and not any(sel == 0 and m.lower() in originals
                                                        for m, sel in lib_defs.get(name, ()))
            return bool(LITERAL.match(name)) or (not name.startswith('??_R') and not any(
                member_names[m] & in_image for m, sel in lib_defs.get(name, ())))
        for name, ds in sorted(groups.items()):
            # the runtime owns its names unless a unit lists the function at a game address
            lib_code = name in runtime and not any(
                name in o.listed and o.listed[name][0] not in sv.lib_code_at for o, s in ds)
            if lib_code and game_copy(name, ds):
                stats['runtime COMDAT names the objects keep (literals; other names no original member defines)'] += 1
                self.duplicate_report.append(dict(name=name, owner='the objects (read before the libraries)',
                                                  killed=[]))
                continue
            if name in self.game_named and lib_code:      # the game owns it: unlisted copies give way
                for obj, s in ds:
                    self.kill(obj, s, name)
                stats['game owns a runtime name'] += 1
                self.duplicate_report.append(dict(name=name, owner='game %s %s' % (hx(self.game_named[name][0]),
                                                                                   self.game_named[name][1]),
                                                  killed=[o.rel for o, _ in ds]))
                continue
            if len(ds) < 2 and not lib_code:
                continue
            if lib_code:        # the library provides it (the recipe may list library code under its name)
                for obj, s in ds:
                    self.kill(obj, s, name)
                stats['library owns'] += 1
                self.duplicate_report.append(dict(name=name, owner='library', killed=[o.rel for o, _ in ds]))
                continue
            placed = [(obj, s, self.def_address(obj, s.index)) for obj, s in ds]
            listed = [(obj, s, a) for obj, s, a in placed if name in obj.listed]
            if len({a for _, _, a in listed}) > 1:
                # two units list two functions under one name: the address most units bind it to keeps the name
                votes = sv.raddr.get(name, {})
                primary = max(listed, key=lambda x: (votes.get(x[2], 0), -x[0].oid))
                for obj, s, a in listed:
                    if (obj, s) != (primary[0], primary[1]):
                        obj.rename[s.index] = '%s$fnv%08x' % (name, a)
                        stats['renamed (another address)'] += 1
                owner = primary
                others = [x for x in placed if x not in listed]
            elif listed:
                owner = listed[0]
                others = [x for x in placed if x[:2] != owner[:2]]
            else:
                owner = max(placed, key=lambda x: self.owner_score(x, listed_refs))
                others = [x for x in placed if x[:2] != owner[:2]]
            for obj, s, a in others:
                if a is not None and owner[2] is not None and a != owner[2] and name not in obj.listed:
                    obj.rename[s.index] = '%s$fnv%08x' % (name, a)     # another variable at another address
                    stats['renamed (another address)'] += 1
                    continue
                self.kill(obj, s, name)
                stats['killed'] += 1
            stats['names'] += 1
            self.duplicate_report.append(dict(name=name, owner=owner[0].rel, address=hx(owner[2]) if owner[2] else None,
                                              killed=[o.rel for o, s, a in others]))
        # ... and the runtime's literal owns that address (index_owners puts it in lib_data_at): the units' other
        # names for the item follow it, and an object's definition of one of them there, with the same bytes, gives
        # way (hkdisplaybox_rtm_variant.obj's ?DAT_01011d78@@3MB, onto which A1.4 aliased 17 more of the item's names)
        for a, (own, data) in sorted(self.runtime_literal_owner.items()):
            for obj in self.objs:
                for s in list(obj.coff.symbols.values()):
                    if s.storage != 2 or s.section <= 0 or s.index in obj.undefine or s.index in obj.rename:
                        continue
                    sec = obj.coff.sections[s.section]
                    if kind_of_section(sec) == 'code' or self.def_address(obj, s.index) != a:
                        continue
                    end = min([x.value for x in sec.symbols if x.value > s.value] or [len(sec.data or b'')])
                    if bytes((sec.data or b'')[s.value:end]) == data:
                        self.kill(obj, s, s.name)
                        self.gave_way.append('%s %s (%s)' % (hx(a), s.name, obj.rel))
                        self.gave_to[s.name] = own
        stats['definitions at an address the runtime\'s literal owns: given way'] = len(self.gave_way)
        return stats

    def owner_score(self, cand, cache):
        """Among definitions no unit lists: the one whose bytes equal the image at its address, then the one the
        unit's listed functions use (a global object's initialiser), then the first."""
        obj, s, a = cand
        score = 0
        if a is not None:
            sec = obj.coff.sections[s.section]
            if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA:
                score += 1
            else:
                syms = sorted(x.value for x in sec.symbols if x.value > s.value)
                end = syms[0] if syms else len(sec.data)
                mask = sec.mask()
                orig = self.prog.read(a, end - s.value)
                if orig is not None and all(mask[i] or sec.data[i] == orig[i - s.value] for i in range(s.value, end)):
                    score += 2
        if obj.oid not in cache:
            used = set()
            for name in obj.listed:
                for d in obj.coff.by_name.get(name, []):
                    if d.section > 0:
                        used.update(si for off, si, typ in obj.coff.sections[d.section].relocs)
            cache[obj.oid] = used
        if s.index in cache[obj.oid]:
            score += 4
        return (score, -obj.oid)

    def kill(self, obj, s, name):
        """This object's definition of name gives way: data becomes a reference to the owner; a COMDAT keeps its
        bytes under a dead name and the object's own references follow the owner."""
        sec = obj.coff.sections[s.section]
        if not sec.is_comdat and not s.aux:
            obj.undefine.add(s.index)
            return
        obj.rename[s.index] = '%s$fnvdup%d' % (name, obj.oid)
        new = obj.ext(name)
        for sn, sec2 in enumerate(obj.coff.sections):
            if sn == 0:
                continue
            for n, (off, si, typ) in enumerate(sec2.relocs):
                if si == s.index and (sn, n) not in obj.redirect:
                    obj.redirect[(sn, n)] = (new, 0)

    # -- canonical names -------------------------------------------------------------------------------------------
    def index_owners(self):
        """Owners of addresses and what each name resolves to by name, after step 1."""
        sv = self.sv
        self.code_owner = {}            # listed function address -> (obj, symbol index)
        for obj in self.objs:
            for name, (a, size) in obj.listed.items():
                for d in obj.coff.by_name.get(name, []):
                    if d.section > 0 and d.index not in obj.undefine and not obj.name_of(d.index).endswith(
                            '$fnvdup%d' % obj.oid) and a not in sv.lib_code_at:
                        self.code_owner.setdefault(a, (obj, d.index, size))
        self.lib_twin = self.library_twins()
        for a in self.lib_twin:
            self.code_owner.pop(a, None)
        self.code_starts = sorted(self.code_owner)
        # runtime names the game defines (plan_duplicates): a second public name on the listed function (strict),
        # an "any" COMDAT thunk to it in code.obj, or the listed function's own section made "any" when the unit
        # lists it under that very name
        self.defs = self.definitions()
        self.thunks = []
        for name, (a, mode) in sorted(getattr(self, 'game_named', {}).items()):
            if a not in self.code_owner:
                continue
            obj, si, size = self.code_owner[a]
            s = obj.sym(si)
            if mode == 'strict' and name not in self.defs:
                obj.extra_defs.append((name, s.section, s.value, s.type))
            elif mode == 'any' and obj.name_of(si) == name:
                obj.selection[s.section] = 2
            elif mode == 'any' and name not in self.defs and self.level >= 4:
                # (stage 3b2: the members are objects under the kept set, so no copy of the library's competes and
                # no library is searched for the name: the listed function's second public name, as for "strict",
                # and every call reaches it directly, where code.obj's "any" thunk had stood in between)
                obj.extra_defs.append((name, s.section, s.value, s.type))
            elif mode == 'any' and name not in self.defs:
                self.thunks.append((name, (obj.name_of(si), 0)))
        # (stage 3b2: the recipe's listed functions that are the original's import thunks, `jmp dword ptr [slot]`
        # with an IAT slot, 0x00ee6d86..0x00ee6e52 and 0x00ee81e0..0x00ee8210, take the import's thunk name too:
        # link.exe makes no thunk once no import library is on the line, and a call by that name, d3dx9's and
        # libvorbisfile's from the objects, libcmt's RtlUnwind, reaches the original's thunk)
        self.thunk_functions = 0
        if self.level >= 4:
            for a, (obj, si, size) in sorted(self.code_owner.items()):
                b = self.prog.read(a, 6) if size == 6 else None
                if not b or b[:2] != b'\xff\x25' or struct.unpack_from('<I', b, 2)[0] not in sv.iat:
                    continue
                name = self.thunk_name(struct.unpack_from('<I', b, 2)[0])
                if name not in self.defs and obj.name_of(si) != name:
                    s = obj.sym(si)
                    obj.extra_defs.append((name, s.section, s.value, s.type))
                    self.thunk_functions += 1
        self.defs = self.definitions()
        self.storage_at = {}
        for r in self.rows:
            if r['kind'] == 'data' and r['resolution'] == 'storage':
                self.storage_at.setdefault(int(r['address'], 16), r['name'])
        self.addr_of_name = {}
        for a, name in sv.lib_code_at.items():
            self.addr_of_name.setdefault(name, a)
        self.lib_data_at = {}           # runtime data A1.4 placed through the runtime's code, by public name
        for a, size, name, member in sv.lib_data:
            if name and name in sv.libdefs:
                self.lib_data_at.setdefault(a, name)
                self.addr_of_name.setdefault(name, a)
        # ... and a runtime variable of its own (no COMDAT) that a unit's map places at an original address: the game's
        # inline code reaches it there, not through runtime code A1.3 placed (locale0.obj's .bss counter
        # std::locale::id::_Id_cnt at 0x0126fba0, which use_facet's inline copies in blk_00ac0000_od_ob1_variant.obj
        # increment under another name: two counters of facet ids once that unit's listed functions were all kept)
        if self.level >= 1:
            strict = {n for n, ds in runtime_definitions(self.args.msvc_root)[0].items()
                      if ds and all(sel == 0 for m, sel in ds)}
            owned = set()
            for u in self.units:
                for name, v in u['symbols'].items():
                    a = int(v, 16)
                    if name in strict and sv.libdefs.get(name) in ('libcmt.lib', 'libcpmt.lib') and \
                            sv.region(a) in ('data', 'bss') and a not in self.lib_data_at:
                        self.lib_data_at[a] = name
                        self.addr_of_name.setdefault(name, a)
                        owned.add('%s %s' % (hx(a), name))
            self.log('runtime variables a unit places, the runtime\'s own: %s' % sorted(owned))
        # ... and the runtime's own literal at an address the units name otherwise (plan_duplicates: the original's
        # linker folded the two items into one; libcmt's L"\0" at 0x01011d78, the units' __real@00000000 and 18 names)
        for a, (name, data) in self.runtime_literal_owner.items():
            self.lib_data_at.setdefault(a, name)
            self.addr_of_name.setdefault(name, a)
        for k, v in list(self.generator.aliases.items()):     # (/ALTERNATENAME does not chain: an A1.4 alias onto a
            if v in self.gave_to:                               # definition that gave way names the runtime's literal)
                self.generator.aliases[k] = self.gave_to[v]
                self.gave_aliases += 1
        # ... and the runtime's thread-local storage, placed by the original's TLS directory (plan_tls). libcmt's
        # tlssup.obj defines the template's first byte (_tls_start: .tls offset 0), the byte after its end (_tls_end)
        # and the index the loader writes for the executable (_tls_index). No runtime code addresses them, so A1.3 did
        # not place them, and the units' names for the index variable (DAT_0126fd98) had become a decomp TLS variable
        # of blk_00cc0000_o2.obj that nothing writes, read as 0: the right index by luck (W1, W4, W5).
        t = tls_directory(self.prog.img)
        if t:
            lo, end = (int(x, 16) for x in t['raw_data'])
            self.tls_template = (lo, end)
            for a, name in ((lo, '__tls_start'), (end, '__tls_end'), (int(t['index_variable'], 16), '__tls_index')):
                if name in sv.libdefs:
                    self.lib_data_at.setdefault(a, name)
                    self.addr_of_name.setdefault(name, a)
        for slot, name in sv.import_symbols().items():
            self.addr_of_name[name] = slot
        for a, (dll, imp) in sv.thunk_at.items():
            rec = sv.imp_by_slot_name.get((dll.lower(), imp))
            if rec:
                self.addr_of_name[rec.symbol] = a
        for r in self.rows:
            if r['kind'] == 'data' and 'address' in r and r['resolution'] in ('storage', 'alias', 'import-slot',
                                                                               'library-data'):
                self.addr_of_name[r['name']] = int(r['address'], 16)
        for name, ds in self.defs.items():
            addrs = {self.def_address(obj, si) for obj, si in ds}
            if len(addrs) == 1 and None not in addrs:
                self.addr_of_name[name] = addrs.pop()
            else:
                self.addr_of_name.pop(name, None)
        self.global_addr = {}           # name -> the one address all units (or the name itself) agree on
        for r in self.rows:
            if 'address' in r and r.get('resolution') != 'conflict':
                self.global_addr[r['name']] = int(r['address'], 16)
        for name, at in sv.raddr.items():
            if len(at) == 1:
                self.global_addr.setdefault(name, next(iter(at)))
        for name, (a, mode) in getattr(self, 'game_named', {}).items():
            if a in self.code_owner:
                self.addr_of_name[name] = a
        self.absolutes = {r['name'] for r in self.rows if r['resolution'] == 'absolute'}
        # Vftables every object emits shorter than the original's: the decomp declares fewer virtual functions than
        # the class has (PlayerCharacter's constructor stores a vftable of 1 slot; the original's has 315). A
        # matched constructor stores the right address, so the matcher cannot see it. The original's is used.
        self.data_starts = {p[0] for p in sv.data_placements()}
        longest = collections.defaultdict(int)
        for a, size, name, external, where in sv.data_placements():
            if name and name.startswith('??_7'):
                longest[a] = max(longest[a], size)
        # A vftable the decomp declares as plain data is one too: hkpBvTreeStreamAgent's `static void* g_vtblAgent[4]`
        # holds the original's first 4 slots of a vftable of 14, so its end looked like the end of the original's item,
        # the copy stopped there, and a character proxy's collision dispatch called slot 4: address 0 (launch 57). So
        # are other names (not literals: those have their own rule) placed where the original has a longer run of
        # code pointers.
        others = collections.defaultdict(int)
        for a, size, name, external, where in sv.data_placements():
            if name and size and a not in longest and not name.startswith(('??_7', '$SG', '?$SG', '??_C@')):
                others[a] = max(others[a], size)
        for a, size in others.items():
            if self.vftable_extent(a, 1 << 16) > max(size, 4):
                longest[a] = size
        extent = {a: self.vftable_extent(a, 1 << 16) for a in longest}
        self.short_vft = {a for a, size in longest.items() if size < extent[a]}
        self.log('vftables shorter than the original\'s: %d, of them %d under other names than ??_7' % (
            len(self.short_vft), len(self.short_vft & set(others))))
        # The original's vftable runs: classes compiled without RTTI have no locator between their vftables, so one
        # run can hold several classes' vftables. An address inside a run is the original's bytes there, never
        # "a compiled vftable + offset" (whose slots past its own length are something else).
        self.vft_runs = sorted((a, a + n) for a, n in extent.items() if n > 4)
        self.vft_run_starts = [r[0] for r in self.vft_runs]
        self.plan_original_rtti(longest)
        self.library_descriptors_owned = self.library_descriptors() if self.rtti_vftables else 0
        self.vft_stats = self.vft_identity() if self.level >= 2 else {}
        self.log('vftable identity: %s' % dict(self.vft_stats))
        # A1.4 aliases a name to the object's definition at its address (?DAT_010c1604 -> ??_7FUN_00c3db60, a vftable
        # of 1 slot where the original's has 23: the constructor that stores it by that name made the game call a
        # string). There, as canon() does, the name is the original's bytes instead. The same where the owner is now
        # the original's copy (plan_original_rtti): GetSkillAttributeAndBase indexes ?DAT_0119b17c, whose address is
        # the original's type descriptor of Sun with the table of skill settings right after it; the alias led to the
        # object's descriptor of another name and unrelated data after it (launch 35).
        g = self.generator
        self.realiased = self.realiased_rtti = 0
        td_owner = {}
        for a, size, name, external, where in sv.data_placements():
            if external and name and name.startswith('??_R0'):
                td_owner.setdefault(a, name)
        for r in self.rows:
            if r['kind'] != 'data' or r['resolution'] != 'alias' or r['name'] not in g.aliases or not r.get('address'):
                continue
            a = int(r['address'], 16)
            copied = self.rtti_vftables and (a in self.rtti_copy or (
                a in td_owner and self.descriptor_name_differs(td_owner[a], a)))
            # (rule 2: an alias onto something at a vftable's address that is not a complete copy of it, a literal
            # whose bytes spell the first slot's address among them, follows the vftable's one storage)
            stray = a in self.vft_owner and g.aliases[r['name']] not in self.vft_whole[a]
            # (rule 7: an alias onto a literal names the original's bytes unless the literal holds them there: the
            # double the original reads as 256.0 at 0x010231d8 was ?DAT_010231d8@@3NA onto __real@4069000000000000,
            # 200.0; the writable "CELL:" buffer at 0x011872b4 was an alias onto the string literal "CELL:")
            lit = LITERAL.match(g.aliases[r['name']]) and not self.literal_holds(g.aliases[r['name']], a)
            stray = stray or lit
            self.realiased_literal = getattr(self, 'realiased_literal', 0) + bool(lit)
            if a in self.short_vft or self.inside_vft_run(a) or copied or stray:
                del g.aliases[r['name']]
                if stray and self.vft_owner.get(a) and a not in self.short_vft:
                    g.aliases[r['name']] = self.vft_owner[a]
                else:
                    g.add_named(r['name'], a)
                if a in self.short_vft:
                    g.add_storage(a - 4)        # its complete-object locator pointer: RTTI reads vftable[-1]
                self.realiased += 1
                self.realiased_rtti += bool(copied)
                self.realiased_vft = getattr(self, 'realiased_vft', 0) + bool(stray)
        self.false_ends = self.placement_false_ends()
        self.moved_ends = set()          # declared ends of variables plan_layout gives the original's layout
        self.provided_by_globals = {r['name'] for r in self.rows if r['kind'] == 'data' and r['resolution'] in (
            'storage', 'absolute', 'placeholder')} | set(self.generator.aliases)
        self.promoted = {}              # (oid, symbol index) -> external name
        self.taken = set(self.defs) | {n for o in self.objs for n in o.new_ext} | set(sv.refs)

    def plan_original_rtti(self, vftables):
        """Every placed class gets the original's RTTI hierarchy (docs/link.md, "Decision needed", option A).

        The decomp declares class hierarchies its own way per unit: of 2,328 placed vftables, 92 led to a hierarchy that
        is the original's. A cross-cast needs the real bases: FormComponentArray::InitializeFromForm collects a form's
        components with dynamic_cast, and on the decomp's TESQuest (QuestBase where the original has TESForm)
        dynamic_cast<TESScriptableForm*> returned NULL, so reloading an overridden quest never reset its script
        (launches 30-34). So the original's locator of every placed vftable, its hierarchy, base class arrays and
        base descriptors (the hierarchies of bases too) come from your image (data_target gives no owner for them):
        their pointers bind by original address, every type descriptor to the one owner the game's code passes to
        dynamic_cast and catch. A descriptor no object places is the original's copy (in .data, as the original
        keeps it: type_info::name() writes its spare field), and so is one whose owner carries another class name
        than the original's (a by-name reference with the right name compares names). Classes without RTTI in the
        original have no locator and keep what they have. --no-original-rtti turns this off (to measure the decomp's
        hierarchies with tools/rtti_classes.py)."""
        self.rtti_copy, self.rtti_tds = {}, set()       # original record address -> kind; descriptor addresses
        self.rtti_td_copy = {}                          # descriptor address -> why it is the original's copy
        self.rtti_vftables = 0
        self.type_info_vftable = None
        if getattr(self.args, 'no_original_rtti', False) or self.level < 2:
            return
        prog, sv = self.prog, self.sv

        def data(a):
            return a is not None and sv.region(a) in ('rdata', 'data')

        def take(a, kind):
            if a in self.rtti_copy:
                return False
            self.rtti_copy[a] = kind
            return True

        for v in vftables:
            col = prog.u32(v - 4)
            if not data(col) or prog.u32(col) != 0 or not data(prog.u32(col + 16)):
                continue                        # no locator: a class without RTTI in the original
            self.rtti_vftables += 1
            take(col, 'locator')
            self.rtti_tds.add(prog.u32(col + 12))
            todo = [prog.u32(col + 16)]
            while todo:
                chd = todo.pop()
                if not data(chd) or not take(chd, 'hierarchy'):
                    continue
                n, bca = prog.u32(chd + 8), prog.u32(chd + 12)
                if not n or n > 256 or not data(bca):
                    continue
                take(bca, 'base class array')
                for i in range(n):
                    bcd = prog.u32(bca + 4 * i)
                    if data(bcd) and take(bcd, 'base descriptor'):
                        self.rtti_tds.add(prog.u32(bcd))
                        if prog.u32(bcd + 20) is not None and prog.u32(bcd + 20) & 0x40:     # BCD_HASPCHD
                            todo.append(prog.u32(bcd + 24))
        self.rtti_tds.discard(None)
        # a descriptor's first field is type_info's vftable: in a copy it must be the runtime's, as in every object's
        # descriptor (the runtime's own variable owns its address, like __tls_index)
        first = collections.Counter(prog.u32(td) for td in self.rtti_tds)
        self.type_info_vftable = first.most_common(1)[0][0] if first else None
        if self.type_info_vftable:
            self.lib_data_at.setdefault(self.type_info_vftable, '??_7type_info@@6B@')

    def bind_locator_slots(self):
        """Slot -1 of a vftable kept from an object, the complete-object locator pointer RTTI reads, gets what the
        original holds at vftable - 4: the pointer to its locator (the original's copy, option A) where the original
        has one, else the original's own dword (a class compiled without RTTI: the bytes of the item before it).
        redirect_locators reaches an object's locator only by a name placed at the original's locator, so a vftable
        kept from an object whose locator has another name, or whose class has no RTTI in the original, kept the
        decomp's locator and the hierarchy behind it: 227 sections of RTTI records the original does not have, behind
        about 34 vftables (stage 3a's first links). The slot is outside the vftable's verified piece (which starts at
        the ??_7 name), so this binds it by the vftable's own verified address."""
        stats = collections.Counter()
        prog = self.prog
        for obj in self.objs:
            for secn, pieces in obj.places.items():
                sec = obj.coff.sections[secn]
                if sec.is_code or secn in obj.drop:
                    continue
                at = {off: n for n, (off, si, typ) in enumerate(sec.relocs) if typ == DIR32}
                for start, end, a, ok in pieces:
                    n = at.get(start - 4)
                    if not ok or start < 4 or n is None or a not in self.vft_starts or \
                            n in obj.drop_rel.get(secn, ()):
                        continue
                    si, delta = obj.target(secn, n)
                    if not obj.name_of(si).startswith('??_R4'):      # (already the original's, or no locator)
                        continue
                    p = a - 4
                    if p in prog.site_set:
                        field, = struct.unpack_from('<I', sec.data, start - 4)
                        c = self.canon((prog.u32(p) - field) & 0xffffffff, dry=True)
                        if c is None:
                            self.missing[prog.u32(p)].add(obj.rel)
                            stats['no owner'] += 1
                            continue
                        obj.redirect[(secn, n)] = (obj.ext(c[0]), c[1])
                        stats["locator slots bound to the original's pointer there"] += 1
                    else:
                        obj.drop_rel[secn].add(n)
                        obj.constants[(secn, start - 4)] = prog.u32(p)
                        stats["locator slots given the original's number there (no RTTI in the original)"] += 1
        return stats

    def redirect_locators(self):
        """A vftable kept from an object reaches its locator by name where its piece's place is not verified there
        (??_7FUN_004012d0_shell@@6B@ kept ??_R4FUN_004012d0_shell@@6B@, a hierarchy of 4 bases where the original's
        BGSDehydrationStage has 3): every relocation that names an object's locator placed at one of the original's
        locators points at the original's copy instead (plan_original_rtti)."""
        stats = collections.Counter()
        if not self.rtti_vftables:
            return stats
        col_names = {}
        for a, kind in self.rtti_copy.items():
            if kind == 'locator':
                for n in self.placed_names_at.get(a, ()):
                    if n.startswith('??_R4'):
                        col_names[n] = a
        for obj in self.objs:
            for secn, sec in enumerate(obj.coff.sections):
                if secn == 0 or sec is None or not sec.relocs:
                    continue
                for n, (off, rsi, typ) in enumerate(sec.relocs):
                    tgt = obj.redirect.get((secn, n), (rsi, 0))
                    name = obj.name_of(tgt[0])
                    if name not in col_names:
                        continue
                    c = self.canon(col_names[name])
                    if c is None or c[0] == name:
                        continue
                    obj.redirect[(secn, n)] = (obj.ext(c[0]), c[1] + tgt[1])
                    stats['relocations naming a locator, pointed at the original\'s'] += 1
        return stats

    def redirect_descriptors(self):
        """Every reference that names a type descriptor goes to the descriptor at its original address: there RTTI
        identity is the address. A class the decomp spells its own way in one unit (`struct TESWorldSpace` where the
        original has `class`) gets its own descriptor from that unit's compile, ??_R0?AUTESWorldSpace@@@8, placed at
        the original's 0x01183fd0, where option A's hierarchies use the original's copy (.?AVTESWorldSpace@@).
        dynamic_cast finds its target by address, then by name, so the worldspace lookup's dynamic_cast<TESWorldSpace*>
        (0x00461cf0) returned NULL for every world and `coc` to an exterior cell did nothing (launch 47). So every
        relocation that names a descriptor placed at one original address, where the original has a descriptor, points
        at what the link puts at that address (the owner with the original's class name, or the original's copy)."""
        stats = collections.Counter()
        if not self.rtti_vftables:
            return stats
        at = collections.defaultdict(set)
        for a, names in self.placed_names_at.items():
            for n in names:
                if n.startswith('??_R0'):
                    at[n].add(a)
        target, left, at_address = {}, [], {}
        for n, addrs in at.items():
            a = next(iter(addrs))
            if len(addrs) > 1 or self.prog.u32(a) != self.type_info_vftable or self.prog.read(a + 8, 3) != b'.?A':
                left.append(n)
                continue
            c = self.canon(a)
            at_address[a] = c
            if c is not None and c != (n, 0):
                target[n] = c
        # The invariant: for each original descriptor address one storage is the target of every reference, it
        # carries the original's class name, and it is writable (type_info::name() writes the spare field). An
        # owner whose name is the original's stays the owner; else the target is the original's copy in globals.obj.
        defs = self.definitions()
        for a, c in at_address.items():
            if c is None:
                stats['descriptor addresses with no target'] += 1
            elif c[0] in self.sv.libdefs:       # a runtime class: the runtime's own descriptor (library_descriptors)
                stats['descriptor addresses: the runtime\'s own, of a runtime class'] += 1
            elif c[0].startswith('??_R0'):
                stats['descriptor addresses: the owner, with the original\'s class name'] += 1
                obj, si = (defs.get(c[0]) or [(None, None)])[0]
                sec = obj.coff.sections[obj.sym(si).section] if obj else None
                if self.descriptor_name_differs(c[0], a):
                    stats['descriptor addresses: an owner of another class name (should be none)'] += 1
                if sec is None or not sec.flags & SCN_MEM_WRITE:
                    stats['descriptor addresses: an owner outside a writable section (should be none)'] += 1
            else:
                stats['descriptor addresses: the original\'s copy'] += 1
        stats['descriptor names left alone (placed at several addresses, or no descriptor there)'] = len(left)
        if left:
            self.log('descriptor names left alone: %s' % ', '.join(sorted(left)[:12]))
        for obj in self.objs:
            for secn, sec in enumerate(obj.coff.sections):
                if secn == 0 or sec is None or not sec.relocs:
                    continue
                kind = 'code' if sec.is_code else 'exception tables' if sec.name.startswith('.xdata') else \
                    'RTTI records' if sec.name.startswith(('.rdata$r', '.data$r')) else 'other data'
                for n, (off, rsi, typ) in enumerate(sec.relocs):
                    tgt = obj.redirect.get((secn, n), (rsi, 0))
                    c = target.get(obj.name_of(tgt[0]))
                    if c is None:
                        continue
                    obj.redirect[(secn, n)] = (obj.ext(c[0]), c[1] + tgt[1])
                    stats['references naming a descriptor, pointed at the one at its address: %s' % kind] += 1
        stats['descriptor names pointed at the one at their address'] = len(target)
        stats.update(self.descriptors_by_site())
        return stats

    def descriptors_by_site(self):
        """Rule 3 (descriptor identity by the site's original pointer): where a verified piece (a listed function, an
        EH table, a throw info, an RTTI record) points at a type descriptor in the original, the descriptor at that
        address is the target, whatever name the reference carries. By name it went wrong three ways: a name units
        bind to two classes' descriptors (??_R0?AVTESObjectANIO@@@8 at TESIdleForm's in highprocess.cpp and four more
        units, at TESObjectANIO's in another; ??_R0?AVTESFaction@@@8 at TESNPC's), which redirect_descriptors leaves
        alone and link.exe resolves to one definition, so dynamic_cast tested another class; a unit's map with two
        names swapped (testopicinfo.cpp: BGSPerk and ActorValueInfo); and the SpeedTree units' catch clauses, which
        name a private class (.?AVexception@std@fnv_00b044a0@@, .?AUExcQ@@, ...) where the original catches
        std::exception, so a bad_alloc or length_error passed every handler (W7). Each site where the name and the
        original's pointer disagree is logged (tools/out/link.json, details, descriptors_by_site)."""
        stats = collections.Counter()
        prog = self.prog
        tds = self.original_descriptors()
        if not self.rtti_vftables or not tds:
            return stats
        self.descriptor_disagreements = []
        for obj in self.objs:
            # A piece that is not the original's byte for byte but relocates exactly the fields the original does,
            # reached from a verified piece (two SpeedTree handler arrays catch `const exception&` where the original
            # catches `exception&`: adjectives 9 against 8), binds its descriptor fields by the original's pointer too
            near = {}
            for secn, sec in enumerate(obj.coff.sections):
                if secn == 0 or sec is None or not sec.relocs or not obj.places.get(secn):
                    continue
                for off, rsi, typ in sec.relocs:
                    t = obj.sym(rsi)
                    p, ok = obj.site(secn, off)
                    if typ != DIR32 or not ok or t is None or t.section <= 0 or p not in prog.site_set \
                            or t.name == obj.coff.sections[t.section].name or obj.site(t.section, t.value)[1]:
                        continue        # (a function's EH tables share one .xdata$x section: test the piece)
                    tsec = obj.coff.sections[t.section]
                    end = min([x.value for x in tsec.symbols if x.value > t.value] or [len(tsec.data or b'')])
                    field, = struct.unpack_from('<I', sec.data, off)
                    a = (prog.u32(p) - field) & 0xffffffff
                    if all(a + o - t.value in prog.site_set for o, _, _ in tsec.relocs if t.value <= o < end):
                        near.setdefault(t.section, []).append((t.value, end, a))
            for secn, sec in enumerate(obj.coff.sections):
                if secn == 0 or sec is None or not sec.relocs or secn in obj.drop or not (
                        obj.places.get(secn) or secn in near):
                    continue
                dropped = obj.drop_rel.get(secn, ())
                kind = 'code' if sec.is_code else 'exception tables and throw infos' if sec.name.startswith(
                    '.xdata') else 'RTTI records' if sec.name.startswith(('.rdata$r', '.data$r')) else 'other data'
                for n, (off, rsi, typ) in enumerate(sec.relocs):
                    if typ != DIR32 or n in dropped:
                        continue
                    p, ok = obj.site(secn, off)
                    if not ok:
                        p = next((a + off - s for s, e, a in near.get(secn, ()) if s <= off < e), None)
                    if p is None or p not in prog.site_set or prog.u32(p) not in tds:
                        continue
                    v = prog.u32(p)
                    tgt = obj.redirect.get((secn, n), (rsi, 0))
                    field, = struct.unpack_from('<I', sec.data, off)
                    c = self.canon(v, dry=True)
                    if c is None:
                        stats['descriptor sites with no target'] += 1
                        continue
                    if (obj.name_of(tgt[0]), (field + tgt[1]) & 0xffffffff) == (c[0], c[1]):
                        stats['descriptor sites already at the one at their original address'] += 1
                        continue
                    obj.redirect[(secn, n)] = (obj.ext(c[0]), (c[1] - field) & 0xffffffff)
                    stats['descriptor sites bound by the original\'s pointer: %s' % kind] += 1
                    self.descriptor_disagreements.append((obj.rel, hx(p), obj.name_of(tgt[0]), hx(v), c[0]))
        return stats

    def original_descriptors(self):
        """Every type descriptor of the original: a relocated pointer to type_info's vftable, a spare dword, a name
        that starts with .?A (3,000)."""
        if getattr(self, '_tds', None) is None:
            prog, tiv = self.prog, self.type_info_vftable
            self._tds = set() if tiv is None else {s for s in prog.sites if prog.u32(s) == tiv
                                                    and prog.read(s + 8, 3) == b'.?A'}
        return self._tds

    def library_descriptors(self):
        """The original's descriptors of the runtime's own classes (std::exception, length_error, bad_cast, ...) belong
        to the runtime's descriptor of that name (rule 3): the original had one descriptor per class for game code and
        library alike, and a game site bound to globals.obj's copy while libcpmt's throw infos used its own made two
        storages of one class (catch then matched by name only). Returns how many."""
        n = 0
        defined = self.sv.libdefs
        if self.level >= 4:     # stage 3b2: only a descriptor one of the original's members defines is the runtime's
            with open(os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'), encoding='utf-8') as f:
                originals = {m['member'].lower() for m in json.load(f)['library_members']}
            defined = {n_ for n_, ds in runtime_definitions(self.args.msvc_root)[0].items()
                       if any(m.lower() in originals for m, sel in ds)}
        for a in sorted(self.original_descriptors()):
            text = (self.prog.read(a + 8, 160) or b'').split(bytes(1))[0].decode('latin-1')
            name = '??_R0' + text[1:] + '@8'
            if name in defined and a not in self.lib_data_at:
                self.lib_data_at[a] = name
                self.addr_of_name.setdefault(name, a)
                n += 1
        return n

    def descriptor_name_differs(self, name, a):
        """The type descriptor an object defines under name at original address a carries another class name than
        the original's there (the decomp calls TESQuest FUN_0060c4b0)."""
        key = ('td', a, name)
        if key not in self.prefix_cache:
            differs = False
            for obj in self.objs_by_rel.get(self.placed_in.get((a, name)), ()):
                s = next((s for s in obj.coff.by_name.get(name, ()) if s.section > 0), None)
                if s is None:
                    continue
                raw = obj.coff.sections[s.section].data or b''
                mine = raw[s.value + 8:].split(b'\0')[0]
                orig = (self.prog.read(a + 8, len(mine) + 1) or b'')
                differs = orig != mine + b'\0'
                break
            self.prefix_cache[key] = differs
        return self.prefix_cache[key]

    def library_twins(self):
        """Listed functions inside the runtime's span of the original that are, byte for byte, a function of the
        runtime libraries (A1.3 found two: __c_exit's copy calls libcmt's static doexit, which no name reaches).
        The library owns their address: {address: library name}."""
        sv = self.sv
        runtime = sorted((s, e, it['provider']) for s, e, it in sv.scope_items if it['cls'] == 'library'
                         and it['provider'].startswith(('libcmt.lib', 'libcpmt.lib')))
        if not runtime:
            return {}
        clusters = []                   # the runtime's own span: library items with gaps under 1 KB between them
        for s, e, p in runtime:
            if clusters and s - clusters[-1][1] < 0x400:
                clusters[-1][1] = max(clusters[-1][1], e)
                clusters[-1][2] += e - s
            else:
                clusters.append([s, e, e - s])
        lo, hi, _ = max(clusters, key=lambda c: c[2])
        cands = [(a, size) for a, (obj, si, size) in self.code_owner.items() if lo <= a < hi]
        if not cands:
            return {}
        from out_of_scope import Libraries
        libs = Libraries(self.args.msvc_root, ['VC/lib/libcmt.lib', 'VC/lib/libcpmt.lib'])
        if self.level >= 4:
            return self.library_twins_3b2(libs, cands)
        out = {}
        for a, size in cands:
            orig = self.prog.read(a, size)
            for ls in libs.sections:
                if len(ls.data) != size or not all(ls.data[s:e] == orig[s:e] for s, e in ls.runs):
                    continue
                # every relocated field must reach code or data the same library member provides in the original
                member = libs.label(ls)
                ok = True
                for off, typ, key, val, addend in ls.relocs:
                    v = (a + off + 4 + self.prog.s32(a + off)) if typ == REL32 else self.prog.u32(a + off)
                    v &= 0xffffffff
                    if typ != REL32 and sv.region(v) in DATA_REGIONS:
                        continue
                    item = sv.scope_item(v)
                    if not item or item[2].get('provider') != member:
                        ok = False
                        break
                names = [n for n, v in ls.defs if v == 0]
                if ok and names:
                    out[a] = names[0]
                    break
        return out

    def library_twins_3b2(self, libs, cands):
        """Stage 3b2 keys the runtime's sections, so a twin's address needs a section of its own: one the inventory
        does not place elsewhere (0x00ece2f0's bytes are also stdexcpt.obj's ??1bad_cast at 0x00ec79ff, and those of
        thirty other destructors that store a vftable and call ~exception), in one of the original's members, whose
        relocated code reaches runtime code placed in the original (any member: ~exception is stdexcpt.obj's), and,
        among those, whose name a section of an original member references (frame.obj's throw info of
        bad_exception names ??1bad_exception, the twin there)."""
        sv = self.sv
        with open(os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'), encoding='utf-8') as f:
            originals = {m['member'].lower() for m in json.load(f)['library_members']}
        placed_ids = {it['section_id'] for s, e, it in sv.scope_items if it['cls'] == 'library'}
        referenced = set()
        for rel in ('VC/lib/libcmt.lib', 'VC/lib/libcpmt.lib'):
            lib = os.path.basename(rel)
            for member, obj in coff_lib.Archive(os.path.join(self.args.msvc_root, rel)).objects():
                if '%s(%s)' % (lib, coff_lib.basename(member).lower()) in originals:
                    referenced |= {obj.symbols[si].name for sec in obj.sections[1:] for off, si, typ in sec.relocs
                                   if si in obj.symbols and obj.symbols[si].storage == 2}
        out = {}
        for a, size in cands:
            orig = self.prog.read(a, size)
            found = []
            for ls in libs.sections:
                if len(ls.data) != size or not all(ls.data[s:e] == orig[s:e] for s, e in ls.runs):
                    continue
                ok = True
                for off, typ, key, val, addend in ls.relocs:
                    v = (a + off + 4 + self.prog.s32(a + off)) if typ == REL32 else self.prog.u32(a + off)
                    v &= 0xffffffff
                    if typ != REL32 and sv.region(v) in DATA_REGIONS:
                        continue
                    item = sv.scope_item(v)
                    if not item or item[2]['cls'] != 'library':
                        ok = False
                        break
                names = [n for n, v in ls.defs if v == 0]
                if ok and names and ls.id not in placed_ids and libs.label(ls).lower() in originals:
                    found.append((names[0] not in referenced, len(found), names[0]))
            if found:
                out[a] = min(found)[2]
        return out

    def owner_name(self, obj, si, a):
        """The external name of an owner's definition; a static one is promoted (renamed if its name is taken)."""
        if obj.storage_of(si) == 2:
            return obj.name_of(si)
        key = (obj.oid, si)
        if key not in self.promoted:
            name = obj.name_of(si)
            if name in self.taken:
                name = '%s$fnv%08x' % (name, a)
                obj.rename[si] = name
            obj.promote.add(si)
            self.taken.add(name)
            self.promoted[key] = name
        return self.promoted[key]

    def code_piece_owner(self, a):
        """(obj, section, symbol index) of the one owner of a verified code piece at original address a, or None.
        One owner per address: the original's linker folded identical EH, so one funclet and stub at 0x00eeb0f0 and
        one FuncInfo at 0x0113f3b0 serve 209 functions, while each unit compiles its own copy, verified at the same
        address (stage 3b1); the copies leave. The owner is, in this order: a verified piece of a listed function's
        own section or of its EH (the listed function itself at its own address), then standalone verified code the
        objects hold where the original has an unlisted piece (an adjustor thunk a verified vftable reaches, a static
        helper a listed function calls: stage 3b1, the objects' verified sections before islands); among copies the
        section with the most verified pieces, then the first linked, so that one section owns every piece of a
        folded span. None inside a listed function, and where the runtime or an import thunk owns the address."""
        cache = self.__dict__.setdefault('_piece_owner_cache', {})
        if a not in cache:
            best = None
            if not (a in self.sv.lib_code_at or a in self.lib_twin or a in self.sv.thunk_at or self.inside_listed(a)):
                for i, (obj, secn, si) in enumerate(self.piece_owner.get(a, ())):
                    parent = obj.assoc.get(secn, secn)
                    cs = obj.comdat_sym.get(parent)
                    if cs is None or obj.name_of(cs).endswith('$fnvdup%d' % obj.oid):
                        continue
                    if self.code_owner.get(self.def_address(obj, cs) or -1, (None,))[0] is obj:
                        tier = 2
                    elif parent == secn and obj.sym(si).value == 0 and self.def_address(obj, cs) is None:
                        tier = 1        # standalone: a COMDAT section of its own, verified from its start
                    else:
                        continue
                    rank = (tier, len(obj.places.get(secn, ())), -i)
                    if best is None or rank > best[0]:
                        best = (rank, (obj, secn, si))
            cache[a] = best[1] if best else None
        return cache[a]

    def inside_listed(self, a):
        """True when original address a lies inside a listed function, past its start."""
        i = bisect.bisect_right(self.code_starts, a) - 1
        if i < 0:
            return False
        start = self.code_starts[i]
        return start < a < start + self.code_owner[start][2]

    def canon(self, a, code_only=False, dry=False):
        """(name, addend) the link resolves to original address a, or None. dry: name generated code or storage
        without creating it yet (realize() does that for the names a kept section still references)."""
        sv = self.sv
        if a in sv.thunk_at:
            dll, imp = sv.thunk_at[a]
            rec = sv.imp_by_slot_name.get((dll.lower(), imp))
            if rec:
                return rec.symbol, 0
        if not code_only and a in sv.iat:
            return sv.import_symbols()[a], 0
        if a in sv.lib_code_at:
            return sv.lib_code_at[a], 0
        if a in self.lib_twin:
            return self.lib_twin[a], 0
        own = self.code_owner.get(a)
        if own:
            return self.owner_name(own[0], own[1], a), 0
        own = self.code_piece_owner(a)
        if own:
            return self.owner_name(own[0], own[2], a), 0
        region = sv.region(a)
        if region == 'text':
            item = sv.scope_item(a)
            if item and item[2]['cls'] == 'library':     # inside a runtime section: a public symbol of it + offset
                s, e, it = item
                pub = [(x, n) for x, n in sv.lib_code_at.items() if s <= x < e]
                if pub:
                    x, n = min(pub)
                    return n, a - x
                return None
            i = bisect.bisect_right(self.code_starts, a) - 1
            if i >= 0:
                start = self.code_starts[i]
                obj, si, size = self.code_owner[start]
                if start < a < start + size:
                    return self.owner_name(obj, si, start), a - start
            if self.islands is not None:
                if dry:
                    return (code_name(a), 0) if self.islands.item_at(a) else None
                name = self.islands.need(a, 'bound by an object')
                if name:
                    return name, 0
            return None
        if code_only or region not in DATA_REGIONS:
            return None
        if a in self.lib_data_at:       # the runtime's own variable (the loader writes __tls_index, say)
            return self.lib_data_at[a], 0
        g = self.generator
        if self.tls_island and self.tls_island[0] <= a < self.tls_island[1]:
            # a per-thread variable: its one storage in the original's template (plan_tls)
            return ('_fnv_data_%08x' % a, 0) if dry else (g.add_storage(a), 0)
        if a in self.moved_at:          # an external COMDAT variable given the original's layout (plan_layout)
            return self.moved_at[a], 0
        if a in getattr(self, 'vft_owner', ()):     # a vftable: its one storage with the original's extent
            if self.vft_owner[a]:
                return self.vft_owner[a], 0
            return ('_fnv_data_%08x' % a, 0) if dry else (g.add_storage(a), 0)
        if a in self.short_vft:         # every object's copy of this vftable is shorter than the original's
            if dry:
                return '_fnv_data_%08x' % a, 0
            if self.locator_before(a):  # its complete-object locator pointer: RTTI reads vftable[-1]
                g.add_storage(a - 4)    # (stage 3c1: a class without RTTI has none; the dword is the item before's)
            return g.add_storage(a), 0
        if self.inside_vft_run(a):      # a vftable inside a run (no RTTI): the original's bytes from there on
            self.vft_run_refs.add(a)
            return ('_fnv_data_%08x' % a, 0) if dry else (g.add_storage(a), 0)
        t = g.data_target(a)
        if t is not None:
            return t
        if a in self.storage_at:
            return self.storage_at[a], 0
        if dry:
            return '_fnv_data_%08x' % a, 0
        return g.add_storage(a), 0

    def plan_layout(self):
        """Writable variables (.data, .bss) an object defines at a known original address get the original's layout:
        the definition becomes a reference, and globals.obj provides the name at that address among its neighbours
        as the original has them. The decomp declares most global objects as stubs (GlobalObject_0040c150: 4 bytes
        where the original's object takes 12 to 28) and the matched constructors write the whole object, so laid out
        by the declarations each one overwrote its neighbours (a FloatSetting's name pointer: AddSettingKey then
        called _stricmp(NULL)). The same goes for a variable the decomp declares const where the original's is
        writable (BSAnimGroupSequence::ms_kRTTI: its initialiser constructs it).
        At an address of the original's read-only data a definition is kept only when its bytes are the original's
        (same_structure): a unit defines a writable zero `int DAT_010173f0` where the original has the constant
        basic_string::npos (0xffffffff), every unit's npos was unified onto it, and find_last_of returned 0 (the
        relink threw length_error parsing InterfaceShared.tai, launch 19). A variable stays in its object when it is
        a COMDAT or thread-local, or the original address is not data."""
        stats = collections.Counter()
        g = self.generator
        # (rules b and 3, A3 pass 3: a data item the build changed stays its object's, at its address or as a new piece,
        # never globals.obj's storage with your image's bytes: measured before, 1c's s_iLastState (5) became
        # globals.obj's with 4, and its two strings of another size globals.obj's with the original's text)
        changed = getattr(self, 'changed_item_syms', set())
        for name, ds in sorted(self.definitions().items()):
            if len(ds) != 1 or name in self.sv.libdefs:
                continue
            obj, si = ds[0]
            s = obj.sym(si)
            if obj.name_of(si) != name:     # a second public name of another definition
                continue
            if (obj.oid, si) in changed:
                stats['data items the build changed: left the object\'s (rules b and 3)'] += 1
                continue
            sec = obj.coff.sections[s.section]
            kind = section_kind(sec)
            if kind not in ('data', 'bss', 'rdata') or sec.is_comdat or s.aux:
                continue
            a = self.def_address(obj, si)
            if a is None or a in self.lib_data_at:
                continue
            region = self.sv.region(a)
            if region in ('rdata', 'const'):
                nxt = min([t.value for t in sec.symbols if t.value > s.value] or [len(sec.data or b'')])
                if kind != 'bss' and nxt > s.value and self.same_structure(sec, s.value, a, nxt - s.value):
                    continue
                obj.undefine.add(si)
                g.add_named(name, a)
                self.moved_names.add(name)
                if nxt > s.value:
                    self.moved_ends.add(a + nxt - s.value)
                stats['read-only data of other bytes than the original\'s (%s in the object)' % kind] += 1
                continue
            if region not in ('data', 'bss'):
                continue
            if kind == 'rdata':     # const in the decomp, written in the original (an NiRTTI its initialiser builds)
                kind = 'read-only'
            nxt = min([t.value for t in sec.symbols if t.value > s.value] or [len(sec.data)])
            obj.undefine.add(si)
            g.add_named(name, a)
            self.moved_names.add(name)
            self.moved_ends.add(a + nxt - s.value)
            stats['%s variables given the original layout' % kind] += 1
        # The same for static variables: a function-local static and its guard flag are statics of the object. The
        # audio manager is `static FUN_00ad90e0_shell sInstance` in FUN_00ad9060, an empty shell of 1 byte where the
        # original's object takes 0x188: its constructor wrote over the guard and its neighbours, and a sound thread
        # found the message pool empty (launch 27). The static becomes an external name (renamed if taken) that
        # globals.obj provides at its original address. (Each function-local static is a COMDAT section of its own;
        # a static is private to its object, so no other object's copy of that COMDAT can stand in for it.)
        # Rule 6 (R9, one storage per writable address): whatever section the decomp gives it, a const static included
        # (hkp3axissweep.cpp's `static const _sweepBias[4]` for a 32-byte item the original writes: 6 of 9 references
        # reached an island cut at the declaration's 16 bytes, the other 3 the object's const copy).
        for obj in self.objs:
            for s in list(obj.coff.symbols.values()):
                if s.storage != 3 or s.section <= 0 or s.aux or s.index in obj.undefine:
                    continue
                if (obj.oid, s.index) in changed:
                    stats['static data items the build changed: left the object\'s (rules b and 3)'] += 1
                    continue
                sec = obj.coff.sections[s.section]
                kind = section_kind(sec)
                if kind not in ('data', 'bss', 'rdata') or s.name == sec.name or s.name.startswith('$') or \
                        LITERAL.match(s.name):
                    continue
                a = self.def_address(obj, s.index)
                if a is None or a in self.lib_data_at:
                    continue
                nxt = min([t.value for t in sec.symbols if t.value > s.value] or [len(sec.data or b'')])
                if self.sv.region(a) in ('rdata', 'const'):
                    # Rule 7 (R6, read-only bytes): at an address of the original's read-only data a static stays only
                    # with the original's bytes, as an external does (launch 19). blk_00680000_od.cpp declares
                    # `static const float NEG_INFINITY_69B = -NI_INFINITY_69B;`, which VC9 initialises at run time
                    # through the object's own .CRT$XCU entry; the link runs the original's initialiser table and drops
                    # the objects' registrations, so the static stayed 0.0 and PathBounds read 0.0 where the original
                    # reads the constant -FLT_MAX (0x01015f5c)
                    if s.name.startswith(('__', '??_')) or sec.name.startswith('.xdata') or a in self.vft_owner or (
                            kind != 'bss' and nxt > s.value and self.same_structure(sec, s.value, a, nxt - s.value)):
                        continue
                    kind = 'read-only (other bytes than the original\'s, %s in the object)' % kind
                elif self.sv.region(a) not in ('data', 'bss'):
                    continue
                if sec.is_comdat:
                    # the symbol names its COMDAT section and must stay (LNK1143): the object's references to it
                    # are pointed at the name globals.obj provides instead, and the section is left to /OPT:REF
                    name = '%s$fnv%08x' % (s.name, a)
                    ext = obj.ext(name)
                    for secn, rsec in enumerate(obj.coff.sections):
                        if rsec is None or secn == 0:
                            continue
                        for n, (off, rsi, typ) in enumerate(rsec.relocs):
                            tgt = obj.redirect.get((secn, n), (rsi, 0))
                            if tgt[0] == s.index:
                                obj.redirect[(secn, n)] = (ext, tgt[1])
                else:
                    name = self.owner_name(obj, s.index, a)
                    obj.undefine.add(s.index)
                if name in self.moved_names:
                    continue
                g.add_named(name, a)
                self.moved_names.add(name)
                if nxt > s.value:
                    self.moved_ends.add(a + nxt - s.value)
                stats['static %s variables given the original layout' % kind] += 1
        # The same for an external variable in a COMDAT section, which neither loop above takes: the static of an
        # inline function a header unit defines, shared by every unit that inlines it. GetTaskletManager's
        # s_TaskletManager is declared 0x44 bytes where the original's BSWin32TaskletManager takes 0x878, its guard
        # flag sat inside it, and other functions' statics after it wrote a new handle over its job semaphore: the job
        # threads waited on the old one, never ran the navmesh tasks a cell load waits for, and `coc` hung (launch 54).
        # Every object's references to such a name go to a name globals.obj provides at its original address; the
        # COMDAT definitions stay, unreferenced, for /OPT:REF (an undefined COMDAT symbol gives LNK1143).
        # (Rule 6: a const COMDAT the original writes too, such as the two template instances' `static const NiPointer
        # kNull` of NiTObjectArray::Set at 0x012024f0, or a `const char str_011b1f3c[]` buffer; never a literal, which
        # every unit using the same text shares.)
        moved = {}
        for name, ds in sorted(self.definitions().items()):
            if name in self.moved_names or name in self.sv.libdefs or name.startswith('??_R') or LITERAL.match(name):
                continue                # (type descriptors are writable COMDATs too: the RTTI rules own them)
            addrs, ends, fits = set(), set(), True
            for obj, si in ds:
                s = obj.sym(si)
                sec = obj.coff.sections[s.section]
                if not sec.is_comdat or section_kind(sec) not in ('data', 'bss', 'rdata') or s.aux or \
                        obj.name_of(si) != name or (obj.oid, si) in changed:
                    fits = False
                    break
                a = self.def_address(obj, si)
                if a is not None:
                    addrs.add(a)
                    nxt = min([t.value for t in sec.symbols if t.value > s.value] or [len(sec.data or b'')])
                    if nxt > s.value:
                        ends.add(a + nxt - s.value)
            if not fits or len(addrs) != 1:
                continue
            a = addrs.pop()
            if a in self.lib_data_at:
                continue
            if self.sv.region(a) in ('rdata', 'const'):
                # (rule 7: a COMDAT at an address of the original's read-only data stays only with the original's
                # bytes in every object's copy: a unit's `const double DAT_010231d8 = 200.0` where the original reads
                # 256.0; never a vftable, which rule 2 owns)
                if name.startswith(('__', '??_')) or a in self.vft_owner or all(
                        section_kind(o.coff.sections[o.sym(i).section]) != 'bss' and self.same_structure(
                            o.coff.sections[o.sym(i).section], o.sym(i).value, a,
                            min([t.value for t in o.coff.sections[o.sym(i).section].symbols if t.value > o.sym(i).value]
                                or [len(o.coff.sections[o.sym(i).section].data or b'')]) - o.sym(i).value)
                        for o, i in ds):
                    continue
                stats['COMDAT constants at read-only addresses with other bytes: the original\'s'] += 1
            elif self.sv.region(a) not in ('data', 'bss'):
                continue
            moved[name] = '%s$fnv%08x' % (name, a)
            g.add_named(moved[name], a)
            self.moved_names.add(moved[name])
            self.moved_ends |= ends
            what = 'guard flags' if name.startswith('??_B') else \
                'function-local statics' if re.search(r'@\?[0-9A-P]+@?\?\?', name) else \
                'template static members' if '?$' in name else 'others'
            kind = self.sv.region(a)        # in the original: bss (zeros in globals.obj) or data (your image's bytes)
            stats['external COMDAT variables given the original layout: %s (%s)' % (what, kind)] += 1
            if kind == 'data':
                self.log('external COMDAT variable with your image\'s bytes: %s' % moved[name])
        for obj in self.objs:
            for secn, rsec in enumerate(obj.coff.sections):
                if rsec is None or secn == 0 or not rsec.relocs:
                    continue
                for n, (off, rsi, typ) in enumerate(rsec.relocs):
                    tgt = obj.redirect.get((secn, n), (rsi, 0))
                    new = moved.get(obj.name_of(tgt[0]))
                    if new:
                        obj.redirect[(secn, n)] = (obj.ext(new), tgt[1])
                        stats['references to them, pointed at the original layout'] += 1
        # (rule 6: nothing else reaches the COMDAT definitions left behind: an A1.4 alias onto one follows the moved
        # name, as ?DAT_011b1bd0@@3T__m128@@A onto magicQuad had kept the object's copy, and canon() answers the moved
        # name for its address, which code.obj's copies of atexit destructors bind through, as kNull's had)
        for k, v in list(g.aliases.items()):
            if v in moved:
                g.aliases[k] = moved[v]
                stats['A1.4 aliases following a moved COMDAT variable'] += 1
        names = set(moved.values())
        self.moved_at.update({int(r['address'], 16): r['name'] for r in g.storage if r['name'] in names})
        return stats

    def placement_false_ends(self):
        """Ends of object placements that are not ends of the original's item, because the object's bytes there are
        not the original's: a char array the decomp declares longer than the original's string (kBGSTerrainNodeFile-
        Label: 96 bytes for a 92-byte string the original follows with the next one), a vftable longer than the
        class's (7 slots where the original has 3 and then strings), a type descriptor of another class name. The
        generator ends no copy of the original there (it truncated setting names: AddSettingKey got no section)."""
        by_rel = {o.rel: o for o in self.objs}
        out = set()
        for a, size, name, external, where in self.sv.data_placements():
            obj = by_rel.get(where)
            if obj is None or not size or not name:
                continue
            s = next((s for s in obj.coff.by_name.get(name, ()) if s.section > 0), None)
            if s is None:
                continue
            sec = obj.coff.sections[s.section]
            if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA or not self.same_structure(sec, s.value, a, size):
                out.add(a + size)
        return out

    def original_prefix(self, name, a, off):
        """The item an object defines under name at original address a has the original's bytes (same_structure)
        from its start through offset off: a pointer to a + off may then be bound to name + off. A name the link
        provides from globals.obj instead (plan_layout) has the original's layout anyway."""
        if name in self.provided_by_globals or name in self.moved_names:
            return True
        key = (a, name)
        if key not in self.prefix_cache:
            n = None
            for obj in self.objs_by_rel.get(self.placed_in.get(key), ()):
                s = next((s for s in obj.coff.by_name.get(name, ()) if s.section > 0), None)
                if s is None:
                    continue
                sec = obj.coff.sections[s.section]
                n = 0 if sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA or not sec.data else \
                    self.structure_prefix(sec, s.value, a, len(sec.data) - s.value)
                break
            self.prefix_cache[key] = n
        n = self.prefix_cache[key]
        return n is None or n > off

    def original_whole(self, name, a):
        """The item an object defines under name at original address a has the original's bytes (same_structure)
        over the whole of the original's item there (to the next address anything points at)."""
        key = ('whole', a, name)
        if key not in self.prefix_cache:
            ok = True
            for obj in self.objs_by_rel.get(self.placed_in.get((a, name)), ()):
                s = next((s for s in obj.coff.by_name.get(name, ()) if s.section > 0), None)
                if s is None:
                    continue
                sec = obj.coff.sections[s.section]
                extent = max(self.generator.next_boundary(a, fine=True) - a, 1)
                have = len(sec.data or b'') - s.value
                ok = have >= extent and self.structure_prefix(sec, s.value, a, extent) >= extent
                break
            self.prefix_cache[key] = ok
        return self.prefix_cache[key]

    def structure_prefix(self, sec, off, a, size):
        """How many leading bytes of the section's [off, off+size) have the original's structure at a, as
        same_structure() judges it."""
        orig = None
        while size > 0 and orig is None:
            orig = self.prog.read(a, size)
            size = size if orig is not None else size // 2
        if not orig:
            return 0
        size = min(size, len(orig))
        relocated = {o - off: typ for o, si, typ in sec.relocs if off <= o < off + size}
        sites = self.prog.site_set
        skip = getattr(self, 'changed_spans_by_sec', {}).get(id(sec), ())     # (rule b: a changed item's bytes)
        i = 0
        while i < size:
            if skip and any(lo <= off + i < hi for lo, hi in skip):
                i += 1
                continue
            if i in relocated:
                if relocated[i] != DIR32 or (a + i) not in sites:
                    return i
                i += 4
                continue
            if (a + i) in sites or sec.data[off + i] != orig[i]:
                return i
            i += 1
        return size

    def same_structure(self, sec, off, a, size):
        """The section's bytes [off, off+size) are the original's at a: a relocated field where the original has a
        pointer, the same bytes everywhere else."""
        orig = self.prog.read(a, size)
        if orig is None or off + size > len(sec.data):
            return False
        relocated = {o - off: typ for o, si, typ in sec.relocs if off <= o < off + size}
        sites = self.prog.site_set
        skip = getattr(self, 'changed_spans_by_sec', {}).get(id(sec), ())     # (rule b: a changed item's bytes)
        i = 0
        while i < size:
            if skip and any(lo <= off + i < hi for lo, hi in skip):
                i += 1
                continue
            if i in relocated:
                if relocated[i] != DIR32 or (a + i) not in sites:
                    return False
                i += 4
                continue
            if (a + i) in sites or sec.data[off + i] != orig[i]:
                return False
            i += 1
        return True

    def inside_vft_run(self, a):
        i = bisect.bisect_right(self.vft_run_starts, a) - 1
        return i >= 0 and self.vft_runs[i][0] < a < self.vft_runs[i][1]

    def realize(self, names):
        """Create the generated code and storage behind planned names that are still referenced."""
        made = 0
        for name in names:
            m = GENERATED.match(name)
            if not m:
                continue
            a = int(m.group(2), 16)
            if m.group(1) == 'code':
                if self.islands is not None and self.islands.need(a, 'bound by an object'):
                    made += 1
            else:
                # (slot -1 of a vftable: its locator where the original has one; stage 3c1: a class without RTTI has
                # none, and a storage name there, inside the item before, ended that item early in the checks' view)
                if (a in self.short_vft or a in self.fake_vftables) and self.locator_before(a):
                    self.generator.add_storage(a - 4)
                self.generator.add_storage(a)
                made += 1
        return made

    # -- where sections are in the original ---------------------------------------------------------------------------
    def place_sections(self):
        """Each section piece whose original address is known: listed functions, placed data, and what their
        relocations reach in the same object (EH tables, funclets, throw infos), checked byte for byte. A listed
        function whose bytes are not the original's (a modified build's changed function) is placed, not verified."""
        prog, sv = self.prog, self.sv
        stats = collections.Counter()
        self.changed_functions = []     # (a modified build) listed functions whose bytes are not the original's
        self.changed_at = {}
        self.in_place = {}              # (A3 pass 4, Part B) (oid, section) -> the shape test's row: changed in place
        self.in_place_declined = []     # ... the in-place functions whose EH takes an unmeasured branch: appended instead
        self.in_place_eh_places = set()  # ... (oid, section, start, end) of their EH code pieces of the original's shape
        self.changed_data_pieces = []   # (a modified build) data items whose bytes are not the original's (rule b)
        self.changed_spans_by_sec = {}  # ... their spans by section (id): same_structure and structure_prefix skip them
        self.piece_owner = collections.defaultdict(list)   # code address -> [(obj, section, symbol)] placed there
        self.data_starts = {p[0] for p in sv.data_placements()}
        self.data_cut = collections.defaultdict(list)     # (oid, section) -> [(from, to)] past the original item
        # Where items of the original's data start: placed variables and records, the complete-object locator
        # pointer before each vftable, and every address a relocated pointer of the image holds.
        starts = set(self.data_starts)
        starts |= {a - 4 for a, size, name, external, where in sv.data_placements() if name and name.startswith('??_7')}
        starts |= {v for v in prog.refs if sv.region(v) in DATA_REGIONS}
        self.item_starts = sorted(starts)
        self.vft_cut = {}               # (oid, section) -> offset where the original's vftable ends
        for obj in self.objs:
            coff = obj.coff
            work = []
            for name, (a, size) in obj.listed.items():
                for d in coff.by_name.get(name, []):
                    if d.section <= 0:
                        continue
                    if self.changed_function(coff.sections[d.section], d.value, size, a):
                        # (the rule for a modified build, 4: a changed function is still an owner, keyed at its
                        # original address, but its place is not verified. Past its first changed byte the original's
                        # bytes at the same offsets are other instructions: their pointers would bind its relocations
                        # to other targets, and plan_fields would write the original's fields into its code (A3's
                        # change 1: 18 writes and 14 targets at no address). Its relocations bind by name, as code at
                        # no verified place does, and no piece is placed by following its pointers)
                        obj.places[d.section].append((d.value, d.value + size, a, False))
                        self.changed_functions.append(dict(object=obj.rel, address=hx(a), symbol=name, recipe_size=size,
                                                           section_bytes=len(coff.sections[d.section].data)))
                        self.changed_at[(obj.oid, d.section)] = (a, size, d.index)
                        stats["listed functions whose bytes are not the original's (changed): placed, not verified"] += 1
                        # (A3 pass 4, Part B: of the original's shape, it stays at its address: no hold, nothing
                        # appended; still not verified, its references bound as its plain piece binds them, by name
                        # where the edit made them: bind_as_plain)
                        shape = self.shape_test(coff.sections[d.section], d.value, size, a) \
                            if self.args.in_place == 'auto' else None
                        if shape is not None:
                            self.in_place[(obj.oid, d.section)] = dict(shape, object=obj.rel, address=hx(a),
                                                                       symbol=name, size=size)
                            self.changed_functions[-1]['in_place'] = True
                            stats["... of them of the original's shape: in place (Part B)"] += 1
                        continue
                    work.append((d.section, d.value, d.value + size, a, True, None))
            for s in coff.symbols.values():
                if s.section <= 0 or s.storage not in (2, 3) or s.name == coff.sections[s.section].name:
                    continue
                sec = coff.sections[s.section]
                if kind_of_section(sec) == 'code' or s.name in obj.listed or LITERAL.match(s.name):
                    continue
                a = self.def_address(obj, s.index) if s.storage == 2 else obj.umap.get(s.name)
                if a is not None:
                    end = None
                    if s.name.startswith('??_7'):       # a vftable reaches only as far as the original's
                        later = [x.value for x in sec.symbols if x.value > s.value]
                        size = (min(later) if later else len(sec.data)) - s.value
                        n = self.vftable_extent(a, size)
                        end = s.value + n
                        if n < size:
                            self.vft_cut[(obj.oid, s.section)] = end
                    work.append((s.section, s.value, end, a, False, s))
            seen = set()
            while work:
                secn, start, end, a, verified, named = work.pop()
                if (secn, start) in seen:
                    continue
                sec = coff.sections[secn]
                if end is None:     # (a label, $LN33 inside a funclet, starts no piece: storage class 6)
                    later = [x.value for x in sec.symbols if x.value > start and x.storage != LABEL]
                    end = min(later) if later else len(sec.data)
                    if not sec.is_code:     # the image holds this data only up to the next item the original has:
                        i = bisect.bisect_right(self.item_starts, a)   # a longer decomp table must not take the
                        if i < len(self.item_starts) and start + self.item_starts[i] - a < end:   # next item's
                            self.data_cut[(obj.oid, secn)].append((start + self.item_starts[i] - a, end))   # pointers
                            end = start + self.item_starts[i] - a
                if not verified:
                    ch = self.changed_item(obj, sec, named, start, a) if named is not None else None
                    if ch is not None:
                        # (rules b and 3, A3 passes 2 and 3: a variable the recipe places by its name whose bytes or
                        # extent differ from the same unit's plain object is a change of the build, judged before its
                        # bytes are compared with the original's, since a longer item may begin with them. Of the plain
                        # extent or shorter, it is placed at its address, not verified, under both policies; longer, it
                        # is a new piece and its original extent is held by fill. Nothing is followed from it. None in
                        # the unmodified build: each object is its own reference)
                        seen.add((secn, start))
                        self.place_changed_item(obj, secn, sec, named, start, end, a, ch, stats)
                        continue
                    verified = self.piece_matches(sec, start, end, a)
                    if not verified:
                        stats['pieces that differ'] += 1
                        continue
                    if sec.is_code and self.ends_inside_an_item(a, end - start):
                        # a code piece is the original's item only as a whole: a unit's 10-byte atexit destructor
                        # matched the first 10 bytes of the 26-byte function at 0x00fdcc30 (stage 3b1)
                        stats['code pieces that end inside the original\'s item there'] += 1
                        continue
                seen.add((secn, start))
                obj.places[secn].append((start, end, a, True))
                stats['pieces placed'] += 1
                if sec.is_code:     # an EH funclet or handler stub, say: it can own a code address
                    at_start = [x for x in sec.symbols if x.value == start and x.storage in (2, 3)]
                    if at_start:
                        self.piece_owner[a].append((obj, secn, max(at_start, key=lambda x: x.storage).index))
                # follow absolute pointers from this piece to other pieces of the object
                for off, si, typ in sec.relocs:
                    if typ != DIR32 or not start <= off < end:
                        continue
                    t = coff.symbols.get(si)
                    if t is None or t.section <= 0 or LITERAL.match(t.name):
                        continue
                    p = a + off - start
                    if p not in prog.site_set:
                        continue
                    addend, = struct.unpack_from('<I', sec.data, off)
                    at = (prog.u32(p) - addend) & 0xffffffff          # where the target symbol is
                    tsec = coff.sections[t.section]
                    region = sv.region(at)
                    want = 'text' if kind_of_section(tsec) == 'code' else None
                    if (want and region != want) or (not want and region not in DATA_REGIONS):
                        continue
                    if t.name == tsec.name:     # a section symbol: at is the section's start; place the piece
                        cuts = sorted({0, len(tsec.data)} | {x.value for x in tsec.symbols     # holding the addend
                                                              if x.storage != LABEL})
                        i = bisect.bisect_right(cuts, addend) - 1
                        if 0 <= i < len(cuts) - 1:
                            work.append((t.section, cuts[i], cuts[i + 1], at + cuts[i], False, None))
                    elif t.name in obj.listed and obj.listed[t.name][0] != at:
                        # a listed function stands at its listed address only. A pointer of the original that leads
                        # elsewhere names another function of the same bytes: upstream's #32 swapped the names of the
                        # identical 0x00431a70 and 0x00431b10, so ExtraGlobal's vftable names the one listed at
                        # 0x00431b10 where the original's slot holds 0x00431a70. Followed, it placed that section at
                        # 0x00431a70 first (the work list pops the data before the listed functions) and its own
                        # place was then skipped as seen: two sections keyed 0x00431a70, all of .text after it 16
                        # bytes early. plan_bindings binds the slot to the owner of the original's target instead
                        stats['pointers to a listed function at another address: not followed'] += 1
                    else:
                        work.append((t.section, t.value, None, at, False, None))
            # stage 3b1: in an EH section whose verified pieces stand at one base, a piece no verified table reached
            # (the unit's FuncInfo differs, so the original's copy replaces it and points at the original's funclets)
            # is the original's piece at that base where the inventory's item starts there and the bytes match:
            # hkpworldoperationutil.obj's six funclets of ??1FUN_00c6aca0 at 0x00f30a90, which islands had copied
            for secn in list(obj.places):
                sec = coff.sections[secn]
                bases = {a - s for s, e, a, ok in obj.places[secn]}
                if not sec.is_code or secn not in obj.assoc or len(bases) != 1:
                    continue
                base = next(iter(bases))
                have = {s for s, e, a, ok in obj.places[secn]}
                cuts = sorted({0, len(sec.data)} | {x.value for x in sec.symbols if x.value < len(sec.data)
                                                     and x.storage != LABEL})
                for lo, hi in zip(cuts, cuts[1:]):
                    a = base + lo
                    item = sv.scope_item(a)
                    if lo in have or not item or item[0] != a or item[2]['cls'] != 'eh' or \
                            self.ends_inside_an_item(a, hi - lo) or not self.piece_matches(sec, lo, hi, a):
                        continue
                    obj.places[secn].append((lo, hi, a, True))
                    stats['EH pieces placed at their section\'s base by the inventory\'s item'] += 1
                    at_start = [x for x in sec.symbols if x.value == lo and x.storage in (2, 3)]
                    if at_start:
                        self.piece_owner[a].append((obj, secn, max(at_start, key=lambda x: x.storage).index))
            for secn in obj.places:
                obj.places[secn].sort()
        return stats

    ANON = re.compile(r'\?A0x[0-9a-f]{8}')      # an anonymous namespace's per-compile hash in a decorated name

    @staticmethod
    def item_signature(coff, sec, value, norm):
        """(extent, bytes or None for uninitialised data, relocations [(offset in the item, type, target name)]) of the
        item a data symbol at `value` of `sec` starts: its extent to the section's next symbol or its end (labels
        aside), names normalised by `norm`."""
        later = [x.value for x in sec.symbols if x.value > value and x.storage != LABEL]
        ext = (min(later) if later else len(sec.data)) - value
        if kind_of_section(sec) == 'bss':       # (coff_lib gives uninitialised data zeros: no bytes to compare)
            return ext, None, ()
        rel = tuple(sorted((off - value, typ, norm(coff.symbols[si].name) if si in coff.symbols else '#%d' % si)
                           for off, si, typ in sec.relocs if value <= off < value + ext))
        return ext, bytes(sec.data[value:value + ext]), rel

    @staticmethod
    def data_symbols(coff, norm):
        """{(normalised name, k): symbol} of an object's named data symbols, k counting the symbols of that name in the
        symbol table's order: a unit can define two statics of one name (bartermenu.cpp's two s_szNumBartered)."""
        out, seen = {}, collections.Counter()
        for s in sorted(coff.symbols.values(), key=lambda x: x.index):
            if s.section <= 0 or s.storage not in (2, 3) or s.section >= len(coff.sections):
                continue
            sec = coff.sections[s.section]
            if s.name == sec.name or kind_of_section(sec) == 'code':
                continue
            n = norm(s.name)
            out[(n, seen[n])] = s
            seen[n] += 1
        return out

    def plain_index(self, obj):
        """{(normalised name, k): item_signature} of the named data items of the plain object of obj's unit
        (--plain-objs, the same relative path), or None where there is none; and {symbol index: (name, k)} of obj's own
        named data symbols, to look them up. Read once per object, kept compact."""
        cache = self.__dict__.setdefault('_plain_index', {})
        if obj.oid not in cache:
            path = os.path.join(self.args.plain_objs, obj.rel)
            norm = lambda n: self.ANON.sub('?A0x', n)
            idx = None
            if os.path.exists(path):
                with open(path, 'rb') as f:
                    c = coff_lib.CoffObject(f.read(), obj.rel)
                idx = {key: self.item_signature(c, c.sections[s.section], s.value, norm)
                       for key, s in self.data_symbols(c, norm).items()}
            mine = {s.index: key for key, s in self.data_symbols(obj.coff, norm).items()}
            cache[obj.oid] = (idx, mine)
        return cache[obj.oid]

    def changed_item(self, obj, sec, s, start, a):
        """Rules b and 3 (A3 passes 2 and 3, the manager's G1 of pass 3): a named data item (s at original address a;
        place_sections' name loop), not an RTTI record, a vftable or a literal, is a change of the build when its bytes,
        its relocations or its extent differ from the same symbol in the plain object of the same unit (--plain-objs: the
        same recipe without the patches). An item equal to the plain object's is not, even where it differs from your
        image (the decomp's own differences, gNiPoint3StartupSrc's 68 bytes for 72): it stays as the plain build has it.
        Pass 2's rule b compared the item's extent with the original's next known item in your image, which missed a
        4-byte variable whose next known neighbour is 12 bytes on (s_iLastState, 1c). None, or dict(rule: 'same size' (the
        plain extent), 'smaller' (another extent, within the original's at a), 'larger' (past it), ext, plain_ext,
        orig: the original's extent at a, the plain extent cut at your image's next known item). None in the unmodified
        build: each object is its own reference (and --objs equal to --plain-objs skips the comparison)."""
        if getattr(self, 'plain_is_self', None) is None:
            self.plain_is_self = os.path.normcase(os.path.abspath(self.args.objs)) == \
                os.path.normcase(os.path.abspath(self.args.plain_objs))
        if self.plain_is_self or kind_of_section(sec) == 'code' or s.name.startswith(('??_R', '??_7')) or \
                LITERAL.match(s.name):
            return None
        idx, keys = self.plain_index(obj)
        norm = lambda n: self.ANON.sub('?A0x', n)
        ref = idx.get(keys.get(s.index)) if idx else None
        if ref is None:
            return None
        mine = self.item_signature(obj.coff, sec, start, norm)
        if mine == ref:
            return None
        ext, pext = mine[0], ref[0]
        i = bisect.bisect_right(self.item_starts, a)
        nxt = self.item_starts[i] - a if i < len(self.item_starts) else pext
        orig = min(pext, nxt)
        rule = 'same size' if ext == pext else 'smaller' if ext <= orig else 'larger'
        return dict(rule=rule, ext=ext, plain_ext=pext, orig=orig)

    def place_changed_item(self, obj, secn, sec, s, start, end, a, ch, stats):
        """A changed data item (changed_item), placed. Of the plain extent (rule b) or within the original's (rule 3,
        smaller): at its address, not verified, under both policies (its span is skipped by same_structure and
        structure_prefix, so its section keeps its plain shape), the rest of a smaller item's original extent held by
        zeros (data_fills), so that no island puts your image's bytes back. Larger (rule 3): a new piece of its kind,
        split out of its section (new_spans: read-only .idata$~ or .xdata$x~, writable .fnvd$~, uninitialised
        .bss$G~), its original extent held by fill under the plain key, under both policies (grow moves code only, never
        a keyed data piece); every reference to its original extent binds to it plus the offset (moved_item_at, for
        other objects and the generated data; its own object's reach its symbol). plan_layout leaves every changed item
        the object's (changed_item_syms). Returns nothing; rows in changed_data_pieces."""
        ext, orig = ch['ext'], ch['orig']
        kind = 'bss' if kind_of_section(sec) == 'bss' else 'writable' if sec.flags & SCN_MEM_WRITE else 'read-only'
        self.__dict__.setdefault('changed_item_syms', set()).add((obj.oid, s.index))
        row = dict(object=obj.rel, section=secn, symbol=s.name, address=hx(a), bytes=ext, plain_bytes=ch['plain_ext'],
                   original_extent=orig, rule=ch['rule'], kind=kind)
        fill = None
        if ch['rule'] == 'larger':
            self.__dict__.setdefault('new_spans', collections.defaultdict(set))[(obj.oid, secn)].add(
                (start, start + ext, kind))
            self.__dict__.setdefault('moved_items', []).append(dict(obj=obj, symbol=s.index, start=a, end=a + orig))
            row['name'] = self.owner_name(obj, s.index, a)  # (a public name: the map names its new place)
            # (its bytes past the original's extent are its own, not a decomp table's excess: no cut, no trap)
            cuts = self.data_cut.get((obj.oid, secn))
            if cuts:
                self.data_cut[(obj.oid, secn)] = [(lo, hi) for lo, hi in cuts if not start <= lo < start + ext]
            fill = (a, orig)
        else:
            span = min(ext, end - start) if ch['rule'] == 'same size' else ext
            obj.places[secn].append((start, start + span, a, False))
            self.changed_spans_by_sec.setdefault(id(sec), []).append((start, start + span))
            if ch['rule'] == 'smaller' and span < orig:
                fill = (a + span, orig - span)
        if fill:
            self.__dict__.setdefault('data_fills', []).append(dict(address=fill[0], size=fill[1], kind=kind,
                                                                    item=hx(a)))
            row['fill'] = [hx(fill[0]), fill[1]]
        self.changed_data_pieces.append(row)
        stats["data items changed by the build (rules b and 3): %s" % ch['rule']] += 1

    def moved_item_at(self, v):
        """(name, offset) of the changed data item larger than its original extent (rule 3) whose original extent holds
        original address v, or None: every reference there binds to the item's new place."""
        for m in getattr(self, 'moved_items', ()):
            if m['start'] <= v < m['end']:
                return self.owner_name(m['obj'], m['symbol'], m['start']), v - m['start']
        return None

    def data_fill_spans(self):
        """[(start, end)] of the fills that hold changed data items' original extents (rule 3)."""
        return [(f['address'], f['address'] + f['size']) for f in getattr(self, 'data_fills', ())]

    def changed_data_records(self):
        """The changed data items (rule b) with the data key that holds each, for tools/out/link_keys.json and link.json."""
        rows = []
        for d in getattr(self, 'changed_data_pieces', ()):
            a = int(d['address'], 16)
            key = next((k for s, e, al, k, p, kd, w in getattr(self, 'data_key_rows', ()) if s <= a < e), None)
            rows.append(dict(d, key=key))
        return rows

    def ends_inside_an_item(self, a, n):
        """True when n bytes from original address a end strictly inside the inventory's item that holds a (a piece
        that is only a prefix of the original's code there)."""
        item = self.sv.scope_item(a)
        return bool(item) and a + n < item[1]

    def vftable_extent(self, a, size):
        """Bytes of the original's vftable at a, at most size: slots run while they hold relocated pointers into
        code and no other known item starts (a decomp vftable can be longer than the original's)."""
        n = 0
        while n < size:
            p = a + n
            if (n and p in self.data_starts) or p not in self.prog.site_set:
                break
            if self.sv.region(self.prog.u32(p)) != 'text':
                break
            n += 4
        return n

    def locator_before(self, a):
        """The complete-object locator the original keeps at slot -1 of a vftable starting at a (a relocated pointer
        to a record in .rdata whose signature is 0 and whose descriptor and hierarchy fields are relocated, before a
        pointer into code), or None: a class the original compiled without RTTI, or no vftable."""
        prog, sv = self.prog, self.sv
        if (a - 4) not in prog.site_set or a not in prog.site_set:
            return None
        col = prog.u32(a - 4)
        if sv.region(prog.u32(a)) != 'text' or sv.region(col) != 'rdata' or prog.u32(col) != 0:
            return None
        return col if (col + 12) in prog.site_set and (col + 16) in prog.site_set else None

    def vft_identity(self):
        """Rule 2 (vftable identity): one storage per original vftable, with the original's extent.

        The matcher masks relocated fields, so a unit may store anything at a vftable's address: its own static
        (hkpBvTreeStreamAgent's deleting destructor stores `static void* g_vtblAgent[4]`, 4 of 14 slots, 73 times in
        one play, W6), a 1-slot vftable of a class the decomp invents (??_7Iface3@@6B@ for hkpEntityListener's 6
        slots), one name units give four classes (??_7SpawnedBase@@6B@), an alias onto a literal whose bytes spell the
        first slot's address ("@\\nT"). The launch-57 rule replaced a vftable only where every object's copy was
        short, and reached references by name, not a unit's references to its own static. Now every vftable start of
        the original (a class with RTTI: a locator at slot -1; a ??_7 name; a short vftable) has one owner: an object's
        definition placed there that holds the whole run, else globals.obj's copy of the original's (its locator slot
        included, Globals.build). The run is measured from the image: relocated pointers into code, up to the next
        vftable start, never cut at a slot a unit names. Every reference whose original target is such a start binds
        to the owner unless it already names a complete copy there (canon, unify, bind_static_vftable)."""
        sv, prog = self.sv, self.prog
        rtti = {s + 4 for s in prog.sites if sv.region(s) == 'rdata' and self.locator_before(s + 4)}
        placements = sv.data_placements()
        named = {a for a, size, name, external, where in placements if name and name.startswith('??_7')}
        starts = rtti | named | set(self.short_vft)
        placed = collections.defaultdict(list)
        for a, size, name, external, where in placements:
            if a in starts and external and name and not LITERAL.match(name):
                placed[a].append((size, name))
        self.vft_starts, self.vft_extent_at, self.vft_whole, self.vft_owner = starts, {}, {}, {}
        stats = collections.Counter()
        for a in sorted(starts):
            n = 0
            while (a + n) in prog.site_set and sv.region(prog.u32(a + n)) == 'text' and (not n or a + n not in starts):
                n += 4
            if n < 4:
                continue
            self.vft_extent_at[a] = n
            whole = sorted((size, name) for size, name in placed[a] if size >= n)
            owner = whole[-1][1] if whole else self.storage_at.get(a)
            self.vft_owner[a] = owner
            self.vft_whole[a] = {name for size, name in whole} | ({owner} if owner else set()) | {'_fnv_data_%08x' % a}
            stats['vftables of the original'] += 1
            stats['owned by an object\'s complete copy' if whole else 'owned by the original\'s copy'] += 1
        stats['of them with RTTI (a locator at slot -1)'] = len(rtti & set(self.vft_owner))
        return stats

    def unsurvey_changed_functions(self, sv, objs):
        """The rule for a modified build, 4, for the A1.4 survey: it asks of every DIR32 reference a listed function
        makes to an undefined name whether the original relocates that site, reading the function's offsets as the
        original's, and a name that no relocated site references is a constant, an absolute symbol (Survey, its sites
        and classify). A changed function's offsets past its first changed byte are not the original's, so its
        references are evidence of nothing (A3's change 1: the four Settings only the changed function names would
        have become absolute symbols, their references without a base relocation). The survey leaves them out of its
        count itself (undefined_symbols.Survey, with changed_function: one test, shared), so tools/undefined_symbols.py
        run on its own classifies as the link does. Returns the counts it left out; none in the unmodified build."""
        return dict(sv.changed)

    def eh_tables(self, fi):
        """([(start, end)] of the original's EH tables a FuncInfo at fi names: itself, its unwind map, its try map, each
        try block's handler array and its IP-to-state map, merged where they touch; [the funclet addresses they name:
        each unwind action, each catch handler]), or None when fi holds no FuncInfo (its magic)."""
        u = self.prog.u32
        n = {0x19930520: 28, 0x19930521: 32, 0x19930522: 36}.get(u(fi))
        if n is None:
            return None
        spans, funclets = [(fi, fi + n)], []
        states, unwind = u(fi + 4), u(fi + 8)
        if states and unwind:
            spans.append((unwind, unwind + 8 * states))
            funclets += [u(unwind + 8 * k + 4) for k in range(states)]
        tries, trymap = u(fi + 12), u(fi + 16)
        if tries and trymap:
            spans.append((trymap, trymap + 20 * tries))
            for k in range(tries):
                catches, handlers = u(trymap + 20 * k + 12), u(trymap + 20 * k + 16)
                if catches and handlers:
                    spans.append((handlers, handlers + 16 * catches))
                    funclets += [u(handlers + 16 * j + 12) for j in range(catches)]
        ips, ipmap = u(fi + 20), u(fi + 24)
        if ips and ipmap:
            spans.append((ipmap, ipmap + 8 * ips))
        merged = []
        for s, e in sorted(spans):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        return [tuple(m) for m in merged], [f for f in funclets if f]

    def plan_changed_eh(self):
        """Rule a (A3 pass 2, Part B): a changed function's EH pieces are changed with it. Its sections' associative EH
        sections (funclets and handler stub, its unwind map and FuncInfo) are new pieces, keyed whole after every
        original piece (plan_keys, plan_data_keys: .text$~, and .idata$~ or .xdata$x~). The original's EH pieces of the
        function are found from the original's own code: the handler stub its prologue pushes (a relocated dword of
        the function naming the start of an EH item of the inventory), the FuncInfo the stub loads (its relocated
        dword into the EH tables' group x), and from the FuncInfo the unwind map, the try map and its handler arrays
        and the funclets they name (eh_tables; code: the inventory's EH item at each). Their extents are never islands
        (identity_islands, Globals.hole_starts: no byte of your image is copied for a changed function's EH); they are
        held by fill under the plain build's keys (plan_keys, plan_data_keys, code.obj's fills): under --placement
        append all of them, under grow the tables only (grow moves code, never data: the tables after a gap would stand
        off their original addresses modulo 16, which the alignment gate refuses). A stub or FuncInfo that another function
        uses too is the original's folded EH (one funclet and stub at 0x00eeb0f0 and one FuncInfo at 0x0113f3b0 serve
        209 functions): not the function's own, left as it is. A3 pass 4 (K1): the recipe's EH tails of the function
        (`eh_tails` with it as parent) are its own EH code as the inventory's EH items are, held whole. Returns counts;
        self.changed_eh lists the rows."""
        stats = collections.Counter()
        self.changed_eh, self.changed_eh_code, self.changed_eh_data = [], [], []
        self.changed_eh_sections = set()
        if not self.changed_at:
            return stats
        prog, sv = self.prog, self.sv
        uses = collections.Counter(prog.u32(p) for p in prog.sites)     # relocated dwords naming each address
        x = next(((lo, hi) for lo, hi, g in self.data_groups() if g == 'x'), None)
        # (A3 pass 4, K1: a function's EH code the recipe lists as its EH tail, `eh_tails` with the function as parent,
        # is its own EH, as an EH item of the inventory is: 13 of S1's changed functions have nothing else. Unheld, the
        # original's tables there became an island of globals.obj whose pointers asked for the tail's funclets as code
        # islands after the islands' last close: gen_code's KeyError, and the image's bytes back at those addresses)
        tails = collections.defaultdict(list)
        for u in self.units:
            for t in u.get('eh_tails', []):
                s = int(t['address'], 16)
                tails[int(t['parent'], 16)].append((s, s + t['size']))

        def eh_code(v, own):
            """The original's EH code extent that holds v: an EH item of the inventory starting at v, or one of the
            function's own recipe tails holding v (whole); None when neither does."""
            it = sv.scope_item(v)
            if it and it[0] == v and it[2]['cls'] == 'eh':
                return it[0], it[1]
            return next(((s, e) for s, e in own if s <= v < e), None)
        for (oid, secn), (a, size, si) in sorted(self.changed_at.items()):
            obj = self.objs_by_oid[oid]
            if (oid, secn) in self.in_place:
                # (A3 pass 4, Part B: an in-place function's own EH stays at its address when every piece of it is
                # placed there, verified or a code piece of the original's shape. On the original's folded EH (a shared
                # stub) it keeps that EH, its push bound as its plain site (bind_as_plain), its own EH sections dead as
                # in the plain build, only when its edited EH is the original's: prove_eh on the edited object, as K6
                # proves the plain one. Any other case is declined (the manager's G2 answer (a): no unmeasured branch):
                # the function leaves the in-place set and is placed as any changed function, below)
                stub = next((v for v in map(prog.u32, prog.sites_in(a, a + size)) if eh_code(v, tails.get(a, []))),
                            None)
                declined = None
                if stub is not None and uses[stub] > 1:
                    proved, bad = self.prove_eh(obj.coff, secn, a)
                    if not bad:
                        self.in_place[(oid, secn)]['eh'] = "folded: the original's shared EH at %s, the push bound as " \
                                                           "its plain site; its edited EH the original's (%d pieces)" % (
                                                               hx(stub), len(proved))
                        stats['in-place functions on the folded EH (its edited EH the original\'s)'] += 1
                        continue
                    declined = "on the original's folded EH, its edited EH not the original's: %s" % ('; '.join(
                        '%s: %s' % b for b in bad[:2]))
                else:
                    pieces, reached = self.place_in_place_eh(obj, secn, a)
                    if not reached:
                        declined = 'an EH piece neither verified nor of the original\'s shape'
                    elif any(how == "a table of its plain piece's size" for s, lo, hi, pa, ok, how in pieces):
                        declined = 'an EH table not verified (of its plain piece\'s size: a branch no build measured)'
                if declined:
                    row = self.in_place.pop((oid, secn))
                    self.in_place_declined.append(dict(object=row['object'], address=row['address'],
                                                       symbol=row['symbol'], why=declined))
                    for cf in self.changed_functions:
                        if cf['object'] == obj.rel and cf['address'] == hx(a):
                            cf.pop('in_place', None)
                    stats['in place declined (its EH takes a branch no build measured): appended as any changed '
                          'function'] += 1
                else:
                    self.in_place[(oid, secn)]['eh'] = 'none of its own' if not pieces else \
                        'in place: %s' % dict(collections.Counter(how for s, lo, hi, pa, ok, how in pieces))
                    for s, lo, hi, pa, ok, how in pieces:
                        obj.places[s].append((lo, hi, pa, ok))
                        obj.places[s].sort()
                        if not ok and obj.coff.sections[s].is_code:     # (a code piece of the original's shape: placed
                            self.in_place_eh_places.add((obj.oid, s, lo, hi))   # at its address, split_plan keys it)
                        if not ok and not obj.coff.sections[s].is_code:     # (a table placed by its size: as rule
                            self.changed_spans_by_sec.setdefault(id(obj.coff.sections[s]), []).append((lo, hi))  # b's)
                        if obj.coff.sections[s].is_code:    # (its code owns the address, as a verified place does in
                            at_start = [x for x in obj.coff.sections[s].symbols if x.value == lo and x.storage in (2, 3)]
                            if at_start:                    # place_sections: no identity island copies it there)
                                self.piece_owner[pa].append((obj, s, max(at_start, key=lambda x: x.storage).index))
                    stats['in-place functions whose EH stays in place'] += bool(pieces)
                    continue
            self.changed_eh_sections |= {(oid, s) for s, parent in obj.assoc.items() if parent == secn}
            own = tails.get(a, [])
            stub = next((v for v in map(prog.u32, prog.sites_in(a, a + size)) if eh_code(v, own)), None)
            if stub is None:
                stats['changed functions without EH of their own in the original'] += 1
                continue
            item = eh_code(stub, own)
            if item[0] != stub:
                stats['changed functions whose EH is a recipe EH tail (K1)'] += 1
            fi = next((v for v in map(prog.u32, prog.sites_in(stub, item[1])) if x and x[0] <= v < x[1]), None)
            row = dict(object=obj.rel, function=hx(a), stub=hx(stub), funcinfo=hx(fi) if fi else None)
            tables = self.eh_tables(fi) if fi is not None else None
            if uses[stub] > 1 or fi is None or uses[fi] > 1 or tables is None:
                row['folded'] = True
                self.changed_eh.append(row)
                stats['changed functions whose EH is the original\'s folded EH: left as it is'] += 1
                continue
            data, funclets = tables
            code = []
            exact = self.proved_eh_code(obj, a, si)
            if exact is not None:
                # (A3 pass 4: the proved plain pieces' own extents: a recipe tail can cover a neighbour's funclets)
                code = [list(x) for x in exact]
                stats['changed functions whose EH code is held by its proved plain pieces\' extents'] += 1
            for v in (() if exact is not None else sorted({stub} | set(funclets))):
                it = sv.scope_item(v)
                if it and it[2]['cls'] == 'eh' and sv.region(v) == 'text':
                    it = (it[0], it[1])
                else:           # (K1: a funclet of the function's own recipe EH tail: the whole tail)
                    it = next(((s, e) for s, e in own if s <= v < e), None)
                if it is None:
                    stats['EH funclets of changed functions outside the inventory\'s EH items: not held'] += 1
                    continue
                if code and it[0] <= code[-1][1]:
                    code[-1][1] = max(code[-1][1], it[1])
                else:
                    code.append([it[0], it[1]])
            data = [(s, e) for s, e in data if x and x[0] <= s and e <= x[1]]
            row.update(code=[[hx(s), e - s] for s, e in code], data=[[hx(s), e - s] for s, e in data])
            self.changed_eh.append(row)
            self.changed_eh_code += [tuple(c) for c in code]
            self.changed_eh_data += data
            stats['changed functions with EH pieces of their own'] += 1
            stats['their original EH code extents (bytes)'] += sum(e - s for s, e in code)
            stats['their original EH data extents (bytes)'] += sum(e - s for s, e in data)
        self.changed_eh_code.sort()
        self.changed_eh_data.sort()
        return stats

    def proved_eh_code(self, obj, a, si):
        """[(start, end)] of a changed function's original EH code (its handler stub and funclets), merged where they
        touch: the extents of its plain object's EH code pieces at their proved original addresses (prove_eh), or None
        where its EH is not proved (K6 refuses such a function) or there is no plain piece."""
        c0 = self.plain_object(obj)
        name = obj.original_name(si)
        f0 = next((s.section for s in (c0.by_name.get(name, []) if c0 else ()) if 0 < s.section < len(c0.sections)
                   and c0.sections[s.section].is_code), None)
        if f0 is None:
            return None
        pieces, bad = self.prove_eh(c0, f0, a)
        if bad or not pieces:
            return None
        out = []
        for s, e in sorted((pa, pa + n) for name2, pa, n, code in pieces if code):
            if out and s <= out[-1][1]:
                out[-1][1] = max(out[-1][1], e)
            else:
                out.append([s, e])
        return [tuple(x) for x in out]

    def in_changed_eh(self, s, e, spans):
        """True when [s, e) lies inside one of the spans (a changed function's original EH extents)."""
        return any(a <= s and e <= b for a, b in spans)

    def shape_test(self, sec, start, size, a):
        """Part B (A3 pass 4, the manager's G1): a changed code piece has the original's shape when it has the recipe's
        size (past it, the original's fill, as plan_keys tests), the original's bytes decode to boundaries the new bytes
        decode to as well, every instruction's head (prefixes, opcode bytes, ModRM, SIB: x86_len.decode_fields) is the
        same in both, and every byte that differs, the relocated fields of either side set aside, lies in a
        displacement, immediate or branch field. A relocated dword of the image at an instruction boundary is a jump
        table in the code (gen_code's decode stops there too): from it on the bytes must be equal but for relocated
        fields. A function of the original's shape keeps every instruction boundary, so a patch a plugin aims at one
        stays on one; a function of another shape keeps append and hold. Returns None, or dict(bytes_differing: the
        count outside relocated fields, fields: {kind: bytes}, jump_table: the offset where the decode stopped)."""
        prog = self.prog
        n = len(sec.data) - start
        if n < size or (n > size and start == 0 and bytes(sec.data[size:]) != prog.read(a + size, n - size)):
            return None
        new, orig = bytes(sec.data[start:start + size]), prog.read(a, size)
        if orig is None:
            return None
        masked = {off - start + k for off, si, typ in sec.relocs if start <= off < start + size for k in range(4)}
        masked |= {p - a + k for p in prog.sites_in(a, a + size) for k in range(4)}
        fields, count, i, table = collections.Counter(), 0, 0, None
        while i < size:
            if a + i in prog.site_set:
                table = i
                if any(new[k] != orig[k] and k not in masked for k in range(i, size)):
                    return None
                break
            try:
                m, head, fl = decode_fields(orig, i)
                m2, head2, fl2 = decode_fields(new, i)
            except DecodeError:
                return None
            if m != m2 or head != head2 or orig[i:i + head] != new[i:i + head] or i + m > size:
                return None
            for kind, o, s in fl:
                d = sum(1 for k in range(i + o, i + o + s) if new[k] != orig[k] and k not in masked)
                fields[kind] += d
                count += d
            i += m
        return dict(bytes_differing=count, fields=dict(fields), jump_table=table)

    def place_in_place_eh(self, obj, secn, a):
        """Part B: an in-place function's own EH (its handler stub, funclets and tables in its associative sections),
        found from its relocations at the original's sites (its instructions are at the original's offsets) and from
        each piece placed, on: a piece is placed at the image's pointer there when its bytes are the original's
        (verified, as in the plain build), or, not verified, a code piece of the original's shape (shape_test) or a
        table of its plain piece's size (rule b's way). Returns (pieces placed [(section, start, end, address,
        verified, how)], every piece of its EH reached) without placing anything: plan_changed_eh places them when every
        piece is reached, and otherwise all of the function's EH follows rule a (one rule, no half)."""
        prog = self.prog
        coff = obj.coff
        own = {s for s, p in obj.assoc.items() if p == secn}
        if not own:
            return [], True
        cuts = {s: self.pieces_of(coff, s) for s in own}
        c0 = self.plain_object(obj)
        placed = {}
        work = [(secn, 0, len(coff.sections[secn].data), a)]
        while work:
            s0, lo, hi, base = work.pop()
            sec = coff.sections[s0]
            for off, si, typ in sec.relocs:
                if typ != DIR32 or not lo <= off < hi:
                    continue
                tsym = coff.symbols.get(si)
                if tsym is None or tsym.section not in own:
                    continue
                p = base + off - lo
                if p not in prog.site_set:
                    continue
                addend, = struct.unpack_from('<I', sec.data, off)
                at = (prog.u32(p) - addend) & 0xffffffff
                piece = next(((s, e, nm) for s, e, nm in cuts[tsym.section] if s <= tsym.value < e), None)
                if piece is None or (tsym.section, piece[0]) in placed:
                    continue
                pa = at - (tsym.value - piece[0])
                psec = coff.sections[tsym.section]
                if self.piece_matches(psec, piece[0], piece[1], pa):
                    how = 'verified'
                elif psec.is_code and self.shape_test(psec, piece[0], piece[1] - piece[0], pa) is not None:
                    how = "the original's shape"
                elif not psec.is_code and c0 is not None and any(
                        e - s == piece[1] - piece[0] for s0b in [next((x.section for x in c0.by_name.get(piece[2], [])
                                                                      if 0 < x.section < len(c0.sections)), None)]
                        if s0b for s, e, nm in self.pieces_of(c0, s0b) if nm == piece[2]):
                    how = "a table of its plain piece's size"
                else:
                    return list(placed.values()), False
                placed[(tsym.section, piece[0])] = (tsym.section, piece[0], piece[1], pa, how == 'verified', how)
                work.append((tsym.section, piece[0], piece[1], pa))
        reached = all((s, lo) in placed for s in own for lo, hi, nm in cuts[s])
        return list(placed.values()), reached

    def changed_function(self, sec, start, size, a):
        """True for a modified build's changed function (undefined_symbols.changed_function, which the survey uses too):
        a listed function whose bytes are not the original's over the recipe's extent, outside its relocated fields, or
        whose section runs past the recipe's size with bytes that are not the original's fill there. None in the
        unmodified build: 68,667 of 68,667 listed functions are the original's."""
        return changed_function(self.prog, sec, start, size, a)

    def piece_matches(self, sec, start, end, a):
        return piece_matches(self.prog, sec, start, end, a, self.sv.region)

    # -- step 2: bind every relocation by address ----------------------------------------------------------------------
    def intended(self, obj, sec, off, typ, si):
        """The original address a relocation stands for, and how that is known."""
        p, ok = obj.site(sec.index, off)
        prog = self.prog
        if p is not None and ok:
            if typ == DIR32 and p in prog.site_set:
                addend, = struct.unpack_from('<I', sec.data, off)
                return (prog.u32(p) - addend) & 0xffffffff, 'image'
            if typ == REL32 and sec.is_code and self.sv.region(p) == 'text':
                addend, = struct.unpack_from('<i', sec.data, off)
                return (p + 4 + prog.s32(p) - addend) & 0xffffffff, 'image'
        name = obj.original_name(si)
        if name in obj.listed:
            return obj.listed[name][0], 'unit'
        if name in obj.umap:
            return obj.umap[name], 'unit'
        if name in self.global_addr:
            return self.global_addr[name], 'global'
        return None, None

    def plan_fields(self):
        """Fields of verified pieces (code and data) whose relocation differs from the original's. The matcher
        compares with relocated fields masked, so a unit can hold an address as a number (the original relocates the
        field, the object does not: BSFile::SetEndianSwap stores function pointers as integers) or relocate a number
        (the constant 0x00ffffff written as the address of a variable DAT_00ffffff: the original does not relocate
        it). Byte-identical either way; linked, the first keeps an address of the original and the second becomes
        an address of the relink. The first gets a relocation to what the original points at, the second loses its
        relocation and keeps the original's number."""
        stats = collections.Counter()
        prog = self.prog
        self.fields = []
        for obj in self.objs:
            for secn, pieces in sorted(obj.places.items()):
                sec = obj.coff.sections[secn]
                if secn in obj.drop:
                    continue
                kind = 'code' if sec.is_code else 'data'
                at = {off: n for n, (off, si, typ) in enumerate(sec.relocs)}
                dropped = obj.drop_rel.get(secn, ())
                for start, end, a, ok in pieces:
                    if not ok:
                        continue
                    for x in prog.sites_in(a, a + end - start):
                        off = start + x - a
                        if off in at or off + 4 > end:
                            continue
                        v = prog.u32(x)
                        c = self.canon(v, dry=True)
                        if c is None:
                            self.missing[v].add(obj.rel)
                            stats['%s: address held as a number, nothing at it' % kind] += 1
                            continue
                        obj.add_relocation(secn, off, c[0], c[1])
                        stats['%s: address held as a number, relocation added' % kind] += 1
                        self.fields.append(('address', obj.rel, hx(x), hx(v), c[0], c[1]))
                    for off, n in sorted(at.items()):
                        _, si, typ = sec.relocs[n]
                        x = a + off - start
                        if not start <= off < end or typ != DIR32 or x in prog.site_set or n in dropped:
                            continue
                        name = obj.name_of(si)
                        if name in self.absolutes or name in self.sv.libdefs:   # fs:[__tls_array]: a number
                            continue
                        if kind == 'data' and name.startswith('??_R'):
                            # a base class the original's class lacks: the object's RTTI counts it (its hierarchy
                            # descriptor), so the entry stays; a null there would stop dynamic_cast's walk
                            stats['data: RTTI entry the original has no base for, kept'] += 1
                            continue
                        obj.drop_rel[secn].add(n)
                        obj.constants[(secn, off)] = prog.u32(x)
                        stats['%s: number relocated as an address, original number restored' % kind] += 1
                        self.fields.append(('number', obj.rel, hx(x), hx(prog.u32(x)), name, 0))
        return stats

    def plan_bindings(self):
        stats = collections.Counter()
        self.rebound = collections.Counter()
        self.past_storage_sites, self.offset_refs, self.offset_done = [], [], set()
        self.unified = 0
        self.fake_literals = []
        for obj in self.objs:
            coff = obj.coff
            for sec in coff.sections[1:]:
                if sec.flags & SKIP_SECTION or sec.name.startswith('.debug$') or sec.index in obj.drop:
                    continue
                cut = self.vft_cut.get((obj.oid, sec.index)) if self.islands is not None else None
                dropped = obj.drop_rel.get(sec.index, ())
                for n, (off, si0, typ) in enumerate(sec.relocs):
                    if n in dropped:
                        continue
                    if typ == coff_lib.SECREL:
                        self.bind_secrel(obj, sec, n, off, stats)
                        continue
                    if typ not in (DIR32, REL32):
                        continue
                    si, delta = obj.target(sec.index, n)
                    if LITERAL.match(obj.name_of(si)):
                        self.bind_literal(obj, sec, n, off, typ, si, stats)
                        continue
                    if typ == DIR32 and self.bind_literal_by_map(obj, sec, n, off, si, stats):
                        continue
                    if obj.storage_of(si) not in (2, WEAK_EXTERNAL):     # (a weak external: ??_E, bound like
                        if obj.storage_of(si) == 3 and not self.bind_static_vftable(obj, sec, n, off, typ, si, stats) \
                                and self.islands is not None:      # an undefined name)
                            self.bind_static(obj, sec, n, off, typ, si, stats)
                        continue
                    name = obj.name_of(si)
                    if name in self.absolutes:
                        continue
                    p, ok = obj.site(sec.index, off)
                    if (typ == DIR32 and ok and not sec.is_code and p not in self.prog.site_set
                            and self.prog.u32(p) == 0 and name not in self.defs and name not in self.sv.libdefs
                            and name not in self.global_addr):
                        obj.drop_rel[sec.index].add(n)     # a verified structure the original holds a null in
                        stats['null in the original'] += 1  # (a catchable type of a trivially copied exception)
                        continue
                    past = any(lo <= off < hi for lo, hi in self.data_cut.get((obj.oid, sec.index), ()))
                    if past and self.islands is not None and name not in self.defs and name not in self.sv.libdefs \
                            and name not in self.global_addr and name not in self.provided_by_globals:
                        # an entry of a decomp table past the end of the original's item, naming nothing that
                        # exists: byte-identical code never reads it
                        obj.redirect[(sec.index, n)] = (obj.ext(self.islands.need_trap()), 0)
                        stats['table entries past the original item'] += 1
                        continue
                    if cut is not None and off >= cut:
                        # a slot past the end of the original's vftable: byte-identical code never calls it (the
                        # decomp declares more virtual functions than the class has); a call would stop at the trap
                        obj.redirect[(sec.index, n)] = (obj.ext(self.islands.need_trap()), 0)
                        stats['vftable slots past the original\'s end'] += 1
                        continue
                    a, how = self.intended(obj, sec, off, typ, si)
                    if a is None:
                        stats['unbound'] += 1
                        continue
                    if typ == DIR32 and how == 'image' and self.level >= 4:
                        # (stage 3d, the literal item (a): a site that names an A1.4 alias onto a literal reads the
                        # literal at the original's address: globals.obj's /ALTERNATENAME:?DAT_0109a918@@3MA=
                        # __real@ff7fffff, which 12 sites of the Gamebryo interpolators read at 0x0109a918 while the
                        # kept copy stood at 0x01015f5c; plan_literal_addresses gives each address its copy)
                        lit = self.generator.aliases.get(name)
                        if lit and LITERAL.match(lit) and self.literal_bytes_at(lit, a):
                            self.__dict__.setdefault('literal_sites', []).append((lit, obj, sec.index, n, a))
                            stats['A1.4 aliases onto a literal: sites recorded (stage 3d)'] += 1
                    if typ == DIR32 and how == 'image' and self.bind_past_storage(obj, sec, n, off, si, a, stats):
                        continue
                    here = obj.section_of(si) > 0
                    if here:
                        at = self.def_address(obj, si)
                        if self.generated_piece(obj, si) and name not in obj.listed:
                            # code or EH/throw data of this object: kept only where it is what the original has
                            # there; else the original's (the throw info of a type whose bases the decomp omits).
                            # Code verified at an address a listed function owns is a copy: one storage per address,
                            # the listed function's (stage 3a: tesobject_ob1_variant.obj's inline copy constructors
                            # of ios_base::failure and runtime_error, byte for byte the listed 0x00aca390 and
                            # 0x00aca270, came in with its throw info once every listed function was kept)
                            own = self.code_owner.get(a)
                            is_code = obj.coff.sections[obj.section_of(si)].is_code
                            copy = is_code and own is not None and (own[0] is not obj or own[1] != si)
                            if is_code and own is None:     # (and one owner per folded EH piece: code_piece_owner)
                                po = self.code_piece_owner(a)
                                copy = po is not None and (po[0] is not obj or po[1] != obj.section_of(si))
                            if obj.site(obj.section_of(si), obj.sym(si).value) == (a, True) and not self.unify(name, a):
                                if not copy:
                                    stats['bound here'] += 1
                                    continue
                                stats['a copy of a listed function or of a folded piece: bound to its owner'] += 1
                                self.__dict__.setdefault('owner_rebinds', []).append((obj, sec.index, off, p, a, typ,
                                                                                      None))
                        elif at == a and not self.unify(name, a):
                            if how == 'image' and self.short_of_item(name, a):
                                obj.redirect[(sec.index, n)] = (obj.ext('_fnv_data_%08x' % a), 0)
                                stats["rebound (image, read-only data shorter than the original's item)"] += 1
                                continue
                            stats['bound here'] += 1
                            continue
                        elif at is None and kind_of_section(coff.sections[obj.section_of(si)]) != 'code':
                            stats['unplaced data here'] += 1
                            continue
                    else:
                        res = self.addr_of_name.get(name)
                        if res == a and not self.unify(name, a):
                            if how == 'image' and self.short_of_item(name, a):
                                obj.redirect[(sec.index, n)] = (obj.ext('_fnv_data_%08x' % a), 0)
                                stats["rebound (image, read-only data shorter than the original's item)"] += 1
                                continue
                            stats['bound by name'] += 1
                            continue
                        if res is None and self.trusted(name, a) and not self.vft_stray(name, a) and \
                                not self.call_elsewhere(name, a, how):
                            stats['trusted by name'] += 1
                            continue
                    c = self.canon(a, code_only=sec.is_code and typ == REL32, dry=True)
                    if c is None:
                        self.missing[a].add(obj.rel)
                        stats['no owner'] += 1
                        continue
                    target, k = c
                    if target == name and k == 0 and not here:
                        stats['bound by alias'] += 1
                        continue
                    # (a name globals.obj provides gets no alias but its own storage there: where the runtime's own
                    # variable owns the address, std::locale::id::_Id_cnt at 0x0126fba0 under the units' GvLocaleId
                    # name, the reference goes to it instead. Only there: rule 7 gives other names the original's copy
                    # on purpose, the writable "CELL:" buffer at 0x011872b4 where the units place a literal)
                    other = name in self.provided_by_globals and name not in self.generator.aliases and \
                        self.lib_data_at.get(a) == target and target != name
                    weak = obj.storage_of(si) == WEAK_EXTERNAL
                    if (not here and k == 0 and name not in self.defs and name not in self.sv.libdefs
                            and self.global_addr.get(name) == a and not self.vft_stray(name, a) and not other
                            and not weak):
                        stats['bound by alias'] += 1      # every unit means a by this name: aliases.obj binds it
                        continue
                    if weak and not here and name not in self.defs:
                        # a weak external (??_E, the vector deleting destructor, its default the object's own ??_G):
                        # link.exe takes the default, and no /ALTERNATENAME reaches a weak external, so an alias
                        # cannot bind it; the reference goes to the owner itself. Upstream's #32 placed
                        # ??_EhkpGunProjectile@@UAEPAXI@Z and ??_ENavMesh@@UAEPAXI@Z in the units' maps, which made
                        # them aliases; the defaults called destructors no unit gives an address (LNK2019)
                        stats['weak externals bound to the owner (no alias reaches one)'] += 1
                    if not here and other and self.global_addr.get(name) == a:
                        stats['rebound (a name globals.obj provides, at an address another storage owns)'] += 1
                        self.owner_moves['%s -> %s (%s)' % (name[:60], target[:60], 'the runtime\'s variable'
                                         if self.lib_data_at.get(a) == target else 'a runtime name'
                                         if target in self.sv.libdefs else 'an object\'s definition'
                                         if target in self.defs else 'other')] += 1
                    obj.redirect[(sec.index, n)] = (obj.ext(target), k)
                    stats['rebound (%s)' % how] += 1
                    if name.startswith('__imp_') and a in self.sv.iat:
                        stats['of which an import called under another name'] += 1
                    self.rebound[(name, target)] += 1
        stats['of which one variable under two names'] = self.unified
        stats.update(self.bind_changed_literals())     # (rule 1, A3 pass 3: after every verified site's literal)
        return stats

    def short_of_item(self, name, a):
        """True when name's one definition is read-only data of an object, at original address a, shorter than the
        original's item there (to the next item the original's data starts), and nothing else of that item is placed:
        a reference bound there reads past it (blk_00e40000_o2_rtm_variant.obj's `const float DAT_010ec990`, 4 bytes
        of the original's 0x50 its listed functions index, reached once every listed function was kept). The
        reference takes the original's copy of the whole item instead, and the definition's end is no end of it."""
        ds = self.defs.get(name) or ()
        if len(ds) != 1 or self.sv.region(a) not in ('rdata', 'const') or a in self.vft_owner:
            return False
        obj, si = ds[0]
        s = obj.sym(si)
        if s is None or s.section <= 0 or LITERAL.match(name) or name.startswith('??_'):
            return False
        sec = obj.coff.sections[s.section]
        if kind_of_section(sec) == 'code':
            return False
        nxt = min([t.value for t in sec.symbols if t.value > s.value] or [len(sec.data or b'')])
        i = bisect.bisect_right(self.item_starts, a)
        item_end = self.item_starts[i] if i < len(self.item_starts) else None
        if item_end is None or item_end - a <= nxt - s.value:
            return False
        # (only where the rest of the item holds data: zeros after it are alignment padding, as after the four zero
        # bytes at 0x01011d78 that the units' __real@00000000 and the runtime's L"" share)
        tail = self.prog.read(a + nxt - s.value, item_end - a - (nxt - s.value))
        if not tail or not any(tail):
            return False
        self.moved_ends.add(a + nxt - s.value)
        self.short_items[a] = (name, nxt - s.value, item_end - a)
        return True

    def unify(self, name, a):
        """True when data address a has another owner than name: two objects define one variable of the original
        under two names (or the runtime owns it), and every reference must reach the same one."""
        if self.sv.region(a) not in DATA_REGIONS:
            return False
        c = self.canon(a, dry=True)
        if c is not None and c[1] == 0 and c[0] != name and (not GENERATED.match(c[0]) or a in self.short_vft
                                                             or self.inside_vft_run(a) or a in self.vft_owner):
            self.unified += 1
            return True
        return False

    def storage_end(self, obj, si, a):
        """Where the storage a relocation's symbol names ends, as an original address, when it is known exactly: an
        object's definition (or an alias onto one) by its declared extent. A name globals.obj provides: 'island' (its
        island is known only once built, Globals.offset_references); else None."""
        s = obj.sym(si)
        if s is not None and s.section > 0 and si not in obj.undefine:
            o, t = obj, s
        else:
            name = obj.name_of(si)
            ds = self.defs.get(self.generator.aliases.get(name, name))
            if not ds:
                return 'island' if name in self.provided_by_globals or GENERATED.match(name) else None
            o, i = ds[0]
            t = o.sym(i)
        sec = o.coff.sections[t.section]
        if kind_of_section(sec) == 'code':
            return None
        return a + min([x.value for x in sec.symbols if x.value > t.value] or [len(sec.data or b'')]) - t.value

    @staticmethod
    def compares_address(obj, sec, off):
        """True when the field at off is the immediate of `cmp r/m32, imm32` (81 /7) or `cmp eax, imm32` (3D): the code
        compares an address, a loop's bound one past the end of an item (`cmp esi, offset s_masks+0x10`)."""
        if not sec.is_code:
            return False
        for start, end, a, ok in obj.places.get(sec.index, ()):
            if start <= off < end:
                try:
                    for i, n, branch in decode(sec.data, start, end):
                        if i <= off < i + n:
                            j = i
                            while sec.data[j] in PREFIXES:
                                j += 1
                            cmp = sec.data[j] == 0x3d or (sec.data[j] == 0x81 and (sec.data[j + 1] >> 3) & 7 == 7)
                            return cmp and off == i + n - 4
                except (DecodeError, IndexError):
                    return False
        return False

    def bind_past_storage(self, obj, sec, n, off, si, a, stats):
        """Rule 4 (R3, name + offset by address): at a verified site a reference written as a name plus a positive
        offset that runs past the storage the name has binds by the original address it stands for. COFF resolves
        symbol + addend linearly: the decomp names the bytes before the target (`shaderConstants + 16` where the
        original's 0x01201100 follows an island ending at 0x012010fc; `_DAT_010c92e0 + 0x10` past a 16-byte vector
        for the double at 0x010c92f0), and the relink read or wrote whatever it placed after that storage. Kept: a
        compare one past the end (a loop's bound) and a negative offset (a base biased by an index:
        `DAT_011a11fc - 0xfa0`, consistent in both images). True when the relocation is taken care of."""
        field, = struct.unpack_from('<I', sec.data, off)
        if not 0 < field < 0x80000000 or a in self.vft_owner:
            return False
        v = (a + field) & 0xffffffff
        if self.sv.region(a) not in DATA_REGIONS or self.sv.region(v) not in DATA_REGIONS:
            return False
        end = self.storage_end(obj, si, a)
        if end == 'island':             # decided once globals.obj's islands are built
            self.offset_refs.append((obj, sec.index, n, si, a, v, field, off))
            return False
        if end is None or v < end or (v == end and self.compares_address(obj, sec, off)):
            return False
        c = self.canon(v, dry=True)
        if c is None:
            return False
        if LITERAL.match(c[0]):         # (rule 7: never a literal that happens to start alike: the hkp byte table at
            c = ('_fnv_data_%08x' % v, 0)   # 0x010cb448, indexed as 16 bytes, met an 8-byte double placed there)
        obj.redirect[(sec.index, n)] = (obj.ext(c[0]), (c[1] - field) & 0xffffffff)
        stats['rebound (image, past the storage its name has)'] += 1
        self.rebound[(obj.name_of(si), c[0])] += 1
        self.past_storage_sites.append((obj.rel, hx(a), hx(v), obj.name_of(si), c[0]))
        return True

    def call_elsewhere(self, name, a, how):
        """Rule 5 (R7, calls and code pointers by original address): at a verified site a call, jump or code pointer
        whose original target has a storage in the relink binds to it, never to a name trusted to resolve somewhere
        else. Units name runtime functions for game code and the reverse: HashString calls `_tolower` (libcmt's
        __tolower, which lowercases every character) where the original calls tolower, so the hash of any string with a
        lowercase letter or a digit differed; 119 calls went to libcmt's _sprintf_s where the original calls the game's
        wrapper (0x00406d00), 71 to a decomp `memset` where it calls libcmt's, others to another compile of an inline
        template (W5, W8). True when the reference must follow the original's target."""
        if how != 'image' or self.sv.region(a) != 'text':
            return False
        c = self.canon(a, code_only=True, dry=True)
        return c is not None and c[0] != name

    def vft_stray(self, name, a):
        """True when a is the start of an original vftable and name does not name a complete copy of it (rule 2)."""
        return a in self.vft_owner and name not in self.vft_whole[a]

    def bind_static_vftable(self, obj, sec, n, off, typ, si, stats):
        """A static of the object standing for an original vftable (rule 2): hkpbvtreestreamagent.obj's
        `static void* g_vtblAgent[4]`, bstreenode_o2_variant.obj's one-slot _g_vtblShape, _g_vtblSphereRep and
        _g_vtblMultiSphere. The reference goes to the vftable's one storage, by the image's address at a verified
        site, else by the unit's map. True when the relocation is taken care of."""
        t = obj.sym(si)
        if typ != DIR32 or t is None or t.section <= 0 or t.name == obj.coff.sections[t.section].name \
                or self.generated_piece(obj, si) or kind_of_section(obj.coff.sections[t.section]) == 'code':
            return False
        p, ok = obj.site(sec.index, off)
        field, = struct.unpack_from('<I', sec.data, off)
        if ok and p in self.prog.site_set:
            a, how = (self.prog.u32(p) - field) & 0xffffffff, 'image'
        else:
            a, how = obj.umap.get(t.name), 'unit'
        if a is None or a not in self.vft_owner:
            return False
        c = self.canon(a, dry=True)
        obj.redirect[(sec.index, n)] = (obj.ext(c[0]), c[1])
        stats['rebound (%s, a static standing for a vftable)' % how] += 1
        self.rebound[(t.name, c[0])] += 1
        return True

    def bind_secrel(self, obj, sec, n, off, stats):
        """A thread-local access (SECREL: the variable's offset in .tls), by original address. At a verified site the
        image's offset says which variable; elsewhere (a decomp helper, a variant's compile) the unit's own map does
        (blk_00cc0000_o2.cpp binds g_tlsBlock 4 bytes further than the twelve other units that name it), else the
        address every unit agrees on (as in W1's first version of this rule, commit 4b14303). A name binds
        as it is only where it resolves to that variable's one storage in the template (plan_tls). The decomp can
        name a TLS variable from before the block (tlsArr, indexed from -8), which no symbol can be: it is expressed
        as the block's first variable plus a negative offset."""
        si, _ = obj.target(sec.index, n)
        if obj.storage_of(si) != 2:
            return
        name = obj.name_of(si)
        tls = self.tls_template[0] if self.tls_template else next(
            (lo for lo, hi, kind in self.sv.regions if kind == 'tls'), None)
        if tls is None:
            return
        field, = struct.unpack_from('<I', sec.data, off)
        p, ok = obj.site(sec.index, off)
        if ok:
            a = (tls + self.prog.u32(p) - field) & 0xffffffff
        elif self.tls_island:
            a = obj.umap.get(obj.original_name(si), self.global_addr.get(obj.original_name(si)))
            if a is None or self.sv.region(a) != 'tls':
                stats['TLS at an unplaced site, by name'] += 1
                return
        else:
            return
        at = self.tls_names.get(name) if self.tls_island else self.addr_of_name.get(name)
        if at == a and name not in self.absolutes:
            stats['TLS bound by name'] += 1
            return
        if self.sv.region(a) == 'tls':
            c = self.canon(a, dry=True)
        else:
            c = self.canon(tls, dry=True)
            c = (c[0], c[1] + a - tls) if c else None
        if c is None:
            self.missing[a].add(obj.rel)
            stats['no owner'] += 1
            return
        obj.redirect[(sec.index, n)] = (obj.ext(c[0]), c[1])
        stats['rebound (%s, TLS)' % ('image' if ok else 'unit')] += 1
        self.rebound[(name, c[0])] += 1

    def plan_tls(self):
        """Rule 1: one storage per original thread-local variable, in the original's template.

        A thread-local variable (__declspec(thread)) lives in each thread's own copy of the executable's TLS template:
        the loader allocates the copy for every thread, and code reaches a variable through fs:[2Ch] (the thread's
        array of blocks), indexed by _tls_index, plus the variable's offset in .tls (a SECREL fixup: a plain number in
        the linked code, which no base relocation marks). The units declare the original's 708-byte block their own
        way, one struct or variable per function (g_tlsBlock@fnv_00c8be30, _tls_state, tlsVar@fnv_00404f30, ...), and
        link.exe gave every name its own storage: a template of 106,560 bytes in which 21 of the 30 variables the code
        uses had 2 to 104 copies. A setter in one unit then wrote a copy its getter in another unit never read: the
        thread's "record no change while loading" flag (+0x294) set by SetThreadAllowChanges never reached
        GetThreadAllowChanges, and every relink save marked 390 placed references as changed (W6, runtime.md).

        So the template becomes the original's. globals.obj holds its 707 bytes after tlssup.obj's 1-byte _tls_start
        as one island at the original's offsets, initial values included (Globals.one_tls_island). Every thread-local
        definition an object makes at a known original address becomes a reference to a name that island provides at
        that address (at the template's first byte: _tls_start itself); a decomp TLS variable named for the runtime's
        index variable becomes the runtime's __tls_index. The objects' own .tls$ sections then leave the image
        (finish_tls) and every SECREL relocation reaches one storage per original offset (bind_secrel)."""
        stats = collections.Counter()
        if not self.tls_template:
            return stats
        lo, end = self.tls_template
        if self.prog.read(lo, 1) != bytes(1) or self.prog.sites_in(lo, end):
            raise SystemExit('link.py: the original\'s TLS template does not start with tlssup\'s 1-byte _tls_start or '
                             'holds pointers; plan_tls assumes neither')
        self.tls_island = (lo + 1, end)
        g = self.generator
        self.tls_names = {'__tls_start': lo, '__tls_end': end}

        def address(obj, si):
            a = self.def_address(obj, si)
            return a if a is not None and (lo <= a < end or a in self.lib_data_at) else None

        def provide(name, a):
            """name, which nothing defines any more, resolves to original address a."""
            if a == lo:
                g.aliases[name] = '__tls_start'
                stats['names at the template\'s first byte: _tls_start'] += 1
            elif lo < a < end:
                g.add_named(name, a)
                stats['names given their storage in the template'] += 1
            else:
                g.aliases[name] = self.lib_data_at[a]
                stats['names of a runtime variable: the runtime\'s (%s)' % self.lib_data_at[a]] += 1
                return
            self.tls_names[name] = a

        for name, ds in sorted(self.definitions().items()):
            for obj, si in ds:
                s = obj.sym(si)
                sec = obj.coff.sections[s.section]
                if section_kind(sec) != 'tls' or obj.name_of(si) != name or sec.is_comdat or s.aux:
                    continue
                a = address(obj, si)
                if a is None:
                    stats['external definitions with no thread-local address (left)'] += 1
                    continue
                obj.undefine.add(si)
                provide(name, a)
        for obj in self.objs:
            for s in list(obj.coff.symbols.values()):
                if s.storage != 3 or s.section <= 0 or s.aux or s.index in obj.undefine:
                    continue
                sec = obj.coff.sections[s.section]
                if section_kind(sec) != 'tls' or s.name == sec.name:
                    continue
                a = address(obj, s.index)
                if a is None:
                    stats['statics with no thread-local address (left)'] += 1
                    continue
                if sec.is_comdat:
                    # a function-local thread-local static: its symbol names its COMDAT section and stays (LNK1143),
                    # the object's references move to the template's storage, and /OPT:REF drops the section
                    name = '__tls_start' if a == lo else '%s$fnv%08x' % (s.name, a)
                    if a != lo:
                        provide(name, a)
                    ext = obj.ext(name)
                    for secn, rsec in enumerate(obj.coff.sections):
                        if rsec is None or secn == 0:
                            continue
                        for n, (off, rsi, typ) in enumerate(rsec.relocs):
                            tgt = obj.redirect.get((secn, n), (rsi, 0))
                            if tgt[0] == s.index:
                                obj.redirect[(secn, n)] = (ext, tgt[1])
                    stats['function-local statics (COMDAT): references moved'] += 1
                    continue
                name = self.owner_name(obj, s.index, a)
                obj.undefine.add(s.index)
                provide(name, a)
                stats['of them statics'] += 1
        # A1.4's aliases of a name that is now an alias itself follow it to the end (/ALTERNATENAME does not chain):
        # the units' other names for the index variable (_DAT_0126fd98, ?DAT_0126fd98@@3IC, ...) were aliases of the
        # decomp's TLS copy
        for k in sorted(g.aliases):
            v, seen = g.aliases[k], {k}
            while v in g.aliases and v not in seen:
                seen.add(v)
                v = g.aliases[v]
            if v != g.aliases[k]:
                g.aliases[k] = v
                stats['A1.4 aliases following a moved name'] += 1
        for k, v in g.aliases.items():
            if v in self.tls_names:
                self.tls_names.setdefault(k, self.tls_names[v])
        for r in g.storage:             # names A1.4 already provides in the template (nothing defines them)
            a = int(r['address'], 16)
            if lo < a < end:
                self.tls_names.setdefault(r['name'], a)
        self.defs = self.definitions()
        return stats

    def finish_tls(self):
        """The objects' own thread-local sections leave the image (rule 1, after every binding): what plan_tls left
        in them is the decomp's padding (tls_pad_0, pad_tls2) and copies nothing references any more. A section
        still referenced stays, and every one is renamed .tls$Z, which sorts after the template's island (.tls$G...):
        nothing an object keeps can move the island off the original's offsets, which code.obj's copies of the
        original's code read as plain numbers, and which the names at _tls_start (+ offset) assume."""
        stats = collections.Counter()
        if not self.tls_island:
            return stats
        named = referenced_names(self) | set(self.generator.aliases.values())
        for obj in self.objs:
            secs = [sec for sec in obj.coff.sections[1:] if section_kind(sec) == 'tls']
            if not secs:
                continue
            used = set()
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.drop or sec.flags & SKIP_SECTION or sec.name.startswith('.debug$'):
                    continue
                dropped = obj.drop_rel.get(sec.index, ())
                used.update(obj.target(sec.index, k)[0] for k in range(len(sec.relocs)) if k not in dropped)
            for sec in secs:
                obj.section_names[sec.index] = '.tls$Z'
                if sec.is_comdat:
                    stats['COMDAT sections (function-local statics), left to /OPT:REF'] += 1
                    continue
                live = sorted(obj.name_of(s.index) for s in obj.coff.symbols.values()
                              if s.section == sec.index and s.index not in obj.undefine and (
                                  s.index in used or (obj.storage_of(s.index) == 2 and obj.name_of(s.index) in named)))
                if live:
                    stats['sections still referenced: kept, after the template'] += 1
                    stats['bytes kept'] += len(sec.data)
                    self.log('thread-local section still referenced (%s): %s' % (obj.rel, ', '.join(live[:3])))
                    continue
                obj.remove.add(sec.index)
                stats['sections removed'] += 1
                stats['bytes removed'] += len(sec.data)
        return stats

    def generated_piece(self, obj, si):
        """Compiler-generated code or EH/throw data: its original copy is used when the unit's differs."""
        s = obj.sym(si)
        if s is None or s.section <= 0:
            return False
        sec = obj.coff.sections[s.section]
        return sec.is_code or sec.name.startswith('.xdata') or s.name.startswith(('__TI', '__CTA', '__CT', '??__'))

    def bind_static(self, obj, sec, n, off, typ, si, stats):
        """A listed function (or other verified piece) reaching a compiler-generated piece of its own object (its EH
        handler, an atexit destructor, a throw info): when that piece is not where and what the original has, the
        original's is used (code.obj, globals.obj), as the original ran it."""
        t = obj.sym(si)
        if t is None or t.section <= 0 or t.section == sec.index or t.name == sec.name:
            return
        if not self.generated_piece(obj, si):
            return
        p, ok = obj.site(sec.index, off)
        if p is None or not ok:
            return
        prog = self.prog
        if typ == DIR32 and p in prog.site_set:
            full = prog.u32(p)
            field, = struct.unpack_from('<I', sec.data, off)
        elif typ == REL32 and sec.is_code:
            full = (p + 4 + prog.s32(p)) & 0xffffffff
            field, = struct.unpack_from('<i', sec.data, off)
        else:
            return
        tsec = obj.coff.sections[t.section]
        if t.name == tsec.name:         # a section symbol: the field is the offset in that section
            q = obj.site(t.section, field)
            a = (full - field) & 0xffffffff
        else:
            q = obj.site(t.section, t.value)
            a = (full - field) & 0xffffffff
        at = a + (field if t.name == tsec.name else 0)
        if q == (at, True):
            # verified where the original has it; but a piece the original folded with other functions' identical
            # EH has one owner there (code_piece_owner), and a copy's references go to the owner's piece
            own = self.code_piece_owner(at) if tsec.is_code else None
            if own is None or (own[0] is obj and own[1] == t.section):
                stats['compiler-generated, verified'] += 1
                return
            name = self.owner_name(own[0], own[2], at)      # the owner's piece at the same address, same bytes
            obj.redirect[(sec.index, n)] = (obj.ext(name), -field if t.name == tsec.name else 0)
            stats['compiler-generated, verified, a copy of the owner there: bound to the owner'] += 1
            self.rebound[(t.name, name)] += 1
            # (recorded for the check at the site: the original's field at p reaches at, the owner's address)
            self.__dict__.setdefault('owner_rebinds', []).append((obj, sec.index, off, p, at, typ, name))
            return
        c = self.canon(a, code_only=tsec.is_code, dry=True)
        if c is None:
            self.missing[a].add(obj.rel)
            stats['no owner'] += 1
            return
        obj.redirect[(sec.index, n)] = (obj.ext(c[0]), c[1])
        stats['rebound (image, compiler-generated)'] += 1
        self.rebound[(t.name, c[0])] += 1

    def bind_literal_by_map(self, obj, sec, n, off, si, stats):
        """A verified site that names an undefined data name where the original points at a literal of the object:
        the unit's map places one of the object's own literals at that very address, with the original's bytes there.
        The reference is bound to that literal, which takes the address (literal_places), as a site naming the literal
        itself would place it (bind_literal). tesnpc.obj's listed 0x00603370 reads the string at 0x0104a600 as
        &DAT_0104a600, and only the unit's unlisted copy, TESNPC::InitItem, names the literal: on 87eb937 that copy was
        the original's bytes and placed the literal through its own site; upstream's 091be58e changed it (595 bytes, not
        verified), the literal kept no place, and its 0x50 bytes in plain .rdata moved all of .rdata after the CRT
        tables. True when bound."""
        if obj.section_of(si) > 0 or obj.storage_of(si) != 2:
            return False
        p, ok = obj.site(sec.index, off)
        if p is None or not ok or p not in self.prog.site_set:
            return False
        field, = struct.unpack_from('<I', sec.data, off)
        a = (self.prog.u32(p) - field) & 0xffffffff
        if obj.umap.get(obj.name_of(si)) != a:
            return False
        cache = self.__dict__.setdefault('_literals_by_map', {})
        if obj.oid not in cache:
            cache[obj.oid] = {}
            for s in obj.coff.symbols.values():
                if s.section > 0 and s.storage == 2 and LITERAL.match(s.name) and s.name in obj.umap:
                    cache[obj.oid].setdefault(obj.umap[s.name], s)
        t = cache[obj.oid].get(a)
        if t is None or not self.literal_is_original(obj, t, a):
            return False
        # only where nothing else owns the address (canon would give globals.obj's copy of your image's bytes): where
        # the runtime or another object's piece owns it, the usual binding already reaches the original's item
        # (link 6 of the rebase: binding __gModifierZero and its kind to the unit's literal took a runtime member's
        # last named section away)
        c = self.canon(a, dry=True)
        if c is not None and not c[0].startswith('_fnv_data_') and c[0] not in (obj.name_of(si), t.name):
            return False                # (the alias name itself: aliases.obj would bind it to the unplaced literal)
        # (by name, not by the symbol: where another object's copy owns the address this section leaves as a copy and
        # its definition is renamed; the name then resolves to the owner, as for a site that names the literal)
        obj.redirect[(sec.index, n)] = (obj.ext(t.name), 0)
        self.literal_places[(obj.oid, t.section)].add((t.value, a))
        self.__dict__.setdefault('literal_sites', []).append((t.name, obj, sec.index, n, a))
        stats['literal, what the original points at, through a name the unit\'s map gives its address'] += 1
        return True

    def bind_literal(self, obj, sec, n, off, typ, si, stats):
        """A string or floating-point literal is kept where its bytes are what the original points at. The matcher
        compares code with relocated fields masked, so the decomp sometimes spells other data as a literal: the
        vftable of GameSettingCollection is the string "\\x40\\x4b\\x40", the address of its first slot, which makes
        the store of the vftable pointer compile to the original's bytes. The program would call through the string
        (slot 1 is whatever the linker puts after it). At a verified site such a reference is bound to what the
        original points at: when the original's bytes there differ, are not read-only data, or hold a pointer."""
        t = obj.sym(si)
        p, ok = obj.site(sec.index, off)
        prog = self.prog
        if t is None and typ == DIR32 and p is not None and ok and p in prog.site_set:
            # (stage 3d, the literal item (a): a site whose object's copy step 1 let go names the kept name through an
            # appended external; the original's pointer there says which address it reads all the same, for
            # plan_literal_addresses)
            field, = struct.unpack_from('<I', sec.data, off)
            a = (prog.u32(p) - field) & 0xffffffff
            if self.literal_bytes_at(obj.name_of(si), a):
                self.__dict__.setdefault('literal_sites', []).append((obj.name_of(si), obj, sec.index, n, a))
                stats['literal: a site whose copy step 1 let go, recorded (stage 3d)'] += 1
        if t is None and obj.name_of(si) in self.literal_to_runtime.values():
            stats['literal: the runtime\'s, by name (step 1)'] += 1
            return
        if t is not None and t.section > 0 and t.storage == 3 and t.name.startswith('$SG') and \
                self.in_changed_code(obj, sec.index):
            # (rule 1, A3 pass 3: a changed function's $SG literal is bound by its bytes, once every verified site has
            # placed the literals it reads; bind_changed_literals, at the end of plan_bindings)
            self.__dict__.setdefault('changed_literal_refs', []).append((obj, sec.index, n, si))
            stats['literal: a changed function\'s $SG static, bound by its bytes (rule 1)'] += 1
            return
        if typ != DIR32 or t is None or t.section <= 0 or p is None or not ok or p not in prog.site_set:
            stats['literal, site not verified'] += 1
            return
        field, = struct.unpack_from('<I', sec.data, off)
        a = (prog.u32(p) - field) & 0xffffffff
        if self.literal_is_original(obj, t, a):
            stats['literal, what the original points at'] += 1
            # (the kept set: the literal's section has an original address, the one the original points at)
            self.literal_places[(obj.oid, t.section)].add((t.value, a))
            # (stage 3c1: which sites a literal's name serves at which original address, plan_literal_addresses)
            self.__dict__.setdefault('literal_sites', []).append((obj.name_of(si), obj, sec.index, n, a))
            return
        c = self.canon(a, dry=True)
        if c is None:
            self.missing[a].add(obj.rel)
            stats['no owner'] += 1
            return
        if LITERAL.match(c[0]) and c[1] == 0 and (c[0] == t.name or not any(
                self.literal_is_original(o, o.sym(i), a) for o, i in self.defs.get(c[0], ())[:1])):
            c = ('_fnv_data_%08x' % a, 0)       # a unit binds the literal's own name there: the original's bytes
        obj.redirect[(sec.index, n)] = (obj.ext(c[0]), c[1])
        stats['rebound (image, a literal standing in for other data)'] += 1
        self.rebound[(t.name, c[0])] += 1
        self.fake_literals.append((obj.rel, t.name, '0x%08x' % a, c[0], c[1]))
        # The unit's map places the literal at a with the literal's size: that end is no end of the original's item
        # (Globals.build). A vftable (a locator pointer before it, code in its first slot) also gets its locator slot.
        self.fake_literal_at.add(a)
        first = prog.u32(a)
        if ((a - 4) in prog.site_set and self.sv.region(prog.u32(a - 4)) == 'rdata' and first is not None
                and self.sv.region(first) == 'text'):
            self.fake_vftables.add(a)

    # -- the binding rule (A3 pass 4, the manager's G1): a changed piece binds as its plain piece binds in the image -----
    def plain_object(self, obj):
        """The plain object of obj's unit (--plain-objs, the same relative path), read once, or None."""
        cache = self.__dict__.setdefault('_plain_objects', {})
        if obj.oid not in cache:
            path = os.path.join(self.args.plain_objs, obj.rel)
            cache[obj.oid] = None
            if os.path.exists(path):
                with open(path, 'rb') as f:
                    cache[obj.oid] = coff_lib.CoffObject(f.read(), obj.rel)
        return cache[obj.oid]

    @staticmethod
    def pieces_of(coff, secn):
        """[(start, end, name)] of a section cut at its symbols (labels and the section's own symbol aside): a function,
        or the funclets and handler stub of an EH section, or the tables of an .xdata$x section, each named by its first
        symbol."""
        sec = coff.sections[secn]
        syms = sorted((x.value, x.name) for x in sec.symbols if x.storage in (2, 3) and x.name != sec.name
                      and x.value < len(sec.data))
        out = []
        for k, (v, name) in enumerate(syms):
            if out and out[-1][0] == v:
                continue
            nxt = next((w for w, n in syms[k + 1:] if w > v), len(sec.data))
            out.append((v, nxt, name))
        return out

    def plain_sites(self, c0, f0, a, fname):
        """{piece name: {(target name, addend): {original target}}} of a changed function's plain piece and its own EH
        pieces, as the plain build binds them: the function's plain section f0 is the original's at a (the matcher
        verified it); its DIR32 relocations into its own associative sections place those pieces at the image's
        pointer there, each checked byte for byte (piece_matches), and so on from them (the handler stub, the FuncInfo,
        its maps, the funclets). Each relocation of a placed piece reads its original target in the image: a DIR32 at a
        relocated site, a REL32 in code."""
        prog = self.prog
        assoc0 = {}
        for s in c0.symbols.values():
            if 0 < s.section < len(c0.sections) and s.storage == 3 and s.value == 0 and \
                    s.name == c0.sections[s.section].name and s.aux and c0.sections[s.section].is_comdat and \
                    c0.sections[s.section].comdat_selection == 5:
                assoc0[s.section], = struct.unpack_from('<H', s.aux, 12)
        own = {f0} | {s for s, p in assoc0.items() if p == f0}
        cuts = {s: self.pieces_of(c0, s) for s in own}
        placed = {}                     # (section, start) -> (end, original address, name)
        cuts[f0] = [(0, len(c0.sections[f0].data), fname)]     # (the function: one piece, named by the function)
        placed[(f0, 0)] = (len(c0.sections[f0].data), a, fname)
        work = [(f0, 0)]
        while work:
            s0, lo = work.pop()
            hi, base, name = placed[(s0, lo)]
            sec = c0.sections[s0]
            for off, si0, typ in sec.relocs:
                if typ != DIR32 or not lo <= off < hi:
                    continue
                t = c0.symbols.get(si0)
                if t is None or t.section not in own:
                    continue
                p = base + off - lo
                if p not in prog.site_set:
                    continue
                addend, = struct.unpack_from('<I', sec.data, off)
                at = (prog.u32(p) - addend) & 0xffffffff
                piece = next(((s, e, n) for s, e, n in cuts[t.section] if s <= t.value < e), None)
                if piece is None or (t.section, piece[0]) in placed:
                    continue
                pa = at - (t.value - piece[0])
                if not self.piece_matches(c0.sections[t.section], piece[0], piece[1], pa):
                    continue
                placed[(t.section, piece[0])] = (piece[1], pa, piece[2])
                work.append((t.section, piece[0]))
        out = {}
        for (s0, lo), (hi, base, name) in placed.items():
            sec = c0.sections[s0]
            rows = out.setdefault(name, {})
            for off, si0, typ in sec.relocs:
                if not lo <= off < hi or typ not in (DIR32, REL32):
                    continue
                t = c0.symbols.get(si0)
                if t is None:
                    continue
                p = base + off - lo
                if typ == DIR32 and p in prog.site_set:
                    addend, = struct.unpack_from('<I', sec.data, off)
                    target = (prog.u32(p) - addend) & 0xffffffff
                elif typ == REL32 and sec.is_code and self.sv.region(p) == 'text':
                    addend, = struct.unpack_from('<i', sec.data, off)
                    target = (p + 4 + prog.s32(p) - addend) & 0xffffffff
                else:
                    continue
                rows.setdefault((t.name, addend & 0xffffffff), set()).add(target)
        return out

    def prove_eh(self, c0, f0, a):
        """K6 (A3 pass 4, the manager's G1 answer): whether the plain build proves a function's EH is the original's.
        From the plain function's section f0 (the original's at a: the matcher verified it), its relocations into its own
        associative sections at the original's sites give each EH piece's original address (the image's pointer there),
        and so on from each piece proved (the handler stub, the FuncInfo, its maps and handler arrays, the funclets). A
        piece is proved when its bytes are the original's there outside its relocated fields (piece_matches: what
        differs is relocated, and the binding rule binds it as the image has it). Where the push names a shared stub
        (the original's folded EH), the pieces are checked against the folded EH's pieces in the image, the same way.
        Not proved: a piece that differs in a plain byte (an immediate, a displacement: the plain build put an island of
        the image's bytes there), one the original reaches through no pointer, one reached from nothing. Returns
        (proved [(piece, original address, bytes, code)], not proved [(piece, why)]); both empty for a function with no
        EH."""
        prog = self.prog
        assoc0 = {}
        for s in c0.symbols.values():
            if 0 < s.section < len(c0.sections) and s.storage == 3 and s.value == 0 and \
                    s.name == c0.sections[s.section].name and s.aux and c0.sections[s.section].is_comdat and \
                    c0.sections[s.section].comdat_selection == 5:
                assoc0[s.section], = struct.unpack_from('<H', s.aux, 12)
        own = {s for s, q in assoc0.items() if q == f0 and not c0.sections[s].name.startswith('.debug$')}
        if not own:
            return [], []
        cuts = {s: self.pieces_of(c0, s) for s in own}
        placed, bad = {}, []
        work = [(f0, 0, len(c0.sections[f0].data), a)]
        while work:
            s0, lo, hi, base = work.pop()
            sec = c0.sections[s0]
            for off, si0, typ in sec.relocs:
                if typ != DIR32 or not lo <= off < hi:
                    continue
                tsym = c0.symbols.get(si0)
                if tsym is None or tsym.section not in own:
                    continue
                piece = next(((s, e, n) for s, e, n in cuts[tsym.section] if s <= tsym.value < e), None)
                if piece is None or (tsym.section, piece[0]) in placed:
                    continue
                site = base + off - lo
                if site not in prog.site_set:
                    placed[(tsym.section, piece[0])] = None
                    bad.append((piece[2], 'the original holds no pointer at %s, where the plain piece names it' % hx(site)))
                    continue
                addend, = struct.unpack_from('<I', sec.data, off)
                pa = ((prog.u32(site) - addend) & 0xffffffff) - (tsym.value - piece[0])
                if not self.piece_matches(c0.sections[tsym.section], piece[0], piece[1], pa):
                    placed[(tsym.section, piece[0])] = None
                    bad.append((piece[2], 'not the original\'s at %s outside its relocated fields' % hx(pa)))
                    continue
                placed[(tsym.section, piece[0])] = pa
                work.append((tsym.section, piece[0], piece[1], pa))
        for s in sorted(own):
            for lo, hi, n in cuts[s]:
                if (s, lo) not in placed:
                    bad.append((n, 'reached from nothing in the original'))
        out = []
        for (s, lo), pa in sorted(placed.items()):
            if pa is not None:
                hi, name = next((h2, n) for l2, h2, n in cuts[s] if l2 == lo)
                out.append((name, pa, hi - lo, c0.sections[s].is_code))
        return out, bad

    def plan_eh_gate(self):
        """K6, the gate (A3 pass 4, the manager's G1 answer): a changed function's EH is used (moved by rule a, kept in
        place, or shared through a folded stub) only where the plain build proves the object's EH for that function is
        the original's (prove_eh, on --plain-objs' object of its unit); a changed function with a piece not proved is
        refused, naming the function and the piece: the source's EH is not the original's, fix the source first. Measured
        on S1: a decomp funclet that calls a one-argument stand-in delete where the original's pushes the allocation's
        size (0x14) and calls 0x00aa1460; moved with its function (rule a), or with the original's folded EH kept, a
        changed function would run the wrong funclet. Also counts the tree's K6 debt: every listed function with EH of
        its own whose plain EH is not proved, changed or not (eh_debt). Counts; refusals in eh_refused."""
        stats = collections.Counter()
        self.eh_refused, self.eh_debt = [], []
        plain_is_self = os.path.normcase(os.path.abspath(self.args.objs)) == \
            os.path.normcase(os.path.abspath(self.args.plain_objs))
        changed = {(oid, si) for (oid, s), (a, size, si) in self.changed_at.items()}
        for obj in self.objs:
            c0 = obj.coff if plain_is_self else self.plain_object(obj)
            if c0 is None:
                continue
            for name, (a, size) in sorted(obj.listed.items()):
                f0 = next((s.section for s in c0.by_name.get(name, []) if 0 < s.section < len(c0.sections)
                           and c0.sections[s.section].is_code), None)
                if f0 is None:
                    continue
                proved, bad = self.prove_eh(c0, f0, a)
                if not proved and not bad:
                    continue
                stats['listed functions with EH of their own in the plain objects'] += 1
                if not bad:
                    continue
                stats["... whose EH the plain build does not prove the original's (the tree's K6 debt)"] += 1
                self.eh_debt.append(dict(address=hx(a), function=name, object=obj.rel, pieces=['%s: %s' % b for b in bad]))
                d = next((x for x in obj.coff.by_name.get(name, []) if x.section > 0), None)
                if d is not None and (obj.oid, d.index) in changed:
                    self.eh_refused.append('%s (%s, %s): %s' % (name, hx(a), obj.rel, '; '.join(
                        '%s: %s' % b for b in bad[:3])))
                    stats['changed functions refused (K6)'] += 1
        return stats

    def resolves_to(self, obj, si, delta, target):
        """True when the link is sure to resolve symbol si of obj plus delta to original address target: a definition
        of obj placed there, or a name link.py generates at that address. Not a name the units' maps give the address
        (addr_of_name, global_addr): the link binds a name to its definition, and where the runtime or another object
        defines it, that is elsewhere (S1c: _sprintf_s, which the maps give the game's wrapper at 0x00406d00, is the
        runtime's; the caller compares with canon's owner name instead)."""
        if obj.section_of(si) > 0:
            s = obj.sym(si)
            at, ok = obj.site(s.section, s.value)
            return at is not None and at + delta == target
        m = GENERATED.match(obj.name_of(si))
        return m is not None and int(m.group(2), 16) + delta == target

    def bind_as_plain(self):
        """The binding rule (A3 pass 4, the manager's G1). A verified piece of the plain build ends with every relocated
        field equal to the image's, whatever the decomp's name at that site stands for; a changed piece is not verified
        and binds by name, so where the name is the decomp's stand-in its copy silently reached another entity (S1: a
        catch's type descriptor named in a unit's namespace, which the CRT's name comparison no longer matches; unlisted
        destructors its funclets jump to; measured as binding drift). So a changed piece (a changed function, its
        funclets and handler stub, its EH tables) binds a reference as its plain piece binds it in the image, wherever
        the plain object's same piece has a reference to the same name with the same addend (plain_sites); a reference
        the plain piece lacks binds by name. Not where the target is the changed function's own code, funclets, tables
        or labels, a data item the build changed (rules b and 3), another changed function (its name is at its address:
        the hold, or the code in place), or a $SG literal (rule 1 binds those by their bytes); and by name where one name
        and addend reach two targets among the plain piece's sites (reported). Each reference is recorded with its
        expected target for the gate (check_binding_drift). None in the unmodified build. Counts."""
        stats = collections.Counter()
        self.binding_rows, self.binding_expect = [], []
        changed_starts = {a for a, size, si in self.changed_at.values()}
        items = [(int(d['address'], 16), int(d['address'], 16) + max(d['original_extent'], d['bytes'], 1))
                 for d in getattr(self, 'changed_data_pieces', ())]
        for (oid, secn), (a, size, si) in sorted(self.changed_at.items()):
            obj = self.objs_by_oid[oid]
            c0 = self.plain_object(obj)
            fname = obj.original_name(si)
            f0 = next((s.section for s in (c0.by_name.get(fname, []) if c0 else ()) if 0 < s.section < len(c0.sections)
                       and c0.sections[s.section].is_code), None)
            if f0 is None:
                stats['changed functions with no plain piece (by name, as before)'] += 1
                continue
            plain = self.plain_sites(c0, f0, a, fname)
            mine = {secn} | {s for s, p in obj.assoc.items() if p == secn}
            if str(getattr(self, 'in_place', {}).get((oid, secn), {}).get('eh', '')).startswith('folded'):
                mine = {secn}       # (A3 pass 4: in place on the folded EH: its own EH sections are no pieces of its own)
            for s in sorted(mine):
                sec = obj.coff.sections[s]
                if s in obj.remove or s in obj.drop:
                    continue
                pieces = self.pieces_of(obj.coff, s)
                for n, (off, tsi0, typ) in enumerate(sec.relocs):
                    if n in obj.drop_rel.get(s, ()) or typ not in (DIR32, REL32):
                        continue
                    piece = fname if s == secn else next((name for lo, hi, name in pieces if lo <= off < hi), None)
                    want = plain.get(piece)
                    tsi, delta = obj.target(s, n)
                    tname = obj.original_name(tsi0)
                    addend = struct.unpack_from('<I' if typ == DIR32 else '<i', sec.data, off)[0] & 0xffffffff
                    kind = None
                    if obj.section_of(tsi0) in mine:
                        kind = 'own piece'
                    elif LITERAL.match(tname) and tname.startswith('$SG'):
                        kind = 'literal (rule 1, by its bytes)'
                    targets = (want or {}).get((tname, addend))
                    if kind is None and not targets:
                        kind = 'by name (the plain piece has no such reference)'
                    if kind is None and len(targets) > 1:
                        kind = 'by name (one name and addend, two targets in the plain piece)'
                        self.binding_rows.append(dict(object=obj.rel, function=hx(a), section=s, offset=off,
                                                      name=tname, targets=sorted(hx(x) for x in targets)))
                    if kind is None:
                        target = next(iter(targets))
                        if target in changed_starts:
                            kind = 'a changed function (its name at its address)'
                        elif any(lo <= target < hi for lo, hi in items):
                            kind = 'a changed data item (rules b and 3)'
                    if kind is not None:
                        stats['references of changed pieces: %s' % kind] += 1
                        continue
                    self.binding_expect.append((obj, s, n, off, typ, target, tname))
                    tsym = obj.sym(tsi0)
                    if typ == DIR32 and LITERAL.match(tname) and tsym is not None and tsym.section > 0 and \
                            self.literal_is_original(obj, tsym, target):
                        # (a literal of its object: kept where the plain piece's site reads it, as bind_literal keeps
                        # a verified site's: its piece keyed at that original address; by name it had no place, and
                        # in plain .rdata, before every key, it moved all of .rdata: full 1d's seven constants)
                        self.literal_places[(obj.oid, tsym.section)].add((tsym.value, target))
                        self.__dict__.setdefault('literal_sites', []).append((obj.name_of(tsi0), obj, s, n, target))
                        stats['references of changed pieces: as the plain site (a literal of its own, kept at its '
                              'original address)'] += 1
                        continue
                    c = self.canon(target, code_only=typ == REL32 and sec.is_code, dry=True)
                    if self.resolves_to(obj, tsi, delta, target) or c == (obj.name_of(tsi), delta):
                        stats['references of changed pieces: as the plain site (already)'] += 1
                        continue
                    if c is None:
                        stats['references of changed pieces: the plain site\'s target has no owner (by name)'] += 1
                        self.binding_rows.append(dict(object=obj.rel, function=hx(a), section=s, offset=off,
                                                      name=tname, target=hx(target), why='no owner'))
                        continue
                    what = ('RTTI' if tname.startswith('??_R') else 'throw info' if tname.startswith(('__TI', '__CT'))
                            else 'code' if self.sv.region(target) == 'text' else 'data')
                    said = self.addr_of_name.get(obj.name_of(tsi), self.global_addr.get(obj.name_of(tsi)))
                    maps = said is not None and said + delta == target
                    stats['references of changed pieces: as the plain site (rebound: %s%s)' % (
                        what, "; the units' maps give its name that address" if maps else '')] += 1
                    self.binding_rows.append(dict(object=obj.rel, function=hx(a), section=s, offset=off, name=tname,
                                                  target=hx(target), bound_to=c[0], kind=what, maps_agree=maps))
                    if BINDING_RULE:
                        obj.redirect[(s, n)] = (obj.ext(c[0]), c[1])
        return stats

    def function_signature(self, coff, name):
        """(bytes, relocations [(offset, type, target name)]) of the code piece a function name starts in coff (to the
        section's next symbol), or None where coff defines no code under that name."""
        d = next((s for s in coff.by_name.get(name, []) if 0 < s.section < len(coff.sections) and s.storage == 2
                  and coff.sections[s.section].is_code), None)
        if d is None:
            return None
        sec = coff.sections[d.section]
        end = next((e for s, e, n in self.pieces_of(coff, d.section) if s == d.value), len(sec.data))
        rel = tuple(sorted((off - d.value, typ, coff.symbols[si].name if si in coff.symbols else '#%d' % si)
                           for off, si, typ in sec.relocs if d.value <= off < end))
        return bytes(sec.data[d.value:end]), rel

    def plan_copies(self):
        """K4 (A3 pass 4, the manager's G1): the copies of a listed function in other objects (inline COMDATs and the
        duplicates plan_duplicates kills) must not diverge unseen. The image has one function per address, and the
        unit that lists it owns it; moving that ownership to another object is not cheap here (the listing drives the
        owner, its keys, its hold and the survey), so: a copy changed (against its unit's plain object, --plain-objs)
        while the owner is not is refused, since its edit would be dropped without a word (S1's two non-owner edits,
        killed by plan_duplicates); two changed variants that differ, the owner's and a copy's, are refused, naming
        both units; and an owner changed while copies stay the plain's is a report row ("copies left as the
        original's", by unit), every one of them bound to the owner (its hold, or its code in place) as in the plain
        build. None in the unmodified build (--objs the plain folder: nothing to compare). Counts."""
        stats = collections.Counter()
        self.copy_rows, self.copies_refused = [], []
        if os.path.normcase(os.path.abspath(self.args.objs)) == os.path.normcase(os.path.abspath(self.args.plain_objs)):
            return stats
        differs = {}

        def changed_object(o):
            if o.oid not in differs:
                p = os.path.join(self.args.plain_objs, o.rel)
                differs[o.oid] = not os.path.exists(p) or open(p, 'rb').read() != open(o.path, 'rb').read()
            return differs[o.oid]
        owners_changed = {(oid, self.objs_by_oid[oid].original_name(si)) for (oid, s), (a, size, si) in
                          self.changed_at.items()}
        for obj in self.objs:
            for name, (a, size) in sorted(obj.listed.items()):
                # (an object that lists the name itself owns a function of its own under it, at its own address:
                # the decomp names two functions alike, and the link renames the second apart; no copy)
                ds = [d for d in self.sv.defs.get(name, ()) if d[1] == 'code' and d[0] != obj.oid
                      and d[0] in self.objs_by_oid and name not in self.objs_by_oid[d[0]].listed]
                if not ds:
                    continue
                mine = (obj.oid, name) in owners_changed
                own_sig = self.function_signature(obj.coff, name) if mine else None
                left, varied = [], []
                for oid, kind, sel, sz in ds:
                    o = self.objs_by_oid[oid]
                    if o is obj or not changed_object(o):
                        left.append(o.rel)
                        continue
                    c0 = self.plain_object(o)
                    sig = self.function_signature(o.coff, name)
                    if c0 is not None and sig == self.function_signature(c0, name):
                        left.append(o.rel)
                        continue
                    varied.append((o, sig))
                stats['listed functions with copies in other objects'] += 1
                # (the code a unit compiles a source into: its compiler and its optimisation flags, /O*; /GF and the
                # like change the names of its literals, not its code)
                compile_of = lambda x: (x.unit.get('compiler'), tuple(sorted(f for f in x.unit.get('flags', ())
                                                                             if f.startswith('/O'))))
                for o, sig in varied:
                    if compile_of(o) != compile_of(obj):
                        # (a unit of other flags compiles the same source into other code, in the plain build too, and
                        # inlines otherwise; the link resolves the name to the owner: its own code is never the
                        # function at the address, changed or not. A row, whether the owner changed or not)
                        self.copy_rows.append(dict(name=name, address=hx(a), owner=obj.rel, owner_changed=mine,
                                                   changed_copy=o.rel, why='another compile (compiler or optimisation): '
                                                                           'not compared'))
                        stats['copies changed, of another compile than their owner (compiler or /O): not compared'] += 1
                    elif not mine:
                        self.copies_refused.append('%s (%s): the copy in %s changed, its owner in %s did not' % (
                            name, hx(a), o.rel, obj.rel))
                        stats['copies changed while their owner is not: refused'] += 1
                    elif sig != own_sig:
                        self.copies_refused.append('%s (%s): two changed variants, the owner\'s in %s and %s\'s' % (
                            name, hx(a), obj.rel, o.rel))
                        stats['copies changed otherwise than their owner: refused'] += 1
                    else:
                        stats['copies changed as their owner'] += 1
                if mine and left:
                    self.copy_rows.append(dict(name=name, address=hx(a), owner=obj.rel, left_as_the_original=left))
                    stats["changed owners with copies left as the original's"] += 1
                    stats["copies left as the original's"] += len(left)
        return stats

    def check_binding_drift(self, exe, mapfile):
        """The binding rule's gate (A3 pass 4, the manager's G1), after the link, under --placement append (where every
        original piece keeps its address, so the image's target is the relink's): every reference of a changed piece
        that its plain piece shares (bind_as_plain's binding_expect, the exemptions counted apart there) must reach in
        the relink the target its plain site reaches in the image. Anything else is binding drift: a refusal, as the
        RVA-0 gate is. Reads the relink's field at each site, the piece's address from the map (its first name, of its
        own object)."""
        from pe_info import Image
        img = Image(exe)
        at = {}
        with open(mapfile, encoding='latin-1') as f:
            for line in f:
                m = MAP_LINE.match(line)
                if m and not line.lstrip().startswith('0000:'):
                    at.setdefault((m.group(1), os.path.basename(m.group(3)).lower()), int(m.group(2), 16))
                    at.setdefault((m.group(1), None), int(m.group(2), 16))

        def u32(va):
            try:
                return struct.unpack_from('<I', img.data, img.off(va - img.base))[0]
            except (ValueError, struct.error):
                return None
        out = dict(checked=0, drift=[], not_found=0, not_found_rows=[])
        cuts = {}
        starts = {}

        def same_bytes(sec, va):
            # (the section's bytes at va in the relink, its relocated fields set aside)
            if not sec.data:
                return True
            try:
                o = img.off(va - img.base)
            except ValueError:
                return False
            got = img.data[o:o + len(sec.data)]
            if len(got) != len(sec.data):
                return False
            fields = set()
            for off2, si2, typ2 in sec.relocs:
                fields.update(range(off2, off2 + 4))
            return all(got[k] == sec.data[k] for k in range(len(sec.data)) if k not in fields)

        def section_start(obj, s, base, depth):
            """Where section s of obj starts in the relink: from a name of it the map gives, or from a DIR32 pointer
            to it in another section of obj whose start is known (to two steps), the section's bytes checked there.
            None where neither finds it."""
            key = (obj.oid, s)
            if key in starts:
                return starts[key]
            starts[key] = None
            sec = obj.coff.sections[s]
            found = None
            if key not in cuts:
                cuts[key] = self.pieces_of(obj.coff, s)
            for lo, hi, name in cuts[key]:
                v = at.get((name, base))
                if v is not None:
                    found = v - lo
                    break
            if found is None and key in self.changed_at:
                si = self.changed_at[key][2]
                v = at.get((obj.name_of(si), base))
                found = None if v is None else v - obj.sym(si).value
            if found is None and depth < 2:
                for s2 in range(1, len(obj.coff.sections)):
                    if s2 == s or s2 in obj.remove or s2 in obj.drop or found is not None:
                        continue
                    sec2 = obj.coff.sections[s2]
                    for n2, (off2, si2, typ2) in enumerate(sec2.relocs):
                        t = obj.coff.symbols.get(si2)
                        if typ2 != DIR32 or t is None or t.section != s or n2 in obj.drop_rel.get(s2, ()) or \
                                (s2, n2) in obj.redirect:
                            continue
                        b2 = section_start(obj, s2, base, depth + 1)
                        v = None if b2 is None else u32(b2 + off2)
                        if v is None:
                            continue
                        addend, = struct.unpack_from('<I', sec2.data, off2)
                        cand = (v - addend - t.value) & 0xffffffff
                        if same_bytes(sec, cand):
                            found = cand
                            break
            starts[key] = found
            return found
        for obj, s, n, off, typ, target, tname in getattr(self, 'binding_expect', ()):
            if (obj.oid, s) not in cuts:
                cuts[(obj.oid, s)] = self.pieces_of(obj.coff, s)
            piece = next(((lo, name) for lo, hi, name in cuts[(obj.oid, s)] if lo <= off < hi), None)
            if (obj.oid, s) in self.changed_at:
                si = self.changed_at[(obj.oid, s)][2]
                piece = (obj.sym(si).value, obj.name_of(si))
            if piece is None:
                out['not_found'] += 1
                out['not_found_rows'].append(dict(object=obj.rel, section=s, offset=off, name=tname, why='no piece'))
                continue
            base = obj.rel and os.path.basename(obj.rel).lower()
            va = at.get((piece[1], base))
            if va is None:
                start = section_start(obj, s, base, 0)
                va = None if start is None else start + piece[0]
            if va is None:
                out['not_found'] += 1
                out['not_found_rows'].append(dict(object=obj.rel, section=s, offset=off, name=tname, piece=piece[1],
                                                  why='the map has no name of its section, and no pointer to it from '
                                                      'a piece it names'))
                continue
            site = va - piece[0] + off
            v = u32(site)
            sec = obj.coff.sections[s]
            addend = struct.unpack_from('<I' if typ == DIR32 else '<i', sec.data, off)[0]
            want = (target + addend) & 0xffffffff
            got = v if typ == DIR32 else ((site + 4 + v) & 0xffffffff if v is not None else None)
            out['checked'] += 1
            if got != want:
                out['drift'].append(dict(object=obj.rel, piece=piece[1], offset=off, site=hx(site), name=tname,
                                         expected=hx(target), found=hx((got - addend) & 0xffffffff)
                                         if got is not None else None))
        out['ok'] = not out['drift'] and not out['not_found']
        return out

    def in_changed_code(self, obj, secn):
        """True for a changed function's own section or one of its EH sections (a modified build)."""
        return (obj.oid, secn) in self.changed_at or (obj.oid, secn) in getattr(self, 'changed_eh_sections', ())

    def bind_changed_literals(self):
        """Rule 1 (A3 pass 3): a changed function binds its string literals by their bytes, never by the map's names. A
        unit compiled without string pooling names each literal $SG<n> from one counter of its file, so an edit renumbers
        every later literal and the unit's map names their original addresses by the old numbers. The changed
        function's relocation reaches its object's own static; measured before this rule (docs/a3_linker_pass3.md): a
        literal no verified site of an unchanged function places was a dead piece of the unit's split section, and the
        reference resolved to the image base, which the RVA-0 gate refused. Here each such literal of a changed function
        is placed by its bytes (to the terminator): where an unchanged function's verified site placed it, as it
        stands; else at the lowest original address among the unit's own literals (the addresses its map gives its $SG
        names) whose bytes in your image are the same, read-only data with no pointer in it (literal_places: the
        object's own piece is kept and keyed there); else it is a new piece, split out of its section and keyed after
        every original piece of read-only data (new_spans, plan_data_keys). Units with string pooling name their
        literals by their bytes (??_C@): nothing to do. None in the unmodified build. Counts."""
        stats = collections.Counter()
        cands = {}
        for obj, secn, n, si in getattr(self, 'changed_literal_refs', ()):
            t = obj.sym(si)
            tsec = obj.coff.sections[t.section]
            key = (obj.oid, t.section)
            if any(v == t.value for v, a in self.literal_places.get(key, ())):
                stats['rule 1: a changed function\'s $SG references to a literal a verified site placed'] += 1
                continue
            size = self.literal_bytes(tsec, t.value)
            data = bytes(tsec.data[t.value:t.value + size])
            if obj.oid not in cands:        # the unit's own literals: its map's $SG addresses
                cands[obj.oid] = sorted({a for name, a in obj.umap.items() if LITERAL.match(name) and
                                         name.startswith('$SG')})
            at = next((a for a in cands[obj.oid] if self.sv.region(a) == 'rdata' and self.prog.read(a, size) == data
                       and not self.prog.sites_in(a - 3, a + size)), None)
            if at is not None:
                self.literal_places[key].add((t.value, at))
                stats['rule 1: a changed function\'s $SG references placed by their bytes at a literal of the unit'] += 1
                self.__dict__.setdefault('changed_literal_rows', []).append(dict(
                    object=obj.rel, section=t.section, symbol=t.name, bytes=size, address=hx(at), rule='by its bytes'))
                continue
            spans = self.__dict__.setdefault('new_spans', collections.defaultdict(set))
            if (t.value, t.value + size) not in {(s, e) for s, e, k in spans[key]}:
                spans[key].add((t.value, t.value + size, 'read-only'))
                self.__dict__.setdefault('changed_literal_rows', []).append(dict(
                    object=obj.rel, section=t.section, symbol=t.name, bytes=size, address=None,
                    rule='no literal of the unit has its bytes: a new piece'))
            stats['rule 1: a changed function\'s $SG references to a new literal (a new piece)'] += 1
        return stats

    def literal_copy_bytes(self, name):
        """The bytes of the literal a name stands for (an object's COMDAT copy, as literal_is_original reads it, or
        the runtime's own literal), or None."""
        cache = self.__dict__.setdefault('_literal_copy_bytes', {})
        if name not in cache:
            data = None
            for o, i in (self.defs.get(name) or ())[:1]:
                t = o.sym(i)
                if t is not None and t.section > 0:
                    tsec = o.coff.sections[t.section]
                    end = min([s.value for s in tsec.symbols if s.value > t.value] or [len(tsec.data)])
                    data = bytes(tsec.data[t.value:end])
                    if not name.startswith(('__real@', '__xmm@')):
                        data = data.rstrip(b'\0') + b'\0'
            if data is None:
                data = next((d for n, d in self.runtime_literal_owner.values() if n == name), None)
            cache[name] = data
        return cache[name]

    def literal_bytes_at(self, name, a):
        """Stage 3d: the literal name stands for holds the original's bytes at a (read-only data, no pointer in it)."""
        data = self.literal_copy_bytes(name)
        return bool(data) and self.sv.region(a) == 'rdata' and self.prog.read(a, len(data)) == data and \
            not self.prog.sites_in(a - 3, a + len(data))

    def literal_holds(self, name, a):
        """The literal an object defines under name holds the original's bytes at a (literal_is_original), or name is
        the runtime's own literal the original reads there (runtime_literals_at checked its bytes against the image)."""
        if self.runtime_literal_owner.get(a, (None,))[0] == name:
            return True
        return any(self.literal_is_original(o, o.sym(i), a) for o, i in (self.defs.get(name) or ())[:1])

    def literal_is_original(self, obj, t, a):
        """The literal t of obj holds what the original has at a: the same bytes, in read-only data, no pointer."""
        if t is None or t.section <= 0:
            return False
        tsec = obj.coff.sections[t.section]
        end = min([s.value for s in tsec.symbols if s.value > t.value] or [len(tsec.data)])
        mine = bytes(tsec.data[t.value:end])
        if not t.name.startswith(('__real@', '__xmm@')):
            mine = mine.rstrip(b'\0') + b'\0'      # a string: the alignment padding after it is not part of it
        return (self.sv.region(a) == 'rdata' and self.prog.read(a, len(mine)) == mine
                and not self.prog.sites_in(a - 3, a + len(mine)))

    def trusted(self, name, a):
        """A name that resolves by name to something whose original address the model does not know: kept, unless it
        is an object's own unlisted compile of code a unit lists at a (the matched copy wins)."""
        if name in self.defs:
            if a in self.code_owner and all(kind_of_section(o.coff.sections[o.section_of(si)]) == 'code'
                                             for o, si in self.defs[name]):
                return False
            return True
        if name.startswith('__imp_') and a in self.sv.iat:     # an import the unit binds to another IAT slot:
            return False                                       # the slot's own import (CoInitialize, not
        return name in self.sv.libdefs or name in self.provided_by_globals   # GetModuleHandleA)

    # -- the import thunks (milestone 3, stage 3b2) ----------------------------------------------------------------
    def thunk_name(self, slot):
        """The name of the thunk an import library would make for the import at IAT slot (its __imp_ name without
        the prefix: _closesocket@4, _D3DXPlaneTransform@12)."""
        return self.sv.import_symbols()[slot][len('__imp_'):]

    def import_thunk_stubs(self):
        """The original's import thunks no unit lists (the inventory's 11 at 0x00ee6d44..0x00ee6d86, WSOCK32's), as
        stubs for code.obj to generate: {address: (end, slot, the thunk's name)}."""
        out = {}
        for a, (dll, imp) in self.sv.thunk_at.items():
            slot = self.prog.u32(a + 2)
            out[a] = (a + 6, slot, self.thunk_name(slot))
        return out

    def write_import_object(self, path):
        """imports.obj (tools/gen_imports.py): the import table from your image's names and order, the __imp_ names
        the objects use, and the hints (stage 3c2), in this order: your toolchain's import library's where it has one;
        else the name's index in the DLL's own export name table, the DLLs the game ships read in your game folder
        (--game), the others in Windows' 32-bit system folder (--system-dlls); else, for binkw32 (RECORD_HINT_DLLS),
        your image's own hint. The DLLs are only read. No import library goes on the line."""
        from gen_imports import write_imports, export_name_index
        from pe_info import imports as pe_imports
        sv, args = self.sv, self.args
        names = sv.import_symbols()
        record = {(d['dll'].lower(), x['name']): x['hint'] for d in pe_imports(self.prog.img) for x in d['functions']
                  if 'name' in x and d['dll'].lower() in RECORD_HINT_DLLS}
        tables, read, unread = {}, {}, []

        def table(dll):
            if dll not in tables:
                folder = args.game if dll.lower() in GAME_DLLS else args.system_dlls
                p = os.path.join(folder, dll)
                if os.path.isfile(p):
                    tables[dll], read[dll] = export_name_index(p), p
                elif args.hints_without_source:
                    tables[dll] = {}
                    unread.append(p)
                else:
                    raise SystemExit("link.py: no %s in %s: the hints of its imports come from its export name table. "
                                     "Pass --game <your game folder> or --system-dlls <Windows' 32-bit system folder>; "
                                     "or --hints-without-source, which writes 0 for them (the checkpoint then differs)"
                                     % (dll, folder))
            return tables[dll]

        def hint(dll, name):
            if sv.import_libs.get(dll.lower()):
                rec = sv.imp_by_slot_name.get((dll.lower(), name))
                return (rec.ordinal_or_hint, 'import library') if rec is not None else (None, None)
            i, r = table(dll).get(name), record.get((dll.lower(), name))
            if r is not None and i != r:
                return r, "your image's record"
            return (i, "the DLL's export name table") if i is not None else (None, None)
        stats, slots = write_imports(self.prog.img, lambda dll, i, slot: names[slot], hint, path)
        stats['dlls_read'] = dict(sorted(read.items()))
        if unread:
            stats['dlls_not_found (--hints-without-source)'] = unread
        return stats

    # -- step 3: code from the image, and the initialiser table -------------------------------------------------------
    def recipe_eh_tails(self):
        """The recipe's EH tails as code ranges (overlapping tails merged): an island copies one when the unit's own
        compile of a listed function's EH does not match the original."""
        spans = sorted((int(t['address'], 16), int(t['address'], 16) + t['size'], t['parent'])
                       for u in self.units for t in u.get('eh_tails', []))
        out = []
        for s, e, parent in spans:
            if out and s < out[-1][1]:
                out[-1][1] = max(out[-1][1], e)
            else:
                out.append([s, e, parent])
        return [(s, e, dict(cls='eh', provider='compiler: .text$x of the listed function at %s (recipe eh_tail)' % p))
                for s, e, p in out]

    def plan_code(self):
        sv = self.sv
        # (stage 3b1: where a verified piece of an object that owns its address begins inside an inventory item, the
        # inventory took two functions for one, and an island of that item ends there: 0x00fdd3e0 in 0x00fdd3b0's)
        cuts = []
        for a in self.piece_owner:
            item = sv.scope_item(a)
            if item and item[0] < a and self.code_piece_owner(a):
                cuts.append(a)
        # (stage 3b2: NVAPI's lazily bound stubs generated from their slots, all 358, instead of islands; and the
        # original's import thunks no unit lists, WSOCK32's 11, under the import's thunk name: no import library is
        # on the line, so link.exe makes none)
        stubs = None
        if self.level >= 4:
            stubs = {s: (e, int(it['slot'], 16), None) for s, e, it in sv.scope_items if it['cls'] == 'third-party'
                     and 'slot' in it and 'nvapi' in it['provider'].lower()}
            stubs.update(self.import_thunk_stubs())
        self.islands = CodeIslands(sv, lambda v: self.canon(v, code_only=True), self.island_data, self.log,
                                   extra_items=self.recipe_eh_tails(), align_of=self.code_alignment, cuts=cuts,
                                   stubs=stubs)
        self.islands.trap_in_data = self.level >= 4       # (stage 3b2: the trap leaves .text)
        stats = collections.Counter()
        stats['NVAPI stubs generated'] = sum(1 for v in (stubs or {}).values() if v[2] is None)
        stats['import thunks generated'] = sum(1 for v in (stubs or {}).values() if v[2] is not None)
        stats['inventory items cut where a verified piece of an object begins inside'] = len(cuts)
        for obj in self.objs:                           # the objects' own initialiser registrations go
            for sec in obj.coff.sections[1:]:
                if sec.name.startswith('.CRT$') and sec.relocs:
                    obj.drop.add(sec.index)
                    stats['registrations dropped'] += len(sec.relocs)
        lo, hi, _ = sv.scope_summary['init_tables']['C++ dynamic initializer']
        lo, hi = int(lo, 16), int(hi, 16)
        slots = []
        first_library = None
        for p in range(lo + 4, hi, 4):                  # __xc_a's own slot is libcmt's
            v = self.prog.u32(p)
            if not v:
                slots.append(None)
                continue
            item = sv.scope_item(v)
            if item and item[2]['cls'] == 'library':
                if first_library is None:
                    first_library = len(slots)
                # (stage 3b2: the runtime's own initialiser takes its original slot, by name: wflog's at slot 3 runs
                # after the two initlocks of slots 1 and 2, which its locale code needs, as in the original)
                name = self.runtime_initialiser_name(v) if self.level >= 4 else None
                slots.append((name, 0) if name else None)
                stats['library slots: the runtime\'s initialiser, by name' if name else
                      'library slots left to the library'] += 1
                continue
            c = self.canon(v, code_only=True)
            if c is None:
                raise SystemExit('initialiser table slot %s: nothing provides %s' % (hx(p), hx(v)))
            slots.append(c)
            stats['initialisers'] += 1
        cut = first_library if first_library is not None else len(slots)
        self.init_table = [('.CRT$XCT', slots[:cut]), ('.CRT$XCV', slots[cut:])]
        return stats

    def runtime_initialiser_name(self, v):
        """The public name of the runtime member section placed at original address v (an initialiser of the C++
        table's library slots: wclog's wflog, iosptrs' init_atexit, locale0's classic_locale), given one where it
        has none (they are statics), or None."""
        node = next((n for n, a in getattr(self, 'member_places', {}).items() if a == v), None)
        if node is None:
            return None
        obj = self.objs_by_oid[node[0]]
        for x in obj.coff.sections[node[1]].symbols:
            if x.value == 0 and x.storage == 2:
                return x.name
        name = '__fnvrt_%08x' % v
        if not any(d[0] == name for d in obj.extra_defs):
            obj.extra_defs.append((name, node[1], 0, 0x20))
        return name

    def island_data(self, v):
        return self.canon(v)

    IDENTITY = 'kept for identity: nothing references it'

    def identity_islands(self):
        """Stage 3b1: the original's code that no unit provides gets an island whether anything references it or not:
        every item of the inventory of a game kind (an unlisted function, an EH piece, an initialiser or atexit
        destructor) that no listed function, no verified piece of an object (code_piece_owner) and no island holds.
        Called once the references are known, so that an island something needs keeps that reason: these are the
        islands kept only for byte identity, the debt's second kind. The runtime's, the import thunks and the
        third-party code are stage 3b2's. Returns counts by class."""
        out = collections.Counter()
        if self.islands is None:
            return out
        # what the objects hold: every listed function, and the span of each verified piece that owns its address
        # (a unit's funclet can hold two of the inventory's items: the byte after a label inside it, $LN33, Ghidra
        # cut apart)
        held = [(a, a + size) for a, (obj, si, size) in self.code_owner.items()]
        for a in self.piece_owner:
            own = self.code_piece_owner(a)
            if own:
                obj, secn, si = own
                at = obj.sym(si).value
                held += [(a, a + pe - ps) for ps, pe, x, ok in obj.places[secn] if ps == at][:1]
        held.sort()
        starts = [h[0] for h in held]

        def held_by_an_object(s, e):
            i = bisect.bisect_right(starts, s) - 1
            return any(held[j][0] <= s and e <= held[j][1] for j in range(max(0, i - 4), i + 1))
        changed_eh = getattr(self, 'changed_eh_code', [])
        for s, e, it in self.sv.scope_items:
            if it['cls'] not in ('unknown', 'eh', 'initializer', 'atexit') or self.sv.region(s) != 'text':
                continue
            if s in self.islands.items or self.inside_listed(s) or self.code_piece_owner(s) or held_by_an_object(s, e):
                continue
            if self.in_changed_eh(s, e, changed_eh):
                # (rule a, A3 pass 2: a changed function's original EH pieces are changed with it, never islands; held
                # by fill under --placement append, plan_keys)
                out['EH pieces of changed functions: not kept for identity'] += 1
                continue
            if self.islands.need(s, self.IDENTITY):
                out['%s islands kept for identity' % it['cls']] += 1
                out['%s islands kept for identity, bytes' % it['cls']] += e - s
        return out

    # -- step 4: the kept set ----------------------------------------------------------------------------------------
    def plan_kept_set(self, extra_roots, aliases, library_refs=()):
        """Stage 3a of docs/milestone3_plan.md: the original's kept set, decided here by original address, for a link
        with the original's /OPT:NOREF /OPT:NOICF (link.exe keeps every section it is given and folds nothing).

        The original's linker pruned and folded nothing, and its objects held exactly what its image holds: every
        listed function, whether anything reaches it or not, and nothing the decomp adds. So the kept set is every
        listed function (one section per original address: the one of the unit that lists it) and what the kept
        sections reach through their relocations, once the bindings point every reference at its original address's
        owner. The other roots are what the generated objects and aliases.obj reference, WinMain, the objects' plain
        initialiser-table sections (.CRT$X*: their entries were emptied by plan_code; they stay as /OPT:REF kept them,
        and the table with them, tools/check_inittab.py), and the definitions the runtime libraries reference where
        they have an original address (the game's operator new and delete; not hkpworldagentutil.obj's _main, which
        only libcmt's console start-up, never linked here, references). A name several COMDATs
        define (an inline function, a vftable, a literal) has one definition kept: the listed unit's copy, else what
        link.exe's own selection takes ("largest": the largest), else a copy verified at its original address, else
        the first one linked; the other copies leave.

        Every other object section leaves the image: IMAGE_SCN_LNK_REMOVE, aligned 1 (an emptied section still aligns
        its group: Obj.write), with its relocations deleted, so that it reports no unresolved name and pulls no
        library member (an undefined external no relocation uses any more is renamed ORPHAN). Its associative
        sections leave with it. A reached associative section (EH funclets and tables come with their parent) none
        of whose pieces a live relocation reaches leaves too: the original's EH replaced the unit's. Emptied is not
        removed. Pieces of kept sections nothing live reaches lose their relocations (restore_dead_pieces gives back
        those that reach a kept section). Iterated with the dead pieces until both agree."""
        # name -> the one (oid, section) whose definition the link keeps
        definer, copies = {}, collections.defaultdict(list)
        children = collections.defaultdict(list)
        for obj in self.objs:
            coff = obj.coff
            for secn, parent in obj.assoc.items():
                children[(obj.oid, parent)].append(secn)
            for s in coff.symbols.values():
                if s.section <= 0 or s.index in obj.undefine or obj.storage_of(s.index) != 2:
                    continue
                name = obj.name_of(s.index)
                sec = coff.sections[s.section]
                if sec.is_comdat and sec.comdat_selection not in (1, 5):
                    copies[name].append((obj, s))
                else:
                    definer[name] = (obj.oid, s.section)
            for name, secn, value, typ in obj.extra_defs:
                definer[name] = (obj.oid, secn)
        listed = {(obj.oid, obj.section_of(si)) for obj, si, size in self.code_owner.values()}

        def rank(o, s):
            sec = o.coff.sections[s.section]
            node = (o.oid, s.section)
            return (node in listed, len(sec.data) if sec.comdat_selection == 6 else 0,
                    o.site(s.section, s.value)[1] or node in self.literal_places, -o.oid)
        stats = collections.Counter()
        for name, ds in copies.items():
            if name in definer:         # a strict definition: every COMDAT copy gives way (plan_duplicates)
                continue
            o, s = max(ds, key=lambda d: rank(*d))
            definer[name] = (o.oid, s.section)
            if len(ds) > 1:
                stats['names several COMDATs define: one copy kept'] += 1
                if (o.oid, s.section) in listed and min(d[0].oid for d in ds) != o.oid:
                    stats["... of them listed functions link.exe's first copy would not be"] += 1
        reach = set()
        work = []
        parent = {}                     # node -> the node (or root label) it was first reached from

        def add(node, frm):
            if node not in reach:
                reach.add(node)
                work.append(node)
                parent[node] = frm
                obj = self.objs_by_oid[node[0]]
                for ch in children.get(node, ()):
                    add((node[0], ch), node)
                if node[1] in obj.assoc:        # an associative section is linked only with its parent
                    add((node[0], obj.assoc[node[1]]), node)

        roots = []
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.name.startswith('.CRT$') and not sec.is_comdat and not sec.flags & SKIP_SECTION:
                    roots.append(((obj.oid, sec.index), 'root: an initialiser table section (.CRT$)'))
        for a, (obj, si, size) in self.code_owner.items():     # every listed function that owns its address
            roots.append(((obj.oid, obj.section_of(si)), 'root: listed function'))
        # stage 3b1: every other verified code piece that owns its original address stays too (code_piece_owner),
        # whether anything reaches it or not, as the original holds it: a standalone one is a root, an EH piece of a
        # kept listed function is live in its section (dead_pieces)
        self.identity_pieces = collections.defaultdict(set)
        for a in sorted(self.piece_owner):
            own = self.code_piece_owner(a)
            if own is None or (own[0].oid, own[1]) in listed:
                continue
            obj, secn, si = own
            if secn in obj.assoc:
                self.identity_pieces[(obj.oid, secn)].add(obj.sym(si).value)
            else:
                roots.append(((obj.oid, secn), 'root: verified code that owns its original address'))
                stats['verified standalone code that owns its address: roots'] += 1

        # names resolved to another definition: globals.obj's /ALTERNATENAME (A1.4's aliases onto a definition) and
        # the objects' own (#pragma comment(linker, "/alternatename:...")); an object's /include names a root
        galias = dict(self.object_directives()[0], **self.generator.aliases)

        def resolve(name):
            node = definer.get(name) or definer.get(aliases.get(name, '')) or definer.get(galias.get(name, ''))
            return (node,) if node else ()
        roots += [(node, 'root: an object\'s /include, ' + name[:60]) for name in sorted(self.object_directives()[1])
                  for node in resolve(name)]

        roots += [(node, 'root: ' + name[:60]) for name in sorted(extra_roots) for node in resolve(name)]
        # (stage 3d: a unit's copy of a literal lent to a constant's read-only address, which nothing references before
        # plan_data_keys binds the constant's references to the owner there, stays for identity)
        roots += [(node, 'root: a unit\'s lent literal copy at its original address, for identity (stage 3d)')
                  for node in sorted(getattr(self, 'identity_data_roots', ()))]
        for name in sorted(set(library_refs) - set(extra_roots)):
            for node in resolve(name):
                obj = self.objs_by_oid[node[0]]
                # a library twin's copy is no root: the runtime owns that address (library_twins). Upstream's #32
                # gave 0x00eccf00's copy the runtime's own name, __c_exit, so libcmt's reference reaches it by name
                if any(p[2] in self.lib_twin for p in obj.places.get(node[1], ())):
                    stats['runtime library references to a library twin\'s copy: not roots'] += 1
                    continue
                if self.section_address(obj, obj.coff.sections[node[1]]):
                    roots.append((node, 'root: a runtime library\'s reference, ' + name[:50]))
                else:
                    stats['runtime library references to a definition without an original address: not roots'] += 1
        # An associative section (EH funclets, EH tables) comes with its parent whatever references it, so inside
        # one, a piece only dead pieces reach is dead too: its relocations do not count, and are deleted. Repeated
        # until the section reach and the dead pieces agree.
        dead, live = {}, set()
        for _ in range(8):
            reach.clear()
            parent.clear()
            for r, why in roots:
                add(r, why)
            while work:
                oid, secn = work.pop()
                obj = self.objs_by_oid[oid]
                if secn in obj.drop:
                    continue
                skip = dead.get((oid, secn), ())
                gone = obj.drop_rel.get(secn, ())
                for n in range(len(obj.coff.sections[secn].relocs)):
                    if n in skip or n in gone:
                        continue
                    si, _ = obj.target(secn, n)
                    for name in obj.names_reached(si):      # a weak external reaches its default too
                        for node in resolve(name):
                            add(node, (oid, secn))
                    if obj.storage_of(si) not in (2, WEAK_EXTERNAL):
                        t = obj.sym(si)
                        if t is not None and t.section > 0:
                            add((oid, t.section), (oid, secn))
            ext_live = set(extra_roots) | set(aliases.values())   # names live relocations use, by name
            for oid, secn in reach:
                obj = self.objs_by_oid[oid]
                skip = dead.get((oid, secn), ())
                gone = obj.drop_rel.get(secn, ())
                for n in range(len(obj.coff.sections[secn].relocs)):
                    if n not in skip and n not in gone:
                        si, _ = obj.target(secn, n)
                        for name in obj.names_reached(si):
                            ext_live.add(name)
                            ext_live.add(aliases.get(name, name))
                            ext_live.add(galias.get(name, name))
            new, live = self.dead_pieces(reach, dead, ext_live)
            if new == dead:
                break
            dead = new
        self.prune_added_rel = {}
        for (oid, secn), ns in dead.items():
            obj = self.objs_by_oid[oid]
            self.prune_added_rel[(oid, secn)] = ns - obj.drop_rel[secn]
            obj.drop_rel[secn] |= ns
        self.reach_parent = parent
        stats['relocations in dead pieces deleted'] = sum(len(v) for v in dead.values())
        self.definer = definer
        self.removed_nodes, self.removed_info, self.removed_marks = set(), {}, {}
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.flags & SKIP_SECTION or sec.name.startswith('.debug$'):
                    continue
                node = (obj.oid, sec.index)
                if node in reach:
                    # (an associative section of a kept parent, every piece dead: the original's EH replaced it;
                    # the .CRT$ pieces of the table stay as they are)
                    if sec.index not in obj.assoc or node in live or sec.name.startswith('.CRT$'):
                        continue
                    stats['reached associative sections, every piece dead: removed'] += 1
                marks = (sec.index not in obj.remove, bool(sec.relocs) and sec.index not in obj.drop)
                self.removed_marks[node] = marks
                obj.remove.add(sec.index)
                if marks[1]:
                    obj.drop.add(sec.index)
                    stats['relocations deleted with their sections'] += len(sec.relocs)
                self.removed_nodes.add(node)
                stats['sections removed (%s)' % kind_of_section(sec)] += 1
                stats['bytes removed (%s)' % kind_of_section(sec)] += len(sec.data)
        # A removed function's own debug records (.debug$F, associative) leave with it: the compiler gives an FPO
        # record a relocation to an undefined symbol of the function's own name (??_GBSStream's in
        # queuedfiles_o2_variant.obj), which kept that name in use once every copy of it was removed (LNK2001).
        self.removed_debug = []
        for obj in self.objs:
            for secn, up in obj.assoc.items():
                sec = obj.coff.sections[secn]
                if sec.name.startswith('.debug$') and (obj.oid, up) in self.removed_nodes and secn not in obj.remove:
                    self.removed_debug.append((obj, secn, bool(sec.relocs) and secn not in obj.drop))
                    obj.remove.add(secn)
                    if self.removed_debug[-1][2]:
                        obj.drop.add(secn)
                    stats['debug records of removed sections removed with them'] += 1
        stats.update(self.removed_define_nothing())
        for oid, secn in self.removed_nodes:
            obj = self.objs_by_oid[oid]
            sec = obj.coff.sections[secn]
            names = sorted(obj.name_of(s.index) for s in sec.symbols if s.storage in (2, 3)
                           and s.index not in obj.undefine)
            self.removed_info[(oid, secn)] = (obj.rel, sec.name, names, kind_of_section(sec))
        stats['sections kept'] = len(reach) - stats['reached associative sections, every piece dead: removed']
        self.pruned = [self.removed_info[n][:3] for n in sorted(self.removed_nodes)]
        return stats

    def object_directives(self):
        """({alternate name: definition}, {included names}) of the objects' own .drectve sections: link.exe applies
        an object's /alternatename to the whole link, and its /include makes the name a root (codecvt<char>::id in
        blk_00ac0000_od_ob1_variant.obj)."""
        if not hasattr(self, '_directives'):
            alt, inc = {}, set()
            for obj in self.objs:
                for sec in obj.coff.sections[1:]:
                    if sec.name != '.drectve':
                        continue
                    for t in sec.data.decode('latin-1').split():
                        key, _, value = t.partition(':')
                        if key.lower() in ('/alternatename', '-alternatename') and '=' in value:
                            a, b = value.split('=', 1)
                            alt.setdefault(a, b)
                        elif key.lower() in ('/include', '-include') and value:
                            inc.add(value)
            self._directives = (alt, inc)
        return self._directives

    def removed_define_nothing(self):
        """A removed section defines nothing. link.exe resolves a name to the first definition it reads, also one in
        a section it then leaves out (IMAGE_SCN_LNK_REMOVE): in the first link of the kept set the 17 listed functions
        another object's removed copy came first for were called at 0x00400000 (RVA 0, no error), and a literal or a
        float constant whose first copy was removed pulled the runtime member that defines the same COMDAT name
        (libcmt's _bessel_.obj for __real@4000000000000000, wlocale.obj for "true": 49 members). So every external
        definition of a removed section is renamed out of the way (<name>$fnvrm<object>_<symbol>), and the object's own
        references to it follow the name to its one kept definition, the weak externals defaulting to it too
        (??_E -> ??_G). A name only removed sections defined is then undefined: link.exe reports it."""
        stats = collections.Counter()
        self.renamed_marks, self.redirect_marks, self.weak_marks = [], [], []
        by_obj = collections.defaultdict(list)
        for oid, secn in self.removed_nodes:
            by_obj[oid].append(secn)
        for oid, secns in by_obj.items():
            obj = self.objs_by_oid[oid]
            dead = {}
            for secn in secns:
                for s in obj.coff.sections[secn].symbols:
                    if obj.storage_of(s.index) != 2 or s.index in obj.undefine:
                        continue
                    name = obj.name_of(s.index)
                    if name.endswith('$fnvdup%d' % oid):     # killed already (plan_duplicates): references follow
                        continue
                    dead[s.index] = name
            if not dead:
                continue
            for si, name in dead.items():
                # (one name per symbol: an object can define one COMDAT name in two sections, _fabsf in a Havok
                # variant, which link.exe accepts only while an earlier object defines the name: LNK1179 otherwise)
                self.renamed_marks.append((obj, si, obj.rename.get(si)))
                obj.rename[si] = '%s$fnvrm%d_%d' % (name, oid, si)
            stats['definitions in removed sections renamed'] += len(dead)
            for sec in obj.coff.sections[1:]:
                # (not a debug section: a removed function's .debug$F record names it, and leaves with it)
                if sec.index in obj.drop or sec.index in obj.remove or sec.name.startswith('.debug$'):
                    continue
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if si in dead and (sec.index, n) not in obj.redirect:
                        obj.redirect[(sec.index, n)] = (obj.ext(dead[si]), 0)
                        self.redirect_marks.append((obj, (sec.index, n)))
                        stats['references of kept sections moved to the kept definition'] += 1
            for s in obj.coff.symbols.values():
                if s.storage == WEAK_EXTERNAL and obj.weak_target(s.index) in dead and s.index not in obj.weak_default:
                    obj.weak_default[s.index] = obj.ext(dead[obj.weak_target(s.index)])
                    self.weak_marks.append((obj, s.index))
                    stats['weak externals defaulting to a removed definition, moved'] += 1
        return stats

    def restore_dead_pieces(self, generated, aliases):
        """Relocations of dead pieces in kept sections (deleted by plan_kept_set) come back where their target is
        kept: a kept section's definition, a static of a kept section, a name the generated objects define
        (globals.obj, code.obj), or an alias of aliases.obj onto one of those. A dead piece that reaches a removed
        section, a runtime library's name or an import stays emptied: it must pull nothing into the image."""
        galias = dict(self.object_directives()[0], **self.generator.aliases)

        def kept_name(name, depth=0):
            node = self.definer.get(name)
            if node is not None:
                return node not in self.removed_nodes
            for table in (galias, aliases):     # an alias is kept where its definition is
                if name in table and table[name] != name and depth < 4:
                    return kept_name(table[name], depth + 1)
            return name in generated

        def keeps(obj, secn, n):
            si, _ = obj.target(secn, n)
            if obj.storage_of(si) in (2, WEAK_EXTERNAL):
                return all(kept_name(nm) for nm in obj.names_reached(si))
            t = obj.sym(si)
            return t is not None and t.section > 0 and (obj.oid, t.section) not in self.removed_nodes

        out = collections.Counter()
        self.dead_left = collections.Counter()      # what the relocations left deleted name, by kind
        for (oid, secn), ns in self.prune_added_rel.items():
            if (oid, secn) in self.removed_nodes:
                continue
            obj = self.objs_by_oid[oid]
            back = {n for n in ns if keeps(obj, secn, n)}
            obj.drop_rel[secn] -= back
            out['dead-piece relocations restored'] += len(back)
            out['dead-piece relocations left deleted'] += len(ns) - len(back)
            for n in ns - back:
                si, _ = obj.target(secn, n)
                name = obj.name_of(si)
                lib = self.sv.libdefs.get(name)
                self.dead_left['%s in %s' % ('an import' if name.startswith('__imp_') or lib not in (
                    None, 'libcmt.lib', 'libcpmt.lib', 'oldnames.lib') else 'a %s name' % lib if lib else
                    'a removed definition' if name in self.definer else 'a static of a removed section'
                    if obj.storage_of(si) == 3 else 'another name', obj.coff.sections[secn].name)] += 1
        return dict(out)

    CENSUS_PATTERNS = (('literal', re.compile(r'^(\?\?_C@|__real@|__xmm@|\$SG)')), ('vftable', re.compile(r'^\?\?_7')),
                       ('RTTI', re.compile(r'^\?\?_R')),
                       ('EH table', re.compile(r'^(__ehfuncinfo|__unwindtable|__tryblocktable|__catchsym|__TI|__CTA|__CT)')),
                       ('initialiser', re.compile(r'^\?\?__[EF]')))

    def section_address(self, obj, sec):
        """How link.py knows where an object section stands in the original, or None: the listed function it holds,
        a verified place (place_sections), a literal kept as the original's bytes (bind_literal), or, for data, an
        address the unit's map (or every unit) gives a definition in it whose bytes were not verified."""
        if sec.index in obj.places:
            return 'listed function' if any(obj.original_name(s.index) in obj.listed for s in sec.symbols) \
                else 'a verified place'
        if (obj.oid, sec.index) in self.literal_places:
            return 'a literal kept as the original\'s bytes'
        if kind_of_section(sec) != 'code' and any(self.def_address(obj, s.index) is not None for s in sec.symbols
                                                  if s.storage in (2, 3) and s.index not in obj.undefine):
            return "an address the unit's map gives (bytes not verified)"
        return None

    def kept_census(self):
        """Every object section by whether link.py knows its original address and whether the kept set keeps it,
        sections and bytes, code and data apart (docs/milestone3_plan.md, Part 2, "The kept set, counted"), and every
        kept section without an original address with the path that reached it. A removed section with an address
        is a copy (its name's one kept definition is another section; or another kept storage, globals.obj's island
        or another object's verified piece, holds its original address: one per address) or an item nothing kept
        reaches or holds."""
        rows = collections.defaultdict(lambda: [0, 0])
        live = re.compile(r'\$fnvrm\d+_\d+$')       # (the name a removed definition had: removed_define_nothing)
        addressed = set()
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if self.section_address(obj, sec):
                    addressed.update(live.sub('', obj.name_of(s.index)) for s in sec.symbols
                                     if obj.storage_of(s.index) == 2)
        held = sorted([(i['start'], i['end']) for i in self.generator.islands] +
                      [(a, a + max(e - s, 1)) for obj in self.objs for secn, pieces in obj.places.items()
                       if secn not in obj.remove for s, e, a, ok in pieces])
        held_starts = [h[0] for h in held]

        def is_held(a):
            i = bisect.bisect_right(held_starts, a) - 1
            return any(held[j][0] <= a < held[j][1] for j in range(max(0, i - 8), i + 1))

        def addresses(obj, sec):
            out = [a for s, e, a, ok in obj.places.get(sec.index, ())]
            out += [a for v, a in self.literal_places.get((obj.oid, sec.index), ())]
            if not out and kind_of_section(sec) != 'code':
                out = [a for a in (self.def_address(obj, s.index) for s in sec.symbols if s.storage in (2, 3))
                       if a is not None]
            return out
        without = []
        for obj in self.objs:
            variant = '_variant' in obj.rel.lower()
            for sec in obj.coff.sections[1:]:
                if sec.flags & SKIP_SECTION or sec.name.startswith(('.debug', '.drectve')):
                    continue
                n = len(sec.data)
                if not n:
                    continue
                kind = 'code' if kind_of_section(sec) == 'code' else 'data'
                node = (obj.oid, sec.index)
                state = 'removed' if node in self.removed_nodes else 'kept'
                syms = [s for s in sec.symbols if s.storage in (2, 3) and s.index not in obj.undefine]
                names = [live.sub('', obj.name_of(s.index)) for s in syms]
                cls = self.section_address(obj, sec)
                if cls:
                    cls = 'with an original address: ' + cls
                    if state == 'removed':
                        copy = any(self.definer.get(x) not in (None, node) and self.definer.get(x) not in
                                   self.removed_nodes for s, x in zip(syms, names) if obj.storage_of(s.index) == 2)
                        at = addresses(obj, sec)
                        cls += (' (a copy of a kept definition of its name)' if copy else
                                ' (its address held by another kept storage)' if at and all(map(is_held, at)) else
                                ' (nothing kept reaches or holds it)')
                elif sec.name.startswith('.CRT$'):
                    cls = 'an initialiser table section (.CRT$)'
                elif any('$fnvdup' in x for x in names):
                    cls = "link.py's renamed duplicate ($fnvdup)"
                elif any(obj.storage_of(s.index) == 2 and x in addressed for s, x in zip(syms, names)):
                    cls = 'a copy of a name an addressed section defines' + (' (in a _variant twin)' if variant else '')
                else:
                    cls = next(('compiler data or code without an address: ' + label for label, rx in
                                self.CENSUS_PATTERNS if any(rx.match(x) for x in names) or rx.match(sec.name)), None)
                    cls = cls or 'other (decomp-only helpers and data)' + (' in a _variant twin' if variant else '')
                r = rows[(state, kind, cls)]
                r[0] += 1
                r[1] += n
                if state == 'kept' and not cls.startswith(('with an original address', 'an initialiser table')):
                    without.append(dict(object=obj.rel, section=sec.name, bytes=n, kind=kind, cls=cls,
                                        names=names[:4], path=self.reach_path(node, 6)))
        table = {'%s %s: %s' % k: dict(sections=v[0], bytes=v[1]) for k, v in sorted(rows.items())}
        return table, sorted(without, key=lambda w: (w['kind'], w['section'].startswith('.text$x'), -w['bytes']))

    def places_record(self):
        """{object file name: {symbol: original address}} for the symbols of kept sections whose original address
        link.py knows (a verified place, a literal kept as the original's bytes): what tools/layout_diff.py counts
        as an object's data at an original address besides the units' maps. Addresses and names only."""
        out = collections.defaultdict(dict)
        for obj in self.objs:
            base = os.path.basename(obj.rel).lower()
            for secn in set(obj.places) | {s for o, s in self.literal_places if o == obj.oid}:
                if secn in obj.remove:
                    continue
                sec = obj.coff.sections[secn]
                lits = {v: a for v, a in self.literal_places.get((obj.oid, secn), ())}
                for s in sec.symbols:
                    if s.storage not in (2, 3) or s.index in obj.undefine:
                        continue
                    a, ok = obj.site(secn, s.value)
                    a = a if ok else lits.get(s.value)
                    if a is not None:
                        out[base].setdefault(obj.name_of(s.index), hx(a))
        return out

    # -- the keys (milestone 3, stage 3b1) -----------------------------------------------------------------------------
    def original_code_pieces(self, extra=()):
        """(starts, spans) of every piece of the original's .text, sorted by start: the recipe's listed functions and
        EH tails and the inventory's items (runtime sections, islands, import thunks, NVAPI's and DirectInput's code
        and data), and the extra spans given (the keyed sections: plan_keys). Between them the original holds INT3
        fill only, each gap shorter than the alignment of the piece after it (docs/milestone3_plan.md, Part 1)."""
        if getattr(self, '_pieces', None) is None or extra:
            spans = set(extra)
            for u in self.units:
                for x in u['functions'] + u.get('eh_tails', []):
                    a = int(x['address'], 16)
                    spans.add((a, a + x['size']))
            spans |= {(s, e) for s, e, it in self.sv.scope_items if self.sv.region(s) == 'text'}
            spans = sorted(spans)
            self._pieces = ([s for s, e in spans], spans)
        return self._pieces

    def code_alignment(self, a):
        """The rule of docs/milestone3_plan.md, Part 2 ("Alignment and the INT3 fill"): a code piece at original address
        a is aligned to the smallest power of two that divides a and exceeds the gap after the original's previous
        piece, at most 16, so that link.exe puts it where the original has it behind that piece. The previous piece
        is the latest end at or before a of the pieces that start before it: a piece that spans a is none (a recipe
        EH tail can cover several funclet sections; plan_keys adds the keyed sections' own spans). None when no piece
        ends before a. The first piece of .text takes 16 (K, the plain .text before every key, is rounded up to 16,
        so the rule holds behind it), and so would one after a gap of 16 or more (none in the original)."""
        starts, spans = self.original_code_pieces()
        i = bisect.bisect_left(starts, a) - 1
        if i < 0:
            return 16
        prev = max((e for s, e in spans[max(0, i - 63):i + 1] if e <= a), default=None)
        if prev is None:
            return None
        gap = a - prev
        return next((al for al in (1, 2, 4, 8, 16) if a % al == 0 and al > gap), 16)

    STAGE_3B2 = ('library', 'import-thunk', 'third-party')

    def placeholder_spans(self):
        """[(start, end, what)] of the original's code that stage 3b2 provides and nothing provides before it: the
        runtime's sections (the two listed functions the library owns among them), the 11 WSOCK32 import thunks,
        NVAPI's stubs no island holds and DirectInput's data formats. Each maximal run of such pieces, the fill
        between them included, becomes one placeholder (code.obj with --placeholders: INT3 of the run's size keyed at
        its original address), so that the keyed pieces after it keep the one displacement K. None of the
        original's bytes: a placeholder is the span's address and size, and nothing references it."""
        islands = set(self.islands.items) if self.islands is not None else set()
        starts, spans = self.original_code_pieces()
        what = {}
        provided = ('library',) if getattr(self, 'members', None) else ()    # 3b2: the members, keyed in place
        stubs = getattr(self.islands, 'stubs', {}) if self.islands is not None else {}
        texts = [(i['start'], i['end']) for i in getattr(self.generator, 'islands', ()) if i['kind'] == 'text']
        for s, e, it in self.sv.scope_items:
            if s in stubs or any(a <= s and e <= b for a, b in texts):     # 3b2: generated stubs, globals.obj's code
                continue
            if it['cls'] in self.STAGE_3B2 and s not in islands and it['cls'] not in provided:
                what[(s, e)] = it['cls'] + ('' if it['cls'] != 'third-party' else ': nvapi'
                                            if 'nvapi' in it['provider'].lower() else ': ' + it['provider'][:20])
        for a, name in self.lib_twin.items():       # listed functions the runtime library owns (library_twins)
            if provided:
                break
            size = next(fn['size'] for u in self.units for fn in u['functions'] if int(fn['address'], 16) == a)
            what[(a, a + size)] = 'library twin'
        out = []
        for s, e in spans:
            if (s, e) in what:
                if out and out[-1][3]:
                    out[-1][1] = max(out[-1][1], e)
                    out[-1][2].add(what[(s, e)].split(':')[0])
                    continue
                out.append([s, e, {what[(s, e)].split(':')[0]}, True])
            elif out and out[-1][3] and s < out[-1][1]:
                continue                # (a piece inside the run: the original's inventory and recipe overlap)
            elif out and out[-1][3]:
                out[-1][3] = False      # a provided piece ends the run
        return [(s, e, '+'.join(sorted(w))) for s, e, w, open_ in out]

    def owner_rebind_rows(self):
        """The references the owner rules rebound (bind_static's folded pieces, the copies rule of plan_bindings),
        each with its original site and target and whether its piece stayed in the image, for the check at the site
        (tools/layout_diff.py: the relink's field reaches the owner's address). Addresses and names only."""
        rows = []
        for obj, secn, off, p, at, typ, name in getattr(self, 'owner_rebinds', ()):
            sec = obj.coff.sections[secn]
            kept = secn not in obj.remove and off not in {sec.relocs[n][0] for n in obj.drop_rel.get(secn, ())}
            if kept and secn in obj.splits:
                kept = any(lo <= off < hi and key is not None for lo, hi, key, al in obj.splits[secn])
            # (a reference from a piece whose own place is not verified has no original site: bound by its target)
            rows.append(dict(site=hx(p) if p is not None else None, target=hx(at), type='rel32' if typ == REL32 else
                             'dir32', code=sec.is_code, kept=kept, object=obj.rel, section=sec.name))
        return rows

    def split_plan(self, obj, sec, stats):
        """The pieces of a kept associative code section (the EH funclets and handler stub of one parent, cut at its
        symbols as dead_pieces cuts it) when it cannot be keyed whole: [(start, end, its verified original address,
        or None for a dead piece, or 'live' for a live piece with no verified place)]. None when it can be keyed
        whole (one base, every piece verified and live), or has one piece, or when a branch without a relocation
        would leave its piece (counted: the split would break it). A section is split where the original has its
        pieces apart (a unit's funclet that compiles to other bytes than the original's, whose island owns that
        address, between two that match) or where it holds dead pieces (stage 3b1: the unit's copy leaves)."""
        n = len(sec.data)
        cuts = sorted({0, n} | {x.value for x in sec.symbols if x.value < n and x.storage != LABEL})
        live = self.live_piece_starts.get((obj.oid, sec.index))
        if len(cuts) < 3 or live is None:
            return None
        place_at = {(s, e): a for s, e, a, ok in obj.places.get(sec.index, ())      # verified, as a whole; or an
                    if ok or (obj.oid, sec.index, s, e) in getattr(self, 'in_place_eh_places', ())}  # in-place EH piece
        pieces = []
        for lo, hi in zip(cuts, cuts[1:]):
            pieces.append((lo, hi, None if lo not in live else place_at.get((lo, hi), 'live')))
        if all(isinstance(a, int) for lo, hi, a in pieces) and len({a - lo for lo, hi, a in pieces}) == 1:
            return None
        relocated = {off for off, si, typ in sec.relocs}
        for lo, hi in zip(cuts, cuts[1:]):
            try:
                ins = decode(bytes(sec.data), lo, hi)
            except DecodeError:
                stats['split refused: a piece does not decode'] += 1
                return None
            for i, k, br in ins:
                if br and i + br[0] not in relocated:
                    off, size = br
                    t = i + k + int.from_bytes(sec.data[i + off:i + off + size], 'little', signed=True)
                    if not lo <= t < hi:
                        stats['split refused: a branch leaves its piece'] += 1
                        return None
        return pieces

    def plan_keys(self):
        """Stage 3b1 of docs/milestone3_plan.md: every kept code section of the objects is named by its original
        address, .text$<8 lowercase hex digits>, and aligned by code_alignment. link.exe sorts the contributions of
        one image section by the name after the $ (plain .text first, then the keys, then .text$x, .text$yc and
        .text$yd), so the keyed sections come out in the original's order with the original's gaps, wherever their
        objects stand on the command line (code.obj's islands are keyed the same way, gen_code.py). A section's
        address is where its offset 0 stands in the original: the base every verified place of it gives
        (place_sections: a listed function's address; for a section of EH funclets and handler stubs, each placed
        piece's address minus its offset). A kept section with no place takes a key that sorts after every address,
        .text$~<n> (the rule for a modified build: a new piece moves nothing before it); one whose places name
        several bases keeps its compiler's name, which sorts after every key too, until it is split. A modified build
        under --placement append (the manager's G1): a changed function's section takes .text$~<n> too, aligned 16,
        and its original extent is held at its key by a generated jmp to it (self.holds, plan_holds), so that every
        original piece keeps its address. Returns counts; self.key_rows lists every key (addresses and names only)."""
        stats = collections.Counter()
        self.key_rows, self.unkeyed_rows, self.split_rows = [], [], []
        self.holds, self.code_fills = [], []
        by_key = collections.defaultdict(list)
        later = 0
        keyed = []
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if not sec.flags & coff_lib.IMAGE_SCN_CNT_CODE or sec.flags & SKIP_SECTION or \
                        sec.index in obj.remove or not len(sec.data):
                    continue
                places = obj.places.get(sec.index, ())
                bases = {a - s for s, e, a, ok in places}
                sizes = [obj.listed[obj.original_name(x.index)] for x in sec.symbols
                         if obj.original_name(x.index) in obj.listed and x.value == 0]
                listed = bool(sizes)
                kind = ('listed function' if listed else 'EH funclets and handler stubs (.text$x)'
                        if sec.name.startswith('.text$x') else 'other code at a verified place')
                if listed and not any(len(sec.data) == size or (len(sec.data) > size and bytes(
                        sec.data[size:]) == self.prog.read(a + size, len(sec.data) - size)) for a, size in sizes):
                    # (bytes past the recipe's size that are the original's fill there change nothing:
                    # UVController::UpdateUVTransform's section is 574 bytes, the recipe's function 573)
                    # (a modified build: a changed function keeps its key, its original address, and takes the
                    # compiler's 16, docs/milestone3_plan.md, "The rule for a modified build", 3)
                    kind = 'listed function of another size than the recipe\'s (changed)'
                held = self.changed_at.get((obj.oid, sec.index)) if self.args.placement == 'append' and \
                    (obj.oid, sec.index) not in self.in_place else None     # (A3 pass 4: in place, no hold)
                if held:
                    # (append and hold: the changed function's new code after every original piece of .text, aligned
                    # as its compiler aligns code; its original extent held at its address by a jmp to it, plan_holds;
                    # docs/a3_modified_build.md, "The placement policy")
                    a, size, si = held
                    later += 1
                    obj.keys[sec.index] = ('.text$~%05d' % later, 16)
                    self.holds.append(dict(obj=obj, section=sec.index, symbol=si, address=a, recipe_size=size,
                                           size=max(size, 5), new_key='.text$~%05d' % later, new_bytes=len(sec.data)))
                    stats['changed functions (append): appended, sections'] += 1
                    stats['changed functions (append): appended, bytes'] += len(sec.data)
                    continue
                if (obj.oid, sec.index) in getattr(self, 'changed_eh_sections', ()):
                    # (rule a, A3 pass 2: a changed function's EH funclets and handler stub are changed with it, a new
                    # piece whole, after every original piece, under both policies; plan_changed_eh)
                    later += 1
                    obj.keys[sec.index] = ('.text$~%05d' % later, 16)
                    stats['EH sections of changed functions: new pieces, whole (.text$~), sections'] += 1
                    stats['EH sections of changed functions: new pieces, whole (.text$~), bytes'] += len(sec.data)
                    continue
                pieces = self.split_plan(obj, sec, stats) if sec.index in obj.assoc else None
                if pieces:              # one section per piece: each live verified piece at its own address
                    obj.splits[sec.index] = []
                    for lo, hi, a in pieces:
                        row = [lo, hi, None, 1]             # a dead piece: removed (its island owns the address)
                        if a is None:                       # (restore_dead_pieces may have given them back)
                            obj.drop_rel[sec.index] |= {n for n, (off, si, typ) in enumerate(sec.relocs)
                                                        if lo <= off < hi}
                        if isinstance(a, int):
                            keyed.append((a, obj, sec, 'EH piece of a split section', row))
                        elif a == 'live':                   # live, but where the original has it is not known
                            later += 1
                            row[2:] = ['.text$~%05d' % later, 16]
                        what = 'keyed' if isinstance(a, int) else a or 'dead: removed'
                        stats['split pieces: %s' % what] += 1
                        stats['split pieces: %s, bytes' % what] += hi - lo
                        obj.splits[sec.index].append(row)
                        self.split_rows.append(dict(object=obj.rel, section=sec.index, piece=[lo, hi],
                                                    address=hx(a) if isinstance(a, int) else a))
                    stats['split: sections'] += 1
                    continue
                if len(bases) != 1:
                    why = 'several original bases' if bases else 'no original address'
                    stats['%s: %s, sections' % (why, kind)] += 1
                    stats['%s: %s, bytes' % (why, kind)] += len(sec.data)
                    self.unkeyed_rows.append(dict(object=obj.rel, section=sec.index, name=sec.name, bytes=len(sec.data),
                                                  kind=kind, why=why, bases=sorted(hx(b) for b in bases)[:8]))
                    if not bases:       # (a modified build's new piece: after every original one)
                        later += 1
                        obj.keys[sec.index] = ('.text$~%05d' % later, 16)
                    continue
                keyed.append((bases.pop(), obj, sec, kind, None))
        # the keyed sections' own spans join the original's pieces for the alignment rule: a recipe EH tail can
        # cover several funclet sections, and only the sections show where each one ends
        size_of = lambda sec, row: row[1] - row[0] if row else len(sec.data)
        self.original_code_pieces(extra=[(a, a + size_of(sec, row)) for a, obj, sec, kind, row in keyed] +
                                  [(s, e) for s, e, m in (self.islands.islands() if self.islands else ())] +
                                  [(h['address'], h['address'] + h['size']) for h in self.holds])
        starts, spans = self.original_code_pieces()
        for h in self.holds:
            # the hold: the recipe's extent, at least a jmp rel32's 5 bytes, which may take the original's fill up to
            # the next piece (keyed at its own address, aligned above the shorter gap, it stays there), at the plain
            # build's alignment for the key; its names are the function's (plan_holds)
            a = h['address']
            i = bisect.bisect_right(starts, a)
            nxt = starts[i] if i < len(starts) else None
            if nxt is not None and a + h['size'] > nxt:
                raise SystemExit('link.py: --placement append: the changed function %s at %s is %d bytes, too small for '
                                 'the jmp of its hold (5 bytes) before the next original piece at %s; refused '
                                 '(--placement grow keeps it in place)' % (h['obj'].name_of(h['symbol']), hx(a),
                                                                            h['recipe_size'], hx(nxt)))
            h['align'] = self.code_alignment(a) or 16
            h['name'] = self.owner_name(h['obj'], h['symbol'], a)
            h['target'] = h['name'] + '$fnvnew'
            h['key'] = '.text$%08x' % a
            stats['holds (append): keyed at the original address'] += 1
            stats['holds (append): bytes'] += h['size']
            self.key_rows.append((a, h['align'], 'code.obj', 0, 'the hold of %s' % h['name'], h['size'],
                                  'the held extent of a changed function (append)'))
        if self.args.placement == 'append':
            # (rule a, A3 pass 2: a changed function's original EH funclets and handler stub, held by INT3 under the
            # plain build's key and alignment for them, so that nothing after them moves; code.obj's fills)
            for s, e in getattr(self, 'changed_eh_code', ()):
                align = self.code_alignment(s) or 16
                self.code_fills.append(dict(address=s, size=e - s, key='.text$%08x' % s, align=align))
                stats['EH fills of changed functions (append): code, keyed at the original address'] += 1
                stats['EH fills of changed functions (append): code, bytes'] += e - s
                self.key_rows.append((s, align, 'code.obj', 0, 'the fill of a changed function\'s EH', e - s,
                                      'the held extent of a changed function\'s EH (append)'))
        for base, obj, sec, kind, row in keyed:
            align = self.code_alignment(base) if 'changed' not in kind else 16
            if align is None:
                stats['bases with no original piece ending before them (aligned 16)'] += 1
                align = 16
            key = '.text$%08x' % base
            if row is None:
                obj.keys[sec.index] = (key, align)
            else:                       # a piece of a split section (Obj.write splits, then names it)
                row[2:] = [key, align]
            by_key[key].append((obj, sec.index))
            stats['keyed: %s, sections' % kind] += 1
            stats['keyed: %s, bytes' % kind] += size_of(sec, row)
            stats['alignment %d' % align] += 1
            self.key_rows.append((base, align, obj.rel, sec.index, sec.name if row is None else
                                  '%s +%d' % (sec.name, row[0]), size_of(sec, row), kind))
        stats['keys that two or more sections carry'] = sum(1 for v in by_key.values() if len(v) > 1)
        self.key_dups = {k: ['%s #%d' % (o.rel, s) for o, s in v] for k, v in by_key.items() if len(v) > 1}
        self.key_rows.sort()
        return stats

    # -- append and hold (A3 pass 2: docs/a3_linker_pass2.md) ----------------------------------------------------------
    def hold_rows(self):
        """code.obj's holds (gen_code.py's emit): [(original address, size, names, the new copy's name, alignment)]. The
        names are the function's: its owner name, and the second public names its section defines at its start
        (index_owners' extra_defs: a runtime name the game defines, an import thunk's name), which move to the hold."""
        rows = []
        for h in self.holds:
            obj, s = h['obj'], h['obj'].sym(h['symbol'])
            h['names'] = [h['name']] + sorted(n for n, sec, v, t in obj.extra_defs if sec == h['section'] and v == s.value)
            rows.append((h['address'], h['size'], h['names'], h['target'], h['align']))
        return rows

    def plan_holds(self):
        """Append and hold, the names (the manager's G1). The unit's definition of each changed function is renamed
        <name>$fnvnew, its new copy, and the hold in code.obj defines <name> at the original address: every relocation
        that names the function binds to the hold, so every caller's bytes and every pointer slot stay the original's
        (a REL32 to 0x008c5350 is still one). In the unit's own object, a relocation of another section to the
        function's symbol is redirected to an external of the old name (and a weak external defaulting to it); the
        function's own section and its associative EH sections keep reaching the new copy (its code, a catch funclet's
        continuation address); its debug records describe the new copy. Second public names leave its section for the
        hold (hold_rows). Run last, after every binding, the kept set, the runtime members, the data keys and the
        generated objects, since canon() names an owner by obj.name_of(). Counts."""
        stats = collections.Counter()
        for h in self.holds:
            obj, secn, si, name = h['obj'], h['section'], h['symbol'], h['name']
            obj.rename[si] = h['target']
            stats['changed functions renamed <name>$fnvnew (their new copy)'] += 1
            for sec in obj.coff.sections[1:]:
                if sec.index == secn or obj.assoc.get(sec.index) == secn or sec.index in obj.drop or \
                        sec.index in obj.remove or sec.name.startswith('.debug$'):
                    continue
                for n in range(len(sec.relocs)):
                    if n in obj.drop_rel.get(sec.index, ()):
                        continue
                    t, delta = obj.target(sec.index, n)
                    if t == si:
                        obj.redirect[(sec.index, n)] = (obj.ext(name), delta)
                        stats["references of the unit's other sections moved to the hold"] += 1
            for s in obj.coff.symbols.values():
                if s.storage == WEAK_EXTERNAL and obj.weak_target(s.index) == si:
                    obj.weak_default[s.index] = obj.ext(name)
                    stats['weak externals defaulting to the function moved to the hold'] += 1
            value = obj.sym(si).value
            moved = [d for d in obj.extra_defs if d[1] == secn and d[2] == value]
            for d in moved:
                obj.extra_defs.remove(d)
            stats['second public names moved to the hold'] += len(moved)
        return stats

    def interior_references(self, generated):
        """References that would land in a hold's INT3: a live relocation outside a changed function's own sections to
        one of its held names plus an offset other than 0, in the objects, the runtime members and the generated
        objects (globals.obj's pointers, code.obj's islands). Under append a refusal (the manager's G1; none in
        change 1). One line per reference found."""
        held = {n for h in self.holds for n in h.get('names', [h['name']])}
        own = {(h['obj'].oid, h['section']) for h in self.holds}
        out = []
        for obj in self.objs + self.members:
            for sec in obj.coff.sections[1:]:
                if sec.flags & SKIP_SECTION or sec.name.startswith('.debug$') or sec.index in obj.drop or \
                        sec.index in obj.remove or (obj.oid, obj.assoc.get(sec.index, sec.index)) in own:
                    continue
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if n in obj.drop_rel.get(sec.index, ()) or typ not in (DIR32, REL32):
                        continue
                    t, delta = obj.target(sec.index, n)
                    if obj.name_of(t) in held and struct.unpack_from('<i', sec.data, off)[0] + delta:
                        out.append('%s %s +0x%x -> %s%+d' % (getattr(obj, 'label', obj.rel), sec.name, off, obj.name_of(t),
                                                             struct.unpack_from('<i', sec.data, off)[0] + delta))
        for path in generated:
            with open(path, 'rb') as f:
                c = coff_lib.CoffObject(f.read(), path)
            for sec in c.sections[1:]:
                for off, si, typ in sec.relocs:
                    t = c.symbols.get(si)
                    if t is not None and t.name in held and typ in (DIR32, REL32) and \
                            struct.unpack_from('<i', sec.data, off)[0]:
                        out.append('%s %s +0x%x -> %s%+d' % (os.path.basename(path), sec.name, off, t.name,
                                                             struct.unpack_from('<i', sec.data, off)[0]))
        return out

    def appended_layout(self):
        """Append and hold, the refusal's numbers: each group's appended pieces (code .text$~ and .text$~r, read-only
        .idata$~, uninitialised .bss$G~) laid out in key order with their alignments from the end of the original's
        layout of their image section (its VirtualSize in your image's section table) to the next section's page; and
        (A3 pass 3) the two new image sections' groups, .fnvx$~ and .fnvd$~, laid out from their own start, with no slack
        to pass: each takes whole pages after CONST and moves only .rsrc and .reloc, by its pages.
        [dict(group, section, original_end, next_section, available, pieces, needed, end, fits, pages)]."""
        img = self.prog.img
        secs = [(s['name'], img.base + s['rva'], s['vsize']) for s in img.sections]
        groups = (('code', '.text', ('.text$~',)), ('read-only data', '.rdata', ('.idata$~', '.xdata$x~')),
                  ('uninitialised data', '.data', ('.bss$G~',)),
                  ('code (new section)', APPENDED_CODE_SECTION, (APPENDED_CODE_SECTION + '$~',)),
                  ('initialised writable data (new section)', APPENDED_DATA_SECTION, (APPENDED_DATA_SECTION + '$~',)),
                  ('read-only data (new section)', READONLY_SECTION, (READONLY_SECTION + '$~',)),
                  ("uninitialised data (new section, merged at .fnvd's tail)", UNINIT_SECTION, (UNINIT_SECTION + '$~',)))
        pieces = collections.defaultdict(list)
        for obj in self.objs + self.members:
            for secn, (key, align) in obj.keys.items():
                for g, s, prefixes in groups:
                    if key.startswith(prefixes):
                        pieces[g].append((key, align, len(obj.coff.sections[secn].data)))
            for secn, rows in obj.splits.items():
                for lo, hi, key, align in rows:
                    for g, s, prefixes in groups:
                        if key and key.startswith(prefixes):
                            pieces[g].append((key, align, hi - lo))
        out = []
        for g, s, prefixes in groups:
            k = next((i for i, x in enumerate(secs) if x[0] == s), None)
            if k is None:               # (a new image section: no original layout, no slack)
                end0, page = 0, None
            else:
                end0 = secs[k][1] + secs[k][2]
                page = secs[k + 1][1] if k + 1 < len(secs) else None
            pos = end0
            for key, align, n in sorted(pieces[g]):
                pos = (pos + align - 1) & -align
                pos += n
            row = dict(group=g, section=s, original_end=hx(end0) if k is not None else None,
                       next_section=hx(page) if page is not None else None,
                       available=page - end0 if page else None, pieces=len(pieces[g]), needed=pos - end0,
                       end=hx(pos) if k is not None else None, fits=page is None or pos <= page)
            if k is None:
                row['pages'] = -(-(pos - end0) // 0x1000)
            out.append(row)
        return out

    def plan_appended_section(self):
        """A3 pass 3, --appended-section (append only; docs/a3_linker_pass3.md): where a modified build's appended code
        goes. Run after plan_keys and plan_runtime_members, when every .text$~ and .text$~r key is known: the appended
        code is laid out against .text's slack (appended_layout); auto, the default, leaves it there while all of it fits
        (the section table stays the plain build's) and moves all of it to .fnvx when it does not, never half and half;
        always moves it whenever there is any; never leaves it, and the slack's refusal stands. Moving renames every key
        .text$~<n> to .fnvx$~<n> (and .text$~r<n> to .fnvx$~r<n>), the same numbers in the same order, and makes each
        section executable initialised data (key_flags; a split piece's in Obj.write). The holds stay in .text at the
        original keys: their jmp is a REL32 into .fnvx. The plain build has no appended piece: nothing changes. Returns
        the record for link.json."""
        opt = self.args.appended_section
        code = next(g for g in self.appended_layout() if g['group'] == 'code')
        move = (self.args.placement == 'append' and opt != 'never' and code['pieces'] > 0 and
                (opt == 'always' or not code['fits']))
        if move:
            why = '--appended-section always' if opt == 'always' else \
                'past .text\'s slack (%d bytes needed, %d free)' % (code['needed'], code['available'])
        elif not code['pieces']:
            why = 'no appended code'
        elif self.args.placement != 'append':
            why = 'grow: in .text (the option is append-only; grow moves code)'
        elif code['fits']:
            why = 'within .text\'s slack'
        else:
            why = 'past .text\'s slack: refused (--appended-section never)'
        rec = dict(option=opt, placement=self.args.placement, code_pieces=code['pieces'], code_bytes=code['needed'],
                   text_slack=code['available'], code_in=APPENDED_CODE_SECTION if move else '.text', why=why)
        if not move:
            self.appended_section = rec
            return rec
        n = 0
        for obj in self.objs + self.members:
            for secn, (key, align) in sorted(obj.keys.items()):
                if key.startswith('.text$~'):
                    obj.keys[secn] = (APPENDED_CODE_SECTION + key[len('.text'):], align)
                    obj.flags[secn] = key_flags(obj.keys[secn][0], obj.flags.get(secn, obj.coff.sections[secn].flags))
                    n += 1
            for secn, rows in obj.splits.items():
                for row in rows:
                    if row[2] and row[2].startswith('.text$~'):
                        row[2] = APPENDED_CODE_SECTION + row[2][len('.text'):]
                        n += 1
        rec['pieces_moved'] = n
        self.appended_section = rec
        return rec

    def plan_appended_data(self):
        """A3 pass 4, Part A: where new read-only and uninitialised data go, once every data key is known (after
        plan_data_keys), by --appended-section as for the code (plan_appended_section): auto keeps all of a group in its
        section's slack while all of it fits (.rdata's for read-only data, .data's for uninitialised) and moves all of it
        when it does not, never half and half; always moves it whenever there is any; never leaves it, and the slack's
        refusal stands. Read-only data (append only; under grow .xdata$x~ stays): every .idata$~<n> becomes .fnvr$~<n>,
        initialised read-only data (key_flags drops the import group's WRITE). Uninitialised data (both placements, as
        new writable data goes to .fnvd under both): every .bss$G~<n> becomes .fnvu$~<n>, merged into .fnvd on the line.
        The plain build has neither: nothing changes. Returns the record for link.json."""
        opt = self.args.appended_section
        layout = {g['group']: g for g in self.appended_layout()}
        rec = {}
        for group, old, new, ok in (('read-only data', '.idata$~', READONLY_SECTION + '$~', self.args.placement == 'append'),
                                    ('uninitialised data', '.bss$G~', UNINIT_SECTION + '$~', True)):
            g = layout[group]
            move = ok and opt != 'never' and g['pieces'] > 0 and (opt == 'always' or not g['fits'])
            if not g['pieces']:
                why = 'no new piece'
            elif move:
                why = '--appended-section always' if opt == 'always' else \
                    "past %s's slack (%d bytes needed, %d free)" % (g['section'], g['needed'], g['available'])
            elif not ok:
                why = 'grow: .xdata$x~ (append only)'
            elif g['fits']:
                why = "within %s's slack" % g['section']
            else:
                why = "past %s's slack: refused (--appended-section never)" % g['section']
            r = dict(pieces=g['pieces'], bytes=g['needed'], slack=g['available'],
                     section=new[:-2] if move else g['section'], why=why)
            if move:
                n = 0
                for obj in self.objs + self.members:
                    for secn, (key, align) in sorted(obj.keys.items()):
                        if key.startswith(old):
                            obj.keys[secn] = (new + key[len(old):], align)
                            obj.flags[secn] = key_flags(obj.keys[secn][0], obj.coff.sections[secn].flags)
                            n += 1
                    for secn, rows in obj.splits.items():
                        for row in rows:
                            if row[2] and row[2].startswith(old):
                                row[2] = new + row[2][len(old):]
                                n += 1
                r['pieces_moved'] = n
            rec[group] = r
        self.appended_data = rec
        return rec

    def uses_section(self, name):
        """True when a contribution of the objects or the members is keyed into image section `name`."""
        return any(key.startswith(name + '$') for obj in self.objs + self.members for key, align in obj.keys.values()) or \
            any(row[2] and row[2].startswith(name + '$') for obj in self.objs + self.members
                for rows in obj.splits.values() for row in rows)

    def uses_new_sections(self):
        """True when a contribution is keyed into .fnvx, .fnvd, .fnvr or .fnvu: the link then needs the order object
        first on its line (write_order_object)."""
        prefixes = (APPENDED_CODE_SECTION + '$', APPENDED_DATA_SECTION + '$', READONLY_SECTION + '$',
                    UNINIT_SECTION + '$')
        return any(key.startswith(prefixes) for obj in self.objs + self.members for key, align in obj.keys.values()) or \
            any(row[2] and row[2].startswith(prefixes) for obj in self.objs + self.members
                for rows in obj.splits.values() for row in rows)

    FILL_KINDS = {'read-only': 'rdata', 'writable': 'data', 'bss': 'bss'}    # (a data fill's kind: gen_code's)

    def fill_rows(self):
        """code.obj's fills (gen_code.py's emit): [(original address, size, key, alignment, kind)] of the changed
        functions' original EH extents under --placement append (rule a: kind 'code', INT3; their tables 'rdata', zeros)
        and (rule 3, A3 pass 3) of the original extents changed data items no longer cover, by their kind ('rdata',
        'data' writable zeros, 'bss' uninitialised)."""
        keys = getattr(self, 'fill_keys', {})
        return [(f['address'], f['size'], f['key'], f['align'], 'code') for f in getattr(self, 'code_fills', ())] + \
            [(s, e - s) + keys[s] + ('rdata',) for s, e in getattr(self, 'changed_eh_data', ()) if s in keys] + \
            [(f['address'], f['size']) + keys[f['address']] + (self.FILL_KINDS[f['kind']],)
             for f in getattr(self, 'data_fills', ()) if f['address'] in keys]

    def fill_records(self):
        """The fills for tools/out/link_keys.json and link.json (addresses only)."""
        items = {f['address']: f['item'] for f in getattr(self, 'data_fills', ())}
        return [dict(address=hx(s), size=n, key=key, align=al,
                     kind={'code': 'code (INT3)', 'rdata': 'read-only data (zeros)', 'data': 'writable data (zeros)',
                           'bss': 'uninitialised data'}[kind],
                     what='the original extent of a changed data item at %s' % items[s] if s in items else
                     'the EH of a changed function')
                for s, n, key, al, kind in self.fill_rows()]

    def hold_records(self):
        """The holds for tools/out/link_keys.json and link.json (addresses and names only)."""
        return [dict(address=hx(h['address']), size=h['size'], recipe_size=h['recipe_size'], key=h['key'],
                     align=h['align'], names=h.get('names', [h['name']]), new_copy=h['target'], new_key=h['new_key'],
                     new_bytes=h['new_bytes'], object=h['obj'].rel) for h in self.holds]

    # -- the runtime's members (milestone 3, stage 3b2) ----------------------------------------------------------------
    def load_runtime_members(self, rt_dir):
        """The original's runtime members, extracted from your libraries (extract_runtime_members), as Obj records of
        their own, numbered after the decomp's objects and kept apart from them: every plan before the kept set treats
        the runtime as the library it was (its names, its placed code and data), and plan_runtime_members decides
        the members' own sections afterwards. self.member_places: (oid, section) -> original address, the inventory's
        702 placements and the 2 listed addresses link.py gives to the library (library_twins)."""
        with open(os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'), encoding='utf-8') as f:
            scope = json.load(f)
        listing, places, aliases, self.library_members = extract_runtime_members(self.args.msvc_root, scope, rt_dir)
        self.rt_dir = rt_dir
        self.members, self.member_places, self.member_twins = [], {}, {}
        self.member_alias_copies = {}   # (oid, section) placed -> [(oid, section)]: the same bytes in other members
        first = 1 + max(o.oid for o in self.objs)
        for i, (label, rel) in enumerate(listing):
            obj = Obj(first + i, dict(object=rel, unit=None), rt_dir, dict(functions=[], symbols={}))
            obj.label = label                                   # libcmt.lib(crt0dat.obj)
            obj.map_name = '%s:%s' % (label.split('.lib(')[0], label.split('(', 1)[1][:-1])    # as the map names it
            self.members.append(obj)
        by_label = {o.label: o for o in self.members}
        for (label, secn), a in places.items():
            self.member_places[(by_label[label].oid, secn)] = a

        def same_bytes(s1, s2):
            if s1.name != s2.name or len(s1.data) != len(s2.data):
                return False
            m1, m2 = s1.mask(), s2.mask()
            return m1 == m2 and all(m1[i] or s1.data[i] == s2.data[i] for i in range(len(s1.data)))
        for (label, secn), others in aliases.items():
            obj = by_label[label]
            sec = obj.coff.sections[secn]
            copies = [(o.oid, s.index) for o in (by_label.get(x) for x in others) if o is not None
                      for s in o.coff.sections[1:] if s.index and same_bytes(sec, s)]
            if copies:
                self.member_alias_copies[(obj.oid, secn)] = copies
        for a, name in sorted(self.lib_twin.items()):        # the 2 listed functions that are the library's
            size = next(fn['size'] for u in self.units for fn in u['functions'] if int(fn['address'], 16) == a)
            hits = [(o, s.section) for o in self.members for s in o.coff.by_name.get(name, ())
                    if s.section > 0 and s.storage == 2 and s.value == 0 and len(o.coff.sections[s.section].data) == size
                    and (o.oid, s.section) not in self.member_places]
            if not hits:
                raise SystemExit('link.py: the library twin %s at %s is in %d of the original\'s members'
                                 % (name, hx(a), len(hits)))
            self.member_places[(hits[0][0].oid, hits[0][1])] = a
            self.member_twins[a] = '%s %s' % (hits[0][0].label, name)
        self.objs_by_oid.update({o.oid: o for o in self.members})
        return dict(members=len(self.members), placements=len(places), twins=len(self.member_twins))

    def member_directives(self):
        """The /include names of the members' own .drectve sections (link.exe makes each a root)."""
        inc = set()
        for obj in self.members:
            for sec in obj.coff.sections[1:]:
                if sec.name == '.drectve':
                    for t in sec.data.decode('latin-1').split():
                        key, _, value = t.partition(':')
                        if key.lower() in ('/include', '-include') and value:
                            inc.add(value)
        return inc

    def plan_runtime_members(self, aliases, generated):
        """Stage 3b2: the members' kept set, by the rule of stage 3a: a section with an original address stays, one
        owner per address, and what kept sections reach; every other section leaves the image (IMAGE_SCN_LNK_REMOVE,
        its definitions renamed so that it defines nothing, as removed_define_nothing does for the objects). The
        original's linker pulled these 318 members whole and pruned their unreferenced COMDATs (/OPT:REF: 155 are
        partial in its image), so the roots are what that link kept regardless: the inventory's placements (the
        original address of every code section the original holds), every section that is no COMDAT (a linker
        keeps those whatever references them), the entry point, the members' /include names, and every name the
        kept sections of the objects, the generated objects and aliases.obj reference that a member defines and
        nothing on the objects' side does (the objects come first on the line: their definition is the one link.exe
        takes). A name several members define resolves to the placed section, else to a section that is no COMDAT,
        else to the first copy on the line. Kept code the inventory does not place is a finding (keyed after every
        original piece, .text$~); placed code is keyed .text$<address> and aligned by code_alignment. Returns counts;
        self.member_rows lists the findings."""
        stats = collections.Counter()
        self.member_rows = collections.defaultdict(list)
        members, places = self.members, self.member_places
        # what the objects' side defines, as link.exe sees it before any member: the kept objects' definitions, the
        # generated objects' (globals.obj, code.obj) and aliases.obj's weak externals
        game = {n for n, node in self.definer.items() if node not in self.removed_nodes}
        gen_defs, gen_refs = set(), set()
        for p in generated:
            with open(p, 'rb') as f:
                g = coff_lib.CoffObject(f.read(), p)
            for s in g.symbols.values():
                if s.storage == 2 and s.section != 0:
                    gen_defs.add(s.name)
                elif s.storage == 2:
                    gen_refs.add(s.name)
        galias = dict(self.object_directives()[0], **self.generator.aliases)
        member_defs = {s.name for o in members for s in o.coff.symbols.values() if s.storage == 2 and s.section > 0}
        member_refs = {s.name for o in members for s in o.coff.symbols.values()
                       if s.storage == 2 and s.section == 0 and not s.value}
        objects_refs = referenced_names(self) | gen_refs | set(aliases.values()) | set(galias.values()) | \
            self.object_directives()[1] | {ENTRY}
        added = self.add_data_only_members(game | gen_defs | member_defs | set(aliases) | set(galias),
                                           member_refs | objects_refs)
        stats['data-only members extracted as candidates'] = len(added)
        by_bytes = self.add_data_only_members_by_bytes()
        stats['data-only members found by their bytes (stage 3c1b)'] = len(by_bytes)
        self.member_rows['data-only members found by their bytes in your image (stage 3c1b)'] = list(by_bytes)
        mdefs = collections.defaultdict(list)       # name -> [(obj, section)] in line order
        children = collections.defaultdict(list)
        for obj in members:
            for secn, parent in obj.assoc.items():
                children[(obj.oid, parent)].append(secn)
            for s in obj.coff.symbols.values():
                if s.section > 0 and s.storage == 2:
                    mdefs[s.name].append((obj, s.section))

        def member_definer(name):
            ds = mdefs.get(name)
            if not ds:
                return None
            placed = [d for d in ds if (d[0].oid, d[1]) in places]
            if len(placed) > 1:
                self.member_rows['a name several placed member sections define'].append(
                    '%s: %s' % (name, ', '.join('%s #%d' % (o.label, s) for o, s in placed)))
            plain = [d for d in ds if not d[0].coff.sections[d[1]].is_comdat]
            o, s = (placed or plain or ds)[0]
            return (o.oid, s)

        conflicts = set()

        def resolve(name, depth=0):
            """('game', None) when the objects' side defines the name, a member's (oid, section), or None."""
            node = member_definer(name)
            if name in game or name in gen_defs:
                if node is not None and node in places:
                    conflicts.add(name)
                return ('game', None)
            if node is not None:
                return node
            for table in (aliases, galias):     # a weak external's default, only where nothing defines the name
                if name in table and table[name] != name and depth < 4:
                    return resolve(table[name], depth + 1)
            return None

        reach, work, parent = set(), [], {}
        self.member_reach_parent = parent

        def add(node, frm):
            if node not in reach:
                reach.add(node)
                work.append(node)
                parent[node] = frm
                obj = self.objs_by_oid[node[0]]
                # (a placed section's associative sections come only where placed themselves or reached: the original
                # folded identical EH, so a placed parent's handler is bound to another copy's, and its own leaves)
                if node not in places:
                    for ch in children.get(node, ()):
                        add((node[0], ch), node)
                if node[1] in obj.assoc:
                    add((node[0], obj.assoc[node[1]]), node)

        outside = collections.Counter()
        registrations = collections.Counter()
        table_drops = set()             # (oid, section, relocation) of initialiser entries deleted

        def follow():
            while work:
                oid, secn = work.pop()
                obj = self.objs_by_oid[oid]
                table = obj.coff.sections[secn].name.startswith('.CRT$X')
                for n, (off, si, typ) in enumerate(obj.coff.sections[secn].relocs):
                    si = obj.target(secn, n)[0]         # (after the binding below)
                    s = obj.sym(si)
                    if s is None and si not in getattr(obj, 'ext_name', {}):
                        continue
                    if obj.storage_of(si) in (2, WEAK_EXTERNAL):
                        names = obj.names_reached(si)
                        targets = [resolve(name) for name in names]
                    else:
                        names, targets = [None], [(oid, s.section)] if s.section > 0 else []
                    if table:
                        # an initialiser-table entry stays where its initialiser is the original's runtime code (a
                        # placement); the others' slots hold the recipe's generated initialisers (code.obj's table)
                        # or are not the original's: the entry is deleted (zero, which _initterm skips). The C++
                        # table's entries all go: code.obj reproduces that table slot for slot, the runtime's three
                        # initialisers in their original slots by name (plan_code)
                        cpp = obj.coff.sections[secn].name.startswith('.CRT$XC')
                        if cpp or not any(t is not None and t[0] != 'game' and t in places for t in targets):
                            if (oid, secn, n) not in table_drops:
                                table_drops.add((oid, secn, n))
                                registrations['entries deleted (%s)' % (
                                    'the C++ table: code.obj\'s holds the slot' if cpp else
                                    'the initialiser is no placement')] += 1
                            continue
                        registrations['entries kept'] += 1
                    for name, t in zip(names, targets):
                        if t is None:
                            outside[name] += 1
                        elif t[0] != 'game':
                            add(t, (oid, secn))
        # 1. (a placement the inventory gives one member where others hold the same bytes, qsort.obj's static swap
        # given to qsort_s.obj: the copy the original's placed code reaches owns it)
        deferred = {node for node in places if node in self.member_alias_copies}
        for (oid, secn), a in sorted(places.items()):
            if (oid, secn) not in deferred:
                add((oid, secn), 'root: placed at %s' % hx(a))
        follow()
        for node in sorted(deferred):
            reached = [c for c in self.member_alias_copies[node] if c in reach]
            if node not in reach and len(reached) == 1:
                places[reached[0]] = a = places.pop(node)
                self.member_rows['a placement moved to the copy of the same bytes the kept code reaches'].append(
                    '%s: %s #%d -> %s #%d' % (hx(a), self.objs_by_oid[node[0]].label, node[1],
                                              self.objs_by_oid[reached[0][0]].label, reached[0][1]))
                stats['placements moved to the same bytes in another member'] += 1
        # 2. every relocation of a placed section leads where the original's pointer at its site does: a name that
        # leads nowhere on the line, to code the original does not hold, or to other code than the original's target
        # is bound to the owner of that target (canon), as step 2 binds the objects' references
        self.objects_define = game | gen_defs
        self.objects_refs = objects_refs
        # (runtime data whose original address the placed code gives, A1.3's lib_data, verified by its bytes there:
        # its relocations are bound the same way; setlocal.obj's locale table points at ___init_collate, a 3-byte
        # function the original folded into an identical one placed elsewhere)
        # (the places come from the relocations themselves: a placed section's pointer into data, read in the image,
        # gives where that data section stands, and so on from each data section verified there)
        data_places = {}

        def verified(sec, base):
            image = self.prog.read(base, len(sec.data))
            mask = sec.mask()
            return image is not None and all(mask[i] or sec.data[i] == image[i] for i in range(len(sec.data)))
        work_places = sorted(places.items())
        while work_places:
            (oid, secn), base = work_places.pop()
            obj = self.objs_by_oid[oid]
            sec = obj.coff.sections[secn]
            for off, si, typ in sec.relocs:
                s = obj.sym(si)
                if typ != DIR32 or s is None:
                    continue
                if s.storage in (2, WEAK_EXTERNAL):
                    name = obj.names_reached(si)[0]
                    r = resolve(name)
                    if r is None or r[0] == 'game':
                        continue
                    value = next((x.value for x in self.objs_by_oid[r[0]].coff.by_name.get(name, ())
                                  if x.section == r[1] and x.storage == 2), None)
                else:
                    r, value = ((oid, s.section) if s.section > 0 else None), s.value
                if r is None or value is None or r in places or r in data_places:
                    continue
                rsec = self.objs_by_oid[r[0]].coff.sections[r[1]]
                if rsec.flags & (coff_lib.IMAGE_SCN_CNT_CODE | coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA) or \
                        rsec.flags & SKIP_SECTION or not rsec.relocs:
                    continue
                t = self.prog.u32(base + off)
                if t is None:
                    continue
                b = (t - struct.unpack_from('<i', bytes(sec.data), off)[0] - value) & 0xffffffff
                if verified(rsec, b):
                    data_places[r] = b
                    work_places.append((r, b))
        self.member_data_places = data_places       # (stage 3c1: their keys, plan_data_keys)
        stats['runtime data sections at an address the placed code gives, verified'] = len(data_places)
        stats.update(self.bind_member_relocations(places, resolve, data_places))
        for obj in members:             # (the public names given to folded statics resolve like the others)
            for name, secn, value, typ in obj.extra_defs:
                mdefs[name].append((obj, secn))
        # 3. the kept set, from scratch with the final placements and bindings
        reach.clear()
        parent.clear()
        outside.clear()
        registrations.clear()
        table_drops.clear()
        for (oid, secn), a in sorted(places.items()):
            add((oid, secn), 'root: placed at %s' % hx(a))
        follow()
        # a member holding no placement is not one the original linked: none of its sections is kept, the ones that
        # are no COMDAT included (stati64.obj, wstati64.obj, qsort_s.obj: their only placement was another member's)
        self.original_members = {self.objs_by_oid[oid].label for oid, secn in places}
        for obj in members:
            if obj.label not in self.original_members:
                if not getattr(obj, 'data_only', False):
                    self.member_rows['members the original does not have (no placement)'].append(obj.label)
                continue
            for sec in obj.coff.sections[1:]:
                if not sec.is_comdat and not sec.flags & SKIP_SECTION and not sec.name.startswith('.debug$'):
                    add((obj.oid, sec.index), 'root: no COMDAT')
        for name in sorted(objects_refs | self.member_directives()):
            r = resolve(name)
            if r is None:
                outside[name] += 1
            elif r[0] != 'game':
                add(r, 'root: referenced by the objects\' side, ' + name[:60])
        follow()
        # a data-only member (no code: the inventory, which places code, cannot name it) is the original's when
        # something kept reaches it; then all its sections that are no COMDAT are, as for the others
        while True:
            more = [obj for obj in members if getattr(obj, 'data_only', False) and obj.label not in
                    self.original_members and (any((obj.oid, s.index) in reach for s in obj.coff.sections[1:]) or any(
                        s.storage == 2 and s.section == -1 and s.name in outside for s in obj.coff.symbols.values())
                        or getattr(obj, 'found_by_bytes', False))]
            if not more:
                break
            for obj in more:
                self.original_members.add(obj.label)
                first = next(((obj.oid, s.index) for s in obj.coff.sections[1:] if (obj.oid, s.index) in reach), None)
                self.member_rows['data-only members the original links (no code: not among the inventory\'s)'].append(
                    '%s, reached from %s' % (obj.label, self.member_path(first) if first else 'an absolute name'))
                for sec in obj.coff.sections[1:]:
                    if not sec.is_comdat and not sec.flags & SKIP_SECTION and not sec.name.startswith('.debug$'):
                        add((obj.oid, sec.index), 'root: no COMDAT (a data-only member)')
                for secn in getattr(obj, 'byte_roots', ()):
                    add((obj.oid, secn), 'root: found by its bytes in a hole of your image (stage 3c1b)')
            follow()
        for oid, secn, n in table_drops:
            self.objs_by_oid[oid].drop_rel[secn].add(n)
        stats.update(registrations)
        self.member_reach_parent = parent
        # what leaves: every other section; and every debug record (no /DEBUG link reads them, and a record of a
        # removed function keeps its name in use: libcpmt's .debug$S of ??_Gbad_alloc pulled libcmt's nomemoryh.obj)
        self.member_removed = set()
        for obj in members:
            for sec in obj.coff.sections[1:]:
                if sec.flags & SKIP_SECTION:
                    continue
                node = (obj.oid, sec.index)
                kind = kind_of_section(sec)
                if node in reach and not sec.name.startswith('.debug$'):
                    stats['kept sections (%s%s)' % (kind, ', placed' if node in places else '')] += 1
                    stats['kept bytes (%s)' % kind] += len(sec.data)
                    continue
                obj.remove.add(sec.index)
                if sec.relocs:
                    obj.drop.add(sec.index)
                self.member_removed.add(node)
                what = 'debug records' if sec.name.startswith('.debug$') else kind
                stats['removed sections (%s)' % what] += 1
                stats['removed bytes (%s)' % what] += len(sec.data)
        # a removed section defines nothing: its definitions are renamed, the member's own references to them follow
        # the name to the one kept definition (another member's placed copy, the objects' own), weak defaults too
        for obj in members:
            dead = {}
            for secn in obj.remove:
                for s in obj.coff.sections[secn].symbols:
                    if s.storage == 2:
                        dead[s.index] = s.name
            for si, name in dead.items():
                obj.rename[si] = '%s$fnvrm%d_%d' % (name, obj.oid, si)
            stats['definitions in removed sections renamed'] += len(dead)
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.drop or sec.index in obj.remove or sec.name.startswith('.debug$'):
                    continue
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if si in dead and (sec.index, n) not in obj.redirect:     # (a binding by address stands)
                        obj.redirect[(sec.index, n)] = (obj.ext(dead[si]), 0)
                        stats['references of kept sections moved to the kept definition'] += 1
            for s in obj.coff.symbols.values():
                if s.storage == WEAK_EXTERNAL and obj.weak_target(s.index) in dead:
                    obj.weak_default[s.index] = obj.ext(dead[obj.weak_target(s.index)])
                    stats['weak externals defaulting to a removed definition, moved'] += 1
        # the keys: placed code at its original address; kept code the inventory does not place after everything
        later = 0
        self.member_key_rows = []
        for obj in members:
            for sec in obj.coff.sections[1:]:
                node = (obj.oid, sec.index)
                if node not in reach or not sec.flags & coff_lib.IMAGE_SCN_CNT_CODE or not len(sec.data):
                    continue
                a = places.get(node)
                if a is None:
                    later += 1
                    obj.keys[sec.index] = ('.text$~r%04d' % later, 16)
                    self.member_rows['kept code the inventory does not place'].append(
                        '%s #%d %s %d bytes, reached from %s' % (obj.label, sec.index, sec.name, len(sec.data),
                                                                 self.member_path(node)))
                    continue
                align = self.code_alignment(a) or 16
                obj.keys[sec.index] = ('.text$%08x' % a, align)
                stats['keyed: %s' % ('a library twin' if a in self.member_twins else sec.name.split('$')[0] + (
                    '$' + sec.name.split('$')[1] if '$' in sec.name else ''))] += 1
                stats['alignment %d' % align] += 1
                self.member_key_rows.append((a, align, obj.label, sec.index, sec.name, len(sec.data)))
        missing = sorted(set(places) - reach)
        for node in missing:        # (a root: never; counted all the same)
            self.member_rows['placed but not kept'].append('%s #%d' % (self.objs_by_oid[node[0]].label, node[1]))
        for name in sorted(conflicts):
            ds = mdefs[name]
            self.member_rows['names the objects\' side and a placed member section both define'].append(
                '%s: %s' % (name, ', '.join('%s #%d' % (o.label, s) for o, s in ds if (o.oid, s) in places)))
        stats['names the objects\' side and a placed member section both define'] = len(conflicts)
        stats['kept code the inventory does not place'] = later
        stats['names kept member sections reference that nothing on the line defines'] = len(outside)
        self.member_outside = outside
        stats['members with a kept section'] = len({oid for oid, secn in reach})
        return stats

    def add_data_only_members(self, defined, needed):
        """The members the original links for their data only: the security cookie, the TLS directory and the CRT
        tables' bounds, locale and math tables, and members whose code the original's /OPT:REF pruned entirely
        while a variable of theirs is used (lconv.obj's ___lconv_c, strftime.obj's ___lc_time_c). The inventory,
        which places code, does not name them, and pulled from your libraries they would come in whole and unkept-
        set. Every member of both libraries that defines a needed data name nothing else defines (in a data section,
        or absolute: atlssup.obj's __tls_array), and whose code sections are all COMDATs (so its code can leave),
        is extracted like the others, marked data_only, followed through what it needs in turn; plan_runtime_members
        keeps what something kept reaches. Returns the labels added."""
        index, datas = collections.defaultdict(list), {}
        have = {o.label for o in self.members}
        for label, copies in sorted(self.library_members.items()):
            if label in have or len(copies) != 1:
                continue
            try:
                o = coff_lib.CoffObject(copies[0], label)
            except ValueError:
                continue
            if any(sec.flags & coff_lib.IMAGE_SCN_CNT_CODE and len(sec.data) and not sec.flags & SKIP_SECTION
                   and not sec.is_comdat for sec in o.sections[1:]):
                continue
            defs = [s.name for s in o.symbols.values() if s.storage == 2 and (s.section == -1 or (
                s.section > 0 and not o.sections[s.section].flags & coff_lib.IMAGE_SCN_CNT_CODE))]
            for n in defs:
                index[n].append(label)
            datas[label] = (o, defs, {s.name for s in o.symbols.values() if s.storage == 2 and s.section == 0})
        chosen, defined, want = [], set(defined), sorted(set(needed) - set(defined))
        while want:
            n = want.pop()
            labels = index.get(n)
            if not labels or n in defined:
                continue
            label = labels[0]               # (the first in the library's order, as its search would take)
            o, defs, refs = datas[label]
            chosen.append(label)
            defined |= set(defs)
            want += sorted(refs - defined)
        self.extract_data_only(chosen)
        return chosen

    def extract_data_only(self, labels, by_bytes=False):
        """Extract library members as data-only members of the link (add_data_only_members)."""
        first = 1 + max(o.oid for o in self.objs_by_oid.values())
        for i, label in enumerate(labels):
            lib, base = label[:-1].split('(', 1)
            rel = '%s/%s' % (lib.replace('.lib', ''), base)
            with open(os.path.join(self.rt_dir, rel), 'wb') as f:
                f.write(self.library_members[label][0])
            obj = Obj(first + i, dict(object=rel, unit=None), self.rt_dir, dict(functions=[], symbols={}))
            obj.label, obj.data_only, obj.found_by_bytes = label, True, by_bytes
            obj.map_name = '%s:%s' % (lib.replace('.lib', ''), base)
            self.members.append(obj)
            self.objs_by_oid[obj.oid] = obj

    def add_data_only_members_by_bytes(self):
        """Stage 3c1b: a member the original links for its data only that nothing on the line names: undname.obj, whose
        name table and strings stand in the original's .rdata while its code COMDATs are gone (the original's /OPT:REF
        pruned them; the inventory, which places code, does not name it). Every member of both libraries not linked,
        whose code sections are all COMDATs (so its code can leave), and one of whose read-only sections of 16 bytes or
        more the original's .rdata holds exactly once (relocated fields aside, a key of 12 unrelocated bytes at least),
        is extracted as a data-only member found by its bytes; plan_runtime_members keeps its sections that are no
        COMDAT and what they reach, and member_data_bases places them. Returns the labels added."""
        have = {o.label for o in self.members}
        rdata = next(s for s in self.prog.img.sections if s['name'] == '.rdata')
        blob = bytes(self.prog.img.data[rdata['rawptr']:rdata['rawptr'] + rdata['rawsize']])
        chosen, roots = [], {}
        for label, copies in sorted(self.library_members.items()):
            if label in have or len(copies) != 1:
                continue
            try:
                o = coff_lib.CoffObject(copies[0], label)
            except ValueError:
                continue
            if any(sec.flags & coff_lib.IMAGE_SCN_CNT_CODE and len(sec.data) and not sec.flags & SKIP_SECTION
                   and not sec.is_comdat for sec in o.sections[1:]):
                continue
            # (pure data: what it keeps points only at its own read-only data, undname.obj's table at its strings;
            # tmpfile.obj's and wtempnam.obj's data reach code, which link.exe then pulled from your libraries)
            own = {s.index for s in o.symbols.values() if 0 < s.section < len(o.sections) and
                   self.readonly_data(o.sections[s.section])}

            def pure(sec):
                return all(si in own for off, si, typ in sec.relocs)
            if any(not sec.is_comdat and not sec.flags & SKIP_SECTION and sec.relocs and
                   not sec.name.startswith('.debug') and not (self.readonly_data(sec) and pure(sec))
                   for sec in o.sections[1:]):
                continue
            matched = []
            for sec in o.sections[1:]:
                if not self.readonly_data(sec) or len(sec.data) < 16 or not pure(sec):
                    continue
                mask, best, i, n = sec.mask(), (0, 0), 0, len(sec.data)
                while i < n:
                    j = i
                    while j < n and not mask[j]:
                        j += 1
                    if j - i > best[0]:
                        best = (j - i, i)
                    i = j + 1
                size, k0 = best
                key = bytes(sec.data[k0:k0 + size])
                if size < 12 or not key.strip(b'\0'):
                    continue
                hits, at = [], blob.find(key)
                while at >= 0 and len(hits) < 2:
                    off = at - k0
                    if 0 <= off and off + n <= len(blob) and all(
                            mask[x] or blob[off + x] == sec.data[x] for x in range(n)):
                        hits.append(self.prog.base + rdata['rva'] + off)
                    at = blob.find(key, at + 1)
                # (and where nothing else holds the original's bytes: a hole, no owned piece and no island; the same
                # strings in an object's piece or an island are the game's own: assert.obj's, tmpfile.obj's)
                if len(hits) == 1 and not any(self.owned_piece(x) is not None or
                                              self.generator.island_containing(x) is not None
                                              for x in (hits[0], hits[0] + n - 1)):
                    matched.append(sec.index)
            if matched:
                chosen.append(label)
                roots[label] = matched
        self.extract_data_only(chosen, by_bytes=True)
        for obj in self.members:        # (the kept set roots the sections found: assert.obj's are COMDAT strings)
            if obj.label in roots:
                obj.byte_roots = roots[obj.label]
        return chosen

    def bind_member_relocations(self, places, resolve, data_places=None):
        """Every relocation of a placed member section leads where the original's pointer at its site does (the
        section's bytes are the original's there, relocated fields aside: the inventory placed it by them). Where the
        name leads to that target, nothing changes; where it leads nowhere on the line (a name the original resolved
        to the game's definition under another name: libcpmt's ??_Gbad_alloc is the game's 0x0044d710), to code the
        original does not hold, or to other code than the original's target, the relocation names the owner of the
        target instead (canon: a listed function, a placed member, an island), the field holding the owner's offset.
        Data the members and the objects define by name stays bound by name (its places are stage 3c1's), except
        where the objects' side owns the original's target: read-only data, and writable storage the objects' code
        uses where the member's own starts in the original (one storage per original variable, the objects' with the
        original's layout: the wide-stderr filebuf and wcerr)."""
        stats = collections.Counter()
        prog, sv = self.prog, self.sv
        spans = sorted((a, a + len(self.objs_by_oid[o].coff.sections[s].data), (o, s)) for (o, s), a in places.items())
        span_starts = [x[0] for x in spans]

        def placed_at(t):
            i = bisect.bisect_right(span_starts, t) - 1
            return spans[i][2] if i >= 0 and spans[i][0] <= t < spans[i][1] else None

        def owner_name(node):
            """A public name at offset 0 of a placed member section; one is added where it has none (a static: the
            original folded identical COMDATs, so another member's code calls it there)."""
            o = self.objs_by_oid[node[0]]
            for x in o.coff.sections[node[1]].symbols:
                if x.value == 0 and x.storage == 2 and x.index not in o.rename:
                    return x.name
            name = '__fnvrt_%08x' % places[node]
            if not any(d[0] == name for d in o.extra_defs):
                o.extra_defs.append((name, node[1], 0, 0x20))
                stats['member sections given a public name (folded statics)'] += 1
            return name

        def defined(n):
            """The name will be defined on the line: by the objects' side, code.obj, a member, an import library."""
            return n in self.objects_define or n in getattr(self.islands, 'defined', ()) or n.startswith('__imp_') \
                or resolve(n) is not None or n.startswith('__fnvrt_')
        for (oid, secn), base in sorted(places.items()) + sorted((data_places or {}).items()):
            obj = self.objs_by_oid[oid]
            sec = obj.coff.sections[secn]
            for n, (off, si, typ) in enumerate(sec.relocs):
                if typ not in (DIR32, REL32) or (secn, n) in obj.redirect:
                    continue
                site = base + off
                field = struct.unpack_from('<i', bytes(sec.data), off)[0]
                t = ((site + 4 + prog.s32(site)) if typ == REL32 else prog.u32(site))
                if t is None:
                    continue
                t &= 0xffffffff
                code = sv.region(t) == 'text'
                s = obj.sym(si)
                if s.storage in (2, WEAK_EXTERNAL):
                    names = obj.names_reached(si)
                    name, r = names[0], resolve(names[0])
                    if r is None and len(names) > 1:
                        name, r = names[1], resolve(names[1])
                else:
                    name, r = None, ((oid, s.section) if s.section > 0 else None)
                p2 = placed_at(t) if code else None
                own = None              # the objects' storage where the member's own starts in the original
                if r is not None and r[0] != 'game' and r in places:
                    ro = self.objs_by_oid[r[0]]
                    value = s.value if name is None else next(
                        (x.value for x in ro.coff.by_name.get(name, ()) if x.section == r[1] and x.storage == 2), None)
                    if value is not None and (places[r] + value + field) & 0xffffffff == t:
                        stats['member relocations: lead to the original\'s target'] += 1
                        continue
                    why = 'a placed section, another address'
                elif p2 is not None:
                    why = 'the original\'s target is placed runtime code (identical COMDATs folded)'
                elif r is not None and r[0] == 'game':
                    if not code:
                        stats['member relocations: data the objects define, by name'] += 1
                        continue
                    c = self.canon(t, code_only=True, dry=True)
                    if c is not None and c[0] == name and c[1] == field:
                        stats['member relocations: lead to the original\'s target'] += 1
                        continue
                    why = 'the objects\' code under another name'
                elif r is not None and not code:
                    # the runtime's own data stays bound by name (its places are stage 3c1's), except where the objects'
                    # side owns the original's target. Read-only data: libcpmt's wide filebuf constructor stores the
                    # game's vftable (0x010a3138, its slots the game's functions), which the members' copies are not.
                    # Writable storage the objects' code uses where the member's own starts in the original (the
                    # original's pointer less the field, so that every relocation of one variable goes the same way:
                    # xlock.obj's mtx + 96, one past the array's end, is no reference to the variable the original
                    # has after it at 0x0126fb90): else one original variable has two storages, as the wide-stderr
                    # filebuf at 0x0126fbc0 had, which slot 3's initialiser and its destructor built in the member's
                    # .bss while the game's initialiser of wcerr (0x0126fc10) handed the stream globals.obj's copy,
                    # which nothing constructed (a .bss variable has no bytes for data_places to place it by)
                    region = sv.region(t)
                    if region in ('data', 'bss'):
                        c = self.canon((t - field) & 0xffffffff, dry=True)
                        if c is not None and not c[1] and c[0] in self.objects_refs:
                            own = (c[0], field)
                    else:
                        c = self.canon(t, dry=True) if region in ('rdata', 'const') else None
                    if c is None or c[0] == name or (own is None and region in ('data', 'bss')) or \
                            (c[0] not in self.objects_define and c[0] not in getattr(self.islands, 'defined', ())):
                        stats['member relocations: the runtime\'s own data, by name'] += 1
                        continue
                    why = 'read-only data the objects\' side owns at the original\'s target'
                    if own is not None:
                        why = 'writable storage the objects\' code uses where the member\'s own starts in the original'
                elif r is not None:
                    why = 'code the original does not hold'
                else:
                    why = 'a name nothing on the line defines'
                if own is not None:
                    c = own
                elif p2 is not None:
                    c = (owner_name(p2), t - places[p2])
                else:
                    c = self.canon(t, code_only=code, dry=True)
                if c is not None and c[0] == name and c[1] == field:
                    # (an import, a COMMON variable or a name the linker defines: the name is the original's target)
                    stats['member relocations: lead to the original\'s target (a name the link itself provides)'] += 1
                    continue
                if c is None or not defined(c[0]):
                    stats['member relocations left (%s): no owner of the original\'s target' % why] += 1
                    self.member_rows['relocations of placed sections whose original target has no owner'].append(
                        '%s #%d +%d %s -> %s (%s)' % (obj.label, secn, off, name or '(static)', hx(t), why))
                    continue
                obj.redirect[(secn, n)] = (obj.ext(c[0]), (c[1] - field) & 0xffffffff)
                stats['member relocations bound by the original\'s pointer (%s)' % why] += 1
                self.member_rows['member relocations bound by the original\'s pointer'].append(
                    '%s #%d +%d %s -> %s %s+%d (%s)' % (obj.label, secn, off, name or '(static)', hx(t), c[0], c[1], why))
        return stats

    def member_path(self, node, limit=40):
        """How a member section was reached: the chain of sections back to its root, for the findings."""
        out = []
        while node is not None and len(out) < limit:
            frm = self.member_reach_parent.get(node)
            if isinstance(frm, str) or frm is None:
                out.append(frm or '?')
                break
            obj = self.objs_by_oid[frm[0]]
            out.append('%s #%d' % (getattr(obj, 'label', obj.rel), frm[1]))
            node = frm
        return ' <- '.join(out)

    def member_include(self, obj):
        """One external name a kept section of the member defines, for /INCLUDE (the member is pulled from our
        archive whole, as an object would be linked): the placed section's first, else any kept one's."""
        best = None
        for s in sorted(obj.coff.symbols.values(), key=lambda s: s.index):
            if s.storage == 2 and s.section > 0 and s.section not in obj.remove and s.index not in obj.rename:
                if (obj.oid, s.section) in self.member_places:
                    return s.name
                best = best or s.name
        if best is None:        # (a member that defines only absolute names: atlssup.obj's __tls_array)
            best = next((s.name for s in obj.coff.symbols.values() if s.storage == 2 and s.section == -1), None)
        if best is None:        # (only statics kept, xmbtowc.obj's: its placed section takes a public name)
            placed = sorted((a, secn) for (oid, secn), a in self.member_places.items() if oid == obj.oid)
            if not placed:      # (stage 3c1b: a data-only member found by its bytes: its placed data, assert.obj's)
                placed = sorted((a, secn) for (oid, secn), a in getattr(self, 'member_owner_bases', {}).items()
                                if oid == obj.oid and secn not in obj.remove)
            if placed:
                best = next((d[0] for d in obj.extra_defs if d[1] == placed[0][1]), '__fnvrt_%08x' % placed[0][0])
                if not any(d[0] == best for d in obj.extra_defs):
                    obj.extra_defs.append((best, placed[0][1], 0, 0x20))
        return best

    # -- the data keys (milestone 3, stage 3c1) -----------------------------------------------------------------------
    # The prefix of the group of the original's .rdata a key carries, so that link.exe sorts the piece into that group
    # (docs/milestone3_plan.md, Part 2, "Section-name sorting": a group's plain contributions come before its keyed
    # ones, and the groups follow in link.exe's own order). The original's plain .rdata, between the debug directory and
    # the TLS directory, is .rdata$G<address> (globals.obj's islands were always named so); its RTTI records, after the
    # CodeView record, .rdata$r<address>; its EH tables and throw infos, after the .rtc pointers, .xdata$x<address>.
    DATA_PREFIX = {'G': '.rdata$G', 'r': '.rdata$r', 'x': '.xdata$x'}

    def data_groups(self):
        """[(start, end, group)] of the original's .rdata as link.exe laid it out, read from your image's directories
        and the inventory: the IAT (.idata$5), the CRT tables (.CRT$X*: the inventory's initialiser tables), the debug
        directory (link.exe's own, at the head of plain .rdata), the plain data ('G'), the TLS directory (tlssup.obj's
        .rdata$T), the CodeView record (link.exe's .rdata$debug), the RTTI records ('r'), the .rtc pointers (libcmt's
        _initsect_.obj), the EH tables ('x') and the import directory with its lookup tables and names (.idata$2..6)."""
        if getattr(self, '_data_groups', None) is None:
            img, sv = self.prog.img, self.sv

            def span(d):
                rva, size = img.dir(d)
                return img.base + rva, img.base + rva + size
            iat, dbg, tls, imp = span('IAT'), span('DEBUG'), span('TLS'), span('IMPORT')
            tables = sv.scope_summary['init_tables'].values()
            crt = (min(int(lo, 16) for lo, hi, n in tables), max(int(hi, 16) for lo, hi, n in tables) + 4)
            size, rva = struct.unpack_from('<II', img.data, img.off(dbg[0] - img.base) + 16)   # SizeOfData, its RVA
            record = (img.base + rva, img.base + rva + size)
            rtc = sorted(a for a, n, name, member in sv.lib_data if member.endswith('(_initsect_.obj)'))
            if not rtc:
                raise SystemExit('link.py: the inventory places no .rtc pointer (_initsect_.obj): the groups of .rdata '
                                 'cannot be told apart')
            rtc = (rtc[0], rtc[-1] + 4)
            rdata = next(s for s in img.sections if s['name'] == '.rdata')
            end = img.base + rdata['rva'] + rdata['vsize']
            self._data_groups = [(iat[0], iat[1], 'IAT'), (crt[0], crt[1], 'CRT'), (dbg[0], dbg[1], 'debug directory'),
                                 (dbg[1], tls[0], 'G'), (tls[0], tls[1], 'TLS directory'),
                                 (record[0], record[1], 'record'), (record[1], rtc[0], 'r'), (rtc[0], rtc[1], 'rtc'),
                                 (rtc[1], imp[0], 'x'), (imp[0], end, 'imports')]
        return self._data_groups

    def data_group(self, a):
        for lo, hi, g in self.data_groups():
            if lo <= a < hi:
                return g
        return None

    @staticmethod
    def section_alignment(sec):
        """A section's own alignment (its IMAGE_SCN_ALIGN_* field; none given is link.exe's 16)."""
        field = (sec.flags & SCN_ALIGN_MASK) >> 20
        return 1 << (field - 1) if field else 16

    @staticmethod
    def data_alignment(a, gap, own=16):
        """The alignment rule for data (docs/milestone3_plan.md, Part 2, "Alignment and the INT3 fill", as for code):
        a piece at original address a, gap bytes after the end of the original's previous piece, lands at a behind it
        when its alignment divides a and exceeds the gap. Of those alignments, the piece's own (its compiler's, 16 for
        an island) as far as a allows, never less than the smallest that exceeds the gap: a 16-byte SSE constant at a
        16-aligned address stays 16-aligned wherever the pieces before it move (a modified build, a relink not yet in
        place), where the smallest alignment the gap allows (1, behind a piece that ends at a) would let it slide to
        any address. None when no alignment does it (a hole: a gap of 16 bytes or more, or more than a allows)."""
        largest = min(a & -a, 16) if a else 16
        if largest <= gap:
            return None
        smallest = next(al for al in (1, 2, 4, 8, 16) if al > gap and not a % al)
        return max(smallest, min(own, largest))

    @staticmethod
    def readonly_data(sec):
        """A section of read-only initialised data the image's .rdata takes as data of the original (not a CRT table,
        the TLS directory, an import table piece or the .rtc pointers, which keep link.exe's own groups)."""
        f = sec.flags
        return bool(f & coff_lib.IMAGE_SCN_CNT_INITIALIZED_DATA) and not f & (
            coff_lib.IMAGE_SCN_CNT_CODE | coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA | SCN_MEM_WRITE | SKIP_SECTION) \
            and bool(sec.data) and not sec.name.startswith(('.CRT$', '.tls', '.idata', '.rtc$', '.debug', '.drectve',
                                                             '.rdata$T'))

    # -- the writable data keys (milestone 3, stage 3d) ---------------------------------------------------------------
    # The original's .data image section holds its initialised data up to the end of its raw data, 'D' (every .data
    # group: the objects' contributions, then the libraries'), and its uninitialised data after it, 'B' (every .bss
    # group, then link.exe's own allocation of the COMMON variables). link.exe lays every .data group before every .bss
    # group, so a writable piece is keyed with the prefix of the part the original has it in: a piece of the other kind
    # there would sort among the wrong part's keys and move the boundary, which is the raw size. (Kept apart from
    # data_groups: rule 6 reads a read-only piece at an address outside .rdata's groups as one at a writable address.)
    WRITABLE_PREFIX = {'D': '.data$G', 'B': '.bss$G'}

    def writable_groups(self):
        """[(start, end, group)] of the original's .data image section: its initialised part 'D', to the end of its raw
        data (the file holds nothing past it), and its uninitialised part 'B', to its virtual size."""
        if getattr(self, '_writable_groups', None) is None:
            img = self.prog.img
            s = next(x for x in img.sections if x['name'] == '.data')
            lo = img.base + s['rva']
            raw = lo + min(s['rawsize'], s['vsize'])
            self._writable_groups = [(lo, raw, 'D'), (raw, lo + s['vsize'], 'B')]
        return self._writable_groups

    def writable_group(self, a):
        for lo, hi, g in self.writable_groups():
            if lo <= a < hi:
                return g
        return None

    def bss_span(self):
        """(bytes, start, end) of the original's .bss part of .data (the append policy's refusal names it)."""
        lo, hi, g = self.writable_groups()[1]
        return hi - lo, lo, hi

    @staticmethod
    def writable_data(sec):
        """A section of writable data the image's .data takes, initialised or not: not code, not a TLS, CRT or import
        table piece (link.exe's own groups), not CONST (an image section of its own)."""
        f = sec.flags
        return bool(f & SCN_MEM_WRITE) and not f & (coff_lib.IMAGE_SCN_CNT_CODE | SKIP_SECTION) and \
            bool(f & (coff_lib.IMAGE_SCN_CNT_INITIALIZED_DATA | coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA)) and \
            not sec.name.startswith(('.tls', '.CRT$', '.idata', '.debug', '.drectve', 'CONST', '.rtc$'))

    @staticmethod
    def is_bss(sec):
        return bool(sec.flags & coff_lib.IMAGE_SCN_CNT_UNINITIALIZED_DATA)

    def data_items(self, obj, sec):
        """[(start, end, original address)] of a read-only section's verified items, sorted: link.py's places (a
        vftable to the end of the original's run) and its kept literals (each to its extent, literal_bytes). An item
        that begins inside the one before it is left out (one piece per byte)."""
        items = sorted({(s, e, a) for s, e, a, ok in obj.places.get(sec.index, ())} |
                       {(v, v + self.literal_bytes(sec, v), a)
                        for v, a in self.literal_places.get((obj.oid, sec.index), ())})
        out = []
        for s, e, a in items:
            if out and s < out[-1][1]:
                if s == out[-1][0] and a == out[-1][2] and e > out[-1][1]:
                    out[-1] = (s, e, a)
                continue
            out.append((s, e, a))
        return out

    def data_shapes(self):
        """Stage 3c1: what each kept read-only data section of the objects holds at the original's addresses, and
        which piece owns each original item (one owner per address, the manager's order at G1: the runtime's own
        item, an object's verified section, globals.obj's island).

        A section's verified items (data_items) at one base whose bytes over their span are the original's, the bytes
        between them included, make one piece: the section whole, or trimmed to that span: a vftable's slot -1 that in
        the original is the end of the item before it (rule 2 gave it the original's dword: no RTTI there), and slots
        past the original's vftable run, which held the trap. Otherwise each item is a piece of its own, and the bytes
        between them are dead (the split): items of the decomp the original does not have there, the padding a /Od
        unit puts between its $SG strings, items whose bytes are not the original's. A vftable longer than the
        original's run is cut at its end whatever its bytes read as (the extent, not the bytes, decides).

        Owners: the runtime's own literal (rule 7, runtime_literal_owner) first; then the objects' pieces by start,
        the longest first, a COMDAT before a plain section, the first object. A piece inside an owner's span is a copy
        and leaves (plan_data_keys binds its references to the owner); one that runs past it is a conflict, counted,
        and leaves too. Returns (owned [(start, end, name, obj or None, section, lo)], shapes {(oid, section): [(lo,
        hi, address or None)]}, copies [(obj, section, lo, hi, address, owner's (start, name))], stats)."""
        stats = collections.Counter()
        shapes, pieces = {}, []
        cache = self.__dict__.setdefault('_section_rows', {})
        runs = getattr(self, 'extent_runs', {})
        copies = []
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or not self.readonly_data(sec):
                    continue
                key = (obj.oid, sec.index)
                if key not in cache:            # (a section's items do not depend on the kept set: computed once)
                    cache[key] = self.section_rows(obj, sec)
                rows = cache[key]
                if rows is None:
                    stats['sections with no verified item'] += 1
                    continue
                shapes[key] = rows
                several = sec.is_comdat and sum(1 for r in rows if r[2] is not None) > 1
                for lo, hi, a in rows:
                    if a is None:
                        continue
                    if several:
                        # (a COMDAT holding items of several places cannot be split: globals.obj's copy of the
                        # original owns each, the unit's section leaves and its references go there; the 2 SpeedTree
                        # EH tables whose tail differs, the manager's G1 answer)
                        copies.append((obj, sec.index, lo, hi, a, (a, None), 'several places'))
                        stats['pieces of a COMDAT holding items of several places: globals.obj owns'] += 1
                        continue
                    if self.data_group(a) is None:
                        # Rule 6 (one storage per writable address): an item the decomp declares const where the
                        # original's is writable data is globals.obj's storage there, as plan_layout made it; its
                        # read-only piece is dead (hkpExtendedMeshShape's _DAT_011b2e90: 6 sites read the object's
                        # 20-byte copy in .rdata, with a zero where the original has an address)
                        copies.append((obj, sec.index, lo, hi, a, (a, None), 'writable'))
                        stats['pieces at a writable original address: dead in read-only data (rule 6)'] += 1
                        continue
                    pieces.append((a, a + hi - lo, 1, not sec.is_comdat, obj.oid, obj, sec.index, lo, hi))
        for a, (name, data) in self.runtime_literal_owner.items():
            pieces.append((a, a + len(data), 0, False, -1, None, name, 0, len(data)))
        # (stage 3c1: the runtime members' read-only sections at their original address, once plan_runtime_members has
        # placed them, Linker.member_owner_bases. What only a member defines there is the runtime's own item and owns
        # first; a COMDAT an object defines under the same name follows stage 3b2's D3 as the original's linker applied
        # it, objects first: wcerr.obj's ??_8basic_ostream<wchar_t> at 0x010a3190 is R8's unit's)
        if getattr(self, 'member_owner_bases', None):
            object_names = getattr(self, '_object_def_names', None)
            if object_names is None:
                object_names = self._object_def_names = {s.name for o in self.objs for s in o.coff.symbols.values()
                                                         if s.storage == 2 and s.section > 0}
            for (oid, secn), base in sorted(self.member_owner_bases.items()):
                obj = self.objs_by_oid[oid]
                sec = obj.coff.sections[secn]
                if secn in obj.remove or not self.readonly_data(sec) or self.data_group(base) not in self.DATA_PREFIX:
                    continue
                lit = self.runtime_literal_owner.get(base)
                if lit and any(s.name == lit[0] for s in sec.symbols):
                    continue        # (rule 7's runtime literal: its piece above stands for this section already)
                if sec.name.startswith('.rdata$r') and base in getattr(self, 'rtti_copy', {}):
                    # (an RTTI record option A copies from the original for a placed class: the original's copy owns,
                    # as every hierarchy record of a placed class does; the member's own string.obj and locale0.obj
                    # records point at other base descriptors than the original's, W1's two stops at G1's first link)
                    shapes[(oid, secn)] = [(0, len(sec.data), base)]
                    copies.append((obj, secn, 0, len(sec.data), base, (base, None), 'rtti'))
                    stats['runtime members\' RTTI records the original\'s copy owns (option A)'] += 1
                    continue
                # (the manager's G1 answer: a COMDAT name an object defines too follows stage 3b2's D3 as the original's
                # linker applied it, objects first: the object's piece owns, the member's leaves, and where step 1 had
                # given the name to the member, rebind_copies gives it to the owner's piece)
                shared = sec.is_comdat and any(s.storage == 2 and s.name in object_names for s in sec.symbols)
                pieces.append((base, base + len(sec.data), 2 if shared else 0, not sec.is_comdat, oid, obj, secn, 0,
                               len(sec.data)))
                shapes[(oid, secn)] = [(0, len(sec.data), base)]
                stats['runtime members\' pieces: %s' % ('a COMDAT an object defines too (objects first)' if shared
                                                        else 'the runtime\'s own item (first)')] += 1
        # (stage 3d: the writable data, .data and .bss. The runtime's own variable first, a member's section at the base
        # the placed code's pointers give (member_writable_bases), unless a COMDAT an object defines too (objects first,
        # as for read-only data); then an object's verified piece (writable_rows); else globals.obj's storage, the
        # debt rule "writable variables get the original's layout" (plan_layout's moves stay as they are). A piece where
        # the original's item is of the other kind (initialised against .bss), or read-only, gives way to the storage
        # there, as rule 6 does for read-only pieces at writable addresses)
        self.writable_keys = writable = set()
        object_names = getattr(self, '_object_def_names', None)
        self.object_writable, owstats = self.object_writable_bases(shapes)
        stats.update(owstats)
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or not self.writable_data(sec) or not len(sec.data):
                    continue
                key = (obj.oid, sec.index)
                if key not in cache:
                    cache[key] = self.writable_rows(obj, sec)
                rows = cache[key]
                if rows is None and key in self.object_writable:
                    # (no verified place: the object's own verified pieces point at it, or its bytes stand once in the
                    # original's initialised data, object_writable_bases)
                    rows = [(0, len(sec.data), self.object_writable[key])]
                if rows is None:
                    stats['writable: sections with no verified item'] += 1
                    continue
                shapes[key] = rows
                writable.add(key)
                several = sec.is_comdat and sum(1 for r in rows if r[2] is not None) > 1
                want = 'B' if self.is_bss(sec) else 'D'
                refused = getattr(self, 'bss_refused', {}).get(key)
                for lo, hi, a in rows:
                    if a is None:
                        continue
                    g = self.writable_group(a)
                    if refused:
                        copies.append((obj, sec.index, lo, hi, a, (a, None), 'size'))
                        stats['writable: .bss pieces not of the original\'s size (%s): globals.obj owns'
                              % refused.split(' at ')[0].split(' (')[0]] += 1
                    elif several:
                        copies.append((obj, sec.index, lo, hi, a, (a, None), 'several places'))
                        stats['writable: pieces of a COMDAT holding items of several places: globals.obj owns'] += 1
                    elif g is None or self.writable_group(a + max(hi - lo, 1) - 1) != g:
                        copies.append((obj, sec.index, lo, hi, a, (a, None), 'read-only'))
                        stats['writable: pieces at a read-only original address: globals.obj owns (rule 6)'] += 1
                    elif g != want:
                        copies.append((obj, sec.index, lo, hi, a, (a, None), 'the other kind'))
                        stats['writable: pieces of the other kind than the original\'s part (%s in %s): '
                              'globals.obj owns' % (want, g)] += 1
                    else:
                        pieces.append((a, a + hi - lo, 1, not sec.is_comdat, obj.oid, obj, sec.index, lo, hi))
        for (oid, secn), base in sorted((getattr(self, 'member_writable', None) or {}).items()):
            obj = self.objs_by_oid[oid]
            sec = obj.coff.sections[secn]
            if secn in obj.remove or not self.writable_data(sec) or not len(sec.data):
                continue
            if object_names is None:
                object_names = self._object_def_names = {s.name for o in self.objs for s in o.coff.symbols.values()
                                                         if s.storage == 2 and s.section > 0}
            shared = sec.is_comdat and any(s.storage == 2 and s.name in object_names for s in sec.symbols)
            pieces.append((base, base + len(sec.data), 2 if shared else 0, not sec.is_comdat, oid, obj, secn, 0,
                           len(sec.data)))
            shapes[(oid, secn)] = [(0, len(sec.data), base)]
            writable.add((oid, secn))
            stats['writable: runtime members\' pieces: %s' % ('a COMDAT an object defines too (objects first)' if shared
                                                              else 'the runtime\'s own variable (first)')] += 1
        # (the extent rule's runs end where another piece starts inside them: no other owner there)
        if runs:
            starts = sorted(p[0] for p in pieces)
            for i, p in enumerate(pieces):
                run = runs.get((p[4], p[6])) if p[5] is not None else None
                if run is None or p[8] != run[1]:
                    continue
                inner, end = p[0] + run[0] - p[7], p[1]
                j = bisect.bisect_left(starts, inner)
                stop = starts[j] if j < len(starts) and starts[j] < end else end
                if stop < end:
                    hi = p[7] + stop - p[0]
                    pieces[i] = p[:1] + (stop,) + p[2:8] + (hi,)
                    key = (p[4], p[6])
                    n = len(p[5].coff.sections[p[6]].data)
                    shapes[key] = [r for r in shapes[key] if r[1] <= p[7]] + [(p[7], hi, p[0])] + \
                        ([(hi, n, None)] if hi < n else [])
                    stats['extent runs taken back at another piece'] += 1
                if pieces[i][1] > inner:
                    stats['extent runs: pieces past their last verified item'] += 1
                    stats['extent runs, bytes'] += pieces[i][1] - inner
        pieces.sort(key=lambda p: (p[0], -(p[1] - p[0]), p[2], p[3], p[4]))
        owned, starts = [], []
        for p in pieces:
            i = bisect.bisect_right(starts, p[0]) - 1
            if i >= 0 and owned[i][1] > p[0]:
                o = owned[i]
                if p[5] is not None:
                    kind = 'copy' if p[1] <= o[1] else 'conflict'
                    copies.append((p[5], p[6], p[7], p[8], p[0], (o[0], o[2]), kind))
                    stats['%ss of another piece (%s)' % (kind, 'the runtime\'s' if o[3] is None else 'an object\'s')] += 1
                continue
            obj, secn, lo = p[5], p[6], p[7]
            # (the name references from globals.obj use: the runtime's literal's own; for an object's piece one made up
            # for its address, as a public name the piece may share with another unit's copy at another address,
            # ??_R3FUN_009a5df0@@8 at 0x0111c3dc and 0x0111c5f8, cannot stand for one of them)
            name = secn if obj is None else '__fnvd_%08x' % p[0]
            owned.append((p[0], p[1], name, obj, secn, lo))
            starts.append(p[0])
        dead = {(o.oid, s, lo) for o, s, lo, hi, a, own, kind in copies}
        for (oid, secn), rows in shapes.items():
            shapes[(oid, secn)] = [(lo, hi, None if (oid, secn, lo) in dead else a) for lo, hi, a in rows]
        for key, rows in shapes.items():
            live = [r for r in rows if r[2] is not None]
            shape = ('removed (a copy)' if not live else 'whole' if len(rows) == 1 else
                     'trimmed' if len(live) == 1 and len(rows) <= 3 and (len(rows) == 1 or rows[0][2] is None or
                                                                          rows[-1][2] is None) else 'split')
            stats['%ssections: %s' % ('writable: ' if key in writable else '', shape)] += 1
        return owned, shapes, copies, stats

    def writable_rows(self, obj, sec):
        """Stage 3d, section_rows for a kept writable section of an object: [(lo, hi, original address or None)], or
        None when it has no verified item. Initialised data takes section_rows' rule: the items at one base whose bytes
        over their span are the original's make one piece, else one piece per item. Uninitialised data has no bytes for
        that rule (piece_matches takes any place of .bss), so its size decides: its items at one base, no item of the
        original inside it but its own (globals.obj's boundaries: a name, a placement, a part's end), and its end where
        the original's next item starts, or before it by alignment only (less than 16 bytes); else its items give way to
        globals.obj's storage there (the debt rule): self.bss_refused says why, and data_shapes makes them copies."""
        # (only the items a live definition starts: plan_layout made most of the objects' writable variables references
        # to globals.obj's storage, the debt rule, and their places must not take the address back)
        live = {s.value for s in sec.symbols if s.storage in (2, 3) and s.index not in obj.undefine and
                s.name != sec.name}
        items = [it for it in self.data_items(obj, sec) if it[0] in live]
        if not items:
            return None
        n = len(sec.data)
        if not self.is_bss(sec) and any(s.index in obj.undefine for s in sec.symbols):
            # (a section that also holds variables plan_layout gave globals.obj's storage: exactly its live items, one
            # piece each, for section_rows' extent rule would run over the moved variables' bytes, which are the
            # original's there too, and take their storage back from globals.obj)
            rows, at = [], 0
            for s, e, a in items:
                if s > at:
                    rows.append((at, s, None))
                rows.append((s, e, a))
                at = e
            return rows + ([(at, n, None)] if at < n else [])
        if not self.is_bss(sec):
            return self.section_rows(obj, sec, items)
        refused = self.__dict__.setdefault('bss_refused', {})
        bases = {a - s for s, e, a in items}
        if len(bases) != 1:
            refused[(obj.oid, sec.index)] = 'several places'
            rows, at = [], 0
            for s, e, a in items:
                if s > at:
                    rows.append((at, s, None))
                rows.append((s, e, a))
                at = e
            return rows + ([(at, n, None)] if at < n else [])
        base = next(iter(bases))
        own = {a for s, e, a in items}
        bounds = self.generator.bounds
        i = bisect.bisect_right(bounds, base)
        inner = []
        while i < len(bounds) and bounds[i] < base + n:
            if bounds[i] not in own:
                inner.append(bounds[i])
            i += 1
        nxt = bounds[i] if i < len(bounds) else base + n
        if inner:
            refused[(obj.oid, sec.index)] = 'an item of the original inside it at %s' % hx(inner[0])
        elif nxt - (base + n) >= 16:
            refused[(obj.oid, sec.index)] = 'shorter than the original\'s item (the next starts at %s)' % hx(nxt)
        return [(0, n, base)]

    def section_rows(self, obj, sec, items=None):
        """[(lo, hi, original address or None)] covering a read-only data section: one live row for its items' span
        where their bytes there are the original's (trimmed of what is not), else one row per item and dead rows
        between them (data_shapes); None when the section has no verified item. (Stage 3d: a writable section's
        items given, writable_rows.)"""
        n = len(sec.data)
        items = self.data_items(obj, sec) if items is None else items
        if not items:
            return None
        bases = {a - s for s, e, a in items}
        parts = None
        if len(bases) == 1:
            base = next(iter(bases))
            lo, hi = items[0][0], max(e for s, e, a in items)
            # (the original's own bytes before the first item: a vftable's locator slot. Never rule 2's slot -1, a
            # class the original compiled without RTTI: the dword there is the last slot of the vftable before it,
            # whatever it reads as, and a piece that began there cut globals.obj's copy of that vftable one slot
            # short (16 vftables at the stage's midpoint, ImageSpaceShaderBlur's among them: W1's stops))
            if lo and self.structure_prefix(sec, 0, base, lo) >= lo:
                if base + lo in self.vft_starts and self.locator_before(base + lo) is None:
                    self.__dict__.setdefault('slot_minus_1_kept_out', set()).add((obj.oid, sec.index))
                else:
                    lo = 0
            cut = self.vft_cut.get((obj.oid, sec.index))
            if cut is not None:
                hi = min(hi, cut)
            if self.same_structure(sec, lo, base + lo, hi - lo):
                # The extent rule (stage 3c1): the piece runs on past its last verified item over the object's own
                # items, to a symbol's start or the section's end, where their bytes are the original's at the same
                # base: the trim cuts at the original's extent, not at the last item the inventory names. zlib's
                # crc32.obj holds crc_table[8][256] in one section, the inventory names its first table, and the code
                # reads the other seven at +0x400 * k; zutil.obj's z_errmsg[10] was kept to its first four entries.
                # data_shapes takes the run back to the start of any other piece inside it (no other owner there).
                ends = sorted({x.value for x in sec.symbols if hi < x.value < n} | {n})
                if cut is not None:
                    ends = [e for e in ends if e <= cut]
                if ends:
                    k = self.structure_prefix(sec, hi, base + hi, ends[-1] - hi)
                    run = max([e for e in ends if e <= hi + k] or [hi])
                    if run > hi:
                        self.__dict__.setdefault('extent_runs', {})[(obj.oid, sec.index)] = (hi, run)
                        hi = run
                parts = [(lo, hi, base + lo)]
        if parts is None:
            parts = items
        rows, at = [], 0
        for s, e, a in parts:
            if s > at:
                rows.append((at, s, None))
            rows.append((s, e, a))
            at = e
        if at < n:
            rows.append((at, n, None))
        return rows

    def rebind_copies(self, copies):
        """D3 of gate G1: a copy leaves, and every reference to it goes to the owner of its original address (the
        runtime's literal, an object's verified piece), as stage 3b1's bind_static sends a folded copy's references to
        its owner: relocations of the copy's object that name a symbol in the copy or reach it through its section
        symbol, and other objects' references by an external name the copy defined, which becomes the owner's (a
        second public name of its piece, or an alias of the runtime's literal) while the copy's definition is renamed
        away. Each rebound relocation at a verified site is checked there: the original's pointer names the original
        address the copy stood for. Returns counts."""
        stats = collections.Counter()
        by_obj = collections.defaultdict(list)
        for obj, secn, lo, hi, a, (ostart, oname), kind in copies:
            by_obj[obj.oid].append((secn, lo, hi, a, ostart, oname))
        owner_obj = {o[0]: o for o in getattr(self, 'data_owned_pieces', ())}
        gnames = self.generator_names()
        prog = self.prog
        self.copy_rebinds = []
        for oid, cs in by_obj.items():
            obj = self.objs_by_oid[oid]
            target, ranges = {}, collections.defaultdict(list)
            for secn, lo, hi, a, ostart, oname in cs:
                ranges[secn].append((lo, hi, a, ostart, oname))
                for x in obj.coff.sections[secn].symbols:
                    if not lo <= x.value < hi or x.storage not in (2, 3) or x.index in obj.undefine:
                        continue
                    at = a + x.value - lo
                    target[x.index] = (oname, at - ostart, at, ostart)
                    name = obj.name_of(x.index)
                    if obj.storage_of(x.index) != 2 or name == oname:
                        continue
                    # (the copy's external name: the owner's from now on; its own definition renamed away)
                    own = owner_obj.get(ostart)
                    if own is not None and own[3] is not None and any(
                            s.storage == 2 and s.section == own[4] and s.index not in own[3].rename and
                            s.index not in own[3].undefine for s in own[3].coff.by_name.get(name, ())):
                        stats['copies\' external names the owner defines already (a COMDAT both define)'] += 1
                    elif own is not None and own[3] is not None:
                        own[3].late_defs.append((name, own[4], own[5] + at - ostart))
                        stats['copies\' external names given to the owner\'s piece'] += 1
                    elif own is None and self.generator.island_containing(at) is not None:
                        # (an owner that is globals.obj's island, which may begin before the name's address: the name
                        # is globals.obj's at that address; left in the removed section, link.exe bound its 511
                        # references in stage 3c1's first link of the holes to RVA 0, which the rva0 gate stopped)
                        if name not in gnames:
                            self.generator.add_named(name, at)
                            gnames.add(name)
                        stats['copies\' external names defined by globals.obj at their address'] += 1
                    elif at == ostart:
                        self.generator.aliases[name] = oname
                        stats['copies\' external names made aliases of the runtime\'s literal'] += 1
                    else:
                        stats['copies\' external names inside the runtime\'s literal: left'] += 1
                        continue
                    obj.rename[x.index] = '%s$fnvrm%d_%d' % (name, oid, x.index)
            sec_sym = {s.index: s.section for s in obj.coff.symbols.values() if s.storage == 3 and s.value == 0 and
                       s.section in ranges and s.name == obj.coff.sections[s.section].name}
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION:
                    continue
                for n, (off, si0, typ) in enumerate(sec.relocs):
                    if n in obj.drop_rel.get(sec.index, ()):
                        continue
                    si, delta = obj.target(sec.index, n)
                    field = struct.unpack_from('<I', sec.data, off)[0] if typ in (DIR32, REL32) else 0
                    hit = None
                    if si in target:
                        oname, k, at, ostart = target[si]
                        hit = (oname, k, at + field + delta, ostart)
                    elif si in sec_sym and typ == DIR32:
                        v = (field + delta) & 0xffffffff        # (the offset in the copy's section)
                        for lo, hi, a, ostart, oname in ranges[sec_sym[si]]:
                            if lo <= v < hi:
                                hit = (oname, a - lo - ostart, a + v - lo, ostart)
                                break
                    if hit is None:
                        continue
                    if typ != DIR32:
                        stats['references to a copy that are not DIR32: left'] += 1
                        continue
                    oname, k, orig, ostart = hit     # (orig: the original address the reference stands for)
                    obj.redirect[(sec.index, n)] = (obj.ext(oname), (delta + k) & 0xffffffff)
                    self.__dict__.setdefault('owned_names_used', set()).add(ostart)
                    stats['references to a copy bound to the owner'] += 1
                    p, ok = obj.site(sec.index, off)
                    if ok and p in prog.site_set:
                        good = prog.u32(p) == orig & 0xffffffff
                        stats['... checked at a verified site: %s' % ('the original\'s pointer names the address'
                                                                      if good else 'MISMATCH')] += 1
                        if not good:
                            self.copy_rebinds.append((obj.rel, sec.name, hx(p), hx(orig), oname))
                    else:
                        stats['... at a site with no verified place'] += 1
        return stats

    def generator_names(self):
        """The names globals.obj defines (its storage rows and added names), for not defining one twice."""
        g = self.generator
        return {r['name'] for r in g.storage} | set(g.extra.values()) | set(g.aliases)

    def plan_literal_addresses(self):
        """D4 of gate G1 (original bytes a unit's literal matches, placed by evidence): a literal COMDAT name that the
        units' verified sites read at several original addresses has one storage per address, as the original had
        (its units each emitted their own copy of FLT_MAX, 1.0f or "" into their own .rdata). Stage 3d closes stage
        3c1's open item (the manager's D5): the sites include those whose object's copy step 1 let go and those that
        name an A1.4 alias onto the literal (bind_literal, plan_bindings); a $SG static is keyed by its object; the
        name stays at the address the units' maps agree on (else the one most sites read), so that the name a unit
        maps stands where the unit maps it; every other address gets one unit's copy, renamed <name>$fnvlit<address>
        (a COMDAT of its own): one whose own sites read it there alone, else one no verified site reads, else another
        copy (the last copy always keeps the name); every site of an address is bound to that address's copy, and the
        copies that keep the name stand at its address. The kept set keeps each copy, data_shapes places it at its
        address, and the original's bytes there come from a unit, not an island. Then lend_literals_to_constants.
        Before the kept set. Returns counts."""
        stats = collections.Counter()
        # (stage 3d, the literal item (b): a $SG static is its object's own, so the same name in two objects is two
        # literals: its sites are keyed by object and name; 3c1's 258 "addresses with no unit copy read there alone"
        # were mostly such pairs)
        sites = collections.defaultdict(lambda: collections.defaultdict(list))
        for name, obj, secn, n, a in getattr(self, 'literal_sites', ()):
            key = (obj.oid, name) if name.startswith('$SG') else name
            sites[key][a].append((obj, secn, n))
        copies = collections.defaultdict(list)      # literal name -> [(obj, symbol index, section)]: its COMDAT copies
        for obj in self.objs:
            for x in obj.coff.symbols.values():
                if x.storage == 2 and x.section > 0 and x.value == 0 and x.index not in obj.rename and \
                        LITERAL.match(x.name) and obj.coff.sections[x.section].is_comdat:
                    copies[x.name].append((obj, x.index, x.section))
        self.literal_copies = {}
        self.literal_rows = rows = []
        for key, by_a in sorted(sites.items(), key=lambda kv: str(kv[0])):
            if len(by_a) < 2:
                continue
            if isinstance(key, tuple):
                stats['$SG statics of one object read at several original addresses: left'] += 1
                continue
            name = key
            stats['literal names read at several original addresses'] += 1
            # (c) the name stays at the address the units' maps agree on, else at the one most sites read; every
            # other address the original's sites read gets one unit's copy: one whose own sites read it there alone,
            # else any copy of the name (its bytes are the original's there), renamed <name>$fnvlit<address>, its
            # literal places that one address; and every site of an address is bound to that address's copy
            at = self.sv.raddr.get(name)
            mapped = next(iter(at)) if at and len(at) == 1 else None
            keep = mapped if mapped in by_a else max(by_a, key=lambda a: (len(by_a[a]), -a))
            cands = list(copies.get(name, ()))
            lent = {}
            for a in sorted(by_a, key=lambda a: -len(by_a[a])):
                if a == keep:
                    continue
                if len(cands) < 2:          # (the last copy keeps the name: an alias onto it must resolve)
                    stats['... addresses with no copy left to lend: their sites bound to the storage there'] += 1
                    continue
                alone = [c for c in cands if {x for v, x in self.literal_places.get((c[0].oid, c[2]), ())} == {a}]
                free = [c for c in cands if not self.literal_places.get((c[0].oid, c[2]))]
                pick = min(alone or free or cands[1:], key=lambda c: c[0].oid)
                cands.remove(pick)
                o, si, secn = pick
                new = '%s$fnvlit%08x' % (name, a)
                o.rename[si] = new
                self.literal_places[(o.oid, secn)] = {(0, a)}
                self.literal_copies[new] = (name, a, o.rel)
                lent[a] = new
                stats['... addresses given a unit\'s copy (%s)' % (
                    'read there alone' if alone else 'one no verified site reads' if free else 'another of its copies')] += 1
            # (the copies that keep the name stand at its address, whichever the kept set keeps)
            for o, si, secn in cands:
                self.literal_places[(o.oid, secn)] = {(0, keep)}
            for a, refs in by_a.items():
                want = lent.get(a, name)
                if a not in lent and a != keep:
                    want = self.generator.add_storage(a)    # (no copy left: the original's bytes there, counted)
                    stats['... addresses held by globals.obj\'s storage (no copy left)'] += 1
                for o, secn, n in refs:
                    t, delta = o.target(secn, n)
                    if o.name_of(t) == want:
                        continue
                    o.redirect[(secn, n)] = (o.ext(want), delta)
                    stats['... sites bound to their address\'s copy'] += 1
            rows.append(dict(name=name, keep=hx(keep), units_map=hx(mapped) if mapped else None,
                             addresses={hx(a): len(refs) for a, refs in sorted(by_a.items())},
                             lent={hx(a): n for a, n in sorted(lent.items())}, copies=len(copies.get(name, ()))))
        stats.update(self.lend_literals_to_constants())
        return stats

    def lend_literals_to_constants(self):
        """Stage 3d, the literal item (c) for the decomp's writable constants: an object's writable section placed at
        an address of the original's read-only data (the manager's D4 makes it give way to the owner there) whose bytes
        are a literal a unit defines gets that literal's copy there, renamed <name>$fnvlit<address>, so that a unit,
        not an island, holds the original's bytes: blk_00ea0000_o2.obj's `static float DAT_010f1ad0` stands for the
        original's FLT_MAX at 0x010f1ad0 (stage 3c1's debt row), which __real@7f7fffff of another unit gives. Counts."""
        stats = collections.Counter()
        by_bytes = collections.defaultdict(list)
        held = {a for pl in self.literal_places.values() for v, a in pl}
        for obj in self.objs:
            for x in obj.coff.symbols.values():
                if x.storage == 2 and x.section > 0 and x.value == 0 and x.index not in obj.rename and \
                        x.name.startswith(('__real@', '__xmm@')) and obj.coff.sections[x.section].is_comdat:
                    by_bytes[bytes(obj.coff.sections[x.section].data)].append((obj, x.index, x.section, x.name))
        # (where each literal name stands: the one address its copies' verified sites read, or plan_literal_addresses'
        # choice; a copy read only there is one of many that would leave with the kept set, and can be lent once its
        # own sites name the kept copy instead)
        stands, sites_of = collections.defaultdict(set), collections.defaultdict(list)
        for name, o, secn, n, a in getattr(self, 'literal_sites', ()):
            sites_of[(o.oid, name)].append((secn, n))
        for (oid, secn), pl in self.literal_places.items():
            for x in self.objs_by_oid[oid].coff.sections[secn].symbols:
                if x.value == 0 and x.storage == 2 and LITERAL.match(x.name):
                    stands[x.name] |= {a for v, a in pl}
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or not self.writable_data(sec) or self.is_bss(sec):
                    continue
                for s, e, a, ok in obj.places.get(sec.index, ()):
                    if self.sv.region(a) != 'rdata' or a in held:
                        continue
                    data = bytes(sec.data[s:e])
                    cand = by_bytes.get(data, [])
                    # (a copy no verified site reads, beyond the one that keeps its name: an alias onto the name must
                    # still resolve; else a copy whose verified sites read it only where its name stands, those sites
                    # bound to the name, which another copy keeps)
                    spare = [c for c in cand if (c[0].oid, c[2]) not in self.literal_places]
                    moved = False
                    if not spare:
                        spare = [c for c in cand if len(stands.get(c[3], ())) == 1 and
                                 {x for v, x in self.literal_places.get((c[0].oid, c[2])) or ()} <= stands[c[3]]]
                        moved = True
                    if len(cand) < 2 or not spare or self.prog.read(a, len(data)) != data:
                        continue
                    o, si, secn, name = min(spare, key=lambda c: c[0].oid)
                    cand.remove((o, si, secn, name))
                    if moved:
                        for rsecn, rn in sites_of.get((o.oid, name), ()):
                            t, delta = o.target(rsecn, rn)
                            o.redirect[(rsecn, rn)] = (o.ext(name), delta)
                            stats['... the lent copy\'s own sites bound to the name\'s kept copy'] += 1
                    new = '%s$fnvlit%08x' % (name, a)
                    o.rename[si] = new
                    self.literal_places[(o.oid, secn)] = {(0, a)}
                    self.literal_copies[new] = (name, a, o.rel)
                    # (nothing references it before plan_data_keys binds the constant's references to the owner of its
                    # address: kept for identity, a root of the kept set)
                    self.__dict__.setdefault('identity_data_roots', set()).add((o.oid, secn))
                    held.add(a)
                    stats['writable constants at a read-only address given a unit\'s copy of the literal '
                          '(stage 3d)'] += 1
                    self.literal_rows.append(dict(name=name, constant='%s #%d +%d' % (obj.rel, sec.index, s),
                                                  lent={hx(a): new}))
        return stats

    def trap_referents(self):
        """References to the trap (_fnv_unreachable) left in the kept sections of the objects: slots past the end of
        an original item, which the extents rule takes away with their sections' excess (stage 3c1)."""
        n = 0
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION:
                    continue
                gone = obj.drop_rel.get(sec.index, ())
                n += sum(1 for k in range(len(sec.relocs)) if k not in gone and
                         obj.name_of(obj.target(sec.index, k)[0]) == '_fnv_unreachable')
        return n

    def owned_names(self, owned):
        """The names references use for the pieces objects own (data_shapes): a piece with no public name at its start
        that a pointer of globals.obj names (owned_at) gets __fnvd_<address>, and every storage name globals.obj had at
        an address inside a piece (owned_moves) is defined in the piece; inside the runtime's literal, an alias of its
        name. Returns counts."""
        stats = collections.Counter()
        used = set(getattr(self, 'owned_names_used', set()))
        by_start = {o[0]: o for o in owned}
        # (a name handed out while the kept set was not yet final, rule 4's offset_references or code.obj's data
        # pointers in an earlier round, may stand for a piece that is no longer owned: the island that covers its
        # address now defines it)
        handed = set()
        for obj in self.objs:
            handed |= {n for n in obj.new_ext if n.startswith('__fnvd_')}
        code = getattr(self, 'code_obj_path', None)
        if code and os.path.exists(code):
            with open(code, 'rb') as f:
                c = coff_lib.CoffObject(f.read(), code)
            handed |= {s.name for s in c.symbols.values() if s.storage == 2 and s.section == 0
                       and s.name.startswith('__fnvd_')}
        for name in sorted(handed):
            a = int(name[len('__fnvd_'):], 16)
            if a in by_start and by_start[a][3] is not None:
                used.add(a)
            elif self.generator.island_containing(a) is not None:
                self.generator.add_named(name, a)
                stats['owned names handed out earlier, now an island\'s name'] += 1
            elif self.owned_piece(a) is not None and self.owned_piece(a)[3] is not None:
                # (stage 3c1b: the piece that owns the address since the islands were built again, inside it)
                o = self.owned_piece(a)
                o[3].late_defs.append((name, o[4], o[5] + a - o[0]))
                stats['owned names handed out earlier, given to the piece that owns the address now'] += 1
            elif self.owned_piece(a) is not None and self.owned_piece(a)[0] == a:
                self.generator.aliases[name] = self.owned_piece(a)[2]      # (the runtime's literal there)
                stats['owned names handed out earlier, aliases of the runtime\'s literal there'] += 1
            else:
                stats['owned names handed out earlier with no owner and no island: MISSING'] += 1
        for start, end, name, obj, secn, lo in owned:
            if obj is not None and name.startswith('__fnvd_') and start in used:
                obj.late_defs.append((name, secn, lo))
                stats['owned pieces given a name (__fnvd_<address>)'] += 1
        for name, a in sorted(getattr(self, 'owned_moves', {}).items()):
            o = self.owned_piece(a)
            if o is None or by_start.get(o[0]) is None:
                stats['storage names inside an owned piece that is no longer owned: MISSING'] += 1
                continue
            start, end, oname, obj, secn, lo = o
            if obj is not None:
                obj.late_defs.append((name, secn, lo + a - start))
                stats['storage names defined in the owning object\'s piece'] += 1
            elif a == start:
                self.generator.aliases[name] = oname
                stats['storage names made aliases of the runtime\'s literal'] += 1
            else:
                stats['storage names inside the runtime\'s literal: MISSING'] += 1
        return stats

    def define_late_handed(self, path):
        """Stage 3c1b: the __fnvd_<address> names code.obj's last emit (after the data keys, when the trap goes)
        handed out for owned pieces, defined in the piece that owns the address (owned_names ran before it). Counts."""
        stats = collections.Counter()
        with open(path, 'rb') as f:
            c = coff_lib.CoffObject(f.read(), path)
        done = {n for o in self.objs + self.members for n, s, v in o.late_defs} | self.generator_names()
        for name in sorted(s.name for s in c.symbols.values() if s.storage == 2 and s.section == 0
                           and s.name.startswith('__fnvd_')):
            if name in done:
                continue
            a = int(name[len('__fnvd_'):], 16)
            o = self.owned_piece(a)
            if o is not None and o[3] is not None:
                o[3].late_defs.append((name, o[4], o[5] + a - o[0]))
                stats['names code.obj\'s last emit handed out, defined in the owning piece'] += 1
            elif self.generator.island_containing(a) is not None:
                self.generator.add_named(name, a)
                stats['names code.obj\'s last emit handed out, an island\'s'] += 1
            else:
                stats['names code.obj\'s last emit handed out with no owner: MISSING'] += 1
        return stats

    def data_owned(self):
        """The owned pieces of data_shapes for globals.obj's generator (Globals.build): [(start, end, name, obj,
        section, lo)] sorted, recomputed from the current kept set each time."""
        owned, shapes, copies, stats = self.data_shapes()
        self.data_owned_pieces = owned
        self.data_owned_starts = [o[0] for o in owned]
        return owned

    def owned_piece(self, v):
        """The owned piece (data_owned) holding original address v, or None."""
        starts = getattr(self, 'data_owned_starts', None)
        if not starts:
            return None
        i = bisect.bisect_right(starts, v) - 1
        if i >= 0 and v < self.data_owned_pieces[i][1]:
            return self.data_owned_pieces[i]
        return None

    def owned_at(self, v):
        """(name, offset) of the owned piece holding original address v (data_owned), or None; the piece's name is
        then one a reference uses (plan_data_keys defines a made-up one, __fnvd_<address>, in the piece)."""
        o = self.owned_piece(v)
        if o is None:
            return None
        self.__dict__.setdefault('owned_names_used', set()).add(o[0])
        return o[2], v - o[0]

    @staticmethod
    def literal_extent(name):
        """The bytes of a literal its COMDAT name gives: ??_C@_0<n> (char) and ??_C@_1<n> (wchar_t) encode the
        length with the terminator in MSVC's number encoding ('0'..'9' for 1..10, else hex digits 'A'..'P' ended by
        '@'); __real@<hex> is 4 or 8 bytes, __xmm@<hex> 16. None for a name that does not say ($SG statics)."""
        m = re.match(r'^\?\?_C@_[01]([0-9]|[A-P]+@)', name)
        if m:
            t = m.group(1)
            return int(t) + 1 if t.isdigit() else int(''.join('%x' % (ord(c) - 65) for c in t[:-1]), 16)
        m = re.match(r'^__(real|xmm)@([0-9a-f]+)(\$|$)', name)
        if m:
            return len(m.group(2)) // 2
        return None

    @staticmethod
    def literal_bytes(sec, off):
        """The extent of the literal at offset off of a section: its name's length where it says one, else a string
        to its terminator (the alignment padding after it is not part of it, as literal_is_original reads it)."""
        names = [x for x in sec.symbols if x.value == off and x.storage in (2, 3)]
        for x in names:
            n = Linker.literal_extent(x.name)
            if n:
                return n
        end = min([x.value for x in sec.symbols if x.value > off] or [len(sec.data)])
        return len(bytes(sec.data[off:end]).rstrip(b'\0')) + 1

    def hole_census(self, holes, stats):
        """What holds the original's bytes in each hole of the keyed layout: an object section not keyed (several
        original places: the split; an extent not the original's), a removed section with an original address (stage
        3a's deferred sections: nothing kept reaches them, and only the kept-set rule brings them back), or nothing
        (the original's bytes no object provides and nothing references: an island kept for identity, the debt's
        second kind). Bytes by class; the rows say per hole."""
        held = []
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if not self.readonly_data(sec) and not (sec.index in obj.remove and sec.data and
                                                        not sec.flags & (coff_lib.IMAGE_SCN_CNT_CODE | SCN_MEM_WRITE)):
                    continue
                node_keyed = sec.index in obj.keys
                if node_keyed:
                    continue
                places = obj.places.get(sec.index, ())
                lits = self.literal_places.get((obj.oid, sec.index), ())
                label = ('a removed section with an original address' if sec.index in obj.remove else
                         'an object section not keyed')
                for s, e, a, ok in places:
                    held.append((a, a + e - s, label))
                for v, a in lits:
                    held.append((a, a + self.literal_bytes(sec, v), label))
        held.sort()
        starts = [h[0] for h in held]
        out = collections.Counter()
        for row in holes:
            lo, hi = row['hole']
            cover = {}
            i = max(0, bisect.bisect_left(starts, lo) - 64)
            while i < len(held) and held[i][0] < hi:
                s, e, label = held[i]
                for x in range(max(s, lo), min(e, hi)):
                    cover.setdefault(x, label)
                i += 1
            by = collections.Counter(cover.values())
            nonzero = sum(1 for x in range(lo, hi) if x not in cover and (self.prog.read(x, 1) or b'\0') != b'\0')
            by['nothing (bytes not zero)'] = nonzero
            by['nothing (zeros)'] = hi - lo - len(cover) - nonzero
            row['held'] = {k: v for k, v in by.items() if v}
            for k, v in by.items():
                out['holes: bytes held by %s' % k] += v
        stats.update(out)
        return out

    def data_section_kind(self, obj, sec):
        """What a read-only data section holds, for the census: an EH table (.xdata$x), an RTTI record (.rdata$r), a
        literal COMDAT, a vftable, a plain section of the object (several items: a /Od unit's $SG strings among them),
        or another COMDAT."""
        names = [obj.original_name(s.index) for s in sec.symbols if s.storage in (2, 3)]
        if sec.name.startswith('.xdata'):
            return 'EH table (.xdata$x)'
        if sec.name.startswith('.rdata$r'):
            return 'RTTI record (.rdata$r)'
        if sec.is_comdat and any(LITERAL.match(n) for n in names):
            return 'literal COMDAT'
        if any(n.startswith('??_7') for n in names):
            return 'vftable'
        if not sec.is_comdat:
            return 'plain section (no COMDAT)'
        return 'other COMDAT'

    def member_data_bases(self):
        """(oid, section) -> original address of the runtime members' kept read-only data: the 192 sections
        plan_runtime_members verified from the placed code's pointers (data_places), and every other kept read-only
        section a placed section's pointer reaches, a section without relocations too (a constant table, a string),
        followed from data to data; each verified by its bytes there, relocated fields aside."""
        out = dict(getattr(self, 'member_data_places', {}))
        defs = {}
        for obj in self.members:
            for s in obj.coff.symbols.values():
                if s.storage == 2 and s.section > 0 and s.section not in obj.remove and s.index not in obj.rename:
                    defs.setdefault(s.name, (obj, s.section, s.value))

        def verified(sec, base):
            image = self.prog.read(base, len(sec.data))
            mask = sec.mask()
            return image is not None and all(mask[i] or sec.data[i] == image[i] for i in range(len(sec.data)))
        def target_of(obj, secn, n, off, sec):
            """(obj, section, value) a member's relocation names, and the field's addend."""
            tsi, delta = obj.target(secn, n)
            field = (struct.unpack_from('<I', bytes(sec.data), off)[0] + delta) & 0xffffffff
            s = obj.sym(tsi)
            if s is not None and s.section > 0 and obj.storage_of(tsi) in (2, 3) and tsi not in obj.rename:
                return (obj, s.section, s.value), field
            return defs.get(obj.name_of(tsi)), field

        def forward(work):
            while work:
                (oid, secn), base = work.pop()
                obj = self.objs_by_oid[oid]
                sec = obj.coff.sections[secn]
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if typ != DIR32 or n in obj.drop_rel.get(secn, ()):
                        continue
                    t = self.prog.u32(base + off)
                    if t is None:
                        continue
                    tgt, field = target_of(obj, secn, n, off, sec)
                    if tgt is None:
                        continue
                    tobj, tsecn, value = tgt
                    node = (tobj.oid, tsecn)
                    tsec = tobj.coff.sections[tsecn]
                    if node in out or node in self.member_places or tsecn in tobj.remove or \
                            not self.readonly_data(tsec):
                        continue
                    b = (t - field - value) & 0xffffffff
                    if verified(tsec, b):
                        out[node] = b
                        work.append((node, b))
        forward(sorted(self.member_places.items()) + sorted(out.items()))
        # (a runtime name the objects' side reads where the original has the runtime's own item: its lib_data address)
        named = {}
        for a, size, name, member in self.sv.lib_data:
            if name:
                named.setdefault(name, a)
        for name, (obj, secn, value) in defs.items():
            node = (obj.oid, secn)
            sec = obj.coff.sections[secn]
            if node in out or node in self.member_places or name not in named or not self.readonly_data(sec):
                continue
            b = (named[name] - value) & 0xffffffff
            if verified(sec, b):
                out[node] = b
        # (stage 3c1, the manager's G1 answer: a member's read-only section nothing places whose bytes the original's
        # read-only data holds exactly once, relocated fields aside, stands at that one match, kept for identity:
        # timeset.obj's day and month names at 0x01100854, _libm_error_.obj's table at 0x010f3100. A short one matches
        # many places (ios.obj's ?_BADOFF, 0xffffffff): none)
        rdata = next(s for s in self.prog.img.sections if s['name'] == '.rdata')
        blob = bytes(self.prog.img.data[rdata['rawptr']:rdata['rawptr'] + rdata['rawsize']])
        rbase = self.prog.base + rdata['rva']
        for obj in self.members:
            for sec in obj.coff.sections[1:]:
                node = (obj.oid, sec.index)
                if node in out or node in self.member_places or sec.index in obj.remove or \
                        not self.readonly_data(sec) or len(sec.data) < 16:
                    continue
                mask = sec.mask()
                runs, i, n = [], 0, len(sec.data)
                while i < n:                    # (the longest run of unrelocated bytes is the key)
                    j = i
                    while j < n and not mask[j]:
                        j += 1
                    if j > i:
                        runs.append((j - i, i))
                    i = j + 1
                if not runs or max(runs)[0] < 8:
                    continue
                size, k0 = max(runs)
                key = bytes(sec.data[k0:k0 + size])
                hits, at = [], blob.find(key)
                while at >= 0 and len(hits) < 2:
                    b = rbase + at - k0
                    if verified(sec, b):
                        hits.append(b)
                    at = blob.find(key, at + 1)
                if len(hits) == 1 and self.data_group(hits[0]) in self.DATA_PREFIX:
                    out[node] = hits[0]
                    self.__dict__.setdefault('member_unique_matches', {})[node] = hits[0]
        # (stage 3c1b: the reverse of the pointers: a member's read-only section no pointer places whose relocations
        # reach placed sections stands where the original holds those targets' addresses at the relocations' offsets,
        # two of them agreeing and its bytes verified there: undname.obj's name table, all pointers, after the strings
        # its unique matches placed; then the forward pass places what the table reaches, the short strings)
        forward(sorted(out.items()))
        while True:
            placed = 0
            for obj in self.members:
                for sec in obj.coff.sections[1:]:
                    node = (obj.oid, sec.index)
                    if node in out or node in self.member_places or sec.index in obj.remove or \
                            not self.readonly_data(sec) or not sec.relocs:
                        continue
                    votes = collections.Counter()
                    for n, (off, si, typ) in enumerate(sec.relocs):
                        if typ != DIR32 or n in obj.drop_rel.get(sec.index, ()):
                            continue
                        tgt, field = target_of(obj, sec.index, n, off, sec)
                        if tgt is None:
                            continue
                        tobj, tsecn, value = tgt
                        tb = out.get((tobj.oid, tsecn), self.member_places.get((tobj.oid, tsecn)))
                        if tb is None:
                            continue
                        for site in self.prog.refs.get((tb + value + field) & 0xffffffff, ()):
                            votes[site - off] += 1
                    for b, k in votes.most_common(3):
                        if k >= 2 and self.data_group(b) in self.DATA_PREFIX and verified(sec, b):
                            out[node] = b
                            self.__dict__.setdefault('member_reverse_places', {})[node] = b
                            forward([(node, b)])
                            placed += 1
                            break
            if not placed:
                break
        return out

    def member_writable_bases(self):
        """Stage 3d: ({(oid, section): original address} of the runtime members' kept writable data, .data and .bss;
        {COMMON name: original address}; counts). A member's writable section stands where the original's pointers put
        it. Every DIR32 relocation of a placed member section (its code at the inventory's places, its read-only data at
        member_owner_bases', its initialised data at plan_runtime_members' verified places) that names a symbol of a
        kept writable section of a member votes for that section's base: the image's dword at the site, less the field
        and the symbol's value. So does a relocation at a verified site of the objects' kept sections that names it
        (unless the objects' side defines the name: theirs is the one link.exe takes), and the inventory's place of a
        runtime name (A1.3's lib_data: where the original's runtime code reads it). A placed writable section votes in
        its turn (data pointing at data). A base stands when every vote agrees and the section lies in the part of the
        original's .data of its kind ('D' initialised, 'B' not), and for initialised data when its bytes are the
        original's there, relocated fields aside. For .bss no bytes can say more, but the section is the one the
        original linked (the same member of your SP1 libraries), so its layout is the original's. An initialised
        section no pointer places stands where its bytes are the only match in the original's initialised data (as
        3c1's unique matches of read-only data). A COMMON variable (an undefined external with a size, which link.exe
        allocates after every .bss contribution) has no section: its votes give its own address."""
        stats = collections.Counter()
        prog, sv = self.prog, self.sv
        objects_define = getattr(self, 'objects_define', set())
        defs, common = {}, {}
        for obj in self.members:
            for s in obj.coff.symbols.values():
                if s.storage != 2 or s.index in obj.rename:
                    continue
                if s.section > 0 and s.section not in obj.remove:
                    defs.setdefault(s.name, (obj, s.section, s.value))
                elif s.section == 0 and s.value:
                    common[s.name] = max(common.get(s.name, 0), s.value)
        # (a COMMON declaration of a name a member or the objects' side defines is no COMMON variable: link.exe takes the
        # definition, _fpinit_.obj's __FPinit and frame.obj's __pDestructExceptionObject in .rdata, _matherr_.obj's
        # __matherr_flag in .data)
        common = {n: size for n, size in common.items() if n not in defs and n not in objects_define}
        votes = collections.defaultdict(collections.Counter)
        own_votes = collections.defaultdict(collections.Counter)    # (from the section's own member: by symbol)
        cvotes = collections.defaultdict(collections.Counter)
        why = collections.defaultdict(collections.Counter)
        self.member_writable_sites = sites = collections.defaultdict(list)  # node -> [(obj, section, n, base)]

        def vote(obj, secn, n, off, sec, t, source):
            tsi, delta = obj.target(secn, n)
            name = obj.name_of(tsi)
            s = obj.sym(tsi)
            field = (struct.unpack_from('<I', bytes(sec.data), off)[0] + delta) & 0xffffffff
            own = False
            if s is not None and s.section > 0 and obj.storage_of(tsi) in (2, 3) and tsi not in obj.rename:
                if getattr(obj, 'label', None) is None:
                    return              # (an object's own definition)
                tgt, own = (obj, s.section, s.value), True
            elif name in objects_define:
                return                  # (the objects' side defines the name: link.exe takes theirs)
            elif name in common:
                cvotes[name][(t - field) & 0xffffffff] += 1
                return
            else:
                tgt = defs.get(name)
            if tgt is None:
                return
            tobj, tsecn, value = tgt
            tsec = tobj.coff.sections[tsecn]
            if tsecn in tobj.remove or not self.writable_data(tsec):
                return
            node = (tobj.oid, tsecn)
            b = (t - field - value) & 0xffffffff
            votes[node][b] += 1
            if own:
                own_votes[node][b] += 1
            why[node][source] += 1
            sites[node].append((obj, secn, n, b, t))
        seen = set()

        def from_placed(work, source):
            for node, base in work:
                if node in seen:
                    continue
                seen.add(node)
                obj = self.objs_by_oid[node[0]]
                sec = obj.coff.sections[node[1]]
                if node[1] in obj.remove:
                    continue
                gone = obj.drop_rel.get(node[1], ())
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if typ != DIR32 or n in gone:
                        continue
                    t = prog.u32(base + off)
                    if t is not None:
                        vote(obj, node[1], n, off, sec, t, source)
        from_placed(sorted(self.member_places.items()), 'the placed runtime code')
        from_placed(sorted(getattr(self, 'member_data_places', {}).items()), 'the placed runtime data')
        from_placed(sorted((getattr(self, 'member_owner_bases', None) or {}).items()), 'the placed runtime data')
        names = set(defs) | set(common)
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION or \
                        sec.index not in obj.places:
                    continue
                gone = obj.drop_rel.get(sec.index, ())
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if typ != DIR32 or n in gone or obj.name_of(obj.target(sec.index, n)[0]) not in names:
                        continue
                    p, ok = obj.site(sec.index, off)
                    if ok and p in prog.site_set:
                        vote(obj, sec.index, n, off, sec, prog.u32(p), 'a verified site of the objects\' code')
        for a, size, name, member in sv.lib_data:
            if not name or name in objects_define:
                continue
            if name in common:
                cvotes[name][a] += 1
            elif name in defs and self.writable_data(defs[name][0].coff.sections[defs[name][1]]):
                obj, secn, value = defs[name]
                votes[(obj.oid, secn)][(a - value) & 0xffffffff] += 1
                why[(obj.oid, secn)]['the inventory\'s place of the name'] += 1

        def verified(sec, base):
            image = prog.read(base, len(sec.data))
            mask = sec.mask()
            return image is not None and all(mask[i] or sec.data[i] == image[i] for i in range(len(sec.data)))
        out, refused = {}, {}
        self.member_writable_rows = rows = collections.defaultdict(list)
        while True:
            new = []
            for node, c in sorted(votes.items()):
                if node in out or node in refused:
                    continue
                obj = self.objs_by_oid[node[0]]
                sec = obj.coff.sections[node[1]]
                where = '%s #%d %s (%d bytes)' % (obj.label, node[1], sec.name, len(sec.data))
                if len(c) != 1 and len(own_votes.get(node, ())) == 1:
                    # (the section's own member names its symbols, statics included, so its placed code's votes
                    # stand; another member's reference by name may be a twin's: the original's _Init_cerr, the
                    # narrow one, is placed as wcerr.obj's byte-identical _Init_wcerr, whose _Ptr_wcout and _Ptr_wcerr
                    # are iosptrs.obj's _Ptr_cout and _Ptr_cerr by the original's pointers. Such a reference is bound
                    # by the original's pointer afterwards, bind_writable_sites)
                    b = next(iter(own_votes[node]))
                    rows['writable runtime sections placed by their own member\'s votes, others disagreeing'].append(
                        '%s at %s (%s)' % (where, hx(b), ', '.join('%s x%d' % (hx(x), k) for x, k in c.most_common(4))))
                    c = collections.Counter({b: c[b]})
                if len(c) != 1:
                    refused[node] = 'the pointers disagree'
                    rows['writable runtime sections the pointers place at two bases'].append(
                        '%s: %s' % (where, ', '.join('%s x%d' % (hx(b), k) for b, k in c.most_common(4))))
                    continue
                b = next(iter(c))
                want = 'B' if self.is_bss(sec) else 'D'
                if self.writable_group(b) != want or self.writable_group(b + max(len(sec.data), 1) - 1) != want:
                    refused[node] = 'the other part of .data'
                    rows['writable runtime sections placed outside the part of their kind'].append(
                        '%s at %s (%s)' % (where, hx(b), self.writable_group(b)))
                    continue
                if want == 'D' and not verified(sec, b):
                    refused[node] = 'other bytes'
                    rows['writable runtime sections whose bytes are not the original\'s at the pointers\' base'].append(
                        '%s at %s' % (where, hx(b)))
                    continue
                out[node] = b
                new.append((node, b))
                for source in why[node]:
                    stats['writable runtime sections placed, by %s' % source] += 1
            if not new:
                break
            from_placed(new, 'the placed runtime data')
        for node, b in out.items():         # (a later vote of a section placed early: the pointers disagree)
            if len(votes[node]) != 1 and own_votes.get(node) != collections.Counter({b: own_votes[node][b]}):
                rows['writable runtime sections the pointers place at two bases'].append(
                    '%s #%d: %s' % (self.objs_by_oid[node[0]].label, node[1], dict(votes[node])))
        # (the unique matches of initialised data no pointer places: its bytes stand exactly once in the original's
        # initialised .data, relocated fields aside; the longest run of unrelocated bytes, 8 or more, is the key)
        lo, hi = self.writable_groups()[0][:2]
        blob = bytes(prog.read(lo, hi - lo))
        for obj in self.members:
            for sec in obj.coff.sections[1:]:
                node = (obj.oid, sec.index)
                if node in out or sec.index in obj.remove or not self.writable_data(sec) or self.is_bss(sec) or \
                        len(sec.data) < 8:
                    continue
                mask = sec.mask()
                runs, i, n = [], 0, len(sec.data)
                while i < n:
                    j = i
                    while j < n and not mask[j]:
                        j += 1
                    if j > i:
                        runs.append((j - i, i))
                    i = j + 1
                if not runs or max(runs)[0] < 8:
                    continue
                size, k0 = max(runs)
                key = bytes(sec.data[k0:k0 + size])
                hits, at = [], blob.find(key)
                while at >= 0 and len(hits) < 2:
                    b = lo + at - k0
                    if verified(sec, b) and self.writable_group(b + len(sec.data) - 1) == 'D':
                        hits.append(b)
                    at = blob.find(key, at + 1)
                if len(hits) == 1:
                    out[node] = hits[0]
                    stats['writable runtime sections placed, by a unique match of their bytes'] += 1
                    rows['writable runtime sections placed by a unique match of their bytes'].append(
                        '%s #%d %s (%d bytes) at %s' % (obj.label, sec.index, sec.name, len(sec.data), hx(hits[0])))
        commons = {}
        for name, size in sorted(common.items()):
            c = cvotes.get(name)
            if not c:
                rows['COMMON variables no pointer places'].append('%s (%d bytes)' % (name, size))
                continue
            if len(c) != 1 or self.writable_group(next(iter(c))) != 'B':
                rows['COMMON variables placed at two addresses or outside .bss'].append('%s: %s' % (name, dict(c)))
                continue
            commons[name] = next(iter(c))
        stats['COMMON variables of the members'] = len(common)
        stats['COMMON variables placed by the pointers and the inventory'] = len(commons)
        stats['writable runtime sections placed'] = len(out)
        stats['writable runtime sections refused'] = len(refused)
        self.common_sizes = common
        return out, commons, stats

    def object_writable_bases(self, shapes):
        """Stage 3d: (oid, section) -> original address of the objects' kept writable sections no verified place
        holds, and counts. As for the members' (member_writable_bases): a relocation of the object's own kept piece at a
        verified site (a verified place, or a read-only piece data_shapes keys at its original address: its bytes the
        original's over its extent) that names a symbol of the section, a static too, votes for the section's base;
        every vote must agree, the section lie in the part of .data of its kind, and initialised data hold the
        original's bytes there. zlib's zutil.obj keeps its error strings in .data and .bss (a /Od C unit: no string
        pooling), which z_errmsg, keyed in .rdata at its original address, points at. Else an initialised section whose
        bytes stand exactly once in the original's initialised data stands there (a type descriptor of a runtime class
        the objects define: its name is the key)."""
        stats = collections.Counter()
        prog = self.prog
        out = {}
        lo, hi = self.writable_groups()[0][:2]
        blob = None
        for obj in self.objs:
            cand = {sec.index for sec in obj.coff.sections[1:] if sec.index not in obj.remove and
                    self.writable_data(sec) and len(sec.data) and not obj.places.get(sec.index)}
            if not cand:
                continue
            votes = collections.defaultdict(collections.Counter)
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION:
                    continue
                live = [(x, y, a) for x, y, a in shapes.get((obj.oid, sec.index)) or () if a is not None]
                if not live and sec.index not in obj.places:
                    continue
                gone = obj.drop_rel.get(sec.index, ())
                for n, (off, si, typ) in enumerate(sec.relocs):
                    if typ != DIR32 or n in gone:
                        continue
                    tsi, delta = obj.target(sec.index, n)
                    s = obj.sym(tsi)
                    if s is None or s.section not in cand or tsi in obj.rename or tsi in obj.undefine:
                        continue
                    p = next((a + off - x for x, y, a in live if x <= off and off + 4 <= y), None)
                    if p is None:
                        p, ok = obj.site(sec.index, off)
                        if not ok:
                            continue
                    if p not in prog.site_set:
                        continue
                    field = (struct.unpack_from('<I', bytes(sec.data), off)[0] + delta) & 0xffffffff
                    votes[s.section][(prog.u32(p) - field - s.value) & 0xffffffff] += 1
            for secn in sorted(cand):
                sec = obj.coff.sections[secn]
                want = 'B' if self.is_bss(sec) else 'D'
                c = votes.get(secn)
                if c:
                    b = next(iter(c))
                    if len(c) != 1:
                        stats['objects\' writable sections their own pointers place at two bases'] += 1
                        continue
                    if self.writable_group(b) != want or self.writable_group(b + len(sec.data) - 1) != want:
                        stats['objects\' writable sections their own pointers place outside the part of their kind'] += 1
                        continue
                    if want == 'D' and not self.same_structure(sec, 0, b, len(sec.data)):
                        stats['objects\' writable sections whose bytes are not the original\'s at their own pointers\' '
                              'base'] += 1
                        continue
                    out[(obj.oid, secn)] = b
                    stats['objects\' writable sections placed by their own pointers'] += 1
                    continue
                if want != 'D' or len(sec.data) < 8:
                    continue
                mask = sec.mask()
                runs, i, n = [], 0, len(sec.data)
                while i < n:
                    j = i
                    while j < n and not mask[j]:
                        j += 1
                    if j > i:
                        runs.append((j - i, i))
                    i = j + 1
                if not runs or max(runs)[0] < 8:
                    continue
                if blob is None:
                    blob = bytes(prog.read(lo, hi - lo))
                size, k0 = max(runs)
                key = bytes(sec.data[k0:k0 + size])
                hits, at = [], blob.find(key)
                while at >= 0 and len(hits) < 2:
                    b = lo + at - k0
                    if self.same_structure(sec, 0, b, len(sec.data)) and self.writable_group(b + n - 1) == 'D':
                        hits.append(b)
                    at = blob.find(key, at + 1)
                if len(hits) == 1:
                    out[(obj.oid, secn)] = hits[0]
                    stats['objects\' writable sections placed by a unique match of their bytes'] += 1
        self.object_writable_rows = ['%s #%d %s (%d bytes) at %s' % (self.objs_by_oid[o].rel, s,
                                                                    self.objs_by_oid[o].coff.sections[s].name,
                                                                    len(self.objs_by_oid[o].coff.sections[s].data),
                                                                    hx(b)) for (o, s), b in sorted(out.items())]
        return out, stats

    def bind_member_literals(self):
        """Stage 3d, the literal item: a placed member section's reference to a literal the objects' side defines leads
        where the original's pointer at its site does. bind_member_relocations leaves such data bound by name, and with
        one copy per address the name stands at one of them: undname.obj's name table reads "," at 0x01063cd8, where a
        unit's copy is lent, while the name stays at 0x010a43a4, where the units' maps put it. Each such reference is
        bound to the owned piece at the original's target when that piece holds the literal's bytes there. Counts."""
        stats = collections.Counter()
        prog = self.prog
        placed = dict(self.member_places)
        placed.update(getattr(self, 'member_owner_bases', None) or {})
        placed.update(getattr(self, 'member_writable', None) or {})
        for (oid, secn), base in sorted(placed.items()):
            obj = self.objs_by_oid[oid]
            sec = obj.coff.sections[secn]
            if secn in obj.remove or secn in obj.drop:
                continue
            gone = obj.drop_rel.get(secn, ())
            # (the member's own live literals: a copy it defines that gave way to the objects' (a COMDAT both define,
            # objects first) is renamed away, and its references name the objects' copy, undname.obj's "," among them)
            own = {s.name for s in obj.coff.symbols.values() if s.storage == 2 and s.section > 0 and
                   s.section not in obj.remove and s.index not in obj.rename}
            for n, (off, si, typ) in enumerate(sec.relocs):
                if typ != DIR32 or n in gone:
                    continue
                t0, delta = obj.target(secn, n)
                name = obj.name_of(t0)
                if not LITERAL.match(name) or name in own or obj.storage_of(t0) not in (2, WEAK_EXTERNAL):
                    continue
                field = struct.unpack_from('<I', bytes(sec.data), off)[0]
                t = prog.u32(base + off)
                if t is None:
                    continue
                t = (t - field) & 0xffffffff
                data = self.literal_copy_bytes(name)
                o = self.owned_piece(t)
                if o is None or not data or prog.read(t, len(data)) != data:
                    continue
                # (the name already leads there: its kept definition is the piece that owns the original's target)
                if (o[3] is not None and getattr(self, 'definer', {}).get(name) == (o[3].oid, o[4]) and
                        t == o[0]) or (o[3] is None and o[2] == name):
                    stats['members\' literal references already leading to the owner there'] += 1
                    continue
                c = self.owned_at(t)
                obj.redirect[(secn, n)] = (obj.ext(c[0]), (c[1] - field) & 0xffffffff)
                stats['members\' literal references bound by the original\'s pointer (one copy per address)'] += 1
                self.member_writable_rows['members\' literal references bound by the original\'s pointer'].append(
                    '%s #%d +%d %s -> %s %s+%d' % (obj.label, secn, off, name, hx(t), c[0], c[1]))
        return stats

    def bind_writable_sites(self):
        """Stage 3d: every relocation that voted for a member's writable section (member_writable_bases) and disagrees
        with the base it stands at is bound by the original's pointer at its site, to the owner of the original's target
        (an owned piece, else globals.obj's storage there): wcerr.obj's placed code, which is the original's narrow
        _Init_cerr by its pointers, reads iosptrs.obj's _Ptr_cout and writes _Ptr_cerr where its names say _Ptr_wcout
        and _Ptr_wcerr. Counts."""
        stats = collections.Counter()
        bases = getattr(self, 'member_writable', None) or {}
        store = {}
        for r in self.generator.storage:
            store.setdefault(int(r['address'], 16), r['name'])
        for node, rows in sorted(getattr(self, 'member_writable_sites', {}).items()):
            base = bases.get(node)
            if base is None:
                continue
            for obj, secn, n, b, t in rows:
                if b == base:
                    continue
                c = self.owned_at(t)
                if c is None or c[0] is None:
                    name = store.get(t)
                    if name is None and self.generator.island_containing(t) is not None:
                        name = store[t] = self.generator.add_storage(t)
                    c = (name, 0) if name else None
                if c is None:
                    stats['writable references disagreeing with their section\'s base: no owner of the original\'s '
                          'target, left'] += 1
                    continue
                field = struct.unpack_from('<I', bytes(obj.coff.sections[secn].data), obj.coff.sections[secn].relocs[n][0])[0]
                obj.redirect[(secn, n)] = (obj.ext(c[0]), (c[1] - field) & 0xffffffff)
                stats['writable references bound by the original\'s pointer (another member\'s twin)'] += 1
                self.member_writable_rows['writable references bound by the original\'s pointer'].append(
                    '%s #%d reloc %d -> %s %s+%d' % (getattr(obj, 'label', obj.rel), secn, n, hx(t), c[0], c[1]))
        return stats

    def plan_common(self, commons):
        """Stage 3d: the runtime's COMMON variables at their original addresses. link.exe allocates a COMMON variable
        (an undefined external with a size) after every .bss contribution, in an order of its own (the relink's is not
        the original's), so they stood in plain .bss before every .bss$G key; the original's are the last 4,460 bytes of
        its .bss. Each one the pointers place becomes globals.obj's storage at its original address (zeros, none of your
        bytes: not debt) and every member's declaration of it a plain reference (its size 0), so that the storage is its
        one definition. One that no pointer places and no kept relocation names is no variable of the link: its
        declarations become unused references too (Obj.orphans takes them away), and its bytes in the original are a
        hole of .bss, held as zeros like the others. One no pointer places that a kept section names stays COMMON
        (counted: it would stand in plain .bss). Returns counts."""
        stats = collections.Counter()
        used = set(getattr(self, 'objects_refs', set()))
        for obj in self.members:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION:
                    continue
                gone = obj.drop_rel.get(sec.index, ())
                for n in range(len(sec.relocs)):
                    if n not in gone:
                        used.add(obj.name_of(obj.target(sec.index, n)[0]))
        names = set(self.generator_names())
        for name, a in sorted(commons.items()):
            if name not in names:
                self.generator.add_named(name, a)
            stats['COMMON variables: globals.obj\'s storage at their original address'] += 1
        kept = set()
        for obj in self.members:
            for s in obj.coff.symbols.values():
                if s.storage != 2 or s.section != 0 or not s.value or s.name not in self.common_sizes:
                    continue            # (a declaration of a name something defines: link.exe takes the definition)
                if s.name in commons:
                    obj.values[s.index] = 0
                    stats['COMMON declarations made references to globals.obj\'s storage'] += 1
                elif s.name not in used:
                    obj.values[s.index] = 0
                    self.member_writable_rows['COMMON variables no pointer places and nothing kept names: gone'].append(
                        '%s (%s, %d bytes)' % (s.name, obj.label, s.value))
                    stats['COMMON declarations of a variable nothing kept names: unused references'] += 1
                else:
                    kept.add(s.name)
        for name in sorted(kept):
            self.member_writable_rows['COMMON variables a kept section names that no pointer places: left COMMON'].append(
                '%s (%d bytes)' % (name, self.common_sizes.get(name, 0)))
        stats['COMMON variables left COMMON (plain .bss)'] = len(kept)
        return stats

    def plan_data_keys(self):
        """Stage 3c1 of docs/milestone3_plan.md: every kept read-only data piece named by its original address with
        the prefix of the group the original has it in (data_groups), and aligned by data_alignment, so that link.exe
        lays .rdata out in the original's order with the original's gaps: the objects' sections whose one original
        base every verified place and kept literal gives and whose bytes are the original's over their whole extent,
        the runtime members' (member_data_bases), and globals.obj's islands (the generator writes their names and
        alignments, Globals.island_name and island_frame). Also: the CRT tables at the original's size (the objects'
        and the members' registration sections whose every entry plan_code and plan_runtime_members deleted leave the
        image: an emptied entry still takes a slot), and globals.obj's CONST island named CONST, which leaves .rdata.
        Returns counts; self.data_rows lists every piece of the census (addresses and names only)."""
        stats = collections.Counter()
        rows = self.data_rows = []
        groups = self.data_groups()
        pieces = []                     # [start, end, own alignment, provider, (obj, section) or island start, kind]

        def note(provider, kind, status, n, spans=(), **kw):
            stats['%s: %s: %s, sections' % (provider, kind, status)] += 1
            stats['%s: %s: %s, bytes' % (provider, kind, status)] += n
            rows.append(dict(provider=provider, kind=kind, status=status, bytes=n, **kw))
            if spans:           # (where its verified pieces stand in the original: what a hole may be)
                rows[-1]['spans'] = [[hx(a), m] for a, m in sorted(spans)]
        # 1. the CRT tables: an emptied registration still takes a slot of the table, so the sections whose every entry
        # was deleted leave (the objects' .CRT$XCU, 42,112 bytes, and the members' .CRT$XCC in stage 3b2's relink); the
        # bounds (__xc_a, __xc_z, ...) and the entries that stay are the original's
        # (an object's .CRT$ section with no live entry at all leaves too: blk_00ac0000_od_ob1_variant.obj has a null
        # .CRT$XCU entry of 4 bytes with no relocation; a member's without relocations is a bound, __xc_a and the rest)
        for obj in self.objs + self.members:
            for sec in obj.coff.sections[1:]:
                if not sec.name.startswith('.CRT$') or sec.index in obj.remove:
                    continue
                if not sec.relocs and (obj in self.members or any(sec.data)):
                    continue
                gone = obj.drop_rel.get(sec.index, set())
                if sec.relocs and sec.index not in obj.drop and len(gone) < len(sec.relocs):
                    continue
                if any(s.storage == 2 for s in sec.symbols):
                    stats['CRT sections emptied but defining a name: kept'] += 1
                    continue
                obj.remove.add(sec.index)
                stats['CRT sections emptied: removed (%s)' % ('members' if obj in self.members else 'objects')] += 1
                stats['CRT bytes emptied: removed'] += len(sec.data)
        # 2. the objects' read-only data, by the shapes and owners globals.obj's islands were built around
        # (data_shapes): a section whole, trimmed to the original's item, or split one piece per item; a copy leaves
        owned, shapes, copies, sstats = self.data_shapes()
        stats.update(sstats)
        if [(o[0], o[1]) for o in owned] != [(o[0], o[1]) for o in getattr(self, 'data_owned_pieces', ())]:
            raise SystemExit('link.py: the owned data pieces differ from those globals.obj\'s islands were built around')
        # (rule 6: a piece at a writable original address leaves read-only data, and its references go to the name
        # globals.obj defines there, or to the name of globals.obj's island around it plus the offset; with neither,
        # the piece stays where it was, unkeyed, and is counted)
        store = {}
        for r in self.generator.storage:
            store.setdefault(int(r['address'], 16), r['name'])
        writable, several_places, gave_way = set(), set(), {}
        for k, c in enumerate(copies):
            obj, secn, lo, hi, a, own, kind = c
            if kind not in ('writable', 'several places', 'rtti', 'read-only', 'the other kind', 'size'):
                continue
            if kind in ('read-only', 'the other kind', 'size'):
                # (stage 3d: a writable piece giving way to the owner of its original address, which may be a piece
                # an object or the runtime owns there: a constant the decomp declares writable, 9 of them in .rdata,
                # whose original bytes another unit's literal holds at that address)
                o = self.owned_piece(a)
                if o is not None and not (o[3] is obj and o[4] == secn):
                    copies[k] = (obj, secn, lo, hi, a, (o[0], o[2]), kind)
                    gave_way[(obj.oid, secn)] = kind
                    continue
            at, name = a, store.get(a)
            if name is None and self.generator.island_containing(a) is not None:
                # (an island holds a, but no name stands there: an island a pointer started has none; a storage name
                # at a, inside the island, is the one the copy's references take)
                name = store[a] = self.generator.add_storage(a)
            if name is None:
                shapes[(obj.oid, secn)] = [(x, y, a if x == lo else b) for x, y, b in shapes[(obj.oid, secn)]]
                copies[k] = None
                stats['pieces at a writable original address with no storage of globals.obj there: left' if kind in (
                    'writable', 'several places', 'rtti') else
                    'writable: pieces giving way to globals.obj\'s storage (%s) with none there: left' % kind] += 1
                continue
            copies[k] = (obj, secn, lo, hi, a, (at, name), kind)
            if kind == 'writable':
                writable.add((obj.oid, secn))
            elif kind in ('read-only', 'the other kind', 'size'):
                gave_way[(obj.oid, secn)] = kind       # (stage 3d: a writable piece globals.obj's storage owns)
            else:
                several_places.add((obj.oid, secn))
        copies = [c for c in copies if c is not None]
        stats['vftables whose slot -1 reads as the original\'s but is the item before (rule 2): trimmed'] = len(
            getattr(self, 'slot_minus_1_kept_out', ()))
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index not in obj.remove and not sec.flags & (coff_lib.IMAGE_SCN_CNT_CODE | SKIP_SECTION) and \
                        sec.flags & SCN_MEM_WRITE and not sec.name.startswith(('.tls', '.CRT$')):
                    # (writable data is stage 3d's: counted here for the plan's 520 sections of several places)
                    wb = {a - s for s, e, a, ok in obj.places.get(sec.index, ())}
                    if len(wb) > 1:
                        stats['writable sections with several original places (stage 3d)'] += 1
                        stats['writable sections with several original places (stage 3d), bytes'] += len(sec.data)
                # (stage 3d: the writable sections take the same shapes, keyed .data$G or .bss$G by the part of the
                # original's .data they stand in; an empty one that defines nothing leaves, as it would align its group)
                rw = self.writable_data(sec)
                if rw and not len(sec.data) and sec.index not in obj.remove:
                    if not any(x.storage in (2, 3) for x in sec.symbols):
                        obj.remove.add(sec.index)
                        stats['writable: empty sections that define nothing: removed (objects)'] += 1
                    continue
                if sec.index in obj.remove or not (self.readonly_data(sec) or rw):
                    continue
                kind = self.writable_section_kind(obj, sec) if rw else self.data_section_kind(obj, sec)
                n = len(sec.data)
                places = obj.places.get(sec.index, ())
                where = dict(object=obj.rel, section=sec.index, name=sec.name)
                # (for the census: the trap's referents a trim takes away, a vftable whose slot -1 rule 2 gave the
                # original's dword, a class without RTTI in the original, which a trim takes away too)
                traps = [off for k, (off, si, typ) in enumerate(sec.relocs) if k not in obj.drop_rel.get(sec.index, ())
                         and obj.name_of(obj.target(sec.index, k)[0]) == '_fnv_unreachable']
                if traps:
                    where['trap_referents'] = len(traps)
                if any((sec.index, s - 4) in obj.constants for s, e, a, ok in places):
                    where['slot_minus_1'] = "the original's dword (rule 2: no RTTI in the original)"
                shape = shapes.get((obj.oid, sec.index))
                fresh_spans = sorted(getattr(self, 'new_spans', {}).get((obj.oid, sec.index), ()))
                if fresh_spans:
                    # (rules 1 and 3, A3 pass 3: a new piece inside a section of original items, a changed function's
                    # literal no literal of the unit matches, a changed item larger than the original's: its bytes are
                    # a row of their own, keyed after every original piece of their kind; the rest keeps its shape)
                    if shape is None:
                        shape = [(0, n, None)]
                    shape = self.cut_new_spans(shape, fresh_spans)
                if shape is not None and len(shape) == 1 and isinstance(shape[0][2], str):
                    # (the whole section is the new piece: keyed whole, no split)
                    key = self.next_new_key(shape[0][2], '%s #%d %s' % (obj.rel, sec.index, sec.name), n)
                    if key:
                        obj.keys[sec.index] = (key, self.section_alignment(sec))
                        obj.flags[sec.index] = key_flags(key, sec.flags)
                    note('objects', kind, 'a new piece, whole (%s)' % (key or 'refused'), n, **where)
                    continue
                if shape is None and rw:
                    # (the rule for a modified build, 5: a new writable piece, no original address, takes .data$G~<n>
                    # or .bss$G~<n>, after every original piece of its part; left in plain .data or .bss it would
                    # sort before every key and move them all. None in the unmodified build)
                    status = self.key_new_writable(obj, sec, obj.rel, n)
                    note('objects', kind, status, n, **where)
                    continue
                if shape is None and self.section_address(obj, sec) is None:
                    # (the rule for a modified build, 5: a new read-only piece, no original address, takes
                    # .xdata$x~<n>, after every original piece of the EH tables, .rdata's last keyed group: it moves
                    # only the import directory, which follows them. Left in plain .rdata it would sort before G and
                    # move all of .rdata. None in the unmodified build; A3's change 1: its message)
                    later = self.__dict__.setdefault('readonly_later', collections.Counter())
                    if self.args.placement == 'append':
                        # (append and hold, the manager's G1: .idata$~<n> with the import sections' attributes,
                        # 0xc0000040, joins the group link.exe merges into .rdata after the import names, at .rdata's
                        # end; measured to move nothing, the import directory included (docs/a3_linker_pass2.md, the
                        # section-ordering experiment). .rdata stays read-only. Under grow .xdata$x~ stays, change 1's)
                        later['.idata$'] += 1
                        obj.keys[sec.index] = ('.idata$~%05d' % later['.idata$'], self.section_alignment(sec))
                        obj.flags[sec.index] = sec.flags | SCN_MEM_WRITE
                        note('objects', kind, 'no original address: keyed after the import names (.idata$~)', n,
                             **where)
                        continue
                    later['.xdata$x'] += 1
                    obj.keys[sec.index] = ('.xdata$x~%05d' % later['.xdata$x'], self.section_alignment(sec))
                    note('objects', kind, 'no original address: keyed after every original piece (.xdata$x~)', n,
                         **where)
                    continue
                if shape is None:
                    note('objects', kind, 'no verified item', n, **where)
                    continue
                live = [(i, r) for i, r in enumerate(shape) if isinstance(r[2], int)]
                fresh = [(i, r) for i, r in enumerate(shape) if isinstance(r[2], str)]     # (rules 1 and 3: new pieces)
                if not live and not fresh:  # a copy of another owner, the whole of it: it leaves (rebind_copies)
                    obj.remove.add(sec.index)
                    if sec.relocs:
                        obj.drop.add(sec.index)
                    note('objects', kind, 'removed: writable in the original (rule 6: globals.obj\'s storage)'
                         if (obj.oid, sec.index) in writable else
                         'removed: globals.obj\'s storage owns the address (%s)' % gave_way[(obj.oid, sec.index)]
                         if (obj.oid, sec.index) in gave_way else
                         'removed: items of several places, globals.obj\'s copies own them'
                         if (obj.oid, sec.index) in several_places else 'removed: a copy of what another piece owns',
                         n, **where)
                    continue
                if any((self.writable_group(r[2]) is None) if rw else (self.data_group(r[2]) not in self.DATA_PREFIX)
                       for i, r in live):
                    note('objects', kind, 'outside the groups of keyed data', n, **where)
                    continue
                own = self.section_alignment(sec)
                # (a trim drops bytes that define nothing: a vftable's slot -1, slots past its run; dead bytes with a
                # name of their own, a decomp-only string after the item, are a piece of a split instead)
                named_dead = any(lo <= x.value < hi for lo, hi, a in shape if a is None for x in sec.symbols
                                 if x.storage in (2, 3) and x.index not in obj.undefine)
                if len(shape) == 1 and not fresh:
                    lo, hi, a = shape[0]
                    status = 'whole'
                    pieces.append([a, a + n, own, 'objects', (obj, sec.index), kind])
                elif len(live) == 1 and (shape[0][2] is None or shape[-1][2] is None) and len(shape) <= 3 and \
                        not named_dead and not fresh:
                    i, (lo, hi, a) = live[0]
                    obj.trims[sec.index] = (lo, hi)
                    # (the relocations a trim leaves behind are deleted up front, so nothing counts them as used: the
                    # trap's referents and rule 2's slot -1)
                    obj.drop_rel[sec.index] |= {k for k, (off, si, typ) in enumerate(sec.relocs)
                                                if not (lo <= off and off + 4 <= hi)}
                    status = 'trimmed to the original\'s item'
                    stats['trimmed: bytes dropped before the item'] += lo
                    stats['trimmed: bytes dropped after the item'] += n - hi
                    stats['trimmed: relocations dropped'] += sum(1 for k, (off, si, typ) in enumerate(sec.relocs)
                                                                 if not (lo <= off < hi) and
                                                                 k not in obj.drop_rel.get(sec.index, ()))
                    stats['trimmed: trap referents dropped'] += sum(1 for off in traps if not lo <= off < hi)
                    if not self.same_structure(sec, lo, a, hi - lo):
                        raise SystemExit('link.py: %s #%d trimmed to [%d, %d) is not the original\'s at %s'
                                         % (obj.rel, sec.index, lo, hi, hx(a)))
                    pieces.append([a, a + hi - lo, own, 'objects', (obj, sec.index), kind])
                elif sec.is_comdat:
                    # (a COMDAT holding several items is not split: none in the census at G1)
                    note('objects', kind, 'a COMDAT holding items of several places (not split)', n, **where)
                    continue
                else:
                    obj.splits[sec.index] = [[lo, hi, None, 1] for lo, hi, a in shape]
                    obj.drop_rel[sec.index] |= {k for k, (off, si, typ) in enumerate(sec.relocs)
                                                if any(lo <= off < hi for lo, hi, a in shape if a is None)}
                    status = 'split'
                    stats['split: pieces keyed'] += len(live)
                    stats['split: pieces dead (removed)'] += len(shape) - len(live) - len(fresh)
                    stats['split: bytes dead (removed)'] += sum(hi - lo for lo, hi, a in shape if a is None)
                    for i, (lo, hi, a) in live:
                        pieces.append([a, a + hi - lo, own, 'objects', (obj, sec.index, i), kind])
                    for i, (lo, hi, what) in fresh:     # (rules 1 and 3: after every original piece of their kind)
                        key = self.next_new_key(what, '%s #%d %s +%d' % (obj.rel, sec.index, sec.name, lo), hi - lo)
                        if key:
                            obj.splits[sec.index][i][2:] = [key, own]
                        stats['split: new pieces (rules 1 and 3), %s' % (key.split('~')[0] if key else 'refused')] += 1
                stats['objects: sections %s' % status] += 1
                if len(where) > 3:      # (the census lists what a trim or split took: trap referents, slot -1)
                    rows.append(dict(provider='objects', kind=kind, status=status, bytes=n, **where))
        stats.update(self.bind_writable_sites())       # (stage 3d: before the owned pieces' names are defined)
        stats.update(self.bind_member_literals())
        stats.update(self.rebind_copies(copies))
        stats.update(self.owned_names(owned))
        # 3. the runtime members' read-only data (and since stage 3d their writable data, at member_writable_bases')
        bases = getattr(self, 'member_owner_bases', None) or self.member_data_bases()
        wbases = getattr(self, 'member_writable', None) or {}
        referenced = None
        for obj in self.members:
            for sec in obj.coff.sections[1:]:
                rw = self.writable_data(sec)
                if rw and not len(sec.data) and sec.index not in obj.remove:
                    if not any(x.storage in (2, 3) for x in sec.symbols):
                        obj.remove.add(sec.index)
                        self.member_removed.add((obj.oid, sec.index))
                        stats['writable: empty sections that define nothing: removed (members)'] += 1
                    continue
                if sec.index in obj.remove or not (self.readonly_data(sec) or rw):
                    continue
                kind = self.writable_section_kind(obj, sec) if rw else self.data_section_kind(obj, sec)
                base = (wbases if rw else bases).get((obj.oid, sec.index))
                where = dict(object=obj.label, section=sec.index, name=sec.name,
                             names=sorted(s.name for s in sec.symbols if s.storage == 2)[:3])
                shape = shapes.get((obj.oid, sec.index))
                if base is not None and shape and shape[0][2] is None:
                    # (a copy of a piece an object owns: a COMDAT both define, objects first; rebind_copies)
                    obj.remove.add(sec.index)
                    if sec.relocs:
                        obj.drop.add(sec.index)
                    note('members', kind, 'removed: a copy of what another piece owns', len(sec.data), **where)
                    continue
                if base is None:
                    if referenced is None:      # (every name a live relocation of a kept section refers to)
                        referenced = set()
                        for o in self.objs + self.members:
                            for s2 in o.coff.sections[1:]:
                                if s2.index in o.remove or s2.index in o.drop or s2.flags & SKIP_SECTION:
                                    continue
                                gone = o.drop_rel.get(s2.index, ())
                                for n, (off, si, typ) in enumerate(s2.relocs):
                                    if n not in gone and (s2.index, n) not in o.redirect:
                                        referenced.add(o.name_of(si))
                    names = {s.name for s in sec.symbols if s.storage == 2}
                    targets = {s.index for s in obj.coff.symbols.values() if s.section == sec.index}
                    if rw:
                        # (stage 3d: as a live relocation of the member's kept sections sees it, after the bindings:
                        # wcerr.obj's and wclog.obj's .bss, every reference of their placed code bound to the objects'
                        # storage at the original's address (stage 3b2's G2), are no one's)
                        inner = any(obj.target(s2.index, k)[0] in targets for s2 in obj.coff.sections[1:]
                                    if s2.index != sec.index and s2.index not in obj.remove and s2.index not in obj.drop
                                    and not s2.flags & SKIP_SECTION and not s2.name.startswith('.debug$')
                                    for k in range(len(s2.relocs)) if k not in obj.drop_rel.get(s2.index, ()))
                    else:
                        inner = any(si in targets for s2 in obj.coff.sections[1:]
                                    if s2.index != sec.index and s2.index not in obj.remove for off, si, typ in s2.relocs)
                    if not names & referenced and not inner:
                        # (the kept-set rule: no original address and nothing kept reaches it, ios.obj's ?_BADOFF)
                        obj.remove.add(sec.index)
                        if rw:
                            self.member_removed.add((obj.oid, sec.index))
                        note('members', kind, 'removed: no original address, nothing refers to it', len(sec.data),
                             **where)
                        continue
                    if rw:      # (a modified build's rule 5, as for the objects' writable pieces above)
                        note('members', kind, self.key_new_writable(obj, sec, obj.label, len(sec.data)), len(sec.data),
                             **where)
                        continue
                    note('members', kind, 'no original address', len(sec.data), **where)
                    continue
                if rw:
                    group = self.writable_group(base)
                    if group is None:
                        note('members', kind, 'outside the parts of .data', len(sec.data), base=hx(base), **where)
                        continue
                else:
                    group = self.data_group(base)
                    if group not in self.DATA_PREFIX:
                        note('members', kind, 'outside the groups of keyed data (%s)' % group, len(sec.data),
                             base=hx(base), **where)
                        continue
                pieces.append([base, base + len(sec.data), self.section_alignment(sec), 'members', (obj, sec.index),
                               kind])
        # 4. globals.obj's islands of read-only data (CONST's leaves .rdata: its own image section, as the original's),
        # and since stage 3d its writable islands, .data$G and .bss$G, each in the part of .data it stands in
        gl = self.generator
        self.data_island_keys = {}
        for isl in gl.islands:
            if isl['kind'] == 'const':
                self.data_island_keys[isl['start']] = ('CONST', 16)
                stats['globals.obj: the CONST island named CONST (its own image section)'] += 1
                continue
            if isl['kind'] in ('data', 'bss'):
                group = self.writable_group(isl['start'])
                if group is None or self.writable_group(isl['end'] - 1) != group or \
                        group != ('B' if isl['kind'] == 'bss' else 'D'):
                    note('globals.obj', 'writable island', 'outside its part of .data (%s)' % group,
                         isl['end'] - isl['start'], base=hx(isl['start']))
                    continue
                pieces.append([isl['start'], isl['end'], 16, 'globals.obj', isl['start'], 'writable island'])
                continue
            if isl['kind'] != 'rdata':
                continue
            group = self.data_group(isl['start'])
            if group not in self.DATA_PREFIX or self.data_group(isl['end'] - 1) != group:
                note('globals.obj', 'island', 'outside the groups of keyed data (%s)' % group,
                     isl['end'] - isl['start'], base=hx(isl['start']))
                continue
            pieces.append([isl['start'], isl['end'], 16, 'globals.obj', isl['start'], 'island'])
        # (rule a, A3 pass 2: a changed function's original EH tables, held by zeros at the key and alignment the rule
        # below gives them, code.obj's fills, under both policies. Grow too keeps data in place: left out, the tables
        # after them in group x move by their size, and the alignment gate refuses a build whose keyed data moves by
        # other than a multiple of 16; measured on the synthetic build 1b under grow without this: 651 keys off)
        self.fill_keys = {}
        for s, e in getattr(self, 'changed_eh_data', ()):
            pieces.append([s, e, 4, 'fill', s, 'EH tables of a changed function (fill)'])
        # (rule 3, A3 pass 3: the original extent a changed data item no longer covers, held by zeros under the plain
        # build's key and alignment, under both policies: the rest of a smaller item, the whole of a larger one)
        for f in getattr(self, 'data_fills', ()):
            pieces.append([f['address'], f['address'] + f['size'], 4, 'fill', f['address'],
                           'a changed data item\'s original extent (fill)'])
        # 5. what keeps link.exe's own place: the end of the CRT tables, the debug directory, the TLS directory, the
        # CodeView record, the .rtc pointers, the import directory (anchors: the keys around them are aligned to them);
        # and (stage 3d) the start of .data, an image section of its own
        anchors = [g for g in groups if g[2] not in self.DATA_PREFIX]
        dlo = self.writable_groups()[0][0]
        anchors.append((dlo, dlo, 'the start of .data'))
        # 6. the alignment rule, in the original's order (which link.exe's group order follows: G, the TLS directory,
        # the record, r, .rtc, x); a piece that overlaps the one before it, or comes after a hole, keeps its own
        # alignment as far as its address allows (counted: an extent that is not the original's)
        everything = sorted([[lo, hi, 16, 'anchor', g, g] for lo, hi, g in anchors] + pieces, key=lambda p: (p[0], p[1]))
        prev_end, prev = None, None
        self.data_key_rows = []
        for p in everything:
            start, end, own, provider, ref, kind = p
            if provider != 'anchor':
                gap = start - prev_end if prev_end is not None else 0
                al = self.data_alignment(start, gap, own) if gap >= 0 else None
                if gap < 0:
                    stats['overlaps (%s over %s)' % (prev[3], provider)] += 1
                    rows.append(dict(provider=provider, kind=kind, status='overlaps the piece before it', base=hx(start),
                                     bytes=end - start, by=prev[3], by_kind=prev[5], by_base=hx(prev[0]),
                                     by_bytes=prev[1] - prev[0]))
                elif al is None:
                    stats['holes before a piece (gap of 16 or more, or more than its address allows)'] += 1
                    stats['holes, bytes'] += gap
                    rows.append(dict(provider=provider, kind=kind, status='after a hole', base=hx(start), gap=gap,
                                     bytes=end - start, after=prev[3], after_kind=prev[5], hole=[prev_end, start]))
                if al is None:
                    al = max(1, min(own, min(start & -start, 16)))
                prefix = self.DATA_PREFIX.get(self.data_group(start)) or \
                    self.WRITABLE_PREFIX[self.writable_group(start)]
                key = '%s%08x' % (prefix, start)
                if provider == 'globals.obj':
                    self.data_island_keys[ref] = (key, al)
                elif provider == 'fill':        # (rule a: code.obj writes it, main's step 9)
                    self.fill_keys[ref] = (key, al)
                elif len(ref) == 3:             # a piece of a split section (Obj.write splits, then names it)
                    obj, secn, i = ref
                    obj.splits[secn][i][2:] = [key, al]
                else:
                    obj, secn = ref
                    obj.keys[secn] = (key, al)
                stats['keyed: %s, %s (%s)' % (prefix, provider, kind)] += 1
                stats['keyed bytes: %s' % provider] += end - start
                stats['alignment %d' % al] += 1
                self.data_key_rows.append((start, end, al, key, provider, kind,
                                           ref if provider in ('globals.obj', 'fill') else '%s #%d%s' % (
                                               getattr(ref[0], 'label', ref[0].rel), ref[1],
                                               ' piece %d' % ref[2] if len(ref) == 3 else '')))
            if prev_end is None or end > prev_end:
                prev_end, prev = end, p
        stats['keys that two or more pieces carry'] = sum(
            1 for k, v in collections.Counter(r[3] for r in self.data_key_rows).items() if v > 1)
        holes = [r for r in rows if r['status'] == 'after a hole']
        dhi = self.writable_groups()[-1][1]
        whole = [r for r in holes if dlo <= r['hole'][1] <= dhi]
        self.hole_census([r for r in holes if r not in whole], stats)
        for r in whole:         # (stage 3d: a hole of .data is your image's bytes; of .bss, zeros)
            lo, hi = r['hole']
            data = self.prog.read(lo, hi - lo) or b''
            part = self.writable_group(lo)
            stats['writable holes (%s): %s' % (part, 'zeros' if not data.strip(b'\0') else 'bytes not zero')] += 1
            stats['writable holes (%s), bytes' % part] += hi - lo
        for r in holes:
            r['hole'] = [hx(x) for x in r['hole']]
        return stats

    def key_new_writable(self, obj, sec, label, n):
        """The rule for a modified build, 5, for a new writable section (no original address) of an object or a runtime
        member: uninitialised, .bss$G~<n>, after every original piece of .bss; initialised, .fnvd$~<n> in the new data
        section after CONST, under both policies (A3 pass 3, the manager's G1: link.exe lays every initialised
        contribution of .data before its .bss part, so .data$G~ moved all of .bss, which plugins address by number, and
        grow moves code only, never a keyed data piece); --appended-section never refuses it under both (main, with the
        numbers). None in the unmodified build. Returns the census status."""
        key = self.next_new_key('bss' if self.is_bss(sec) else 'writable', '%s #%d %s' % (label, sec.index, sec.name), n)
        if key is None:
            return 'no original address: refused (--appended-section never; .data$G~ would move .bss)'
        obj.keys[sec.index] = (key, self.section_alignment(sec))
        return 'no original address: keyed %s' % (
            'after every original piece (.bss$G~)' if key.startswith('.bss') else
            'in the new data section (%s$~)' % APPENDED_DATA_SECTION)

    def next_new_key(self, kind, label, n):
        """The key of a new piece of a modified build, a piece with no original address, by its kind (the rule for a
        modified build, 5, as A3 passes 2 and 3 left it): read-only, .idata$~<n> under append (after the import names, in
        .rdata's slack), .xdata$x~<n> under grow; uninitialised, .bss$G~<n>; initialised writable, .fnvd$~<n> under both
        policies, or None under --appended-section never (refused, writable_refused: main gives the numbers)."""
        if kind == 'read-only':
            later = self.__dict__.setdefault('readonly_later', collections.Counter())
            group = '.idata$' if self.args.placement == 'append' else '.xdata$x'
            later[group] += 1
            return '%s~%05d' % (group, later[group])
        later = self.__dict__.setdefault('writable_later', collections.Counter())
        if kind == 'bss':
            later['.bss$G'] += 1
            return '.bss$G~%05d' % later['.bss$G']
        if self.args.appended_section == 'never':
            self.writable_refused.append('%s: %d bytes of new initialised writable data' % (label, n))
            return None
        later[APPENDED_DATA_SECTION] += 1
        return '%s$~%05d' % (APPENDED_DATA_SECTION, later[APPENDED_DATA_SECTION])

    @staticmethod
    def cut_new_spans(shape, spans):
        """A section's shape [(lo, hi, address or None)] with each new span (lo, hi, kind) a row of its own, its third
        field the kind (a string, never an address): rules 1 and 3 (A3 pass 3). A new span lies in dead rows (no
        original address placed it); a row it overlaps is cut around it."""
        rows = list(shape)
        for s, e, kind in sorted(spans):
            out = []
            for lo, hi, a in rows:
                if hi <= s or lo >= e or isinstance(a, str):
                    out.append((lo, hi, a))
                    continue
                if a is not None:
                    raise SystemExit('link.py: a new piece [%d, %d) overlaps a placed one [%d, %d) at %s' % (
                        s, e, lo, hi, hx(a)))
                if lo < s:
                    out.append((lo, s, None))
                out.append((max(lo, s), min(hi, e), kind))
                if hi > e:
                    out.append((e, hi, None))
            rows = out
        starts = {s for s, e, k in spans}
        merged = []                     # (a span cut over two dead rows is one row again; two spans stay two)
        for lo, hi, a in rows:
            if merged and isinstance(a, str) and merged[-1][2] == a and merged[-1][1] == lo and lo not in starts:
                merged[-1] = (merged[-1][0], hi, a)
            else:
                merged.append((lo, hi, a))
        return merged

    def writable_section_kind(self, obj, sec):
        """What a writable data section holds, for the census (stage 3d): a type descriptor (the objects' .data
        COMDATs), another COMDAT, or a plain section, initialised or not."""
        part = '.bss' if self.is_bss(sec) else '.data'
        if sec.is_comdat and any(s.name.startswith('??_R0') for s in sec.symbols if s.storage == 2):
            return 'writable: type descriptor (%s COMDAT)' % part
        return 'writable: %s %s' % (part, 'COMDAT' if sec.is_comdat else 'plain section')

    def writable_census(self):
        """Stage 3d, gate G1 (the census per group): every kept writable contribution of the objects and the members
        by the group link.exe lays it in (plain .data or .bss before every key, .data$G, .bss$G, the .tls groups) and
        by its source, from the planned edits; globals.obj's islands by kind; the unkeyed ones listed. Counts and rows
        (addresses and names only)."""
        out = collections.Counter()
        rows = collections.defaultdict(list)
        for obj in self.objs + self.members:
            src = 'members' if getattr(obj, 'label', None) is not None else 'objects'
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.flags & SKIP_SECTION:
                    continue
                if not (self.writable_data(sec) or sec.name.startswith('.tls')):
                    continue
                n = len(sec.data)
                if sec.index in obj.splits:
                    for lo, hi, key, align in obj.splits[sec.index]:
                        if key is not None:
                            out['%s %s: sections' % (re.sub(r'[0-9a-f]{8}$', '', key), src)] += 1
                            out['%s %s: bytes' % (re.sub(r'[0-9a-f]{8}$', '', key), src)] += hi - lo
                    continue
                if sec.index in obj.keys:
                    group = re.sub(r'[0-9a-f]{8}$', '', obj.keys[sec.index][0])
                else:
                    group = obj.section_names.get(sec.index, sec.name)
                    if self.writable_data(sec):
                        group += ' (plain, before every key)'
                        names = sorted(s.name for s in sec.symbols if s.storage in (2, 3))
                        rows['%s %s' % (group, src)].append('%s #%d %s %d bytes %s' % (
                            getattr(obj, 'label', obj.rel), sec.index, sec.name, n, names[:3]))
                out['%s %s: sections' % (group, src)] += 1
                out['%s %s: bytes' % (group, src)] += n
            if src == 'members':
                kept = [s for s in obj.coff.symbols.values() if s.storage == 2 and s.section == 0 and
                        obj.values.get(s.index, s.value) and s.name in getattr(self, 'common_sizes', {})]
                for s in kept:
                    out['<common> (link.exe\'s own, plain .bss): names'] += 1
                    out['<common> (link.exe\'s own, plain .bss): bytes'] += s.value
                    rows['<common>'].append('%s %s %d bytes' % (obj.label, s.name, s.value))
        for isl in self.generator.islands:
            out['globals.obj islands (%s): islands' % isl['kind']] += 1
            out['globals.obj islands (%s): bytes' % isl['kind']] += isl['end'] - isl['start']
        ph = getattr(self.generator, 'placeholders', {})
        out['globals.obj .bss$Gplaceholders: names'] = len(ph)
        out['globals.obj .bss$Gplaceholders: bytes'] = sum(((size + 15) & ~15) for size in ph.values())
        return dict(sorted(out.items())), {k: v[:200] for k, v in sorted(rows.items())}

    def member_writable_names(self):
        """Stage 3d, the manager's D3: {name: original address} of the external names of the runtime members' kept
        writable sections, by the base the link binds each section at (member_writable_bases), for
        tools/layout_diff.py: the inventory places a runtime name by the code that reads it, and where that code is a
        twin's (the narrow _Init_cerr placed as wcerr.obj's _Init_wcerr), its names are the twin's
        (_Ptr_wcout and _Ptr_wcerr at 0x0126fc50/54, which by the original's pointers are iosptrs.obj's _Ptr_cout and
        _Ptr_cerr)."""
        out = {}
        for (oid, secn), base in sorted((getattr(self, 'member_writable', None) or {}).items()):
            obj = self.objs_by_oid[oid]
            if secn in obj.remove:
                continue
            for s in obj.coff.sections[secn].symbols:
                if s.storage == 2 and s.index not in obj.rename:
                    out[s.name] = hx(base + s.value)
        return out

    def runtime_one_storage(self):
        """Stage 3d, gate G1 (item 4): the runtime's writable variables that go from two storages to one. Before, the
        members kept their live state in their own sections (plain .data and .bss, at addresses of the link's own) while
        globals.obj held storage under the decomp's names at the original's addresses, which the objects' code read
        (a dead copy, Hazards). Each member piece that owns its original address now takes those names (owned_moves:
        defined in the piece), so the objects' code and the runtime's reach one storage. Rows: the member piece, its
        address, the names globals.obj stored inside it, and the objects whose kept relocations name them."""
        moved = collections.defaultdict(list)
        for name, a in sorted(getattr(self, 'owned_moves', {}).items()):
            o = self.owned_piece(a)
            if o is not None and o[3] is not None and getattr(o[3], 'label', None) is not None:
                moved[o[0]].append((a, name))
        names = {n for rows in moved.values() for a, n in rows}
        readers = collections.defaultdict(collections.Counter)
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION:
                    continue
                gone = obj.drop_rel.get(sec.index, ())
                for k in range(len(sec.relocs)):
                    if k not in gone:
                        name = obj.name_of(obj.target(sec.index, k)[0])
                        if name in names:
                            readers[name][os.path.basename(obj.rel)] += 1
        rows = []
        for start in sorted(moved):
            o = self.owned_piece(start)
            obj, secn = o[3], o[4]
            rows.append(dict(member='%s #%d %s' % (obj.label, secn, obj.coff.sections[secn].name), start=hx(start),
                             bytes=o[1] - o[0], kind='.bss' if self.is_bss(obj.coff.sections[secn]) else '.data',
                             names=[dict(address=hx(a), name=n, read_by=dict(readers[n].most_common(4)),
                                         references=sum(readers[n].values())) for a, n in moved[start]]))
        return dict(pieces=len(rows), names=len(names), referenced_names=sum(1 for n in names if readers[n]),
                    references=sum(sum(c.values()) for c in readers.values())), rows

    def placeholder_census(self):
        """Stage 3d, gate G1 (item 6): the names of globals.obj's .bss$Gplaceholders (tools/gen_globals.py: names only
        code the recipe does not place references, with no address; zero storage after all .bss). Each is referenced by
        a live relocation of a kept section or not, and a referenced one has an original address (the recipe's or the
        units' maps bind it to one) or not: the decomp's invention. Counts and the names."""
        names = dict(getattr(self.generator, 'placeholders', {}))
        used = collections.Counter()
        for obj in self.objs + self.members:
            for sec in obj.coff.sections[1:]:
                if sec.index in obj.remove or sec.index in obj.drop or sec.flags & SKIP_SECTION:
                    continue
                gone = obj.drop_rel.get(sec.index, ())
                for n in range(len(sec.relocs)):
                    if n not in gone:
                        name = obj.name_of(obj.target(sec.index, n)[0])
                        if name in names:
                            used[name] += 1
        known = {}
        for name in used:
            at = self.sv.raddr.get(name)
            if at and len(at) == 1:
                known[name] = next(iter(at))
            elif name in self.global_addr:
                known[name] = self.global_addr[name]
        return dict(names=len(names), bytes=sum(names.values()), referenced=len(used),
                    referenced_with_an_original_address=len(known), referenced_without=len(used) - len(known),
                    unreferenced=len(names) - len(used),
                    referenced_names={n: dict(references=k, address=hx(known[n]) if n in known else None,
                                              size=names[n]) for n, k in sorted(used.items())})

    def undo_kept_set(self):
        """Give back what plan_kept_set removed and deleted (before deciding again with more roots)."""
        for (oid, secn), (removed, dropped) in self.removed_marks.items():
            obj = self.objs_by_oid[oid]
            if removed:
                obj.remove.discard(secn)
            if dropped:
                obj.drop.discard(secn)
        for (oid, secn), ns in self.prune_added_rel.items():
            self.objs_by_oid[oid].drop_rel[secn] -= ns
        for obj, si, before in reversed(getattr(self, 'renamed_marks', [])):
            if before is None:
                obj.rename.pop(si, None)
            else:
                obj.rename[si] = before
        for obj, key in getattr(self, 'redirect_marks', []):
            obj.redirect.pop(key, None)
        for obj, si in getattr(self, 'weak_marks', []):
            obj.weak_default.pop(si, None)
        for obj, secn, dropped in getattr(self, 'removed_debug', []):
            obj.remove.discard(secn)
            if dropped:
                obj.drop.discard(secn)
        self.removed_debug = []
        self.renamed_marks, self.redirect_marks, self.weak_marks = [], [], []
        self.removed_nodes, self.removed_info, self.removed_marks = set(), {}, {}
        self.prune_added_rel, self.pruned = {}, []

    def dead_pieces(self, reach, dead, ext_live):
        """({(oid, section): relocation numbers} of dead pieces, {(oid, section)} with a live piece). Dead pieces (cut
        at the section's symbols) are pieces of reached associative sections (EH funclets and tables come with their
        parent) and unplaced pieces of plain data sections (a variable the decomp adds that nothing reads) that no
        live relocation reaches, neither inside the object nor by name from anywhere (ext_live)."""
        out, live_sections = {}, set()
        self.live_piece_starts = {}         # (oid, associative section) -> starts of its live pieces (plan_keys)
        for obj in self.objs:
            coff = obj.coff
            assoc = [s for s in obj.assoc if (obj.oid, s) in reach and s not in obj.drop]
            plain = [s for s in range(1, len(coff.sections)) if s not in obj.assoc and s not in obj.drop
                     and self.plain_data(coff.sections[s])]
            cand = assoc + plain
            if not cand:
                continue
            cuts = {}
            for s in cand:
                sec = coff.sections[s]
                cuts[s] = sorted({0, len(sec.data)} | {x.value for x in sec.symbols if x.value < len(sec.data)
                                                        and x.storage != LABEL})    # (a label starts no piece)
            live = set()                # (section, piece start) reached by a live relocation
            for s in plain:             # placed data exists in the original; a name something uses is live
                c = cuts[s]
                for start in c[:-1]:
                    if obj.site(s, start)[0] is not None:
                        live.add((s, start))
            for s in cand:              # a piece another object reaches by name is live too: an EH piece that owns its
                c = cuts[s]             # address for the copies of other units (code_piece_owner, promoted)
                for x in coff.sections[s].symbols:
                    if obj.storage_of(x.index) == 2 and obj.name_of(x.index) in ext_live:
                        live.add((s, c[bisect.bisect_right(c, x.value) - 1]))
                for start in getattr(self, 'identity_pieces', {}).get((obj.oid, s), ()):
                    if start in c:      # (a verified piece that owns its original address: plan_kept_set)
                        live.add((s, start))
            pending = [s for s in range(1, len(coff.sections)) if (obj.oid, s) in reach and s not in cuts
                       and s not in obj.drop]
            done_pieces = set()

            def scan(secn, lo=0, hi=None):
                sec = coff.sections[secn]
                skip = dead.get((obj.oid, secn), ()) if hi is None else ()
                for n, (off, si0, typ) in enumerate(sec.relocs):
                    if n in skip or off < lo or (hi is not None and off >= hi):
                        continue
                    si, _ = obj.target(secn, n)
                    t = obj.sym(si)
                    if t is None or t.section not in cuts:
                        continue
                    at = t.value
                    if t.name == coff.sections[t.section].name and typ == DIR32:
                        at += struct.unpack_from('<I', sec.data, off)[0]
                    c = cuts[t.section]
                    i = bisect.bisect_right(c, at) - 1
                    if 0 <= i < len(c) - 1:
                        live.add((t.section, c[i]))

            for secn in pending:
                scan(secn)
            while True:                 # pieces reached through live pieces
                new = [p for p in live if p not in done_pieces]
                if not new:
                    break
                for secn, start in new:
                    done_pieces.add((secn, start))
                    c = cuts[secn]
                    scan(secn, start, c[bisect.bisect_right(c, start)])
            for s in cand:
                sec = coff.sections[s]
                c = cuts[s]
                ns = set()
                for n, (off, si0, typ) in enumerate(sec.relocs):
                    i = bisect.bisect_right(c, off) - 1
                    if (s, c[i]) not in live:
                        ns.add(n)
                if ns:
                    out[(obj.oid, s)] = ns
            live_sections.update((obj.oid, s) for s, start in live)
            for s in assoc:
                self.live_piece_starts[(obj.oid, s)] = {start for x, start in live if x == s}
        return out, live_sections

    def reach_path(self, node, limit=12):
        """How the kept set reached a section: [description] from it back to a root."""
        out = []
        parent = getattr(self, 'reach_parent', {})
        while node is not None and len(out) < limit:
            if isinstance(node, str):
                out.append(node)
                break
            obj = self.objs_by_oid[node[0]]
            sec = obj.coff.sections[node[1]]
            cs = obj.comdat_sym.get(obj.assoc.get(node[1], node[1]))
            out.append('%s %s %s' % (obj.rel, sec.name, obj.name_of(cs)[:90] if cs is not None else ''))
            node = parent.get(node)
        return out

    @staticmethod
    def plain_data(sec):
        """A non-COMDAT section of initialised data with relocations (not the CRT's tables, TLS or directives)."""
        return (not sec.is_comdat and sec.relocs and kind_of_section(sec) == 'data' and not sec.flags & SKIP_SECTION
                and not sec.name.startswith(('.CRT$', '.tls', '.debug$', '.sxdata')))

    def removed_but_used(self, names, aliases):
        """Names the generated objects reference whose one kept definition is in a removed section: must be none."""
        out = []
        galias = dict(self.object_directives()[0], **self.generator.aliases)
        for name in names:
            node = self.definer.get(name) or self.definer.get(aliases.get(name, '')) or \
                self.definer.get(galias.get(name, ''))
            if node in self.removed_nodes:
                out.append(name)
        return out

    # -- the link ------------------------------------------------------------------------------------------------------
    def predicted_unresolved(self, provided, aliases=None):
        """Names some kept section references that nothing defines: the model's own count before link.exe runs. A
        definition in a removed section defines nothing, and an alias (aliases.obj, globals.obj's /ALTERNATENAME)
        provides its name only where its target is defined."""
        defined = {n for n, ds in self.definitions().items() if any(o.section_of(si) not in o.remove for o, si in ds)}
        tables = [t for t in (aliases, self.generator.aliases, self.object_directives()[0]) if t]
        names = set().union(*tables) if tables else set()
        defined |= provided - names
        for _ in range(4):                  # (an alias onto an alias: aliases.obj names globals.obj's names)
            defined |= {n for t in tables for n, target in t.items() if target in defined}
        out = collections.defaultdict(set)
        for obj in self.objs:
            for sec in obj.coff.sections[1:]:
                if sec.flags & SKIP_SECTION or sec.name.startswith('.debug$') or sec.index in obj.drop \
                        or sec.index in obj.remove:
                    continue
                for n in range(len(sec.relocs)):
                    if n in obj.drop_rel.get(sec.index, ()):
                        continue
                    si, _ = obj.target(sec.index, n)
                    if obj.storage_of(si) == 2 and obj.section_of(si) == 0:
                        name = obj.name_of(si)
                        if name not in defined:
                            out[name].add((obj.oid, sec.index))
        return out


# Milestone 3, stage 3e (docs/milestone3_plan.md, decision c): the PE header at your image's e_lfanew. link.exe writes
# the DOS stub, then its Rich header (DanS and three zero dwords, 16 bytes; 8 per record; 'Rich' and the key, 8), then
# 8, 16 or 24 bytes of zeros, 8 * (1 + ((key >> 5) % 3)), then the PE header. The key is the Rich header's checksum
# over the stub and the records (rich_checksum), so the zeros follow the stub's length and every record's count: the
# rule was measured at the stage's gate G1 on 69 links of link.exe 9.0 (tiny probes over stub lengths, record counts
# and stub contents, and the relinks of the stages before), and default_stub checks it again on your link.exe.
RICH_DANS = 0x536e6144          # 'DanS', XORed with the key, opens the Rich header


def comp_id(path, data=None):
    """The (product, build) of an object's @comp.id symbol: the Rich header record link.exe counts the object under;
    (0, 0) for an object without one (ours: CoffWriter writes none). Reads the symbol table only."""
    if data is None:
        with open(path, 'rb') as f:
            head = f.read(20)
            symptr, symcount = struct.unpack_from('<II', head, 8)
            f.seek(symptr)
            table = f.read(18 * symcount)
    else:
        symptr, symcount = struct.unpack_from('<II', data, 8)
        table = data[symptr:symptr + 18 * symcount]
    i = 0
    while i < symcount:
        raw, value, section, typ, storage, naux = struct.unpack_from('<8sIhHBB', table, 18 * i)
        if raw == b'@comp.id':
            return value >> 16, value & 0xffff
        i += 1 + naux
    return 0, 0


def rich_records(objects, archives):
    """The Rich header records link.exe writes for these inputs, but its own: {(product, build): count} over every
    object on the line and every member of the archives (link.py's own: /INCLUDE pulls each member whole)."""
    out = collections.Counter(comp_id(p) for p in objects)
    for p in archives:
        ar = coff_lib.Archive(p)
        out.update(comp_id(None, ar.data[start:start + size]) for name, start, size in ar.members)
    return out


def rich_header(data):
    """(e_lfanew, offset of DanS, key, {(product, build): count}) of an image's first bytes; (e_lfanew, None, None, {})
    when it has no Rich header."""
    e, = struct.unpack_from('<I', data, 0x3c)
    at = data.find(b'Rich', 0x40, e)
    if at < 0:
        return e, None, None, collections.Counter()
    key, = struct.unpack_from('<I', data, at + 4)
    dans = at - 4
    while dans >= 0x40 and struct.unpack_from('<I', data, dans)[0] ^ key != RICH_DANS:
        dans -= 4
    records = collections.Counter()
    for o in range(dans + 16, at, 8):
        cid, count = struct.unpack_from('<II', data, o)
        records[((cid ^ key) >> 16, (cid ^ key) & 0xffff)] += count ^ key
    return e, dans, key, records


def rich_checksum(stub, records):
    """The Rich header's key: the stub's length, plus each byte of the stub rotated left by its offset (e_lfanew's four
    bytes skipped), plus each record's @comp.id value rotated left by its count."""
    def rol(v, n):
        n &= 31
        return ((v << n) | (v >> (32 - n))) & 0xffffffff if n else v
    key = len(stub)
    for i, b in enumerate(stub):
        if not 0x3c <= i < 0x40:
            key = (key + rol(b, i)) & 0xffffffff
    for (product, build), count in records.items():
        key = (key + rol(product << 16 | build, count)) & 0xffffffff
    return key


def pe_header_offset(stub_length, records, key):
    """Where link.exe puts the PE header after a stub of this length (a multiple of 8) and the Rich header."""
    return stub_length + 16 + 8 * len(records) + 8 + 8 * (1 + (key >> 5) % 3)


def default_stub(out_dir):
    """link.exe's own default DOS stub and its own Rich record, read from a link of one object of ours (a `ret`, no
    @comp.id) into out_dir/stub_probe: the bytes before the Rich header (e_lfanew zeroed: link.exe writes it), and the
    probe's records without the object's (0, 0). The probe checks the rule of pe_header_offset on your link.exe."""
    folder = os.path.join(out_dir, 'stub_probe')
    os.makedirs(folder, exist_ok=True)
    w = CoffWriter()
    n, _ = w.section('.text', 0x60500020, b'\xc3', 1)
    w.symbol('_fnv_stub_probe', 0, n, 0x20, 2)
    obj, exe = os.path.join(folder, 'probe.obj'), os.path.join(folder, 'probe.exe')
    w.write(obj)
    code, text = run_tool('link', ['/NOLOGO', '/MACHINE:X86', '/SUBSYSTEM:WINDOWS', '/ENTRY:fnv_stub_probe',
                                   '/NODEFAULTLIB', '/INCREMENTAL:NO', '/OUT:' + exe, obj], os.path.join(folder, 'probe.log'))
    if code:
        raise SystemExit('link.py: the stub probe did not link:\n%s' % text[-800:])
    with open(exe, 'rb') as f:
        data = f.read(0x1000)
    e, dans, key, records = rich_header(data)
    if dans is None:
        raise SystemExit('link.py: your link.exe wrote no Rich header (the stub rule is link.exe 9.0\'s)')
    stub = bytearray(data[:dans])
    struct.pack_into('<I', stub, 0x3c, 0)
    if rich_checksum(stub, records) != key or pe_header_offset(dans, records, key) != e:
        raise SystemExit('link.py: your link.exe places its PE header by another rule than link.exe 9.0\'s '
                         '(the stub probe in %s)' % folder)
    return bytes(stub), records - collections.Counter({(0, 0): 1})


def plan_stub(img, objects, archives, out_dir):
    """Stage 3e: the /STUB that puts the PE header at your image's e_lfanew. link.exe's own default stub, padded with
    zeros to the shortest length (a multiple of 8) for which pe_header_offset gives the original's e_lfanew, with the
    records link.exe will write (rich_records, and its own from default_stub). Its DOS header is link.exe's, equal to
    your image's. Written to out_dir/stub.bin."""
    target, = struct.unpack_from('<I', img.data, 0x3c)
    stub, own = default_stub(out_dir)
    records = rich_records(objects, archives) + own
    for length in range(len(stub) + (-len(stub)) % 8, target, 8):
        key = rich_checksum(stub + bytes(length - len(stub)), records)
        if pe_header_offset(length, records, key) == target:
            break
    else:
        raise SystemExit('link.py: no length of link.exe\'s stub puts the PE header at your image\'s e_lfanew 0x%x'
                         % target)
    path = os.path.join(out_dir, 'stub.bin')
    with open(path, 'wb') as f:
        f.write(stub + bytes(length - len(stub)))
    return dict(path=path, length=length, default_stub=len(stub), e_lfanew='0x%x' % target, records=len(records),
                key='%08x' % key, zeros_after_the_rich_header=8 * (1 + (key >> 5) % 3),
                record_counts={'%d.%d' % k: v for k, v in sorted(records.items())})


def pe_checksum(data):
    """The PE CheckSum as link.exe's /RELEASE writes it (imagehlp's CheckSumMappedFile): the file's 16-bit words summed
    with end-around carry, the CheckSum field itself taken as zero, plus the file's length."""
    e, = struct.unpack_from('<I', data, 0x3c)
    buf = bytearray(data)
    buf[e + 88:e + 92] = bytes(4)
    if len(buf) % 2:
        buf.append(0)
    total = sum(struct.unpack('<%dH' % (len(buf) // 2), bytes(buf)))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (total + len(data)) & 0xffffffff


def post_link(exe):
    """Stage 3e (the manager's G1, D3a): what Windows' resource updater wrote into the original's file after its link
    outside the resource section's contents, by its rule, and the CheckSum after it: the section's file-alignment slack
    filled with the updater's pattern (gen_rsrc.fill_slack; link.exe writes zeros there), the CheckSum recomputed as
    /RELEASE computes it. No byte of your image. pe_checksum must first reproduce link.exe's own CheckSum."""
    with open(exe, 'rb') as f:
        data = bytearray(f.read())
    e, = struct.unpack_from('<I', data, 0x3c)
    by_link, = struct.unpack_from('<I', data, e + 88)
    if pe_checksum(data) != by_link:
        raise SystemExit('link.py: pe_checksum does not reproduce the CheckSum link.exe wrote (%08x)' % by_link)
    filled = fill_slack(data)
    checksum = pe_checksum(data)
    struct.pack_into('<I', data, e + 88, checksum)
    with open(exe, 'wb') as f:
        f.write(data)
    return dict(rsrc_slack_filled=filled, checksum_by_link_exe='%08x' % by_link, checksum='%08x' % checksum)


def stub_check(exe, image, plan):
    """After the link: the PE header at your image's e_lfanew, the Rich header's records and key as planned, the DOS
    header before e_lfanew equal to your image's."""
    with open(exe, 'rb') as f:
        new = f.read(0x1000)
    with open(image, 'rb') as f:
        old = f.read(0x1000)
    e, dans, key, records = rich_header(new)
    target, = struct.unpack_from('<I', old, 0x3c)
    planned = {'%d.%d' % k: v for k, v in sorted(records.items())} == plan['record_counts']
    return dict(e_lfanew='0x%x' % e, original='0x%x' % target, rich_header_at='0x%x' % dans if dans else None,
                records=len(records), records_as_planned=planned, key_as_planned='%08x' % (key or 0) == plan['key'],
                dos_header_equal=new[:0x3c] == old[:0x3c], ok=e == target and planned)


MAP_LINE = re.compile(r'^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:f\s+)?(?:i\s+)?(\S+)\s*$', re.I)


def check_exe(exe, mapfile, original, removed, tls_names=None, placeholders=(), changed=()):
    """What can be checked without running it: the headers and imports against the original's, the entry point,
    the TLS template against the original's (its bytes, and every name in it at the original's offset), that no
    section the kept set removed is in the image (none of its symbols in the map, from its object), and that nothing
    reaches a placeholder (placeholder_references). changed: the original addresses of a modified build's changed
    functions (alignment_references)."""
    from pe_info import Image, imports, tls
    out = collections.OrderedDict()
    new, old = Image(exe), Image(original)
    for key in ('subsystem', 'image_base', 'dll_characteristics', 'subsystem_version', 'os_version',
                'section_alignment', 'file_alignment', 'stack_reserve', 'heap_reserve', 'linker_version'):
        out[key] = dict(relink=new.optional_header[key], original=old.optional_header[key])
    out['file_characteristics'] = dict(relink=new.file_header['characteristics'],
                                       original=old.file_header['characteristics'])
    entry = int(new.optional_header['entry_point'], 16)
    symbols = {}
    in_map = set()                  # (name, object file name) of every symbol the map places, statics included
    with open(mapfile, encoding='latin-1') as f:
        for line in f:
            m = MAP_LINE.match(line)
            if m:
                symbols.setdefault(m.group(1), (int(m.group(2), 16), m.group(3)))
                if not line.lstrip().startswith('0000:'):     # (section 0: a symbol of a removed section)
                    in_map.add((m.group(1), os.path.basename(m.group(3)).lower()))
    at_entry = sorted(n for n, (a, o) in symbols.items() if a == entry)
    out['entry_point'] = dict(address=hx(entry), symbols=at_entry, ok='_WinMainCRTStartup' in at_entry)
    win = (symbols.get(WINMAIN) or symbols.get('?WinMain_0086a850@@YGHIIII@Z')     # upstream's name since #32
           or symbols.get('?FUN_0086a850@@YGHIIII@Z'))                             # the name at 87eb937
    out['winmain'] = hx(win[0]) if win else None
    def names(img):
        return {d['dll'].lower(): sorted(x.get('name') or '#%d' % x['ordinal'] for x in d['functions'])
                for d in imports(img)}
    imp_new, imp_old = names(new), names(old)
    out['imports'] = {dll: dict(relink=len(imp_new.get(dll, [])), original=len(imp_old.get(dll, [])),
                                only_relink=sorted(set(imp_new.get(dll, [])) - set(imp_old.get(dll, []))),
                                only_original=sorted(set(imp_old.get(dll, [])) - set(imp_new.get(dll, []))))
                      for dll in sorted(set(imp_new) | set(imp_old))}
    out['imports_total'] = dict(relink=sum(map(len, imp_new.values())), original=sum(map(len, imp_old.values())),
                                dlls_relink=len(imp_new), dlls_original=len(imp_old))
    out['sections'] = [dict(name=s['name'], virtual_size=s['vsize'], raw_size=s['rawsize']) for s in new.sections]
    out['sections_original'] = [dict(name=s['name'], virtual_size=s['vsize'], raw_size=s['rawsize'])
                                for s in old.sections]
    t, to = tls(new), tls(old)
    out['tls'] = dict(present=bool(t), callbacks=len(t['callbacks']) if t else None,
                      template_bytes=(int(t['raw_data'][1], 16) - int(t['raw_data'][0], 16)) if t else None)
    if t and to:
        (lo, hi), (olo, ohi) = [[int(x, 16) for x in d['raw_data']] for d in (t, to)]
        raw = [img.data[img.off(a - img.base):img.off(a - img.base) + b - a] for img, a, b in ((new, lo, hi), (old, olo, ohi))]
        out['tls'].update(original_bytes=ohi - olo, equal_to_original=raw[0] == raw[1])
        if tls_names:       # every name that resolves into the template sits at the original's offset (plan_tls)
            placed = {n: a for n, a in tls_names.items() if n in symbols}
            off = sorted(n for n, a in placed.items() if symbols[n][0] - lo != a - olo)
            out['tls'].update(names_checked=len(placed), names_at_another_offset=len(off), examples=off[:5])
    out['rva0'] = rva0_references(new, symbols)
    out['placeholders'] = placeholder_references(new, symbols, placeholders)
    out['alignment'] = alignment_references(new, old, mapfile, changed)
    for d in ('LOAD_CONFIG', 'RESOURCE', 'BASERELOC', 'TLS', 'DEBUG'):
        out['directory_' + d.lower()] = bool(new.dir(d)[0])
    # A section the kept set removed (IMAGE_SCN_LNK_REMOVE, relocations deleted) must not be in the image: under
    # /OPT:NOREF link.exe keeps every section it is given, so a removed section in the map is link.exe ignoring the
    # flag, and code there would run with zeroed relocations.
    leaked = collections.defaultdict(list)
    for rel, secname, names, kind in removed:
        base = os.path.basename(rel).lower()
        hit = next((n for n in names if (n, base) in in_map), None)
        if hit:
            leaked[kind].append('%s %s %s' % (rel, secname, hit))
    out['removed_sections_in_image'] = {k: dict(count=len(v), examples=sorted(v)[:8]) for k, v in sorted(leaked.items())}
    out['removed_code_in_image'] = len(leaked.get('code', []))
    out['removed_sections_checked'] = dict(sections=len(removed), with_symbols=sum(1 for r in removed if r[2]))
    # Stage 3f: the whole-image checkpoint of the relink and of your image (tools/layout_diff.py, docs/rebuild.md step
    # 7), equal when the two differ by the known differences only, and else the runs that differ (main prints them
    # last). Not a gate (the manager's G1): a modified build differs by design, and a kit user whose game or system
    # folder holds other copies of the DLLs the import hints are read from gets another value against the same image.
    # And the five-field checkpoint of the stages before, which step 7's stage rows cite.
    from layout_diff import checkpoint, checkpoint_five, checkpoint_runs
    cp = out['checkpoint'] = collections.OrderedDict()
    for key, img in (('relink', new), ('original', old)):
        try:
            cp[key] = checkpoint(img.data)
        except ValueError as x:
            cp[key], cp[key + '_refused'] = None, str(x)
    cp['equal'] = cp['relink'] is not None and cp['relink'] == cp['original']
    if not cp['equal']:
        try:
            cp['differing'] = checkpoint_runs(old.data, new.data, old)
        except ValueError as x:
            cp['error'] = str(x)
    cp['five_fields'] = checkpoint_five(new.data)
    return out


# Packed SSE instructions whose memory operand must be 16-byte aligned (the second opcode byte after 0F, without a
# prefix and with 66): movaps/movapd/movdqa and the packed arithmetic, logic, compare and shuffle forms. Not the
# unaligned or scalar forms (movups, movdqu: F3 0F 6F; movss/movsd and the scalar arithmetic: F3/F2 prefixes).
SSE_ALIGNED = {0x28, 0x29, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0xc2, 0xc6, 0x14, 0x15, 0x51,
               0x52, 0x53, 0x5b}
SSE_ALIGNED_66 = SSE_ALIGNED | {0x6f, 0x7f, 0xdb, 0xdf, 0xeb, 0xef, 0xfe, 0xfa, 0xd4, 0xfb, 0x66, 0x76, 0x72, 0x73,
                                0x71, 0x62, 0x6a, 0x6c, 0x6d, 0x61, 0x69, 0x60, 0x68, 0x70}
KEYED_DATA = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+(\.rdata\$[Gr]|\.xdata\$x|\.data\$G|\.bss\$G|'
                        r'\.tls\$G)([0-9a-f]{8})\s+DATA\s*$', re.I)
KEYED_CODE = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+\.text\$([0-9a-f]{8})\s+CODE\s*$', re.I)


def code_keys(img, mapfile):
    """[(original address, relink address, bytes)] of every keyed code piece (.text$<address>, by the map's section
    lines), sorted: where each piece of the original's code stands in the relink."""
    out = []
    with open(mapfile, encoding='latin-1') as f:
        for line in f:
            m = KEYED_CODE.match(line)
            if m and 0 < int(m.group(1), 16) <= len(img.sections):
                r = img.base + img.sections[int(m.group(1), 16) - 1]['rva'] + int(m.group(2), 16)
                out.append((int(m.group(4), 16), r, int(m.group(3), 16)))
    return sorted(out)


def base_relocations(img):
    """Every HIGHLOW base relocation of an image (the VA of the patched dword), in the table's order."""
    out = []
    rva, size = img.dir('BASERELOC')
    end = rva + size
    while rva < end:
        page, block = struct.unpack_from('<II', img.data, img.off(rva))
        if block < 8:
            break
        for i in range((block - 8) // 2):
            e, = struct.unpack_from('<H', img.data, img.off(rva) + 8 + 2 * i)
            if e >> 12 == 3:
                out.append(img.base + page + (e & 0xfff))
        rva += block
    return out


def alignment_references(new, old, mapfile, changed=()):
    """Stage 3c1 (the manager's gate after launch 113, exit 3 like rva0's): the relink keeps the original's data
    alignment. Every packed SSE instruction of .text with an absolute operand (a relocated disp32, [disp32] or
    [disp32 + index * scale]) whose target is 16-byte aligned in the original addresses a 16-aligned target in the
    relink: the site is the original's site in the relink, and the relink's target is its dword there (launch 113:
    hkRotation::set's movaps at 0x00cb2da9 and 0x00cb2dd6 and xorps at 0x00cb2dea read constants of an island keyed
    with alignment 8 while the layout around it stood off its original addresses, and the game faulted at 1.98 s). And
    every keyed piece of .rdata's groups (.rdata$G, .rdata$r, .xdata$x, by the map's section lines) stands at its
    original address modulo 16, or at the original address itself; since stage 3d every keyed piece of .data and .tls
    too (.data$G, .bss$G, .tls$G: a misaligned SSE store into writable data faults as the load of launch 113 did), each
    by its own image section. In the unmodified build .text is at the original addresses, so a site is where the
    original has it; in a modified build the code after a changed function stands off its original address (the rule
    for a modified build, 2), so a site is found through the code keys (its piece's relink address plus its offset in
    the piece), and a site inside a changed function (changed: their original addresses) is not the original's
    instruction there and is not checked."""
    text = next(s for s in old.sections if s['name'] == '.text')
    lo, hi = old.base + text['rva'], old.base + text['rva'] + text['vsize']
    keys = code_keys(new, mapfile)
    starts = [k[0] for k in keys]

    def u32(img, va):
        return struct.unpack_from('<I', img.data, img.off(va - img.base))[0]

    def relink_site(s):
        """(the site in the relink, or None inside a changed function; whether a key was found for it)"""
        i = bisect.bisect_right(starts, s) - 1
        if i >= 0 and keys[i][0] <= s < keys[i][0] + keys[i][2]:
            return (None if keys[i][0] in changed else keys[i][1] + s - keys[i][0]), True
        return s, False
    sse, bad, moved, in_changed, through_key = 0, [], 0, 0, 0
    for s in base_relocations(old):
        if not lo + 6 <= s < hi:
            continue
        for back, form in ((1, 'disp32'), (2, 'disp32+index')):
            b = old.data[old.off(s - old.base) - back - 3:old.off(s - old.base)]
            modrm = b[3]
            if form == 'disp32' and modrm & 0xc7 != 0x05:
                continue
            if form == 'disp32+index' and (modrm & 0xc7 != 0x04 or b[4] & 0x07 != 0x05):
                continue
            if b[1] != 0x0f or b[0] in (0xf2, 0xf3):
                continue
            if not (b[2] in SSE_ALIGNED_66 if b[0] == 0x66 else b[2] in SSE_ALIGNED):
                continue
            t0 = u32(old, s)
            if t0 % 16:
                continue
            s1, found = relink_site(s)
            if s1 is None:
                in_changed += 1
                break
            sse += 1
            moved += s1 != s
            through_key += found
            t1 = u32(new, s1)
            if t1 % 16:
                bad.append('0x%08x: the original 0x%08x, the relink 0x%08x' % (s, t0, t1))
            break
    keyed, off16, at = collections.Counter(), [], collections.Counter()
    with open(mapfile, encoding='latin-1') as f:
        for line in f:
            m = KEYED_DATA.match(line)
            if not m:
                continue
            n = int(m.group(1), 16)
            if not 0 < n <= len(new.sections):
                continue
            sec = new.sections[n - 1]['name']
            a = int(m.group(5), 16)
            r = new.base + new.sections[n - 1]['rva'] + int(m.group(2), 16)
            keyed[sec] += 1
            at[sec] += r == a
            if (r - a) % 16:
                off16.append('%s%s at 0x%08x' % (m.group(4), m.group(5), r))
    return dict(ok=not bad and not off16, sse_operands=sse, sse_misaligned=len(bad), sse_examples=bad[:8],
                sse_sites_off_their_original_address=moved, sse_sites_in_a_changed_function=in_changed,
                sse_sites_found_through_a_key=through_key,
                keyed_pieces=sum(keyed.values()), at_the_original_address=sum(at.values()),
                keyed_pieces_by_section=dict(keyed), at_the_original_address_by_section=dict(at),
                off_the_original_modulo_16=len(off16), off16_examples=off16[:8])


def placeholder_references(img, symbols, placeholders):
    """Stage 3b1's placeholders (INT3 where stage 3b2's code goes, code.obj's ?fnvph_<address>@@) are never reached: no
    base relocation's target and no rel32 call or jump target lies inside one. The rel32 fields come from decoding the
    image's .text from each symbol the map places there to the next (tools/x86_len.py; a base relocation at an
    instruction boundary is a jump table, where decoding stops, and so does an opcode it does not know)."""
    from gen_code import placeholder_name
    from x86_len import decode_one
    if not placeholders:
        return dict(placeholders=0, of=0, ok=True)
    spans = sorted((symbols[placeholder_name(s)][0], symbols[placeholder_name(s)][0] + e - s)
                   for s, e, what in placeholders if placeholder_name(s) in symbols)
    starts = [x[0] for x in spans]

    def inside(v):
        i = bisect.bisect_right(starts, v) - 1
        return i >= 0 and spans[i][0] <= v < spans[i][1]
    base = img.base
    rva, size = img.dir('BASERELOC')
    end, sites = rva + size, []
    while rva < end:
        page, block = struct.unpack_from('<II', img.data, img.off(rva))
        if block < 8:
            break
        sites += [base + page + (e & 0xfff) for e in struct.unpack_from('<%dH' % ((block - 8) // 2), img.data,
                                                                          img.off(rva) + 8) if e >> 12 == 3]
        rva += block
    relocs = ['0x%08x' % s for s in sites if inside(struct.unpack_from('<I', img.data, img.off(s - base))[0])]
    text = next(s for s in img.sections if s['name'] == '.text')
    lo, n_text = base + text['rva'], min(text['vsize'], text['rawsize'])
    raw = img.data[text['rawptr']:text['rawptr'] + n_text]
    site_set = set(sites)
    code = sorted({a for a, o in symbols.values() if lo <= a < lo + n_text and not inside(a)})
    rel, decoded = [], 0
    for a, b in zip(code, code[1:] + [lo + n_text]):
        i = a - lo
        while i < b - lo:
            if lo + i in site_set:
                break
            try:
                k, br = decode_one(raw, i)
            except DecodeError:
                break
            if br and br[1] == 4:
                f = i + br[0]
                if inside(lo + i + k + int.from_bytes(raw[f:f + 4], 'little', signed=True)):
                    rel.append('0x%08x' % (lo + i))
            i += k
            decoded += k
    return dict(placeholders=len(spans), of=len(placeholders), base_relocations_into=len(relocs), rel32_into=len(rel),
                bytes_decoded=decoded, examples=(relocs + rel)[:8],
                ok=len(spans) == len(placeholders) and not relocs and not rel)


def rva0_references(img, symbols):
    """The gate against stage 3a's first finding: link.exe resolves a name to the first definition it reads, one in an
    IMAGE_SCN_LNK_REMOVE section too, and binds its references to RVA 0 without a word (k1: 1,428 fixups into the
    header page, call sites to the image base). Counted in the image: base relocations whose target lies in the
    header page, apart from the runtime's own (__ImageBase: ___tmainCRTStartup's check of the managed header,
    __IsNonwritableInCurrentImage; the original has 10), and rel32 calls and jumps whose target is the image base."""
    base = img.base
    hdr = int(img.optional_header['size_of_headers'], 16)
    rva, size = img.dir('BASERELOC')
    end, sites = rva + size, []
    while rva < end:
        page, block = struct.unpack_from('<II', img.data, img.off(rva))
        if block < 8:
            break
        o = img.off(rva) + 8
        sites += [base + page + (e & 0xfff) for e in struct.unpack_from('<%dH' % ((block - 8) // 2), img.data, o)
                  if e >> 12 == 3]
        rva += block
    where = sorted((a, o) for a, o in symbols.values())
    starts = [a for a, o in where]
    runtime, other = [], []
    for s in sites:
        v, = struct.unpack_from('<I', img.data, img.off(s - base))
        if base <= v < base + hdr:
            i = bisect.bisect_right(starts, s) - 1
            obj = where[i][1] if i >= 0 else ''
            (runtime if ':' in obj else other).append('0x%08x -> 0x%08x (%s)' % (s, v, obj))
    text = next(s for s in img.sections if s['name'] == '.text')
    lo = base + text['rva']
    raw = img.data[text['rawptr']:text['rawptr'] + min(text['vsize'], text['rawsize'])]
    rel = []
    for pat, n in ((b'[\xe8\xe9]', 1), (b'\x0f[\x80-\x8f]', 2)):
        for m in re.finditer(pat, raw):
            i = m.start()
            if i + n + 4 <= len(raw) and struct.unpack_from('<i', raw, i + n)[0] == base - (lo + i + n + 4):
                rel.append('0x%08x' % (lo + i))
    return dict(fixups_into_the_headers_from_runtime_code=len(runtime), fixups_into_the_headers_elsewhere=len(other),
                rel32_to_the_image_base=len(rel), examples=(other + rel)[:8], ok=not other and not rel)


def extract_runtime_members(msvc_root, scope, rt_dir):
    """Milestone 3, stage 3b2: the original's runtime members, the inventory's library_members (303 of libcmt, 15 of
    libcpmt), copied byte for byte out of your own SP1 libraries into rt_dir/<library>/<member> (your toolchain's
    code: nothing of it is shipped or committed). Returns ([(label, path relative to rt_dir)] in the inventory's
    order, {(label, section number): original address}): every library placement of the inventory, found in its
    member by an external name the section defines, or, for a section that defines none (the inventory names it
    '(<section name> #<number>)': 98 funclets and initialiser pieces), by its own section number. Each placement's
    section name and size are the inventory's, or the libraries are not the ones the inventory was made from. A third
    result, {(label, section number): [labels]}, is the inventory's aliases of a placement: other members that hold a
    section of the same bytes (plan_runtime_members decides which copy the original's code reaches); a fourth, every
    member of both libraries by label ({label: [bytes]}), for the data-only members (add_data_only_members)."""
    found = {}
    for rel in RUNTIME_MEMBER_LIBS:
        lib = os.path.basename(rel)
        ar = coff_lib.Archive(os.path.join(msvc_root, rel))
        for name, start, size in ar.members:
            label = '%s(%s)' % (lib, coff_lib.basename(name).lower())
            found.setdefault(label, []).append(ar.data[start:start + size])
    members, objs = [], {}
    if os.path.isdir(rt_dir):
        shutil.rmtree(rt_dir)
    for m in scope['library_members']:
        label = m['member'].lower()
        copies = found.get(label, [])
        if len(copies) != 1:
            raise SystemExit('link.py: %s is %s in your libraries (the inventory needs exactly one)'
                             % (m['member'], 'missing' if not copies else 'there %d times' % len(copies)))
        lib, base = label[:-1].split('(', 1)
        rel = '%s/%s' % (lib.replace('.lib', ''), base)
        os.makedirs(os.path.join(rt_dir, os.path.dirname(rel)), exist_ok=True)
        with open(os.path.join(rt_dir, rel), 'wb') as f:
            f.write(copies[0])
        members.append((label, rel))
        objs[label] = coff_lib.CoffObject(copies[0], label)
    places, aliases = {}, {}
    for it in scope['items']:
        if it['cls'] != 'library':
            continue
        label = it['provider'].lower()
        obj = objs.get(label)
        if obj is None:
            raise SystemExit('link.py: the inventory places %s, which is not among its library_members' % label)
        m = UNNAMED_PLACE.match(it['names'][0])
        if m:
            secs = {int(m.group(2))}
        else:
            secs = {s.section for n in it['names'] for s in obj.by_name.get(n, ()) if s.section > 0 and s.storage == 2}
        sec = obj.sections[secs.pop()] if len(secs) == 1 else None
        if sec is None or sec.name != it['section'] or len(sec.data) != int(it['end'], 16) - int(it['start'], 16):
            raise SystemExit('link.py: the inventory\'s %s %s at %s is not a section of your %s: re-run '
                             'tools/out_of_scope.py' % (it['section'], it['names'][0], it['start'], label))
        places[(label, sec.index)] = int(it['start'], 16)
        if it.get('aliases'):
            aliases[(label, sec.index)] = [a.lower() for a in it['aliases']]
    return members, places, aliases, found


def library_loads(text):
    """/VERBOSE:LIB's record of the library search: [(library path, member, the name that pulled it, the object that
    referenced it)] for every member link.exe loaded from a library, import libraries included."""
    out, lib, found, ref = [], None, None, None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith('Searching ') and s.endswith(':'):
            lib = s[len('Searching '):-1]
        elif s.startswith('Found '):
            found, ref = s[len('Found '):], None
        elif s.startswith('Referenced in '):
            ref = s[len('Referenced in '):]
        elif s.startswith('Loaded ') and lib:
            out.append((lib, s[len('Loaded '):], found, ref))
    return out


def write_aliases(pairs, path):
    """aliases.obj: one COFF weak external (search alias) per (name, definition) -- the linker uses the definition only
    where nothing defines the name -- and the absolute symbol ORPHAN unused references are renamed to."""
    w = CoffWriter()
    w.symbol('@feat.00', 1, SYM_ABSOLUTE, 0, 3)
    w.symbol(ORPHAN, 0, SYM_ABSOLUTE, 0, 2)
    for name, target in pairs:
        w.symbol(name, 0, 0, 0x20, WEAK_EXTERNAL, struct.pack('<II', w.external(target), SEARCH_ALIAS) + bytes(10))
    w.write(path)
    return path


def write_order_object(path, readonly=False):
    """A3 pass 3: order.obj, first on the line of a link that keys a contribution into .fnvx or .fnvd. link.exe creates
    .text, .rdata and .data first whatever the input order, then every other image section in the order the line first
    names it, .rsrc and .reloc last (the section-ordering experiment, docs/a3_linker_pass3.md): CONST is first named by
    globals.obj, after every object, so a changed object's .fnvx piece would land before .tls and CONST and move them by
    pages. This object names .tls, CONST, .fnvx and .fnvd, in that order, with empty contributions aligned 1: measured,
    they change no address or size, and a name with nothing else in it makes no image section. No byte, no symbol but
    @feat.00 (counted in the Rich header's record of objects without @comp.id, as code.obj and globals.obj are)."""
    w = CoffWriter()
    w.symbol('@feat.00', 1, SYM_ABSOLUTE, 0, 3)
    for name, flags in ORDER_SECTIONS + (((READONLY_SECTION, READONLY_FLAGS),) if readonly else ()):
        w.section(name, flags & ~SCN_ALIGN_MASK | SCN_ALIGN_1, bytearray(), 0)   # (A3 pass 4: .fnvr when used)
    w.write(path)
    return path


def runtime_definitions(msvc_root):
    """{name: [(member, COMDAT selection or 0)]} for every public definition of the runtime libraries, and
    {member: names it defines}."""
    defs, names = collections.defaultdict(list), collections.defaultdict(set)
    for rel in RUNTIME_LIBS:
        lib = os.path.basename(rel)
        for member, obj in coff_lib.Archive(os.path.join(msvc_root, rel)).objects():
            label = '%s(%s)' % (lib, coff_lib.basename(member))
            for s in obj.symbols.values():
                if s.storage == 2 and s.section > 0:
                    sec = obj.sections[s.section]
                    defs[s.name].append((label, sec.comdat_selection if sec.is_comdat else 0))
                    names[label].add(s.name)
    return defs, names


def library_references(msvc_root):
    """Every name a member of the runtime libraries references: object definitions of those must stay reachable."""
    names = set()
    for rel in RUNTIME_LIBS:
        for member, obj in coff_lib.Archive(os.path.join(msvc_root, rel)).objects():
            for s in obj.symbols.values():
                if s.storage == 2 and s.section == 0:
                    names.add(s.name)
    return names


def referenced_names(L):
    """Undefined external names the kept sections of the objects reference, after the planned edits."""
    names = set()
    for obj in L.objs:
        for sec in obj.coff.sections[1:]:
            if sec.index in obj.drop or sec.index in obj.remove or sec.flags & SKIP_SECTION or \
                    sec.name.startswith('.debug$'):
                continue
            for n in range(len(sec.relocs)):
                if n in obj.drop_rel.get(sec.index, ()):
                    continue
                si, _ = obj.target(sec.index, n)
                if obj.storage_of(si) == 2 and obj.section_of(si) == 0:
                    names.add(obj.name_of(si))
    return names


def plan_aliases(L, referenced, defs, provided_by_globals):
    """Weak externals for undefined names every unit binds to one address: name -> the owner's name there."""
    aliases = {}
    for name in sorted(referenced):
        if (name in defs or name in L.sv.libdefs or name in provided_by_globals or name.startswith('__imp_')
                or GENERATED.match(name)):
            continue
        a = L.global_addr.get(name)
        if a is None:
            continue
        c = L.canon(a, code_only=L.sv.region(a) == 'text', dry=True)
        if c and c[1] == 0 and c[0] != name:
            aliases[name] = c[0]
    return aliases


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--step', choices=STEPS, default='final')
    ap.add_argument('--objs', default=TOOLCHAIN + '/obj')
    ap.add_argument('--plain-objs', default=TOOLCHAIN + '/obj',
                    help="A3 pass 3 (rules b and 3): the objects of the same recipe without a modified build's patches, the "
                         "kit's plain obj folder, read only: a named data item whose bytes or extent differ from the "
                         "same unit's plain object is a change of the build; one equal to it is the decomp's own "
                         "difference, left as it is. --objs the same folder: nothing is changed (the plain build)")
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--msvc-root', default=os.environ.get('FNV_MSVC9_ROOT', TOOLCHAIN + '/sp1'))
    ap.add_argument('--game', default=GAME, help='your game folder: the export name tables of the DLLs the game ships '
                                                 '(%s) give their imports\' hints (stage 3c2)' % ', '.join(GAME_DLLS))
    ap.add_argument('--system-dlls', default=SYSTEM_DLLS,
                    help="Windows' 32-bit system folder: d3dx9_38's and dinput8's export name tables give their imports' "
                         'hints (stage 3c2)')
    ap.add_argument('--hints-without-source', action='store_true',
                    help="where a DLL of the hints is not found, write 0 for its imports' hints and go on (counted in "
                         'tools/out/link.json, imports, hints_without_a_source; the checkpoint then differs) instead of '
                         'stopping')
    ap.add_argument('--out-dir', default=TOOLCHAIN + '/link')
    ap.add_argument('--report', default=os.path.join(ROOT, 'tools', 'out', 'link.json'))
    ap.add_argument('--manifest', default=os.path.join(ROOT, 'tools', 'out', 'code_islands.json'))
    ap.add_argument('--pdb', action='store_true', help='also write a PDB (/DEBUG; the /OPT stays NOREF,NOICF); the '
                                                         'final step does by default since stage 3c1')
    ap.add_argument('--no-debug', dest='debug', action='store_false',
                    help='milestone 3, stage 3c1: link without /DEBUG (no debug directory, no CodeView record, no PDB)')
    ap.add_argument('--no-original-rtti', action='store_true',
                    help="keep the decomp's RTTI hierarchies (to measure them with tools/rtti_classes.py)")
    ap.add_argument('--no-link', action='store_true', help='plan and write the inputs, do not run link.exe')
    ap.add_argument('--placement', choices=('append', 'grow'), default='append',
                    help="a modified build's changed and new pieces (A3; docs/a3_linker_pass2.md). append, the default: a "
                         "changed function's new code after every original piece of .text, its original extent held "
                         "by a jmp to it, new pieces after every original piece of their group, so every original piece "
                         "keeps its address (NVSE and address-hooking plugins need that); refused where the appended "
                         "pieces pass a section's slack, or would move .bss. grow: a changed function grows in place "
                         "and moves what follows it. The unmodified build has neither: both give the plain relink")
    ap.add_argument('--appended-section', choices=('auto', 'always', 'never'), default='auto',
                    help="A3 pass 3 (docs/a3_linker_pass3.md): where a modified build's appended code goes under append, "
                         "and whether new initialised writable data has a place under either policy. auto, the default: "
                         ".text's slack while all of the appended code fits there, else all of it in a new image section "
                         ".fnvx after CONST (executable initialised data), which moves only .rsrc and .reloc; new "
                         "initialised writable data in .fnvd after it. always: .fnvx whenever there is appended code. "
                         "never: no new image section; past the slack, and for new initialised writable data, a refusal "
                         "with the numbers. The unmodified build has no appended piece: every value gives the plain "
                         "relink")
    ap.add_argument('--in-place', choices=('auto', 'never'), default='auto',
                    help="A3 pass 4 (docs/a3_linker_pass4.md, Part B): a changed function of the original's shape (its "
                         "size, its instruction boundaries and heads, the differences in displacement, immediate and "
                         "branch fields only) stays at its address, and so does its EH where every piece of it is "
                         "verified or of the original's shape: no hold, nothing appended. auto, the default; never: "
                         "append and hold every changed function (pass 3's behaviour). The unmodified build has no "
                         "changed function: both give the plain relink")
    ap.add_argument('--no-placeholders', dest='placeholders', action='store_false',
                    help='milestone 3, stage 3b1: leave out the INT3 placeholders keyed at the original addresses of the '
                         'code stage 3b2 provides (the runtime, import thunks, NVAPI\'s stubs, DirectInput\'s data), which '
                         'keep every keyed piece at its original address plus K (to measure their effect)')
    args = ap.parse_args()
    out_dir = os.path.abspath(args.out_dir)
    if os.path.normcase(out_dir).startswith(os.path.normcase(ROOT)):
        raise SystemExit('link.py: the outputs hold bytes of your game; choose an --out-dir outside the repository')
    os.makedirs(out_dir, exist_ok=True)
    L = Linker(args)
    L.objs_by_oid = {o.oid: o for o in L.objs}
    level = L.level
    gl = L.generator
    result = collections.OrderedDict(step=args.step, objects=len(L.objs))

    # 1. one definition per name
    if level >= 1:
        result['duplicates'] = dict(L.plan_duplicates())
        L.log('duplicates: %s' % result['duplicates'])
    L.index_owners()
    L.members = []
    if level >= 4:      # 3b2: the original's runtime members from your libraries, as objects of their own
        result['runtime members'] = L.load_runtime_members(os.path.join(out_dir, 'rt'))
        L.log('runtime members: %s' % result['runtime members'])
    # 2-3. every relocation bound by address; code from the image and the initialiser table
    if level >= 2:
        result['placement'] = dict(L.place_sections())
        L.log('placement: %s [%.0fs]' % (result['placement'], time.time() - L.t0))
        result['placement']['changed functions'] = L.changed_functions     # (a modified build's; none in the plain)
        result['placement']['changed functions: the survey'] = L.survey_changed
        result['placement']['policy'] = args.placement      # (the build's placement policy: append or grow)
        result['placement']['changed functions: their EH (rule a)'] = dict(L.plan_changed_eh(), rows=L.changed_eh)
        result['placement']['changed data items (rule b)'] = L.changed_data_pieces
        result['placement']['changed in place (Part B)'] = list(L.in_place.values())
        result['placement']['in place declined (Part B)'] = L.in_place_declined
        result['placement']['the EH gate (K6)'] = dict(L.plan_eh_gate(), refused=L.eh_refused, debt=L.eh_debt)
        L.log('the EH gate (K6): %s' % {k: v for k, v in result['placement']['the EH gate (K6)'].items()
                                        if k not in ('refused', 'debt')})
        result['placement']['copies of listed functions (K4)'] = dict(L.plan_copies(), rows=L.copy_rows[:300],
                                                                       refused=L.copies_refused)
    if level >= 3:
        result['code'] = dict(L.plan_code())
        L.log('code: %s' % result['code'])
    if level >= 2:
        result['thread-local'] = dict(L.plan_tls())
        L.log('thread-local: %s' % result['thread-local'])
        result['fields'] = dict(L.plan_fields())
        L.log('fields: %s' % result['fields'])
        result['bindings'] = dict(L.plan_bindings())
        result['changed literals (rule 1)'] = getattr(L, 'changed_literal_rows', [])   # (a modified build's; none plain)
        result['locators'] = dict(L.redirect_locators())
        result['locator slots'] = dict(L.bind_locator_slots())
        L.log('locator slots: %s' % result['locator slots'])
        result['descriptors'] = dict(L.redirect_descriptors())
        # (A3 pass 4, the binding rule: a changed piece's references bound as its plain piece's sites in the image)
        result['bindings as the plain piece'] = dict(L.bind_as_plain(), rows=L.binding_rows[:400])
        L.log('bindings as the plain piece: %s' % {k: v for k, v in result['bindings as the plain piece'].items()
                                                   if k != 'rows'})
        L.log('bindings: %s [%.0fs]' % (result['bindings'], time.time() - L.t0))
        L.log('descriptors: %s' % result['descriptors'])
        result['layout'] = dict(L.plan_layout())
        L.log('layout: %s' % result['layout'])
        result['thread-local sections'] = dict(L.finish_tls())
        L.log('thread-local sections: %s' % result['thread-local sections'])
        if level >= 4:      # (stage 3c1: one storage per original address of a literal, before the kept set)
            result['literal addresses'] = dict(L.plan_literal_addresses())
            L.log('literal addresses: %s' % result['literal addresses'])
            result['literal addresses']['rows'] = getattr(L, 'literal_rows', [])[:400]
    provided_by_globals = {r['name'] for r in gl.rows if r['kind'] == 'data' and r['resolution'] in (
        'storage', 'absolute', 'placeholder')} | set(gl.aliases)
    defs = L.definitions()
    referenced = referenced_names(L)
    if level >= 1:
        aliases = plan_aliases(L, referenced, defs, provided_by_globals)
    else:   # baseline: tools/link_check.py --alias-functions
        aliases = {r['name']: r['target'] for r in L.rows if r['kind'] == 'function' and r.get('target')
                   and r['resolution'] in ('alias', 'library', 'import-thunk')}
    # 4. the kept set, then the generated objects. A kept set decided before generation can remove a definition the
    # final generated data points at (a type descriptor, say): then that name becomes a root and it is decided again.
    if level >= 4:
        winmain = L.canon(0x0086a850, code_only=True)
        aliases[WINMAIN] = winmain[0]
        lib_refs = library_references(args.msvc_root)
    extra_roots = set()
    for attempt in range(1, 5):
        if level >= 4:
            if attempt > 1:
                L.undo_kept_set()
            gl.code_targets = {}
            gl.build()
            gl.emit(os.path.join(out_dir, 'globals.preliminary.obj'))
            with open(os.path.join(out_dir, 'globals.preliminary.obj'), 'rb') as f:
                pre = coff_lib.CoffObject(f.read(), 'globals')
            generated_refs = {s.name for s in pre.symbols.values() if s.storage == 2 and s.section == 0}
            roots = set(aliases.values()) | {WINMAIN} | generated_refs | extra_roots
            result['kept set'] = dict(L.plan_kept_set(roots, aliases, lib_refs))
            L.log('kept set: %s [%.0fs]' % (result['kept set'], time.time() - L.t0))
            referenced = referenced_names(L)
            aliases = plan_aliases(L, referenced, defs, provided_by_globals)
            aliases[WINMAIN] = winmain[0]
        # realize the generated code and storage that kept sections and aliases still name
        result['realized'] = L.realize(referenced | set(aliases.values()))
        rounds, identity = 0, level < 4
        while True:     # islands point at data and code; generated data points at code only islands provide
            rounds += 1
            if L.islands is not None:
                L.islands.close()
                for a in sorted(L.islands.data_needs):
                    L.canon(a)
            gl.code_targets = {}
            gl.build()
            gstats = gl.emit(os.path.join(out_dir, 'globals.obj'))
            if L.islands is not None and not L.islands.pending and not identity:
                # once everything that references code has said what it needs: the original's code nothing
                # references and nothing provides (stage 3b1), then a round more for what those islands need
                result['identity islands'] = dict(L.identity_islands())
                identity = True
            if L.islands is None or not L.islands.pending or rounds > 8:
                break
        compared, relocs, symbols, bad = gl.verify(os.path.join(out_dir, 'globals.obj'))
        if bad:
            raise SystemExit('globals.obj does not reproduce the image (%d differences)' % bad)
        result['globals'] = dict(islands=len(gl.islands), storage_names=len(gl.storage), added_names=len(gl.extra),
                                 relocations=gstats['relocations'], verified_bytes=compared, rounds=rounds)
        generated = [os.path.join(out_dir, 'globals.obj')]
        if L.islands is not None:
            cstats = L.islands.emit(os.path.join(out_dir, 'code.obj'), getattr(L, 'init_table', None), L.thunks,
                                    L.placeholder_spans() if args.placeholders else ())
            result['code_islands'] = dict(cstats, refused=len(L.islands.refused), unresolved=len(L.islands.unresolved))
            generated.append(os.path.join(out_dir, 'code.obj'))
        elif L.thunks:      # before the code step, code.obj holds only the runtime-name thunks
            cstats = CodeIslands(L.sv, lambda v: None, lambda v: None).emit(os.path.join(out_dir, 'code.obj'), None,
                                                                           L.thunks)
            result['code_islands'] = dict(cstats)
            generated.append(os.path.join(out_dir, 'code.obj'))
        if level < 4:
            break
        gen_refs = set()
        for p in generated:
            with open(p, 'rb') as f:
                g = coff_lib.CoffObject(f.read(), p)
            gen_refs |= {s.name for s in g.symbols.values() if s.storage == 2 and s.section == 0}
        bad_prune = L.removed_but_used(gen_refs | set(aliases.values()), aliases)
        result['removed_but_used'] = len(bad_prune)
        result['kept_set_attempts'] = attempt
        if not bad_prune:
            break
        L.log('generated objects use %d removed definitions (%s): deciding the kept set again with them as roots'
              % (len(bad_prune), ', '.join(bad_prune[:3])))
        extra_roots |= set(bad_prune)
    else:
        raise SystemExit('link.py: the generated objects still use removed definitions: %s' % bad_prune[:5])
    def write_manifest(cstats):
        with open(args.manifest, 'w', encoding='utf-8') as f:
            json.dump(dict(note='tools/link.py: code copied from the owner\'s image into code.obj (debt: each range '
                                'should become source). Addresses and names only; gitignored.',
                           summary=dict(cstats), islands=L.islands.manifest(),
                           placeholders=[dict(start=hx(s), end=hx(e), bytes=e - s, what=w)
                                         for s, e, w in getattr(L.islands, 'placeholders', [])],
                           refused={hx(k): v for k, v in L.islands.refused.items()},
                           unresolved=L.islands.unresolved, thunks=[[n, t[0]] for n, t in L.thunks]), f, indent=1)
    if L.islands is not None:
        write_manifest(cstats)
    with open(os.path.join(ROOT, 'tools', 'out', 'link_globals_map.json'), 'w', encoding='utf-8') as f:
        json.dump(dict(note='tools/link.py: the data islands of globals.obj as linked (addresses and names only; '
                            'gitignored).', islands=[dict(start=hx(i['start']), end=hx(i['end']), kind=i['kind'],
                                                          origin=sorted(i['origins'])) for i in gl.islands],
                       symbols=gl.symbols, added=sorted(gl.extra.values()),
                       code_targets={k: hx(v) for k, v in gl.code_targets.items()}), f, indent=0)
    # what the link provides besides the objects
    provided = set(aliases) | provided_by_globals | set(gl.extra.values()) | set(L.sv.libdefs)
    for d in L.sv.missing_imports().values():
        for s, _ in d:
            provided |= {s, '__imp_' + s}
    if L.islands is not None:
        provided |= getattr(L.islands, "defined", set())
    if level >= 4:
        generated_names = provided_by_globals | set(gl.extra.values()) | set(getattr(L.islands, 'defined', set())) | \
            {n for n, t in L.thunks}
        result['restored'] = L.restore_dead_pieces(generated_names, aliases)
        L.log('dead pieces of kept sections: %s' % result['restored'])
        result['dead-piece relocations left deleted, by what they name'] = dict(L.dead_left.most_common())
        result['read-only data shorter than the original\'s item: the original\'s copy'] = dict(
            items=len(L.short_items), bytes_of_the_original=sum(e for n, s, e in L.short_items.values()),
            addresses={hx(a): '%s: %d of %d bytes' % v for a, v in sorted(L.short_items.items())})
        result['names globals.obj stores, at an address another storage owns'] = dict(L.owner_moves.most_common(60))
        result['literals the runtime holds under another name'] = dict(
            names={n: r for n, r in sorted(L.literal_to_runtime.items())}, definitions_given_way=L.gave_way,
            a14_aliases_retargeted=L.gave_aliases)
        census, without = L.kept_census()
        L.kept_without = without
        result['kept set census'] = census
        result['kept sections without an original address'] = dict(collections.Counter(
            '%s %s %s' % (w['kind'], '.text$x' if w['section'].startswith('.text$x') else 'outside .text$x', w['cls'])
            for w in without))
        with open(os.path.join(ROOT, 'tools', 'out', 'link_places.json'), 'w', encoding='utf-8') as f:
            json.dump(dict(note='tools/link.py: the symbols of kept object sections whose original address link.py '
                                'knows (a verified place, a literal kept as the original\'s bytes), by object file '
                                'name, and the listed addresses it gives to the runtime library, for '
                                'tools/layout_diff.py. Addresses and names only; gitignored.',
                           objects=L.places_record(),
                           library_twins={hx(a): n for a, n in sorted(L.lib_twin.items())}), f, indent=0)
        # 6. the keys: every kept code section named by its original address (milestone 3, stage 3b1)
        result['keys'] = dict(L.plan_keys())
        L.log('keys: %s' % result['keys'])
        # 7. the runtime's members: their kept set and keys (milestone 3, stage 3b2)
        result['runtime members kept set'] = dict(L.plan_runtime_members(aliases, generated))
        L.log('runtime members kept set: %s' % result['runtime members kept set'])
        for k, rows in sorted(L.member_rows.items()):
            L.log('  %s: %d, e.g. %s' % (k, len(rows), rows[:3]))
        # 7a. (A3 pass 3) where the appended code goes, once every .text$~ key is known: .text's slack or .fnvx
        result['appended section'] = L.plan_appended_section()
        L.log('appended section: %s' % result['appended section'])
        # 7b. (stage 3c1, the manager's G1 answer) the runtime members' placed read-only data owns its addresses
        # (data_shapes), and every hole of .rdata's keyed groups is held (Globals.hole_starts, the G1 rows): the
        # islands are built once more, around the members' pieces and with the holes' storage, so that nothing in
        # G, r and x stands off its original address (zero displacement)
        L.member_owner_bases = L.member_data_bases()
        L.hold_holes = True
        # 7c. (stage 3d) the runtime members' writable data at the base the placed code's pointers give, owning its
        # addresses (data_shapes), the COMMON variables at theirs (globals.obj's storage), and every hole of .data and
        # .bss held, so that the writable data stands at its original addresses too
        L.member_writable, commons, wstats = L.member_writable_bases()
        result['writable runtime data (stage 3d)'] = dict(wstats)
        result['COMMON variables (stage 3d)'] = dict(L.plan_common(commons))
        result['writable runtime data (stage 3d)']['rows'] = {k: v[:300] for k, v in
                                                             sorted(L.member_writable_rows.items())}
        L.log('writable runtime data: %s; COMMON: %s' % (dict(wstats), result['COMMON variables (stage 3d)']))
        L.hold_writable_holes = True
        code_added = False
        for again in range(1, 6):
            gl.code_targets = {}
            gl.build()
            if L.islands is None or not L.islands.pending:
                break
            code_added = True           # (islands of the holes point at code no island provides yet)
            L.islands.close()
            for a in sorted(L.islands.data_needs):
                L.canon(a)
        # (written once here as the rounds above write it: the islands' pointers name the owned pieces they reach,
        # and plan_data_keys defines those names, owned_names)
        gl.emit(os.path.join(out_dir, 'globals.obj'))
        if code_added:
            cstats = L.islands.emit(os.path.join(out_dir, 'code.obj'), getattr(L, 'init_table', None), L.thunks,
                                    L.placeholder_spans() if args.placeholders else ())
            result['code_islands'] = dict(cstats, refused=len(L.islands.refused), unresolved=len(L.islands.unresolved))
            write_manifest(cstats)
        result['islands built again (stage 3c1)'] = dict(
            builds=again, islands=len(gl.islands), code_islands_added=code_added,
            member_pieces=len(L.member_owner_bases), member_unique_matches=len(getattr(L, 'member_unique_matches', {})),
            hole_rows=dict(collections.Counter(getattr(gl, 'hole_rows', {}).values())))
        L.log('islands built again: %s' % result['islands built again (stage 3c1)'])
        # 8. the data keys: every kept read-only data piece named by its original address with its group's prefix
        # (milestone 3, stage 3c1); globals.obj written again with its islands' keys (the islands are the same)
        L.code_obj_path = os.path.join(out_dir, 'code.obj')
        result['data keys'] = dict(L.plan_data_keys())
        L.log('data keys: %s' % result['data keys'])
        # 8a. (A3 pass 4) where new read-only and uninitialised data go: their slack, or .fnvr and .fnvu
        result['appended data'] = L.plan_appended_data()
        L.log('appended data: %s' % result['appended data'])
        # (A3 pass 3: a new initialised writable piece refused under --appended-section never is reported with the
        # appended layout's refusal at step 9, so that one message gives every refusal's numbers)
        # (stage 3d, gate G1: the writable contributions by group and source, and the placeholders' two counts)
        # (stage 3d, the manager's D1: no placeholder nothing kept references. tools/gen_globals.py gave every name
        # only code the recipe does not place referenced zero storage after all .bss, so that the baseline linked;
        # since stage 3a's kept set none of that code is linked, and the block only made .data longer than the
        # original's and moved .tls and CONST)
        result['placeholders (stage 3d)'] = L.placeholder_census()
        used_ph = set(result['placeholders (stage 3d)']['referenced_names']) | \
            ((set(aliases.values()) | set(gl.aliases.values())) & set(gl.placeholders))
        with open(os.path.join(out_dir, 'code.obj'), 'rb') as f:
            cobj = coff_lib.CoffObject(f.read(), 'code')
        used_ph |= {s.name for s in cobj.symbols.values() if s.storage == 2 and s.section == 0} & set(gl.placeholders)
        result['placeholders (stage 3d)']['dropped'] = len([n for n in gl.placeholders if n not in used_ph])
        gl.placeholders = {n: size for n, size in gl.placeholders.items() if n in used_ph}
        result['writable census (stage 3d)'], writable_rows = L.writable_census()
        result['runtime variables at one storage (stage 3d)'], one_storage_rows = L.runtime_one_storage()
        holes = collections.Counter()
        for s, e, why, nonzero in getattr(gl, 'hole_spans', []):
            holes['%s, %s: holes' % (why, 'bytes not zero' if nonzero else 'zeros')] += 1
            holes['%s, %s: bytes' % (why, 'bytes not zero' if nonzero else 'zeros')] += e - s
        result['writable holes held (stage 3d)'] = dict(sorted(holes.items()))
        L.log('writable census: %s' % result['writable census (stage 3d)'])
        L.log('placeholders: %s' % {k: v for k, v in result['placeholders (stage 3d)'].items()
                                    if k != 'referenced_names'})
        # the trap (.rdata$Gfnvtrap since stage 3b2): once the extents rule took every slot past the end of an original
        # item, nothing points at it, and code.obj is written again without it (stage 3c1)
        result['data keys']['trap referents left'] = L.trap_referents()
        if not result['data keys']['trap referents left'] and L.islands is not None and L.islands.trap:
            L.islands.trap = None
            cstats = L.islands.emit(os.path.join(out_dir, 'code.obj'), getattr(L, 'init_table', None), L.thunks,
                                    L.placeholder_spans() if args.placeholders else ())
            result['code_islands'] = dict(cstats, refused=len(L.islands.refused), unresolved=len(L.islands.unresolved),
                                          trap='gone: no referent left')
            result['data keys'].update(L.define_late_handed(os.path.join(out_dir, 'code.obj')))
        gl.code_targets = {}
        gstats = gl.emit(os.path.join(out_dir, 'globals.obj'))
        compared, relocs, symbols, bad = gl.verify(os.path.join(out_dir, 'globals.obj'))
        if bad:
            raise SystemExit('globals.obj (keyed) does not reproduce the image (%d differences)' % bad)
        if L.islands is not None and L.islands.pending:
            raise SystemExit('link.py: globals.obj keyed asks for code islands code.obj does not hold: %s'
                             % sorted(L.islands.pending)[:5])
        result['globals']['verified_bytes_keyed'] = compared
        # 9. append and hold (A3 pass 2, the manager's G1): code.obj once more, with the holds of the changed
        # functions, before their names change, so that an island's reference to one names the hold; then the names
        # (plan_holds), last, since every pass before named an owner by obj.name_of(); then the refusals' checks
        if L.holds or L.fill_rows():    # (rule a: under grow a changed function's EH tables have fills and no hold)
            def fnvd(path):             # (the data names code.obj hands out: define_late_handed defined them all)
                with open(path, 'rb') as f:
                    c = coff_lib.CoffObject(f.read(), path)
                return {s.name for s in c.symbols.values() if s.storage == 2 and s.section == 0
                        and s.name.startswith('__fnvd_')}
            before = fnvd(L.code_obj_path)
            cstats = L.islands.emit(L.code_obj_path, getattr(L, 'init_table', None), L.thunks,
                                    L.placeholder_spans() if args.placeholders else (), L.hold_rows(), L.fill_rows())
            result['code_islands'] = dict(cstats, refused=len(L.islands.refused), unresolved=len(L.islands.unresolved))
            write_manifest(cstats)
            if fnvd(L.code_obj_path) - before:
                raise SystemExit('link.py: code.obj with the holds names data code.obj had not named: %s'
                                 % sorted(fnvd(L.code_obj_path) - before)[:5])
            result['holds'] = dict(L.plan_holds(), records=L.hold_records(), fills=L.fill_records())
            L.log('holds: %s' % result['holds'])
            interior = L.interior_references(generated)
            result['holds']['interior references (refused under append)'] = interior[:40]
            if interior:
                raise SystemExit('link.py: --placement append: %d references would land inside a held extent (a held '
                                 'name plus an offset: the hold there is INT3): %s' % (len(interior), interior[:8]))
        refusals = []
        if L.writable_refused:          # (both policies: grow moves code only, never a keyed data piece)
            refusals.append('%d new initialised writable pieces have no place under --appended-section never: link.exe '
                            'lays every initialised contribution of .data before its .bss part, so each would move all '
                            'of .bss (%d bytes, 0x%08x..0x%08x), which plugins address by number (%s); auto or always '
                            'put them in %s, after CONST' % ((len(L.writable_refused),) + L.bss_span() + (
                                '; '.join(L.writable_refused[:8]), APPENDED_DATA_SECTION)))
        if getattr(L, 'eh_refused', None):      # (K6, A3 pass 4: both policies)
            refusals.append('%d changed functions whose EH the plain build does not prove the original\'s (K6): the '
                            'source\'s EH is not the original\'s; fix the source first: %s' % (
                                len(L.eh_refused), '; '.join(L.eh_refused[:8])))
        if getattr(L, 'copies_refused', None):   # (K4, A3 pass 4: both policies)
            refusals.append('%d copies of listed functions changed otherwise than the function at the address (the '
                            'image has one function per address; the unit that lists it owns it): %s' % (
                                len(L.copies_refused), '; '.join(L.copies_refused[:8])))
        if args.placement == 'append':
            layout = result['appended layout (append)'] = L.appended_layout()
            L.log('appended layout: %s' % layout)
            over = [g for g in layout if not g['fits']]
            if over:
                refusals.append('the appended pieces do not fit: %s. Past a section\'s page every later section moves '
                                'by whole pages, every data address with it%s' % ('; '.join(
                                    '%s (%d pieces) needs %d bytes after %s\'s last original piece at %s, %d are free '
                                    'before %s' % (g['group'], g['pieces'], g['needed'], g['section'], g['original_end'],
                                                   g['available'], g['next_section']) for g in over),
                                    '; code past .text\'s slack goes to %s under --appended-section auto or always' %
                                    APPENDED_CODE_SECTION if any(g['group'] == 'code' for g in over) else ''))
        if refusals:
            raise SystemExit('link.py: --placement %s, --appended-section %s: refused. %s' % (
                args.placement, args.appended_section, ' And '.join(refusals)))
        with open(os.path.join(ROOT, 'tools', 'out', 'link_globals_map.json'), 'w', encoding='utf-8') as f:
            json.dump(dict(note='tools/link.py: the data islands of globals.obj as linked (addresses and names only; '
                                'gitignored).', islands=[dict(start=hx(i['start']), end=hx(i['end']), kind=i['kind'],
                                                              section=gl.island_name(i), origin=sorted(i['origins']))
                                                         for i in gl.islands],
                           symbols=gl.symbols, added=sorted(gl.extra.values()),
                           code_targets={k: hx(v) for k, v in gl.code_targets.items()}), f, indent=0)
        with open(os.path.join(ROOT, 'tools', 'out', 'link_data_keys.json'), 'w', encoding='utf-8') as f:
            json.dump(dict(note='tools/link.py: the original\'s groups of .rdata, every kept read-only data piece by its '
                                'key and alignment, and the census of what is not keyed (stage 3c1), for '
                                'tools/layout_diff.py. Addresses and names only; gitignored.',
                           groups=[dict(start=hx(lo), end=hx(hi), group=g) for lo, hi, g in L.data_groups()],
                           writable_groups=[dict(start=hx(lo), end=hx(hi), group=g) for lo, hi, g in
                                            L.writable_groups()],
                           keys=[dict(start=hx(s), end=hx(e), align=al, key=k, provider=p, kind=kd, what=w)
                                 for s, e, al, k, p, kd, w in L.data_key_rows],
                           census=L.data_rows, absolute_storage=getattr(L, 'absolute_storage', []),
                           writable_census=result['writable census (stage 3d)'], writable_unkeyed=writable_rows,
                           writable_runtime=result['writable runtime data (stage 3d)'],
                           writable_names=L.member_writable_names(),
                           runtime_one_storage=one_storage_rows,
                           object_writable=getattr(L, 'object_writable_rows', []),
                           writable_holes=[[hx(s), hx(e), why, nonzero] for s, e, why, nonzero in
                                           getattr(gl, 'hole_spans', [])],
                           placeholders=result['placeholders (stage 3d)'],
                           stats=result['data keys']), f, indent=0)
        with open(os.path.join(ROOT, 'tools', 'out', 'link_keys.json'), 'w', encoding='utf-8') as f:
            json.dump(dict(note='tools/link.py: every kept code section of the objects by its key (.text$<original '
                                'address>) and alignment, and the kept code sections left without one, for '
                                'tools/layout_diff.py; the runtime members\' keys apart. Addresses and names only; '
                                'gitignored.',
                           keys=[dict(address=hx(a), align=al, object=rel, section=n, name=nm, bytes=size, kind=k)
                                 for a, al, rel, n, nm, size, k in L.key_rows],
                           member_keys=[dict(address=hx(a), align=al, member=lab, section=n, name=nm, bytes=size)
                                        for a, al, lab, n, nm, size in sorted(L.member_key_rows)],
                           member_findings={k: v[:500] for k, v in sorted(L.member_rows.items())},
                           unkeyed=L.unkeyed_rows, splits=L.split_rows, duplicate_keys=L.key_dups,
                           owner_rebinds=L.owner_rebind_rows(), placement=args.placement,
                           holds=L.hold_records(), fills=L.fill_records(), changed_eh=L.changed_eh,
                           changed_data=L.changed_data_records(),
                           appended_section=getattr(L, 'appended_section', None),
                           changed_literals=getattr(L, 'changed_literal_rows', []),
                           in_place=list(L.in_place.values()), copies=getattr(L, 'copy_rows', []),
                           copies_refused=getattr(L, 'copies_refused', []),
                           bindings=result.get('bindings as the plain piece'),
                           appended_data=getattr(L, 'appended_data', None)), f, indent=0)
    # edited objects (copies; the originals stay as tools/build_objs.py wrote them)
    edit_dir = os.path.join(out_dir, 'obj')
    if os.path.isdir(edit_dir):
        shutil.rmtree(edit_dir)
    paths, edited = [], 0
    for obj in L.objs:
        if obj.edited():
            p = os.path.join(edit_dir, obj.rel)
            obj.write(p)
            paths.append(p)
            edited += 1
        else:
            paths.append(obj.path)
    result['edited_objects'] = edited
    # the runtime's members, edited, in archives of our own named as yours are (the map then names each one
    # libcmt:<member>, as it named the members link.exe pulled, which every check of the image reads that way), each
    # member pulled whole by /INCLUDE of a name its kept sections define: every section of the 318 is on the line,
    # before your libraries, as objects would be (milestone 3, stage 3b2)
    member_libs, includes = [], []
    if L.members:
        by_lib = collections.defaultdict(list)
        left_out = []
        for obj in L.members:
            if obj.label not in L.original_members and not any(
                    s.index not in obj.remove and not s.flags & SKIP_SECTION for s in obj.coff.sections[1:]):
                left_out.append(obj.label)      # (every section of it left: none is the original's)
                continue
            inc = L.member_include(obj)         # (first: it may give a placed static a public name)
            if inc is None and getattr(obj, 'found_by_bytes', False) and not any(
                    len(r[6]) and r[6].startswith(obj.label) for r in L.data_key_rows if isinstance(r[6], str)):
                left_out.append(obj.label)      # (found by its bytes, all of them an object's copy: assert.obj's)
                continue
            if inc is None:
                raise SystemExit('link.py: %s keeps no section that defines a name (/INCLUDE needs one)' % obj.label)
            includes.append(inc)
            p = os.path.join(edit_dir, 'rt', obj.rel)
            obj.write(p)
            by_lib[obj.label.split('(')[0]].append(p)
        for rel in RUNTIME_MEMBER_LIBS:
            lib = os.path.basename(rel)
            path = os.path.join(out_dir, 'rt', lib)
            listing = os.path.join(out_dir, 'rt', lib + '.txt')
            with open(listing, 'w', encoding='latin-1') as f:
                f.write('\n'.join('"%s"' % p for p in by_lib[lib]) + '\n')
            code, text = run_tool('link', ['/LIB', '/NOLOGO', '/OUT:' + path, '@' + listing], listing[:-4] + '.log')
            if code:
                raise SystemExit('link.py: lib.exe failed on the runtime members (%s):\n%s' % (lib, text[-800:]))
            member_libs.append(path)
        result['runtime member archives'] = {os.path.basename(p): len(by_lib[os.path.basename(p)]) for p in member_libs}
        result['runtime members with no kept section, left out'] = left_out
    alias_path = write_aliases(sorted(aliases.items()), os.path.join(out_dir, "aliases.obj"))
    result['aliases'] = len(aliases)
    libs = member_libs + [os.path.join(args.msvc_root, rel) for rel in RUNTIME_LIBS]
    imports_obj = []
    if L.members:       # stage 3b2: the import table is an object of our own, no import library on the line
        imports_obj = [os.path.join(out_dir, 'imports.obj')]
        result['imports'] = L.write_import_object(imports_obj[0])
        result['imports']['thunks generated (code.obj)'] = len(L.import_thunk_stubs())
        result['imports']['listed functions named as the import thunk they are'] = L.thunk_functions
    else:
        libs += [os.path.join(args.msvc_root, 'SDK', 'Lib', lib)
                 for lib in sorted({l for l in L.sv.import_libs.values() if l})]
        libs += make_import_libs(L.sv.missing_imports(), os.path.join(out_dir, 'implib'))
    # stage 3e: the resource section as an object of our own, in the original's layout (tools/gen_rsrc.py)
    rsrc = os.path.join(out_dir, 'rsrc.obj')
    result['resources'] = write_rsrc(L.prog.img, rsrc)
    name = EXE if args.step == 'final' else 'step_%s.exe' % args.step
    stem = os.path.splitext(name)[0]
    options = list(LINK_OPTIONS) + ['/OUT:' + os.path.join(out_dir, name), '/MAP:' + os.path.join(out_dir, stem + '.map')]
    if level >= 4 and args.debug:
        # Stage 3c1 (docs/milestone3_plan.md, Part 3, decision b): the original was linked with /DEBUG, so link.exe
        # writes the debug directory at the head of plain .rdata and the CodeView record in .rdata$debug, the
        # original's places once the groups around them are keyed. The PDB goes to the out-dir; the record's path is
        # the original's, read from your image's own record at link time (a record of a name, like /PDBALTPATH's
        # purpose: never committed). Its GUID, its age and the directory's time stamp are the link's own (the kit's
        # checkpoint zeroes them). /INCREMENTAL:NO stays: /DEBUG turns incremental linking on otherwise.
        from pe_info import debug as debug_directory
        record = next((d for d in debug_directory(L.prog.img) if d.get('pdb_path')), None)
        options += ['/DEBUG', '/PDB:' + os.path.join(out_dir, stem + '.pdb')]
        if record:
            options += ['/PDBALTPATH:' + record['pdb_path']]
        result['debug'] = dict(pdb=os.path.join(out_dir, stem + '.pdb'), pdbaltpath=bool(record))
    elif args.pdb:
        options += ['/DEBUG', '/PDB:' + os.path.join(out_dir, stem + '.pdb')]
    options += ['/INCLUDE:' + n for n in includes]
    all_inputs = paths + generated + [alias_path, rsrc] + imports_obj + libs
    if level >= 4 and L.uses_new_sections():    # (A3 pass 3: the order object first on the line; never in the plain)
        readonly = L.uses_section(READONLY_SECTION)
        all_inputs = [write_order_object(os.path.join(out_dir, 'order.obj'), readonly)] + all_inputs
        result['appended section']['order object'] = 'first on the line: %s' % ', '.join(
            [n for n, f in ORDER_SECTIONS] + ([READONLY_SECTION] if readonly else []))
    if level >= 4 and L.uses_section(UNINIT_SECTION):     # (A3 pass 4: .fnvu at .fnvd's tail)
        options.append(MERGE_UNINIT)
        result['appended section']['merge'] = MERGE_UNINIT
    stub = None
    if level >= 4:      # stage 3e: the PE header at your image's e_lfanew, by a stub of computed length (plan_stub)
        stub = plan_stub(L.prog.img, [p for p in all_inputs if p.lower().endswith('.obj')], member_libs, out_dir)
        options.append('/STUB:' + stub['path'])
        result['stub'] = stub
        L.log('stub: %d bytes, %d Rich records, key %s: e_lfanew %s' % (stub['length'], stub['records'], stub['key'],
                                                                         stub['e_lfanew']))
    rsp = os.path.join(out_dir, stem + '.rsp')
    with open(rsp, 'w', encoding='latin-1') as f:
        f.write('\n'.join(options + ['"%s"' % p for p in all_inputs]) + '\n')
    provided |= {n for o in L.objs for n, s, v in o.late_defs}     # (stage 3c1: names of owned data pieces)
    provided |= {n for h in L.holds for n in h.get('names', ())}    # (append: the holds define the changed functions)
    predicted = L.predicted_unresolved(provided, aliases)
    result['predicted_unresolved'] = len(predicted)
    result['missing_owner_addresses'] = len(L.missing)
    result['addresses inside an original vftable'] = len(L.vft_run_refs)
    result["addresses inside an object's item past its original bytes"] = len(L.inner_other)
    result["placed classes given the original's RTTI hierarchy"] = dict(
        vftables=L.rtti_vftables, records=dict(collections.Counter(L.rtti_copy.values())),
        aliases_given_the_copy=L.realiased_rtti,
        type_descriptors=dict(collections.Counter(L.rtti_td_copy.values())))
    if L.rtti_vftables:     # the descriptors given the original's copy, for tools/rtti_classes.py's work list
        names = {a: (L.prog.read(a + 8, 160) or b'').split(bytes([0]))[0].decode('latin-1') for a in L.rtti_td_copy}
        with open(os.path.join(ROOT, 'tools', 'out', 'link_rtti.json'), 'w', encoding='utf-8') as f:
            json.dump(dict(note="tools/link.py: type descriptors given the original's copy (no owner, or an owner of "
                                "another class name). Addresses and names only; gitignored.",
                           descriptors=[dict(address='0x%08x' % a, name=names[a], reason=why)
                                        for a, why in sorted(L.rtti_td_copy.items())]), f, indent=1)
    result["RTTI records placed with other bytes than the original's"] = collections.Counter(
        'another placement there' if v else "the original's copy" for v in L.rtti_other.values())
    result['placement ends that are not the original\'s'] = len(L.false_ends)
    result['A1.4 aliases at a short vftable, given the original\'s bytes'] = L.realiased
    result['A1.4 aliases onto a literal of other bytes, given the original\'s (rule 7)'] = getattr(L, 'realiased_literal', 0)
    result['islands and offsets (rule 4)'] = dict(
        references_past_their_storage_bound_by_address=len(getattr(L, 'past_storage_sites', [])),
        island_rounds=getattr(L, 'island_rounds', None), gap_and_table_starts_added_last=getattr(L, 'island_gap_starts', None))
    result['vftable identity (rule 2)'] = dict(L.vft_stats, aliases_moved_to_the_one_storage=getattr(L, 'realiased_vft', 0),
                                               copies_still_without_their_locator=getattr(
                                                   L, 'vft_islands_without_locator', None))
    gate_failed = False
    if not args.no_link:
        L.log('linking %d objects (%d edited) + %d generated ...' % (len(paths), edited, len(generated) + 1))
        pdb = os.path.join(out_dir, stem + '.pdb')
        if '/PDB:' + pdb in options and os.path.exists(pdb):
            os.remove(pdb)          # (a new PDB each link: its age is 1, as the original's; an old one would raise it)
        t1 = time.time()
        code, text = run_tool('link', ['@' + rsp], os.path.join(out_dir, stem + '.log'))
        unresolved, duplicates, count, codes = parse(text)
        result.update(exit_code=code, link_seconds=round(time.time() - t1), lnk1120=count,
                      unresolved=len(unresolved), lnk2005=len(duplicates), messages=dict(codes))
        # (A3 pass 4: /MERGE:.fnvu=.fnvd's one LNK4254 is accepted by its exact text; any other LNK4254 is an error)
        lnk4254 = [l.strip() for l in text.splitlines() if 'LNK4254' in l]
        allowed = [l for l in lnk4254 if l.endswith(LNK4254_UNINIT)] if MERGE_UNINIT in options else []
        result['LNK4254'] = dict(lines=lnk4254, accepted=len(allowed[:1]), ok=len(lnk4254) == len(allowed[:1]))
        if not result['LNK4254']['ok']:
            gate_failed = True
            L.log('link.py: GATE FAILED: LNK4254 other than the one the .fnvu merge gives: %s' % lnk4254[:5])
        # what link.exe pulled from each library (/VERBOSE:LIB): from your runtime libraries, nothing (stage 3b2)
        loads = library_loads(text)
        ours = {os.path.normcase(os.path.abspath(p)) for p in member_libs}
        runtime_libs = {os.path.normcase(os.path.abspath(os.path.join(args.msvc_root, rel))) for rel in RUNTIME_LIBS}
        pulled = [(lib, m, f, r) for lib, m, f, r in loads if os.path.normcase(os.path.abspath(lib)) in runtime_libs]
        result['library members loaded'] = dict(
            runtime_members_from_our_archives=sum(1 for lib, m, f, r in loads
                                                  if os.path.normcase(os.path.abspath(lib)) in ours),
            from_your_runtime_libraries=len(pulled),
            from_import_libraries=sum(1 for lib, m, f, r in loads
                                      if os.path.normcase(os.path.abspath(lib)) not in ours | runtime_libs),
            pulled_from_your_runtime_libraries=['%s by %s (referenced in %s)' % (m, f, r) for lib, m, f, r in pulled])
        exe = os.path.join(out_dir, name)
        if code == 0 and os.path.exists(exe):
            # stage 3e: what the resource updater wrote after the original's link, and the CheckSum after it
            result['post-link'] = post_link(exe)
            L.log('post-link: %s' % result['post-link'])
            removed = [L.removed_info[n] for n in sorted(getattr(L, 'removed_nodes', ()))]
            for oid, secn in sorted(getattr(L, 'member_removed', ())):
                obj = L.objs_by_oid[oid]
                sec = obj.coff.sections[secn]
                removed.append((obj.map_name, sec.name, sorted(obj.name_of(s.index) for s in sec.symbols
                                                               if s.storage in (2, 3)), kind_of_section(sec)))
            result['checks'] = check_exe(exe, os.path.join(out_dir, stem + '.map'), args.image, removed,
                                         L.tls_names, getattr(L.islands, 'placeholders', ()),
                                         {int(c['address'], 16) for c in getattr(L, 'changed_functions', ())})
            if stub:        # (not a gate: the image runs with its PE header anywhere; the layout is what it misses)
                result['checks']['stub'] = stub_check(exe, args.image, stub)
                if not result['checks']['stub']['ok']:
                    L.log('link.py: the PE header is not at your image\'s e_lfanew: %s'
                          % json.dumps(result['checks']['stub']))
            if not result['checks']['rva0']['ok']:      # a gate: the image must not be run
                gate_failed = True
                L.log('link.py: GATE FAILED: references to RVA 0 outside the runtime\'s own (a name bound to a removed '
                      'definition?): %s' % json.dumps(result['checks']['rva0']))
            if not result['checks']['placeholders']['ok']:     # a gate too: INT3 where stage 3b2's code goes
                gate_failed = True
                L.log('link.py: GATE FAILED: something reaches a placeholder: %s'
                      % json.dumps(result['checks']['placeholders']))
            if not result['checks']['alignment']['ok']:        # a gate since launch 113 (stage 3c1)
                gate_failed = True
                L.log('link.py: GATE FAILED: data off the original\'s alignment (an aligned SSE load would fault): %s'
                      % json.dumps(result['checks']['alignment']))
            if getattr(L, 'binding_expect', None):      # (A3 pass 4: the binding rule's gate, append only)
                if args.placement == 'append':
                    drift = result['checks']['binding drift'] = L.check_binding_drift(
                        exe, os.path.join(out_dir, stem + '.map'))
                    L.log('binding drift: %d references checked, %d drift, %d not found' % (
                        drift['checked'], len(drift['drift']), drift['not_found']))
                    keys_path = os.path.join(ROOT, 'tools', 'out', 'link_keys.json')
                    if os.path.exists(keys_path):     # (the gate's result for the hold report, after the link)
                        with open(keys_path, encoding='utf-8') as f:
                            keys_rec = json.load(f)
                        keys_rec['binding_gate'] = dict(drift, drift=drift['drift'][:400])
                        with open(keys_path, 'w', encoding='utf-8') as f:
                            json.dump(keys_rec, f, indent=0)
                    if not drift['ok']:
                        gate_failed = True
                        L.log('link.py: GATE FAILED: binding drift (a changed piece\'s reference its plain piece shares '
                              'reaches another target than the plain site does in your image): %s'
                              % json.dumps(dict(drift, drift=drift['drift'][:20])))
                else:
                    result['checks']['binding drift'] = dict(ok=None, why='not checked under --placement grow (code '
                                                                          'moves, so targets differ by design)')
            listed = [(obj.name_of(si), size, os.path.basename(obj.rel).lower())
                      for a, (obj, si, size) in L.code_owner.items()]
            with open(os.path.join(out_dir, stem + '.map'), encoding='latin-1') as f:
                in_map = {(m.group(1), os.path.basename(m.group(3)).lower()) for m in map(MAP_LINE.match, f)
                          if m and not m.group(0).lstrip().startswith('0000:')}
            names_in_map = {n for n, o in in_map}
            kept = [(n, s) for n, s, o in listed if n in names_in_map]
            own = [(n, s) for n, s, o in listed if (n, o) in in_map]
            result['listed_functions_in_image'] = dict(functions=len(kept), of=len(listed),
                                                      bytes=sum(s for n, s in kept), of_bytes=sum(s for n, s, o in listed),
                                                      from_their_own_object=len(own),
                                                      only_from_another_object=sorted(
                                                          n for n, s, o in listed if n in names_in_map
                                                          and (n, o) not in in_map)[:50])
    result['seconds'] = round(time.time() - L.t0)
    report = {}
    if os.path.exists(args.report):
        with open(args.report, encoding='utf-8') as f:
            report = json.load(f)
    report[args.step] = result
    details = dict(predicted_unresolved={k: [L.reach_path(n) for n in sorted(v)[:2]]
                                         for k, v in sorted(predicted.items())[:500]},
                   missing_owner={hx(a): sorted(v)[:3] for a, v in sorted(L.missing.items())[:3000]},
                   duplicates=getattr(L, 'duplicate_report', [])[:3000],
                   rebound=[[a, b, n] for (a, b), n in (L.rebound.most_common(500) if hasattr(L, 'rebound') else [])],
                   imports_rebound=sorted([a, b, n] for (a, b), n in getattr(L, 'rebound', {}).items()
                                          if a.startswith('__imp_')),
                   literals_rebound=getattr(L, 'fake_literals', [])[:3000],
                   descriptors_by_site=getattr(L, 'descriptor_disagreements', [])[:3000],
                   past_storage=getattr(L, 'past_storage_sites', [])[:3000],
                   fields=getattr(L, 'fields', [])[:3000],
                   removed=getattr(L, 'pruned', [])[:3000],
                   kept_without_an_original_address=getattr(L, 'kept_without', [])[:5000])
    if not args.no_link:
        details.update(unresolved=sorted(unresolved)[:3000],
                       duplicate_definitions={k: sorted(v) for k, v in sorted(duplicates.items())[:3000]})
    report[args.step + ' (details)'] = details
    with open(args.report, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1)
    L.log(json.dumps(result, indent=1))
    if result.get('checks', {}).get('checkpoint'):     # stage 3f: last, where a reader sees it (not a gate)
        from layout_diff import checkpoint_lines
        L.log(checkpoint_lines(result['checks']['checkpoint']))
    return 3 if gate_failed else 0


if __name__ == '__main__':
    sys.exit(main())
