#!/usr/bin/env python3
"""Plan A2.1: the code no unit compiles, copied from the owner's image into code.obj, and the initialiser table.

tools/link.py binds every reference of the decomp's objects by original address. Some addresses hold code that no
unit compiles and no library provides (docs/out_of_scope.md): 125 small game functions, 534 dynamic initialisers and
286 atexit destructors the recipe does not list, the EH funclets of those, and NVAPI's lazily bound stubs. For
milestones 1 and 2 they are provided the way tools/gen_globals.py provides data: their bytes are read from your image
at build time and written into a COFF object, code.obj, outside the repository. Each such range is debt: source
should replace it, and tools/out/code_islands.json lists every one.

How a range of the original's code becomes movable:

  islands      Each needed item of tools/out/out_of_scope.json (a function, initialiser, destructor, funclet, stub) is a
               range; touching ranges merge into one island, and each island is one section .text$<address> (eight
               lowercase hex digits), its own bytes and nothing else, aligned by the rule link.py gives every code
               piece (milestone 3, stage 3b1: the smallest power of two that divides the address and exceeds the gap
               after the original's previous piece), so that link.exe, sorting the keys, puts it where the original
               has it among the objects' sections keyed the same way. Without that rule (align_of None) an island
               starts on a 16-byte boundary, INT3 before its first byte, as before the stage.
  rel32        Branches are relative and have no base relocation, so each island is decoded (tools/x86_len.py) from
               its first byte. A call or jump that leaves the island becomes a REL32 relocation to whatever the link
               provides at the target (link.py's binding); one that stays inside needs nothing. A short branch that
               leaves the island cannot be relocated: the island is refused. Decoding stops at a jump table (a base
               relocation at an instruction boundary); the rest of the item must then be table entries or padding.
  absolute     Every base relocation inside an island is a DIR32 relocation: to the island itself (section symbol +
               offset), to code (link.py's binding, else another island, followed until nothing new turns up), or to
               data (link.py arranges a name for every data address an island needs).
  exports      Every address something outside the island refers to gets a public symbol _fnv_code_<address>, at
               its offset: an island start or a point inside one.
  init table   The original's C++ initialiser table (__xc_a..__xc_z) is reproduced slot for slot, zeros included: the
               decomp's objects register only the initialisers they define (and a _variant twin registers 4,253 of
               them a second time), while the original calls 17,725 game initialisers in one order. Slots before the
               first runtime-library initialiser go to .CRT$XCT, the rest to .CRT$XCV; the runtime's own .CRT$XCU
               contributions (3 libcpmt initialisers) sort between them, and their slots here are left zero.
  stubs        Generated, not copied (milestone 3, stage 3b2): NVAPI's lazily bound stubs, each `jmp dword ptr [slot]`
               through its .data slot, written from the slot's address (a fact the inventory reads from the image) like
               a linker's import thunk, keyed at its original address and aligned 2 as nvapi.lib's are; every stub is
               written, referenced or not (358), and the stubs' addresses resolve to them, not to islands.
  holds        Generated, not copied (A3, tools/link.py --placement append): the original extent of a modified build's
               changed function, keyed at its original address with the plain build's alignment, a `jmp rel32` to the
               function's new copy (appended after every original piece) at its first byte and INT3 for the rest,
               under the function's public names, so that every reference that names the function reaches it where
               the original has it and nothing after it moves. Its EH pieces' original extents (funclets and handler
               stub; unwind map, try map, FuncInfo) are held by fill under the plain build's keys for them: INT3 for
               code, zeros for read-only data, never a copy of the image's bytes.

The objects' own .CRT$XC* entries are dropped by link.py (relocations deleted, fields zeroed: the CRT skips nulls).
"""
import bisect
import collections
import struct

import coff_lib
from gen_globals import CoffWriter, SYM_ABSOLUTE, align_flag
from out_of_scope import hx
from x86_len import decode_one, DecodeError

ISLAND_ALIGN = 16
CODE_FLAGS = 0x60000020          # CNT_CODE | MEM_EXECUTE | MEM_READ
CRT_FLAGS = 0x40000040           # INITIALIZED_DATA | MEM_READ (+ alignment)
# a fill's characteristics by its kind (emit's fills): those of the group its key is in, so that link.exe merges it there
FILL_FLAGS = dict(code=CODE_FLAGS, rdata=CRT_FLAGS, data=0xC0000040, bss=0xC0000080)
CODE_CLASSES = ('unknown', 'initializer', 'atexit', 'eh', 'third-party')


def code_name(a):
    return '_fnv_code_%08x' % a


PLACEHOLDER_PREFIX = '?fnvph_'


def placeholder_name(a):
    """The symbol of the placeholder at original address a (milestone 3, stage 3b1: INT3 where stage 3b2's code goes)."""
    return '%s%08x@@' % (PLACEHOLDER_PREFIX, a)


def fill_name(a):
    """The symbol of the fill at original address a (A3 pass 2: a changed function's EH extent held by fill)."""
    return '?fnvfill_%08x@@' % a


class CodeIslands:
    """resolve_code(v) -> (name, addend) when the link provides code at v another way, else None.
    resolve_data(v) -> (name, addend) for a data address (link.py makes one exist), or None (left as a raw dword)."""

    def __init__(self, sv, resolve_code, resolve_data, log=print, extra_items=(), align_of=None, cuts=(), stubs=None):
        self.sv, self.prog, self.log = sv, sv.prog, log
        # generated `jmp dword ptr [slot]` stubs: start -> (end, slot address, a public name or None)
        self.stubs = dict(stubs or {})
        self.resolve_code, self.resolve_data = resolve_code, resolve_data
        self.align_of = align_of    # original address -> alignment (link.py's code_alignment), or None
        # addresses inside an inventory item where an object's verified piece begins that owns the address (the
        # inventory merged two functions there): an island of that item ends there
        self.cuts = sorted(cuts)
        # more code ranges an island may copy (the recipe's EH tails, for listed functions whose compiled EH differs)
        self.extra = sorted(extra_items, key=lambda x: x[0])
        self.extra_starts = [x[0] for x in self.extra]
        self.items = {}             # item start -> (end, item)
        self.exports = {}           # address -> name
        self.why = {}               # item start -> first reason it is needed
        self.pending = []
        self.decoded = {}           # item start -> decode result
        self.refused = {}           # item start -> reason
        self.data_needs = set()     # data addresses islands point at
        self.trap = None

    # -- what is needed ---------------------------------------------------------------------------------------------
    def item_at(self, a):
        found = self.sv.scope_item(a)
        if found and found[2]['cls'] in CODE_CLASSES and not (found[2]['cls'] == 'third-party'
                                                               and 'nvapi' not in found[2]['provider']):
            s, e, it = found
            i = bisect.bisect_right(self.cuts, s)
            if i < len(self.cuts) and self.cuts[i] < e:     # (an object's verified piece owns the rest)
                if a >= self.cuts[i]:
                    return None
                return s, self.cuts[i], it
            return found
        i = bisect.bisect_right(self.extra_starts, a) - 1
        if i >= 0 and self.extra[i][0] <= a < self.extra[i][1]:
            return self.extra[i]
        return None

    def need(self, a, why):
        """The name of code at a, from an island or a generated stub; None when no out-of-scope item holds a."""
        if a in self.stubs:
            return self.exports.setdefault(a, code_name(a))
        found = self.item_at(a)
        if not found:
            return None
        s, e, it = found
        if s in self.refused:
            return None
        if s not in self.items:
            self.items[s] = (e, it)
            self.why[s] = why
            self.pending.append(s)
        self.exports.setdefault(a, code_name(a))
        return self.exports[a]

    def need_trap(self):
        """A trap for references the link must satisfy but nothing can reach (INT3)."""
        self.trap = '_fnv_unreachable'
        return self.trap

    def close(self):
        """Decode pending items until every branch and pointer out of an island lands on something provided."""
        self.data_needs.update(v[1] for v in self.stubs.values())     # (each stub's slot needs a name)
        while self.pending:
            s = self.pending.pop()
            e, it = self.items[s]
            try:
                self.decoded[s] = self._decode(s, e)
            except DecodeError as ex:
                self.refused[s] = str(ex)
                continue
            for kind, site, target in self.decoded[s]['outside']:
                if self.sv.region(target) == 'text':
                    if (self.resolve_code(target) is None
                            and self.need(target, 'referenced by island %s' % hx(s)) is None):
                        self.refused.setdefault(s, 'points at %s, which nothing provides' % hx(target))
                elif kind == 'dir32':
                    self.data_needs.add(target)

    def _decode(self, s, e):
        prog = self.prog
        code = prog.read(s, e - s)
        sites = set(prog.sites_in(s, e))
        out = dict(internal=[], outside=[], rel32=[], table_from=None)
        i = 0
        while i < len(code):
            if s + i in sites:          # a base relocation at an instruction boundary: a jump table from here
                out['table_from'] = s + i
                break
            n, branch = decode_one(code, i)
            for x in sites:
                if s + i < x < s + i + n and x + 4 > s + i + n:
                    raise DecodeError('a relocated dword straddles the instruction at %s' % hx(s + i))
            if branch:
                off, size = branch
                field = s + i + off
                disp = int.from_bytes(code[i + off:i + off + size], 'little', signed=True)
                target = (s + i + n + disp) & 0xffffffff
                if not s <= target < e:
                    if size == 1:
                        raise DecodeError('a short branch at %s leaves the island for %s' % (hx(s + i), hx(target)))
                    out['outside'].append(('rel32', field, target))
                    out['rel32'].append((field, target))
            i += n
        if out['table_from'] is not None:
            for a in range(out['table_from'], e, 4):
                if a not in sites and any(b != 0xcc for b in code[a - s:a - s + 4]):
                    raise DecodeError('bytes after the jump table at %s are neither entries nor padding' % hx(a))
        for x in sorted(sites):
            v = prog.u32(x)
            if v is None:
                continue
            if s <= v < e:
                out['internal'].append((x, v))
            else:
                out['outside'].append(('dir32', x, v))
        return out

    # -- the object -------------------------------------------------------------------------------------------------
    def islands(self):
        """Merge touching items into islands: [(start, end, [item starts])]."""
        out = []
        for s in sorted(self.items):
            if s in self.refused:
                continue
            e = self.items[s][0]
            if out and out[-1][1] == s:
                out[-1][1] = e
                out[-1][2].append(s)
            else:
                out.append([s, e, [s]])
        return out

    def emit(self, path, init_table=None, thunks=(), placeholders=(), holds=(), fills=()):
        """placeholders: [(start, end, what)] of code stage 3b2 provides (link.py's placeholder_spans), each written as
        INT3 of its size keyed at its original address, with one public symbol ?fnvph_<address>@@ at its start that
        the map, tools/layout_diff.py and the checks name it by: none of the image's bytes, never reached.
        holds: [(start, size, names, target, align)] of a modified build's changed functions under append-and-hold
        (link.py's plan_holds), each written as `E9 <rel32>` (a REL32 relocation to target, the new copy's name) and
        INT3 to its size, keyed at its original address and aligned as given, with the public names at its start; an
        island's reference to one of those names binds to it here. None of the image's bytes: an address, a size.
        fills: [(start, size, key, align, kind)] of the original extents of a changed function's EH pieces and (A3 pass
        3, rule 3) of a changed data item (link.py's plan_keys and plan_data_keys give the key and the alignment), by
        kind: 'code' INT3 in a code section, 'rdata' zeros in a read-only data section, 'data' zeros in a writable one,
        'bss' uninitialised (True and False stand for 'code' and 'rdata'), with one public symbol ?fnvfill_<address>@@
        at its start that the map names it by."""
        prog = self.prog
        w = CoffWriter()
        w.symbol('@feat.00', 1, SYM_ABSOLUTE, 0, 3)
        stats = collections.Counter()
        own = {}                        # names this object defines -> symbol index (never also an external)
        self.placeholders = list(placeholders)
        for s, e, what in self.placeholders:
            align = (self.align_of(s) if self.align_of else None) or ISLAND_ALIGN
            number, _ = w.section('.text$%08x' % s, CODE_FLAGS | align_flag(align), bytearray(b'\xcc' * (e - s)), e - s)
            w.symbol(placeholder_name(s), 0, number, 0x20, 2)
            stats['placeholders'] += 1
            stats['placeholder bytes'] += e - s
        hold_sections = []
        for s, size, names, target, align in holds:
            number, _ = w.section('.text$%08x' % s, CODE_FLAGS | align_flag(align),
                                  bytearray(b'\xe9' + bytes(4) + b'\xcc' * (size - 5)), size)
            for name in names:
                own[name] = w.symbol(name, 0, number, 0x20, 2)
            hold_sections.append((number, target))
            stats['holds'] += 1
            stats['hold bytes'] += size
        for s, size, key, align, kind in fills:
            kind = {True: 'code', False: 'rdata'}.get(kind, kind)
            data = None if kind == 'bss' else bytearray((b'\xcc' if kind == 'code' else b'\0') * size)
            number, _ = w.section(key, FILL_FLAGS[kind] | align_flag(align), data, size)
            w.symbol(fill_name(s), 0, number, 0x20 if kind == 'code' else 0, 2)
            stats['fills (%s)' % ('code' if kind == 'code' else 'data' if kind == 'rdata' else kind)] += 1
            stats['fill bytes'] += size
        isl = self.islands()
        starts = [x[0] for x in isl]
        layout = []
        for s, e, members in isl:
            if self.align_of is not None:       # keyed by its original address, its own bytes only
                base, align, name = s, self.align_of(s) or ISLAND_ALIGN, '.text$%08x' % s
                stats['aligned %d' % align] += 1
            else:
                base, align, name = s & ~(ISLAND_ALIGN - 1), ISLAND_ALIGN, '.text$fnv%08x' % s
            data = bytearray(b'\xcc' * (s - base)) + bytearray(prog.read(s, e - s))
            number, symindex = w.section(name, CODE_FLAGS | align_flag(align), data, len(data))
            layout.append((s, e, base, number, symindex, data, members))
            stats['bytes'] += e - s

        def island_of(v):
            i = bisect.bisect_right(starts, v) - 1
            if i >= 0 and v < isl[i][1]:
                return layout[i]
            return None

        for a, name in sorted(self.exports.items()):
            lay = island_of(a)
            if lay is None:
                continue
            own[name] = w.symbol(name, a - lay[2], lay[3], 0x20, 2)
        if self.trap:
            # (milestone 3, stage 3b2: the trap is no code of the original's, so it leaves .text for read-only data,
            # .rdata$Gfnvtrap, after globals.obj's islands; the fields that point at it are data, slots past the end
            # of an item the decomp declares longer, and byte-identical code never reads them)
            if getattr(self, 'trap_in_data', False):
                number, _ = w.section('.rdata$Gfnvtrap', CRT_FLAGS | align_flag(16), bytearray(b'\xcc' * 16), 16)
            else:
                number, _ = w.section('.text$fnvtrap', CODE_FLAGS | align_flag(16), bytearray(b'\xcc' * 16), 16)
            own[self.trap] = w.symbol(self.trap, 0, number, 0x20, 2)

        stub_sections = []
        for s, (e, slot, name) in sorted(self.stubs.items()):  # generated: jmp dword ptr [slot], 2-aligned as the
            align = max((self.align_of(s) if self.align_of else None) or 2, 2 if s % 2 == 0 else 1)   # libraries'
            data = bytearray(b'\xff\x25' + bytes(4) + b'\xcc' * (e - s - 6))
            number, _ = w.section('.text$%08x' % s, CODE_FLAGS | align_flag(align), data, len(data))
            own[code_name(s)] = w.symbol(code_name(s), 0, number, 0x20, 2)
            if name:                # (an import thunk: also the name an import library's thunk would have)
                own[name] = w.symbol(name, 0, number, 0x20, 2)
            stub_sections.append((s, slot, number, data))

        def ref(name):
            return own[name] if name in own else w.external(name)
        self.unresolved = []
        for s, slot, number, data in stub_sections:
            target = self.resolve_data(slot)
            if target is None:
                self.unresolved.append((hx(s + 2), hx(slot)))
                continue
            struct.pack_into('<I', data, 2, target[1] & 0xffffffff)
            w.reloc(number, 2, ref(target[0]), coff_lib.DIR32)
            stats['stubs'] += 1
        for number, target in hold_sections:    # the jmp to the new copy (its field 0: the target itself)
            w.reloc(number, 1, ref(target), coff_lib.REL32)
        for s, e, base, number, symindex, data, members in layout:
            for m in members:
                d = self.decoded[m]
                for x, v in d['internal']:
                    struct.pack_into('<I', data, x - base, (v - base) & 0xffffffff)
                    w.reloc(number, x - base, symindex, coff_lib.DIR32)
                    stats['internal'] += 1
                for kind, x, v in d['outside']:
                    other = island_of(v)
                    if other is not None:           # another island of this object: its section symbol + offset
                        sym, addend = other[4], v - other[2]
                    else:
                        target = self.resolve_code(v) if self.sv.region(v) == 'text' else self.resolve_data(v)
                        if target is None:
                            self.unresolved.append((hx(x), hx(v)))
                            continue
                        sym, addend = ref(target[0]), target[1]
                    if kind == 'rel32':
                        struct.pack_into('<i', data, x - base, addend)
                        w.reloc(number, x - base, sym, coff_lib.REL32)
                        stats['rel32'] += 1
                    else:
                        struct.pack_into('<I', data, x - base, addend & 0xffffffff)
                        w.reloc(number, x - base, sym, coff_lib.DIR32)
                        stats['dir32'] += 1
        for name, target in thunks:     # a game definition of a runtime name the runtime defines as "any" COMDAT:
            data = bytearray(bytes.fromhex('e900000000'))   # linked before the libraries it wins; jmp to the game
            number, _ = w.section('.text$fnvthunk', CODE_FLAGS | align_flag(16), data, len(data), comdat=2)
            w.symbol(name, 0, number, 0x20, 2)
            struct.pack_into('<i', data, 1, target[1])
            w.reloc(number, 1, ref(target[0]), coff_lib.REL32)
            stats['thunks'] += 1
        if init_table:
            for section, slots in init_table:
                data = bytearray(4 * len(slots))
                number, _ = w.section(section, CRT_FLAGS | align_flag(4), data, len(data))
                for i, target in enumerate(slots):
                    if target is None:
                        continue
                    name, addend = target
                    struct.pack_into('<I', data, 4 * i, addend & 0xffffffff)
                    w.reloc(number, 4 * i, ref(name), coff_lib.DIR32)
                    stats['init_entries'] += 1
        # what code.obj defines must not also be one of its own externals (a refused island defines nothing)
        defined = {n for a, n in self.exports.items() if island_of(a) is not None}
        defined |= ({self.trap} if self.trap else set()) | {n for n, _ in thunks} | {code_name(s) for s in self.stubs} \
            | {v[2] for v in self.stubs.values() if v[2]} | {n for s, size, names, target, align in holds for n in names}
        for name in list(w.externals):
            if name in defined:
                raise SystemExit('gen_code: %s is both defined and referenced by code.obj' % name)
        self.defined = defined
        w.write(path)
        stats['islands'] = len(isl)
        stats['items'] = sum(len(x[2]) for x in isl)
        stats['exports'] = len(self.exports)
        return stats

    def manifest(self):
        rows = []
        for s, e, members in self.islands():
            for m in members:
                end, it = self.items[m]
                rows.append(dict(start=hx(m), end=hx(end), bytes=end - m, cls=it['cls'], provider=it['provider'],
                                 needed_by=self.why.get(m), island=hx(s),
                                 exports=[n for a, n in sorted(self.exports.items()) if m <= a < end]))
        return rows
