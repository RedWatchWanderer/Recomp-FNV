#!/usr/bin/env python3
"""Edit an i386 COFF object's symbol table and relocations in place, keeping every other byte (plan A2.1).

tools/link.py uses this to bind the decomp's objects by original address before link.exe binds them by name: a unit
may call a function under a name another unit gives to something else, so some references have to be renamed or
pointed at another symbol, some duplicate definitions have to stop defining their name, and some sections the link
must not use lose their relocations. The edits:

  rename(i, name)                  the symbol's name (a reference or a definition; every relocation using it follows)
  undefine(i)                      a definition becomes a reference to the same name (data in a plain section only)
  promote(i)                       a static symbol becomes external (a dynamic initialiser the link must reach by name)
  add_external(name)               a new undefined external symbol, appended; returns its index
  add_definition(name, sec, value) a new public symbol at value in sec (one function, a second name)
  redirect(sec, n, i, delta)       relocation n of section sec now targets symbol i, its field plus delta (an
                                   address inside a function or a variable: symbol + offset)
  drop_relocations(sec, keep)      relocations of sec not in keep are deleted and their fields zeroed
  add_relocations(sec, entries)    relocations appended to sec's table: [(offset, symbol, type)]; numbers continue
                                   after the existing ones
  patch(sec, offset, raw)          bytes of a section's contents (the field of an added or deleted relocation)
  set_selection(sec, selection)    a COMDAT section's selection (its section symbol's aux record)
  set_flags(sec, flags)            the section header's characteristics
  set_alignment(sec, align)        the section's alignment (1, 2, 4, 8 or 16 bytes: IMAGE_SCN_ALIGN_*)
  set_section_name(sec, name)      the section's name and its section symbol's; a name longer than 8 bytes goes to the
                                   string table, the header holding /<offset> (.text$00401000)
  set_weak_default(i, symbol)      a weak external's default (the symbol its aux record names: ??_E's ??_G)
  set_value(i, value)              a symbol's value (its offset in its section)
  split_section(sec, cuts)         one section becomes one per piece [cut, next cut): new sections numbered after the
                                   existing ones, each with its piece's bytes (in place), relocations and symbols, and
                                   a section symbol of its own, COMDAT-associative to the same parent; references
                                   through the old section symbol follow their piece (milestone 3, stage 3b1: a .text$x
                                   section whose funclets stand at several places in the original; stage 3c1: a plain
                                   .rdata section holding items of several places)
  trim_section(sec, lo, hi)        a section keeps only its bytes [lo, hi): relocations outside deleted, the rest and
                                   the symbols rebased, references through its section symbol too (stage 3c1: a
                                   vftable's slot -1 the original's item lacks, slots past the original's run)

Section contents and relocation tables stay where they are (a deleted relocation shortens the table in place; a
table that grows is copied, with its additions, to just before the symbol table); the symbol table is rewritten with
appended symbols after the existing ones, so existing indices never change, and the string table follows it with
appended names. Relocation counts are kept in step in the section symbol's aux record.
Python 3.8, no dependencies beyond tools/coff_lib.py's constants.
"""
import struct

SYM_SIZE = 18
RELOC_SIZE = 10
NRELOC_OVFL = 0x01000000
ALIGN_MASK = 0x00F00000                         # IMAGE_SCN_ALIGN_*: 1 << (field - 1) bytes
ALIGN_FIELD = {1: 1, 2: 2, 4: 3, 8: 4, 16: 5}
RELOC_FIELD = {0x06: '<I', 0x07: '<I', 0x0b: '<I', 0x14: '<i'}   # DIR32, DIR32NB, SECREL, REL32: 32-bit fields


class CoffEdit:
    def __init__(self, data, name=''):
        self.name = name
        self.data = bytearray(data)
        (self.machine, self.nsections, _, self.symptr, self.nsyms, optsize, _) = struct.unpack_from('<HHIIIHH', data)
        if self.machine not in (0x14c, 0) or optsize:
            raise ValueError('%s: not an i386 COFF object' % name)
        strpos = self.symptr + self.nsyms * SYM_SIZE
        strlen, = struct.unpack_from('<I', data, strpos)
        if strpos + strlen != len(data):
            raise ValueError('%s: the string table is not the end of the file' % name)
        self.strings = bytearray(data[strpos + 4:strpos + strlen])
        self.string_at = {}
        self.new_symbols = []          # packed records appended after the existing table
        self.externals = {}            # name -> index of an undefined external added here
        self.section_symbol = {}       # section number -> index of its section symbol (with the aux record)
        self.changed = False
        i = 0
        while i < self.nsyms:
            name8, value, section, typ, storage, naux = self._symbol(i)
            if storage == 3 and naux and value == 0 and section > 0 and section not in self.section_symbol:
                if self.symbol_name(i) == self.section_name(section):
                    self.section_symbol[section] = i
            i += 1 + naux

    # -- reading ----------------------------------------------------------------------------------------------------
    def _symbol(self, i):
        return struct.unpack_from('<8sIhHBB', self.data, self.symptr + i * SYM_SIZE)

    def symbol_name(self, i):
        raw = self.data[self.symptr + i * SYM_SIZE:self.symptr + i * SYM_SIZE + 8]
        if raw[:4] == b'\0\0\0\0':
            off, = struct.unpack_from('<I', raw, 4)
            end = self.strings.find(b'\0', off - 4)
            return self.strings[off - 4:end].decode('latin-1')
        return bytes(raw).rstrip(b'\0').decode('latin-1')

    def section_header(self, sec):
        return 20 + (sec - 1) * 40

    def section_name(self, sec):
        raw = bytes(self.data[self.section_header(sec):self.section_header(sec) + 8]).rstrip(b'\0').decode('latin-1')
        if raw.startswith('/') and raw[1:].isdigit():
            off = int(raw[1:])
            end = self.strings.find(b'\0', off - 4)
            return self.strings[off - 4:end].decode('latin-1')
        return raw

    def relocations(self, sec):
        """(file offset of the first real entry, count) of a section's relocation table."""
        h = self.section_header(sec)
        relptr, = struct.unpack_from('<I', self.data, h + 24)
        nrel, = struct.unpack_from('<H', self.data, h + 32)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        if flags & NRELOC_OVFL:
            count = struct.unpack_from('<I', self.data, relptr)[0] - 1
            return relptr + RELOC_SIZE, count
        return relptr, nrel

    def section_raw(self, sec):
        h = self.section_header(sec)
        size, raw = struct.unpack_from('<II', self.data, h + 16)
        return raw, size

    # -- edits ------------------------------------------------------------------------------------------------------
    def _string(self, s):
        if s not in self.string_at:
            self.string_at[s] = 4 + len(self.strings)
            self.strings += s.encode('latin-1') + b'\0'
        return self.string_at[s]

    def _name8(self, name):
        raw = name.encode('latin-1')
        if len(raw) <= 8:
            return raw.ljust(8, b'\0')
        return struct.pack('<II', 0, self._string(name))

    def rename(self, i, name):
        if i >= self.nsyms:             # a symbol appended by this editor
            rec = self.new_symbols[i - self.nsyms]
            self.new_symbols[i - self.nsyms] = self._name8(name) + rec[8:]
        else:
            o = self.symptr + i * SYM_SIZE
            self.data[o:o + 8] = self._name8(name)
        self.changed = True

    def undefine(self, i):
        o = self.symptr + i * SYM_SIZE
        name8, value, section, typ, storage, naux = self._symbol(i)
        if naux:
            raise ValueError('%s: symbol %d has aux records; only plain definitions can become references' % (self.name, i))
        struct.pack_into('<IhHBB', self.data, o + 8, 0, 0, typ, 2, 0)
        self.changed = True

    def promote(self, i):
        o = self.symptr + i * SYM_SIZE
        self.data[o + 16] = 2
        self.changed = True

    def add_external(self, name, typ=0):
        if name in self.externals:
            return self.externals[name]
        index = self.nsyms + len(self.new_symbols)
        self.new_symbols.append(struct.pack('<8sIhHBB', self._name8(name), 0, 0, typ, 2, 0))
        self.externals[name] = index
        self.changed = True
        return index

    def add_definition(self, name, section, value, typ=0x20):
        """A new external symbol defined at value in section (a second public name for a function); its index."""
        index = self.nsyms + len(self.new_symbols)
        self.new_symbols.append(struct.pack('<8sIhHBB', self._name8(name), value, section, typ, 2, 0))
        self.changed = True
        return index

    def redirect(self, sec, n, symbol, delta=0):
        start, count = self.relocations(sec)
        if not 0 <= n < count:
            raise IndexError('%s: section %d has no relocation %d' % (self.name, sec, n))
        o = start + n * RELOC_SIZE
        offset, _, typ = struct.unpack_from('<IIH', self.data, o)
        struct.pack_into('<I', self.data, o + 4, symbol)
        if delta:
            fmt = RELOC_FIELD.get(typ)
            if fmt is None:
                raise ValueError('%s: cannot add an offset to a relocation of type %d' % (self.name, typ))
            raw, _ = self.section_raw(sec)
            value, = struct.unpack_from(fmt, self.data, raw + offset)
            struct.pack_into('<I', self.data, raw + offset, (value + delta) & 0xffffffff)
        self.changed = True

    def drop_relocations(self, sec, keep=()):
        """Delete every relocation of sec whose number is not in keep and zero the field it patched (an initialiser
        table entry dropped this way reads as a null pointer, which the CRT skips)."""
        keep = set(keep)
        start, count = self.relocations(sec)
        raw, size = self.section_raw(sec)
        kept = []
        for n in range(count):
            entry = bytes(self.data[start + n * RELOC_SIZE:start + (n + 1) * RELOC_SIZE])
            if n in keep:
                kept.append(entry)
                continue
            offset, _, typ = struct.unpack_from('<IIH', entry)
            if raw and offset + 4 <= size and typ in RELOC_FIELD:
                struct.pack_into('<I', self.data, raw + offset, 0)
        for n, entry in enumerate(kept):
            self.data[start + n * RELOC_SIZE:start + (n + 1) * RELOC_SIZE] = entry
        h = self.section_header(sec)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        if flags & NRELOC_OVFL:
            struct.pack_into('<I', self.data, start - RELOC_SIZE, len(kept) + 1)
        else:
            struct.pack_into('<H', self.data, h + 32, len(kept))
        si = self.section_symbol.get(sec)
        if si is not None:
            struct.pack_into('<H', self.data, self.symptr + (si + 1) * SYM_SIZE + 4, min(len(kept), 0xffff))
        self.changed = True
        return count - len(kept)

    def _set_count(self, sec, count):
        """The relocation count of sec in its header (or its overflow entry) and its section symbol's aux record."""
        h = self.section_header(sec)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        if flags & NRELOC_OVFL:
            relptr, = struct.unpack_from('<I', self.data, h + 24)
            struct.pack_into('<I', self.data, relptr, count + 1)
        else:
            struct.pack_into('<H', self.data, h + 32, count)
        si = self.section_symbol.get(sec)
        if si is not None:
            struct.pack_into('<H', self.data, self.symptr + (si + 1) * SYM_SIZE + 4, min(count, 0xffff))

    def add_relocations(self, sec, entries):
        """Append relocations [(offset, symbol index, type)] to sec. The grown table is written just before the
        symbol table (every section's contents and relocations come before it in the compiler's objects), and the
        header points at it; the old table's bytes stay behind, unused."""
        if not entries:
            return
        for s in range(1, self.nsections + 1):
            h = self.section_header(s)
            size, raw, relptr = struct.unpack_from('<III', self.data, h + 16)
            if raw + size > self.symptr or relptr > self.symptr:
                raise ValueError('%s: section %d lies after the symbol table' % (self.name, s))
        start, count = self.relocations(sec)
        old = bytes(self.data[start:start + count * RELOC_SIZE])
        new = b''.join(struct.pack('<IIH', off, symbol, typ) for off, symbol, typ in entries)
        total = count + len(entries)
        h = self.section_header(sec)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        if total > 0xffff:
            flags |= NRELOC_OVFL
        table = (struct.pack('<IIH', total + 1, 0, 0) if flags & NRELOC_OVFL else b'') + old + new
        at = self.symptr
        self.data[at:at] = table
        self.symptr += len(table)
        struct.pack_into('<I', self.data, 8, self.symptr)
        struct.pack_into('<I', self.data, h + 24, at)
        struct.pack_into('<I', self.data, h + 36, flags)
        if flags & NRELOC_OVFL:
            struct.pack_into('<H', self.data, h + 32, 0xffff)
        self._set_count(sec, total)
        self.changed = True

    def patch(self, sec, offset, raw):
        base, size = self.section_raw(sec)
        if not base or offset + len(raw) > size:
            raise ValueError('%s: section %d has no bytes at %#x' % (self.name, sec, offset))
        self.data[base + offset:base + offset + len(raw)] = raw
        self.changed = True

    def set_selection(self, sec, selection):
        """The COMDAT selection of a section (2: any copy may stand for all; the first one linked is kept)."""
        si = self.section_symbol[sec]
        self.data[self.symptr + (si + 1) * SYM_SIZE + 14] = selection
        self.changed = True

    def set_flags(self, sec, flags):
        struct.pack_into('<I', self.data, self.section_header(sec) + 36, flags)
        self.changed = True

    def set_weak_default(self, i, symbol):
        """The default of weak external i (the TagIndex of its aux record): link.exe uses that symbol where nothing
        defines the weak external's own name."""
        name8, value, section, typ, storage, naux = self._symbol(i)
        if storage != 105 or not naux:
            raise ValueError('%s: symbol %d is not a weak external' % (self.name, i))
        struct.pack_into('<I', self.data, self.symptr + (i + 1) * SYM_SIZE, symbol)
        self.changed = True

    def set_value(self, i, value):
        """A symbol's value: for a definition, its offset in its section."""
        if i >= self.nsyms:             # a symbol appended by this editor
            rec = bytearray(self.new_symbols[i - self.nsyms])
            struct.pack_into('<I', rec, 8, value & 0xffffffff)
            self.new_symbols[i - self.nsyms] = bytes(rec)
        else:
            struct.pack_into('<I', self.data, self.symptr + i * SYM_SIZE + 8, value & 0xffffffff)
        self.changed = True

    def set_alignment(self, sec, align):
        """A section's alignment, 1 to 16 bytes (the IMAGE_SCN_ALIGN_* field of its characteristics)."""
        h = self.section_header(sec)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        struct.pack_into('<I', self.data, h + 36, flags & ~ALIGN_MASK | ALIGN_FIELD[align] << 20)
        self.changed = True

    def set_section_name(self, sec, name):
        """A section's name, and its section symbol's with it: the linker groups and orders contributions by name
        (.tls$G... before .tls$Z, .text$00401000 before .text$00401020). Up to 8 bytes it is kept in the header itself;
        a longer one goes to the string table and the header holds /<offset> in decimal, as the COFF format allows in
        objects (link.exe reads it; the section symbol's name is a string table entry like any long symbol name)."""
        raw = name.encode('latin-1')
        if len(raw) <= 8:
            field = raw.ljust(8, b'\0')
        else:
            field = ('/%d' % self._string(name)).encode('latin-1')
            if len(field) > 8:
                raise ValueError('%s: string table offset of section name %r has more than 7 digits' % (self.name, name))
            field = field.ljust(8, b'\0')
        h = self.section_header(sec)
        self.data[h:h + 8] = field
        si = self.section_symbol.get(sec)
        if si is not None:
            self.rename(si, name)
        self.changed = True

    def split_section(self, sec, cuts):
        """Split section sec at the offsets cuts (0 < cut < size, increasing) into one section per piece. Piece 0 stays
        sec; piece i is a new section numbered after every existing one (returned, in order). Every new header
        follows the existing ones (the file after them moves by 40 bytes a section, every pointer with it); a piece's
        bytes stay where they are (its header points into the old section's data); its relocations get a table of
        their own before the symbol table, offsets rebased. Symbols defined in the section move to their piece,
        values rebased. Each new section gets a section symbol (static, aux record: length, relocations, the old
        section's COMDAT number and selection, so an associative piece stays associative to the same parent). A
        relocation anywhere through the old section's symbol (symbol + offset in the field) follows the piece the
        offset falls in. The caller makes sure no branch without a relocation crosses a cut. A3 pass 4: a section of
        uninitialised data has no raw data (its size in SizeOfRawData, PointerToRawData 0): its pieces are extents
        of it, with no raw pointer either, no bytes and no relocations to carve; symbols move as for any split."""
        cuts = sorted(set(cuts))
        h = self.section_header(sec)
        size, raw = struct.unpack_from('<II', self.data, h + 16)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        uninitialised = bool(flags & 0x80)      # IMAGE_SCN_CNT_UNINITIALIZED_DATA
        if not cuts or cuts[0] <= 0 or cuts[-1] >= size or not (raw or uninitialised):
            raise ValueError('%s: cannot split section %d (%d bytes) at %s' % (self.name, sec, size, cuts))
        old_si = self.section_symbol.get(sec)
        if old_si is None:
            raise ValueError('%s: section %d has no section symbol' % (self.name, sec))
        aux_at = self.symptr + (old_si + 1) * SYM_SIZE
        checksum, number, selection = struct.unpack_from('<IHB', self.data, aux_at + 8)
        bounds = [0] + cuts + [size]
        start, count = self.relocations(sec)
        entries = [struct.unpack_from('<IIH', self.data, start + n * RELOC_SIZE) for n in range(count)]
        # the headers: k new ones after the existing ones, the rest of the file moved by 40 * k
        k = len(cuts)
        end_of_headers = 20 + self.nsections * 40
        self.data[end_of_headers:end_of_headers] = bytes(40 * k)
        shift = 40 * k
        for s in range(1, self.nsections + 1):
            hs = self.section_header(s)
            for field in (20, 24, 28):
                v, = struct.unpack_from('<I', self.data, hs + field)
                if v:
                    struct.pack_into('<I', self.data, hs + field, v + shift)
        self.symptr += shift
        struct.pack_into('<I', self.data, 8, self.symptr)
        if raw:
            raw += shift
        first = self.nsections + 1
        self.nsections += k
        struct.pack_into('<H', self.data, 2, self.nsections)
        # piece 0 keeps the old header: its size and its relocations (in place, the table shortened; the other
        # pieces' fields are their bytes now, so nothing is zeroed)
        def piece_of(off):
            return max(i for i in range(len(bounds) - 1) if bounds[i] <= off) if off < size else len(bounds) - 2
        mine0 = [e for e in entries if piece_of(e[0]) == 0]
        start, count = self.relocations(sec)          # (moved with the file)
        for n, e in enumerate(mine0):
            struct.pack_into('<IIH', self.data, start + n * RELOC_SIZE, *e)
        if flags & NRELOC_OVFL:
            struct.pack_into('<I', self.data, start - RELOC_SIZE, len(mine0) + 1)
        else:
            struct.pack_into('<H', self.data, h + 32, len(mine0))
        struct.pack_into('<I', self.data, h + 16, bounds[1])
        name_field = bytes(self.data[h:h + 8])
        new_secs = []
        moved = {}                      # old symbol index -> its new record's
        for rec in self.new_symbols:    # (a definition this editor added must not lie in a piece that moves)
            if len(rec) == SYM_SIZE and struct.unpack_from('<h', rec, 12)[0] == sec and \
                    struct.unpack_from('<I', rec, 8)[0] >= bounds[1] and rec[16] in (2, 3):
                raise ValueError('%s: section %d has an added definition in a piece that moves' % (self.name, sec))
        for i in range(1, len(bounds) - 1):
            lo, hi = bounds[i], bounds[i + 1]
            s = first + i - 1
            hs = self.section_header(s)
            mine = [(off - lo, si, typ) for off, si, typ in entries if lo <= off < hi]
            struct.pack_into('<8sIIIIIIHHI', self.data, hs, name_field, 0, 0, hi - lo, raw + lo if raw else 0, 0, 0,
                             0, 0, flags & ~NRELOC_OVFL)
            if mine:                    # its own table, before the symbol table (as add_relocations writes)
                table = (struct.pack('<IIH', len(mine) + 1, 0, 0) if len(mine) > 0xffff else b'') + \
                    b''.join(struct.pack('<IIH', *e) for e in mine)
                at = self.symptr
                self.data[at:at] = table
                self.symptr += len(table)
                struct.pack_into('<I', self.data, 8, self.symptr)
                struct.pack_into('<I', self.data, hs + 24, at)
                if len(mine) > 0xffff:
                    struct.pack_into('<I', self.data, hs + 36, flags | NRELOC_OVFL)
                    struct.pack_into('<H', self.data, hs + 32, 0xffff)
                else:
                    struct.pack_into('<H', self.data, hs + 32, len(mine))
            # the piece's section symbol (an aux record of the section definition format)
            si = self.nsyms + len(self.new_symbols)
            self.new_symbols.append(struct.pack('<8sIhHBB', self._name8(self.section_name(sec)), 0, s, 0, 3, 1))
            self.new_symbols.append(struct.pack('<IHHIHB3s', hi - lo, min(len(mine), 0xffff), 0, 0, number,
                                                selection, b''))
            self.section_symbol[s] = si
            new_secs.append(s)
            # the symbols defined in this piece follow it as new records after its section symbol: link.exe wants
            # a COMDAT section's section symbol to be the first symbol of that section (LNK1162 otherwise). The old
            # record, which nothing uses any more (every relocation is pointed at the new one below), becomes an
            # absolute static of value 0 named $fnvsplit: in no section, the map lists it outside the image
            j = 0
            while j < self.nsyms:
                name8, value, section, typ, storage, naux = self._symbol(j)
                if section == sec and j != old_si and lo <= value < (hi if hi < size else size + 1) and naux:
                    raise ValueError('%s: symbol %d of section %d has aux records' % (self.name, j, sec))
                if section == sec and j != old_si and lo <= value < (hi if hi < size else size + 1):
                    moved[j] = self.nsyms + len(self.new_symbols)
                    self.new_symbols.append(struct.pack('<8sIhHBB', self._name8(self.symbol_name(j)), value - lo, s,
                                                        typ, storage, 0))
                    self.rename(j, '$fnvsplit')
                    struct.pack_into('<IhHBB', self.data, self.symptr + j * SYM_SIZE + 8, 0, -1, typ, 3, 0)
                j += 1 + naux
        aux0 = self.symptr + (old_si + 1) * SYM_SIZE        # the old section symbol's aux: length, relocations
        struct.pack_into('<IH', self.data, aux0, bounds[1], min(len(mine0), 0xffff))
        # every relocation of the object that names a moved symbol names its new record
        for s in range(1, self.nsections + 1):
            st, cnt = self.relocations(s)
            for n in range(cnt):
                o = st + n * RELOC_SIZE
                si, = struct.unpack_from('<I', self.data, o + 4)
                if si in moved:
                    struct.pack_into('<I', self.data, o + 4, moved[si])
        # relocations through the old section symbol follow the piece their offset falls in
        for s in range(1, self.nsections + 1):
            st, cnt = self.relocations(s)
            sraw, ssize = self.section_raw(s)
            for n in range(cnt):
                o = st + n * RELOC_SIZE
                off, si, typ = struct.unpack_from('<IIH', self.data, o)
                if si != old_si or typ not in RELOC_FIELD or not sraw:
                    continue
                fmt = RELOC_FIELD[typ]
                v, = struct.unpack_from(fmt, self.data, sraw + off)
                if bounds[1] <= v < size:
                    p = piece_of(v)
                    struct.pack_into('<I', self.data, o + 4, self.section_symbol[new_secs[p - 1]])
                    struct.pack_into('<I', self.data, sraw + off, (v - bounds[p]) & 0xffffffff)
        self.moved = getattr(self, 'moved', {})
        self.moved.update(moved)
        self.changed = True
        return new_secs

    def trim_section(self, sec, lo, hi):
        """Keep only the bytes [lo, hi) of section sec (milestone 3, stage 3c1: a vftable whose object section begins
        with a slot -1 the original's item does not have, or runs past the original's vftable). The header points at
        the bytes from lo and holds hi - lo; the relocations outside the range are deleted, the others rebased; the
        symbols defined in the section move by -lo (none may lie outside the range but the section symbol); a
        relocation anywhere in the object through the section symbol (symbol + offset in the field) is rebased too.
        Returns the number of relocations deleted."""
        h = self.section_header(sec)
        size, raw = struct.unpack_from('<II', self.data, h + 16)
        if not 0 <= lo < hi <= size or not raw:
            raise ValueError('%s: cannot trim section %d (%d bytes) to [%d, %d)' % (self.name, sec, size, lo, hi))
        si_sec = self.section_symbol.get(sec)
        j = 0
        while j < self.nsyms:
            name8, value, section, typ, storage, naux = self._symbol(j)
            if section == sec and j != si_sec and storage in (2, 3):
                if not lo <= value < hi:
                    raise ValueError('%s: symbol %s of section %d lies outside [%d, %d)' % (
                        self.name, self.symbol_name(j), sec, lo, hi))
                struct.pack_into('<I', self.data, self.symptr + j * SYM_SIZE + 8, value - lo)
            j += 1 + naux
        for rec_i, rec in enumerate(self.new_symbols):       # (a definition this editor added in the section)
            if len(rec) == SYM_SIZE and struct.unpack_from('<h', rec, 12)[0] == sec and rec[16] in (2, 3):
                value = struct.unpack_from('<I', rec, 8)[0]
                if not lo <= value < hi:
                    raise ValueError('%s: an added definition of section %d lies outside [%d, %d)' % (
                        self.name, sec, lo, hi))
                self.new_symbols[rec_i] = rec[:8] + struct.pack('<I', value - lo) + rec[12:]
        start, count = self.relocations(sec)
        entries = [struct.unpack_from('<IIH', self.data, start + n * RELOC_SIZE) for n in range(count)]
        keep = [(off - lo, si, typ) for off, si, typ in entries if lo <= off and off + 4 <= hi]
        for n, e in enumerate(keep):
            struct.pack_into('<IIH', self.data, start + n * RELOC_SIZE, *e)
        flags, = struct.unpack_from('<I', self.data, h + 36)
        if flags & NRELOC_OVFL:
            struct.pack_into('<I', self.data, start - RELOC_SIZE, len(keep) + 1)
        else:
            struct.pack_into('<H', self.data, h + 32, len(keep))
        struct.pack_into('<II', self.data, h + 16, hi - lo, raw + lo)
        if si_sec is not None:
            struct.pack_into('<IH', self.data, self.symptr + (si_sec + 1) * SYM_SIZE, hi - lo, min(len(keep), 0xffff))
        # relocations through the section symbol: the field is an offset into the section
        for s in range(1, self.nsections + 1):
            st, cnt = self.relocations(s)
            sraw, ssize = self.section_raw(s)
            for n in range(cnt):
                off, si, typ = struct.unpack_from('<IIH', self.data, st + n * RELOC_SIZE)
                if si != si_sec or typ not in RELOC_FIELD or not sraw:
                    continue
                fmt = RELOC_FIELD[typ]
                v, = struct.unpack_from(fmt, self.data, sraw + off)
                if not lo <= v <= hi:
                    raise ValueError('%s: a reference through section %d\'s symbol reaches offset %d, outside [%d, %d]'
                                     % (self.name, sec, v, lo, hi))
                struct.pack_into('<I', self.data, sraw + off, (v - lo) & 0xffffffff)
        self.changed = True
        return len(entries) - len(keep)

    # -- writing ----------------------------------------------------------------------------------------------------
    def bytes(self):
        total = self.nsyms + len(self.new_symbols)
        out = bytearray(self.data[:self.symptr + self.nsyms * SYM_SIZE])
        struct.pack_into('<I', out, 12, total)
        for rec in self.new_symbols:
            out += rec
        out += struct.pack('<I', 4 + len(self.strings))
        out += self.strings
        return bytes(out)

    def write(self, path):
        with open(path, 'wb') as f:
            f.write(self.bytes())
