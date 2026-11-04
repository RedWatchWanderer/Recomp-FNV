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
  set_section_name(sec, name)      the section's name (8 bytes at most) and its section symbol's
  set_weak_default(i, symbol)      a weak external's default (the symbol its aux record names: ??_E's ??_G)
  set_value(i, value)              a symbol's value (its offset in its section)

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
        struct.pack_into('<I', self.data, self.symptr + i * SYM_SIZE + 8, value & 0xffffffff)
        self.changed = True

    def set_section_name(self, sec, name):
        """A section's name (at most 8 bytes, kept in the header itself), and its section symbol's with it: the
        linker groups and orders contributions by name (.tls$G... before .tls$Z)."""
        raw = name.encode('latin-1')
        if len(raw) > 8:
            raise ValueError('%s: section name %r is longer than 8 bytes' % (self.name, name))
        h = self.section_header(sec)
        self.data[h:h + 8] = raw.ljust(8, b'\0')
        si = self.section_symbol.get(sec)
        if si is not None:
            self.rename(si, name)
        self.changed = True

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
