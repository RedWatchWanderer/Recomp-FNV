#!/usr/bin/env python3
"""Read Microsoft static libraries (.lib archives) and the i386 COFF objects inside them.

Used by tools/out_of_scope.py to take the MSVC 2008 SP1 CRT libraries apart: every member object, its sections
(bytes, flags, relocations) and its symbols. Nothing here touches the game. Python 3.8.

The archive is the Unix "ar" layout Microsoft uses: "!<arch>\\n", then members with a 60-byte header (name[16],
date[12], uid[6], gid[6], mode[8], size[10], "`\\n"). The first two members ("/") are the linker's symbol indexes,
"//" is the long-name table and a member name "/123" is an offset into it. Import libraries hold short-import
records (machine 0, signature 0xffff) instead of objects; they are reported as kind 'import' and not parsed.
"""
import struct

# IMAGE_REL_I386_*: how many bytes of the section a relocation of each type patches
RELOC_WIDTH = {0x01: 2, 0x02: 2, 0x06: 4, 0x07: 4, 0x09: 2, 0x0a: 2, 0x0b: 4, 0x0c: 4, 0x0d: 1, 0x14: 4}
REL32 = 0x14
DIR32 = 0x06
DIR32NB = 0x07
SECTION = 0x0a
SECREL = 0x0b

IMAGE_SCN_CNT_CODE = 0x20
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x40
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x80
IMAGE_SCN_LNK_COMDAT = 0x1000
IMAGE_SCN_LNK_REMOVE = 0x800
IMAGE_SCN_LNK_INFO = 0x200


class Section:
    __slots__ = ('index', 'name', 'data', 'flags', 'relocs', 'comdat_selection', 'symbols')

    def __init__(self, index, name, data, flags, relocs):
        self.index = index          # 1-based, as symbol records use it
        self.name = name
        self.data = data
        self.flags = flags
        self.relocs = relocs        # [(offset, symbol_index, type)]
        self.comdat_selection = None
        self.symbols = []           # Symbol objects defined in this section, by value

    @property
    def is_code(self):
        return bool(self.flags & IMAGE_SCN_CNT_CODE) and not self.flags & IMAGE_SCN_LNK_REMOVE

    @property
    def is_comdat(self):
        return bool(self.flags & IMAGE_SCN_LNK_COMDAT)

    def mask(self):
        """Bytes of the section that a relocation patches (True), the rest being fixed by the compiler."""
        m = bytearray(len(self.data))
        for offset, _, kind in self.relocs:
            for i in range(offset, min(len(m), offset + RELOC_WIDTH.get(kind, 4))):
                m[i] = 1
        return m


class Symbol:
    __slots__ = ('index', 'name', 'value', 'section', 'type', 'storage', 'aux')

    def __init__(self, index, name, value, section, typ, storage, aux):
        self.index = index
        self.name = name
        self.value = value
        self.section = section      # >0: section index; 0: undefined (external); -1: absolute; -2: debug
        self.type = typ
        self.storage = storage      # 2 external, 3 static, 103 file, 105 weak external, ...
        self.aux = aux

    @property
    def is_function(self):
        return self.type == 0x20

    @property
    def defined(self):
        return self.section > 0


class CoffObject:
    """An i386 COFF object parsed from bytes (a library member or a .obj file)."""

    def __init__(self, data, name=''):
        self.name = name
        self.data = data
        machine, count, stamp, symptr, symcount, optsize, chars = struct.unpack_from('<HHIIIHH', data)
        if machine not in (0x14c, 0):   # 0 = IMAGE_FILE_MACHINE_UNKNOWN: objects holding no code (data, directives)
            raise ValueError('%s: not an i386 COFF object (machine 0x%x)' % (name, machine))
        if optsize:
            raise ValueError('%s: has an optional header (an executable?)' % name)
        self.timestamp = stamp
        self.sections = [None]
        for i in range(count):
            sname, vsize, vaddr, length, raw, relptr, lnptr, nrel, nln, flags = struct.unpack_from('<8sIIIIIIHHI', data, 20 + i * 40)
            if flags & 0x1000000:   # IMAGE_SCN_LNK_NRELOC_OVFL: the first relocation holds the count
                raise ValueError('%s: extended relocation count' % name)
            if raw == 0 or flags & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
                content = bytes(length)
            else:
                content = data[raw:raw + length]
            relocs = [struct.unpack_from('<IIH', data, relptr + n * 10) for n in range(nrel)]
            self.sections.append(Section(i + 1, sname.rstrip(b'\0').decode('latin-1'), content, flags, relocs))
        strptr = symptr + symcount * 18
        strlen, = struct.unpack_from('<I', data, strptr) if symcount else (4,)
        strings = data[strptr:strptr + strlen]
        self.symbols = {}
        self.by_name = {}
        i = 0
        while i < symcount:
            rawname, value, section, typ, storage, naux = struct.unpack_from('<8sIhHBB', data, symptr + i * 18)
            if rawname[:4] == b'\0\0\0\0':
                off, = struct.unpack_from('<I', rawname, 4)
                sname = strings[off:strings.find(b'\0', off)].decode('latin-1')
            else:
                sname = rawname.rstrip(b'\0').decode('latin-1')
            aux = data[symptr + (i + 1) * 18: symptr + (i + 1 + naux) * 18]
            sym = Symbol(i, sname, value, section, typ, storage, aux)
            self.symbols[i] = sym
            self.by_name.setdefault(sname, []).append(sym)
            if 0 < section < len(self.sections):
                sec = self.sections[section]
                # the section symbol (storage static, value 0, name == section name) carries the COMDAT selection
                if storage == 3 and value == 0 and sname == sec.name and naux >= 1 and sec.is_comdat:
                    sec.comdat_selection = aux[14]
                elif sname != sec.name:
                    sec.symbols.append(sym)
            i += 1 + naux
        for sec in self.sections[1:]:
            sec.symbols.sort(key=lambda s: s.value)

    def defined_symbols(self):
        for sym in self.symbols.values():
            if sym.defined and sym.storage in (2, 3) and sym.name != self.sections[sym.section].name:
                yield sym


class Archive:
    """A .lib file: iterate over (member name, kind, payload). kind is 'object', 'import' or 'other'."""

    def __init__(self, path):
        self.path = path
        with open(path, 'rb') as f:
            self.data = f.read()
        if self.data[:8] != b'!<arch>\n':
            raise ValueError('%s: not an archive' % path)
        self.members = []
        longnames = b''
        pos = 8
        n = len(self.data)
        while pos + 60 <= n:
            name = self.data[pos:pos + 16].rstrip()
            size = int(self.data[pos + 48:pos + 58].strip() or b'0')
            start = pos + 60
            payload = self.data[start:start + size]
            if name == b'//':
                longnames = payload
            elif name != b'/':
                if name.startswith(b'/'):
                    off = int(name[1:])
                    text = longnames[off:longnames.find(b'\0', off)].decode('latin-1')
                else:
                    text = name.rstrip(b'/').decode('latin-1')
                self.members.append((text, start, size))
            pos = start + size + (size & 1)

    def objects(self):
        """Yield (member_name, CoffObject) for every real object; skip import records and anonymous objects."""
        for name, start, size in self.members:
            payload = self.data[start:start + size]
            machine, sig2 = struct.unpack_from('<HH', payload)
            if machine == 0 and sig2 == 0xffff:
                continue    # short import record (import library) or anonymous LTCG object
            yield name, CoffObject(payload, name)


def basename(member):
    return member.replace('\\', '/').rsplit('/', 1)[-1]
