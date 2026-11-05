#!/usr/bin/env python3
"""Milestone 3, stage 3e: the resource section as an object of our own, rsrc.obj, laid out as the original's.

link.exe turns a .res into an object with cvtres and lays the resources out its way: the directory in .rsrc$01 (version
0.0 in every table, code page 0 in every data entry), the data in .rsrc$02 from a 16-byte boundary, each resource
aligned to 8 (docs/milestone3_plan.md, Part 1, ".rsrc: the 24 bytes"). The original's section is not that: it was
written after the link by Windows' resource updater (BeginUpdateResource / UpdateResource / EndUpdateResource), whose
layout differs in four things, measured on your image at stage 3e's gate G1:
  version     4.0 in every directory table;
  code page   the build machine's in every data entry (1252), where cvtres writes 0;
  alignment   the data starts at the directory's end and every item is aligned to 4;
  fill        every gap the alignment leaves is filled with the updater's pattern PADDINGXXPADDING from the gap's start,
              and so is the section's file-alignment slack past its virtual size.
The tables, entries and strings are laid out as cvtres lays them: the tables breadth first (the root, a table per type,
a table per name), then the data entries in the same order, then the name strings. (A probe of our own run through the
updater, stage 3e's G1, wrote all four; it also rewrote SizeOfInitializedData as the sum of the initialized sections'
raw sizes, which stays a known difference of the relink, and left the CheckSum and .reloc as link.exe wrote them.)

So this object holds one section, .rsrc$01: the directory and the data in that layout, a DIR32NB relocation at each data
entry's address field (link.exe adds the section's RVA, as it does for cvtres's relocations to .rsrc$02). The slack past
the section's virtual size is the file's, which link.exe writes as zeros: fill_slack writes the updater's fill there
after the link (tools/link.py's post-link step). Facts, not copies: the resources themselves (types, names, languages,
bytes and code pages) are your own, read from your image at link time as tools/link.py read them for original.res
before; the layout is the rule above, and every table, entry, string and data item is checked against your image's
offsets. The object holds bytes of the game: it is written into the link's out-dir, never into the repository.
"""
import collections
import struct

import coff_lib
from gen_globals import CoffWriter

# IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_READ: the image's .rsrc is read-only (0x40000040), as link.exe makes it from
# cvtres's object; from an object of ours it keeps the object's flags, so cvtres's MEM_WRITE is left out
DATA = 0x40000040
DIR32NB = coff_lib.DIR32NB
VERSION = (4, 0)                # the updater's directory tables: major, minor
ALIGN = 4                       # the updater's alignment of every item after the directory
FILL = b'PADDINGXXPADDING'      # the updater's fill of every gap, from the gap's start
SUBDIR = 0x80000000


def original_resources(img):
    """Your image's resource tree, as facts: [(type, [(name, [(language, bytes, code page)])])] in the directory's
    order, a type or name an int or a string; and the directory's layout to check ours against: {('table', path),
    ('entry', path), ('string', path), ('data', path): offset from the directory's start}."""
    rva, size = img.dir('RESOURCE')
    layout = {}

    def label(ident, path):
        if ident & SUBDIR:
            o = img.off(rva + (ident & 0x7fffffff))
            n, = struct.unpack_from('<H', img.data, o)
            name = img.data[o + 2:o + 2 + 2 * n].decode('utf-16-le')
            layout[('string', path + (name,))] = ident & 0x7fffffff
            return name
        return ident

    def table(t, path):
        layout[('table', path)] = t - rva
        o = img.off(t)
        nnamed, nid = struct.unpack_from('<HH', img.data, o + 12)
        out = []
        for i in range(nnamed + nid):
            ident, off = struct.unpack_from('<II', img.data, o + 16 + 8 * i)
            p = path + (label(ident, path),)
            if off & SUBDIR:
                out.append((p[-1], table(rva + (off & 0x7fffffff), p)))
            else:
                layout[('entry', p)] = off
                data_rva, length, codepage, _ = struct.unpack_from('<IIII', img.data, img.off(rva + off))
                layout[('data', p)] = data_rva - rva
                out.append((p[-1], (img.data[img.off(data_rva):img.off(data_rva) + length], codepage)))
        return out
    return table(rva, ()), layout, size


def fill_slack(data):
    """The updater's fill of the resource section's file-alignment slack, after the link: from the end of the section's
    virtual size to the end of its raw data, the pattern from the slack's start (link.exe writes zeros there). data is
    the image's bytes, a bytearray changed in place; returns the number of bytes written."""
    e, = struct.unpack_from('<I', data, 0x3c)
    nsec, = struct.unpack_from('<H', data, e + 6)
    optsize, = struct.unpack_from('<H', data, e + 20)
    rva, = struct.unpack_from('<I', data, e + 24 + 96 + 8 * 2)         # the resource directory's RVA
    for i in range(nsec):
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', data, e + 24 + optsize + 40 * i + 8)
        if rva and va <= rva < va + max(vsize, rawsize):
            n = max(0, rawsize - vsize)
            data[rawptr + vsize:rawptr + rawsize] = (FILL * (n // len(FILL) + 1))[:n]
            return n
    return 0


def entry_order(children):
    """The PE format's order of a table's entries: named entries first, then IDs ascending."""
    named = [c for c in children if not isinstance(c[0], int)]
    ids = [c for c in children if isinstance(c[0], int)]
    return named + ids


def write_rsrc(img, path):
    """rsrc.obj at path, from your image's resources. Returns stats; raises when an item of the layout is not at your
    image's offset."""
    tree, original, original_size = original_resources(img)
    # the tables breadth first, each table's entries in the PE format's order
    tables = []                                     # (path, [(label, child)])
    level = [((), tree)]
    while level:
        nxt = []
        for p, children in level:
            children = entry_order(children)
            tables.append((p, children))
            for lab, child in children:
                if isinstance(child, list):
                    nxt.append((p + (lab,), child))
        level = nxt
    at = {}
    off = 0
    for p, children in tables:
        at[('table', p)] = off
        off += 16 + 8 * len(children)
    by_path = dict(tables)
    leaves = []                                     # the data entries in walk order (depth first)

    def walk(p):
        for lab, child in by_path[p]:
            if isinstance(child, list):
                walk(p + (lab,))
            else:
                leaves.append((p + (lab,), child))
    walk(())
    for p, child in leaves:
        at[('entry', p)] = off
        off += 16
    strings = bytearray()
    string_at = off
    for p, children in tables:
        for lab, child in children:
            if not isinstance(lab, int):
                at[('string', p + (lab,))] = string_at + len(strings)
                text = lab.encode('utf-16-le')
                strings += struct.pack('<H', len(text) // 2) + text
    off += len(strings)
    directory = off
    body = bytearray(directory)
    for p, children in tables:
        o = at[('table', p)]
        named = sum(1 for lab, c in children if not isinstance(lab, int))
        struct.pack_into('<IIHHHH', body, o, 0, 0, VERSION[0], VERSION[1], named, len(children) - named)
        for i, (lab, child) in enumerate(children):
            ident = lab if isinstance(lab, int) else SUBDIR | at[('string', p + (lab,))]
            target = SUBDIR | at[('table', p + (lab,))] if isinstance(child, list) else at[('entry', p + (lab,))]
            struct.pack_into('<II', body, o + 16 + 8 * i, ident, target)
    body[string_at:directory] = strings

    def pad_to(n):
        gap = n - len(body)
        body.extend((FILL * (gap // len(FILL) + 1))[:gap])
    relocs, padding = [], 0
    for p, (data, codepage) in leaves:
        start = (len(body) + ALIGN - 1) // ALIGN * ALIGN
        padding += start - len(body)
        pad_to(start)
        at[('data', p)] = start
        struct.pack_into('<IIII', body, at[('entry', p)], start, len(data), codepage, 0)
        relocs.append(at[('entry', p)])
        body += data
    end = (len(body) + ALIGN - 1) // ALIGN * ALIGN
    padding += end - len(body)
    pad_to(end)
    w = CoffWriter()
    w.symbol('@feat.00', 1, -1, 0, 3)
    n1, s1 = w.section('.rsrc$01', DATA, bytes(body), len(body))
    for o in relocs:
        w.reloc(n1, o, s1, DIR32NB)
    w.write(path)
    # the layout against your image's: every item at the original's offset from the directory's start
    bad = collections.Counter(k[0] for k, v in original.items() if at.get(k) != v)
    bad.update(k[0] for k in at if k not in original)
    codepages = collections.Counter(child[1] for p, child in leaves)
    stats = dict(resources=len(leaves), tables=len(tables), strings=sum(1 for k in at if k[0] == 'string'),
                 directory_bytes=directory, data_bytes=sum(len(child[0]) for p, child in leaves), padding=padding,
                 section_bytes=len(body), original_section_bytes=original_size, version='%d.%d' % VERSION,
                 code_pages=dict(codepages), alignment=ALIGN, offsets_not_the_originals=sum(bad.values()))
    if sum(bad.values()) or len(body) != original_size:
        raise SystemExit('gen_rsrc: the layout differs from your image\'s resource section: %s, %d bytes against %d'
                         % (dict(bad), len(body), original_size))
    return stats
