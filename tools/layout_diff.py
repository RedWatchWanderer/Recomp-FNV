#!/usr/bin/env python3
"""Milestone 3 (byte-identical relink): how far a relink's layout is from the original's, measured one way for every
stage of docs/milestone3_plan.md.

Reads your plain image, a relink and its map, the recipe (fnv_decomp/build/units.json), the A1.3 inventory
(tools/out/out_of_scope.json), the objects' manifest (C:/fnv-toolchain/obj/objs.json) and the link's records
(code_islands.json, link_globals_map.json). Writes tools/out/layout_diff.json and prints a table. Everything it writes
is addresses, names, sizes and counts, never a byte of the game; the JSON stays in tools/out/ (gitignored) all the same.

What it measures (one key of the JSON each):
  headers      the PE header fields and the 16 data directories, original against relink
  sections     each section's place and size, and its raw bytes compared at the same address with no masking: equal
               bytes, the equal prefix, the first difference, the longest equal run. These are the acceptance numbers.
               As a diagnostic only, the bytes that differ outside the dwords both images relocate (code in place
               whose data is not yet differs only there).
  file         the whole file compared at the same offset, the link's time stamp and checksum (8 bytes) set aside
  (stage 3e)   header_fields: every PE header and section header field at its file offset; rich: e_lfanew, the DOS
               header, link.exe's stub and Rich header; rsrc_items: .rsrc item by item (tables, data entries, strings,
               data, the gaps) and its file-alignment slack; reloc: the base relocation directory and the section
               after it; file_runs: every run of differing bytes at the same offset, nothing zeroed, by what it is
  checkpoint   (stage 3f) the whole-image checkpoint of each image: the SHA-256 of the file to the end of its base
               relocation directory with the known differences zeroed, each read from the file's own headers
               (known_differences; docs/link.md, "Checks of the executable"), equal for the relink and your image;
               the masked bytes compared; the raw comparison's runs by the item that covers them (none outside the
               list); the five-field checkpoint of stages 3c1b to 3e. --checkpoint FILE prints the value alone
  groups       the relink's section groups from its map, and the original's .text groups (.text, .text$x, .text$yc,
               .text$yd) inferred from the inventory: the original has no map
  functions    every listed address of the recipe against the relink's address of the listed function's own symbol:
               at the original address; the displacement; runs of one displacement (blocks laid out right relative to
               each other); the longest subsequence already in the original's order and the inversions of the order;
               the first function whose displacement differs from its predecessor's and what the relink places in
               between; every such break by its cause; the folds; the original group against the relink's
  eh           the EH pieces of listed functions, per parent: the original's first piece against the relink's
               (code.obj's island there, else the parent's own funclets in its unit's object)
  code         the kept set's code side: the relink's code bytes by what the map names there (a listed function,
               code.obj, a runtime member, an import thunk, another object symbol: what the original does not have)
  islands      code.obj's islands (their _fnv_code_<address> exports) at their original addresses
  runtime      the runtime library members, the original's against the relink's (from the libraries, or linked as
               objects), and each placed section's place
  writable     (stage 3d) .data by its two parts, the initialised data to the end of its raw data and .bss after it:
               the keys of each (.data$G, .bss$G) at their original address, runs, breaks, keys of the other part; the
               unkeyed contributions (plain .data and .bss, the placeholders, link.exe's <common>); the raw and virtual
               sizes; where .tls and CONST stand. .bss has no bytes: its symbols at their address are the measure
  data         every data symbol with a known original address (globals.obj's names, an object's names through its
               unit's map, _fnv_data_<address>): at the original address by original section, runs, the first break,
               the breaks by provider; and the kept set's data side, symbols by provider with and without an address
               (an object's symbol also has one by link.py's places, tools/out/link_places.json: a verified place or a
               literal kept as the original's bytes; counted apart, and not in the order measures; an alias name of
               aliases.obj or globals.obj, which the map lists under its definition's object, is counted apart too)
  fill         the original .text's INT3 fill between pieces: alignment of the next piece (16 bytes or less) or a hole
  relocations  the base relocation sets, both ways, by section
  imports      the import address table slot by slot (DLL order, function order, slot address)
  resources    each resource's data address and size, and the resource directory's own layout
  debug, tls   the debug directory (CodeView record) and the TLS directory

The order measures, defined: placed listed functions are taken in original address order with d = relink address -
original address. A run is a maximal stretch of consecutive functions with one d (zero for the ones in place). LIS is
the longest subsequence whose relink addresses rise (functions already in the original's relative order; n - LIS is
the fewest that must move). Inversions count the pairs in the opposite order (0 when the order is the original's).

A modified build (docs/a3_modified_build.md): its new pieces are keyed after every original piece of their group
(.text$~<n>, .text$~r<n>, .xdata$x~<n>, .idata$~<n>, .data$G~<n>, .bss$G~<n>) and are listed as appended pieces, never
as unkeyed contributions; and every measure that counts pieces at their original address also counts them by
displacement (by_displacement), since a piece that grows moves the run after it by one displacement.

usage: python tools/layout_diff.py [--relink C:/fnv-toolchain/link/FalloutNV_relink.exe] [--map <relink>.map]
           [--image <plain exe>] [--islands tools/out/code_islands.json] [--globals-map tools/out/link_globals_map.json]
           [--places tools/out/link_places.json | none] [--objs C:/fnv-toolchain/obj] [--out tools/out/layout_diff.json]
           [--label <name>]
       python tools/layout_diff.py --checkpoint FILE [FILE ...]          (stage 3f: docs/rebuild.md step 7)
       python tools/layout_diff.py --checkpoint-five FILE [FILE ...]     (stages 3c1b to 3e)
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from pe_info import Image, imports, tls as tls_directory, debug as debug_directory, DIRECTORY_NAMES   # noqa: E402

TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
IMAGE = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
RELINK = TOOLCHAIN + '/link/FalloutNV_relink.exe'
GROUP_LINE = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+(\S+)\s+(CODE|DATA)\s*$', re.I)
SYM_LINE = re.compile(r'^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(i\s+)?(\S+)\s*$', re.I)
ADDRESS_SUFFIX = re.compile(r'^(.*?\$[A-Za-z]*?)([0-9a-f]{8})$')     # .text$fnv00401460, .rdata$G00fdf1bc
# A modified build's new pieces, keyed after every original piece of their group (docs/milestone3_plan.md, "The rule for
# a modified build", rule 5; tools/link.py): .text$~<n> (code), .text$~r<n> (a runtime member's code the inventory does
# not place), .xdata$x~<n> and .idata$~<n> (read-only), .data$G~<n> and .bss$G~<n> (writable), and since A3 pass 3 the
# new image sections' .fnvx$~<n> and .fnvx$~r<n> (code past .text's slack) and .fnvd$~<n> (new initialised writable
# data). Appended pieces, with no original address: not unkeyed contributions (which sort before every key)
APPENDED_KEY = re.compile(r'^(\.text\$~r?|\.fnvx\$~r?|\.xdata\$x~|\.idata\$~|\.data\$G~|\.bss\$G~|\.fnvd\$~|'
                          r'\.fnvr\$~|\.fnvu\$~)(\d+)$')
# A3 pass 3: the image sections a modified build may add after CONST, which the original lacks (tools/link.py); pass 4:
# .fnvr (read-only data past .rdata's slack). .fnvu (uninitialised data past .data's slack) is merged into .fnvd
NEW_SECTIONS = ('.fnvx', '.fnvd', '.fnvr')
# The CRT's `call WinMain`, whose rel32 xNVSE's steam loader rewrites without checking the opcode (docs/findings.md,
# section 15): a build that moves it cannot be loaded by NVSE. The hold report reads its 5 bytes in both images
NVSE_WINMAIN_CALL = 0x00ecc46b
GENERATED = re.compile(r'^_fnv_(code|data)_([0-9a-f]{8})$')
HEADER_FIELDS = ('linker_version', 'size_of_code', 'size_of_initialized_data', 'size_of_uninitialized_data',
                 'entry_point', 'base_of_code', 'base_of_data', 'image_base', 'section_alignment', 'file_alignment',
                 'os_version', 'image_version', 'subsystem_version', 'size_of_image', 'size_of_headers', 'checksum',
                 'subsystem', 'dll_characteristics_raw', 'stack_reserve', 'stack_commit', 'heap_reserve',
                 'heap_commit', 'number_of_directories')
# Stage 3e: the PE header's fields by their offset from e_lfanew (the signature, the COFF header, the PE32 optional
# header, the 16 data directories), and a section header's
PE_FIELDS = [('Signature', 0, 4), ('Machine', 4, 2), ('NumberOfSections', 6, 2), ('TimeDateStamp', 8, 4),
             ('PointerToSymbolTable', 12, 4), ('NumberOfSymbols', 16, 4), ('SizeOfOptionalHeader', 20, 2),
             ('Characteristics', 22, 2), ('Magic', 24, 2), ('MajorLinkerVersion', 26, 1), ('MinorLinkerVersion', 27, 1),
             ('SizeOfCode', 28, 4), ('SizeOfInitializedData', 32, 4), ('SizeOfUninitializedData', 36, 4),
             ('AddressOfEntryPoint', 40, 4), ('BaseOfCode', 44, 4), ('BaseOfData', 48, 4), ('ImageBase', 52, 4),
             ('SectionAlignment', 56, 4), ('FileAlignment', 60, 4), ('MajorOperatingSystemVersion', 64, 2),
             ('MinorOperatingSystemVersion', 66, 2), ('MajorImageVersion', 68, 2), ('MinorImageVersion', 70, 2),
             ('MajorSubsystemVersion', 72, 2), ('MinorSubsystemVersion', 74, 2), ('Win32VersionValue', 76, 4),
             ('SizeOfImage', 80, 4), ('SizeOfHeaders', 84, 4), ('CheckSum', 88, 4), ('Subsystem', 92, 2),
             ('DllCharacteristics', 94, 2), ('SizeOfStackReserve', 96, 4), ('SizeOfStackCommit', 100, 4),
             ('SizeOfHeapReserve', 104, 4), ('SizeOfHeapCommit', 108, 4), ('LoaderFlags', 112, 4),
             ('NumberOfRvaAndSizes', 116, 4)] + [
    ('%s directory %s' % (d, part), 120 + 8 * i + 4 * j, 4) for i, d in enumerate(DIRECTORY_NAMES)
    for j, part in enumerate(('RVA', 'size'))]
SECTION_FIELDS = [('Name', 0, 8), ('VirtualSize', 8, 4), ('VirtualAddress', 12, 4), ('SizeOfRawData', 16, 4),
                  ('PointerToRawData', 20, 4), ('PointerToRelocations', 24, 4), ('PointerToLinenumbers', 28, 4),
                  ('NumberOfRelocations', 32, 2), ('NumberOfLinenumbers', 34, 2), ('Characteristics', 36, 4)]


def hx(v):
    return None if v is None else '0x%08x' % v


def family(name):
    """A section group's family: .text$fnv00401460 -> .text$fnv (one row for all the islands); a modified build's
    appended pieces .text$~00001 -> .text$~."""
    m = ADDRESS_SUFFIX.match(name) or APPENDED_KEY.match(name)
    return m.group(1) if m else name


def by_displacement(deltas, limit=8):
    """{'0': n, '+32': n, ...}: how many pieces stand at each displacement from their original address, the most
    common first. A modified build moves a run of pieces by one displacement (the rule for a modified build, 2): in
    place up to that displacement, counted apart from the pieces off their address alone."""
    c = collections.Counter(deltas)
    return collections.OrderedDict(('0' if d == 0 else '%+d' % d, n) for d, n in c.most_common(limit))


def appended_pieces(groups, syms, lo=None, hi=None):
    """[dict(key, start, bytes, first_names)] of the map's appended pieces (APPENDED_KEY), in [lo, hi) when given."""
    out = []
    for va, ln, name in sorted(groups):
        if not APPENDED_KEY.match(name) or (lo is not None and not lo <= va < hi):
            continue
        out.append(dict(key=name, start=hx(va), bytes=ln,
                        first_names=['%s (%s)' % (nm, obj) for nm, v, obj, static, fn in syms if va <= v < va + max(ln, 1)][:3]))
    return out


# -- inputs -----------------------------------------------------------------------------------------------------------

def read_map(path, img):
    """(groups [(start VA, length, name)], symbols [(name, VA, object, static, function)], entry point VA)."""
    groups, syms, entry = [], [], None
    static = False
    with open(path, encoding='latin-1') as f:
        for line in f:
            if line.startswith(' Static symbols'):
                static = True
                continue
            if line.startswith('  entry point at'):
                sec, off = line.split()[-1].split(':')
                entry = img.base + img.sections[int(sec, 16) - 1]['rva'] + int(off, 16)
                continue
            m = GROUP_LINE.match(line)
            if m:
                sec = int(m.group(1), 16)
                if 0 < sec <= len(img.sections):
                    groups.append((img.base + img.sections[sec - 1]['rva'] + int(m.group(2), 16), int(m.group(3), 16),
                                   m.group(4)))
                continue
            m = SYM_LINE.match(line)
            if m and int(m.group(1), 16) > 0:
                syms.append((m.group(3), int(m.group(4), 16), m.group(7), static, bool(m.group(5))))
    return groups, syms, entry


def base_relocations(img):
    """The VA of every HIGHLOW base relocation."""
    rva, size = img.dir('BASERELOC')
    out = set()
    end = rva + size
    while rva < end:
        page, block = struct.unpack_from('<II', img.data, img.off(rva))
        if block < 8:
            break
        o = img.off(rva) + 8
        for i in range((block - 8) // 2):
            e, = struct.unpack_from('<H', img.data, o + 2 * i)
            if e >> 12 == 3:
                out.add(img.base + page + (e & 0xfff))
        rva += block
    return out


def resource_tree(img):
    """[(path, data VA, size, entry VA)] for every resource, and the directory's own extents."""
    rva, size = img.dir('RESOURCE')
    out, tables, strings = [], [], []
    if not rva:
        return out, dict(size=0)

    def label(ident):
        if ident & 0x80000000:
            o = img.off(rva + (ident & 0x7fffffff))
            n, = struct.unpack_from('<H', img.data, o)
            strings.append((rva + (ident & 0x7fffffff), 2 + 2 * n))
            return img.data[o + 2:o + 2 + 2 * n].decode('utf-16-le', errors='replace')
        return ident

    def walk(table_rva, path):
        o = img.off(table_rva)
        nnamed, nid = struct.unpack_from('<HH', img.data, o + 12)
        tables.append((table_rva, 16 + 8 * (nnamed + nid)))
        for i in range(nnamed + nid):
            ident, offset = struct.unpack_from('<II', img.data, o + 16 + 8 * i)
            p = path + (label(ident),)
            if offset & 0x80000000:
                walk(rva + (offset & 0x7fffffff), p)
            else:
                data_rva, length, codepage, _ = struct.unpack_from('<IIII', img.data, img.off(rva + offset))
                out.append((p, img.base + data_rva, length, img.base + rva + offset))
    walk(rva, ())
    data = sorted((a, n) for _, a, n, _ in out)
    entries = sorted(e for _, _, _, e in out)
    pads = [b - (a + n) for (a, n), (b, _) in zip(data, data[1:])]
    layout = dict(directory=hx(img.base + rva), directory_size=size, tables=len(tables),
                  table_bytes=sum(n for _, n in tables), strings=len(strings), string_bytes=sum(n for _, n in strings),
                  data_entries=len(entries), first_data_entry=hx(entries[0]) if entries else None,
                  first_data=hx(data[0][0]) if data else None, data_bytes=sum(n for _, n in data),
                  padding_between_data=sum(pads), end_of_last_data=hx(data[-1][0] + data[-1][1]) if data else None)
    return out, layout


def compare_bytes(a, b):
    """Equal bytes, the equal prefix, the first difference (index) and the longest equal run of two buffers."""
    n = min(len(a), len(b))
    equal = longest = run = run_start = best_start = 0
    first = None
    block = 4096
    for s in range(0, n, block):
        x, y = a[s:min(s + block, n)], b[s:min(s + block, n)]
        if x == y:
            if run == 0:
                run_start = s
            run += len(x)
            equal += len(x)
            if run > longest:
                longest, best_start = run, run_start
            continue
        for i in range(len(x)):
            if x[i] == y[i]:
                if run == 0:
                    run_start = s + i
                run += 1
                equal += 1
                if run > longest:
                    longest, best_start = run, run_start
            else:
                if first is None:
                    first = s + i
                run = 0
    return dict(compared=n, equal=equal, prefix=first if first is not None else n, first_difference=first,
                longest_run=longest, longest_run_at=best_start)


def differing_runs(a, b):
    """[(start, end)] of every run of differing bytes of two buffers at the same offset, over the shorter's length."""
    n = min(len(a), len(b))
    runs, start = [], None
    block = 4096
    for s in range(0, n, block):
        x, y = a[s:min(s + block, n)], b[s:min(s + block, n)]
        if x == y and start is None:
            continue
        for i in range(len(x)):
            if x[i] != y[i]:
                if start is None:
                    start = s + i
            elif start is not None:
                runs.append((start, s + i))
                start = None
    if start is not None:
        runs.append((start, n))
    return runs


# -- stage 3f: the whole-image checkpoint -----------------------------------------------------------------------------

def file_offset(sections, rva):
    """The file offset of an RVA by a section table [(name, VirtualSize, VirtualAddress, SizeOfRawData,
    PointerToRawData)], as docs/rebuild.md step 7's command maps it."""
    for name, vsize, va, rawsize, rawptr in sections:
        if va <= rva < va + max(vsize, rawsize):
            return rawptr + rva - va
    raise ValueError('rva 0x%x is in no section' % rva)


def known_differences(data):
    """Stage 3f: the known differences of a PE file (docs/link.md, "Checks of the executable", "Known differences, by
    file offset"), every offset read from the file's own headers, and where its checkpoint ends. Returns (items, cut,
    after): items [(what, file offset, bytes, read from, cause)]; cut, the file offset of the base relocation
    directory's end, the last bytes link.exe writes from our inputs (the original's headers cannot give the relink's
    end of .reloc, since .reloc's size is a known difference, so both files are cut where the directory ends); after,
    what the file has past the cut: the rest of .reloc's raw data (zeros in both files, the checkpoint refuses
    otherwise) and what follows .reloc (the original's .bind and signature)."""
    e, = struct.unpack_from('<I', data, 0x3c)
    nsec, = struct.unpack_from('<H', data, e + 6)
    optsize, = struct.unpack_from('<H', data, e + 20)
    table = e + 24 + optsize
    headers_end, = struct.unpack_from('<I', data, e + 84)          # SizeOfHeaders
    ndirs, = struct.unpack_from('<I', data, e + 116)               # NumberOfRvaAndSizes
    sections = [struct.unpack_from('<8sIIII', data, table + 40 * i) for i in range(nsec)]

    def directory(name):
        i = DIRECTORY_NAMES.index(name)
        return struct.unpack_from('<II', data, e + 120 + 8 * i) if i < ndirs else (0, 0)
    at = {name: (off, size) for name, off, size in PE_FIELDS}
    wrapper, link, updater, reloc = ("the wrapper's", "the link's own", "the resource updater's rewrite",
                                     ".reloc's size (link.exe's estimate)")
    items = [('the DOS stub and Rich header', 0x40, e - 0x40, 'e_lfanew (0x3c)', wrapper + ' (Part 3)')]
    for name, cause in (('NumberOfSections', wrapper + ' .bind'), ('TimeDateStamp', link),
                        ('SizeOfInitializedData', updater + ", .reloc's raw size in it"),
                        ('AddressOfEntryPoint', wrapper + ' stub in .bind'),
                        ('SizeOfImage', wrapper + " .bind, and .reloc's size"), ('CheckSum', link)):
        items.append((name, e + at[name][0], at[name][1], 'the PE header', cause))
    items.append(('the security directory entry', e + at['SECURITY directory RVA'][0], 8,
                  'data directory 4 (SECURITY)', wrapper + ' stripped signature'))
    rva, size = directory('BASERELOC')
    r = next((i for i, s in enumerate(sections) if s[2] <= rva < s[2] + max(s[1], s[3])), None)
    if not size or r is None:
        raise ValueError('no base relocation directory in a section')
    name = sections[r][0].rstrip(b'\0').decode('latin-1')
    held = 'the section header of the base relocation directory (data directory 5, BASERELOC): %s' % name
    items += [(name + ' VirtualSize', table + 40 * r + 8, 4, held, reloc),
              (name + ' SizeOfRawData', table + 40 * r + 16, 4, held, reloc),
              ('the section header after ' + name + "'s", table + 40 * (r + 1), 40, held + ', the next slot',
               wrapper + ' .bind')]
    if table + 40 * (r + 2) > headers_end:
        raise ValueError('the section header slot after %s\'s is past SizeOfHeaders' % name)
    rva_d, size_d = directory('DEBUG')
    if size_d:
        d = file_offset(sections, rva_d)
        for k in range(size_d // 28):
            kind, = struct.unpack_from('<I', data, d + 28 * k + 12)
            ptr, = struct.unpack_from('<I', data, d + 28 * k + 24)
            items.append(('debug directory entry %d TimeDateStamp' % k, d + 28 * k + 4, 4, 'data directory 6 (DEBUG)',
                          link))
            if kind == 2 and data[ptr:ptr + 4] == b'RSDS':
                src = 'the CodeView record at debug entry %d\'s PointerToRawData' % k
                items += [('the CodeView record\'s GUID', ptr + 4, 16, src, link),
                          ('the CodeView record\'s age', ptr + 20, 4, src, link + ' (equal while the PDB is new)')]
    cut = file_offset(sections, rva) + size
    end = sections[r][4] + sections[r][3]
    if len(data) < end:
        raise ValueError('the file ends at 0x%x, before %s\'s raw data does (0x%x)' % (len(data), name, end))
    rest = data[cut:end]
    after = dict(reloc_raw_end=end, rest_of_reloc=len(rest), rest_of_reloc_nonzero=len(rest) - rest.count(0),
                 past_reloc=len(data) - end,
                 sections_past_reloc=[s[0].rstrip(b'\0').decode('latin-1') for s in sections[r + 1:]])
    return items, cut, after


def masked(data):
    """(the bytes the whole-image checkpoint hashes: the file to the cut with every known difference zeroed, items,
    cut, after) by known_differences. Zeroed, not removed: two files' masked bytes keep their offsets."""
    items, cut, after = known_differences(data)
    b = bytearray(data[:cut])
    for what, off, n, src, cause in items:
        b[off:off + n] = bytes(n)
    return b, items, cut, after


def checkpoint(data):
    """Stage 3f: the whole-image checkpoint of a PE file, the SHA-256 of its masked bytes. The same for the relink and
    for your plain image when they differ by the known differences only. Raises ValueError when the rest of .reloc
    past the base relocation directory is not zeros: the cut would leave out bytes link.exe wrote."""
    b, items, cut, after = masked(data)
    if after['rest_of_reloc_nonzero']:
        raise ValueError('%d bytes of .reloc past the base relocation directory (0x%x) are not zero'
                         % (after['rest_of_reloc_nonzero'], cut))
    return hashlib.sha256(bytes(b)).hexdigest()


def checkpoint_five(data):
    """The checkpoint of milestone 3's stages 3c1b to 3e, which docs/rebuild.md step 7's stage rows cite: the SHA-256 of
    the whole file with five fields zeroed, the COFF header's TimeDateStamp, the CheckSum, the first debug directory
    entry's TimeDateStamp and the GUID and age of the record it points at (step 7's one-line command until stage 3f)."""
    b = bytearray(data)
    p, = struct.unpack_from('<I', b, 0x3c)
    b[p + 8:p + 12] = b[p + 88:p + 92] = bytes(4)
    nsec, = struct.unpack_from('<H', b, p + 6)
    optsize, = struct.unpack_from('<H', b, p + 20)
    sections = [struct.unpack_from('<8sIIII', b, p + 24 + optsize + 40 * i) for i in range(nsec)]
    rva, size = struct.unpack_from('<II', b, p + 24 + 96 + 48)
    d = file_offset(sections, rva)
    q, = struct.unpack_from('<I', b, d + 24)
    b[d + 4:d + 8] = bytes(4)
    b[q + 4:q + 24] = bytes(20)
    return hashlib.sha256(bytes(b)).hexdigest()


def checkpoint_runs(a, b, img, limit=40):
    """Every run that differs between two files' masked bytes (a's and b's), the first `limit` as [offset, size, what
    it is in a] (img: a's Image, for Layout.where), and the two masked lengths."""
    x, y = masked(a)[0], masked(b)[0]
    runs = differing_runs(x, y)
    return dict(runs=len(runs), bytes=sum(hi - lo for lo, hi in runs), masked_bytes=[len(x), len(y)],
                rows=[[hx(lo), hi - lo, Layout.where(img, lo)] for lo, hi in runs[:limit]])


def checkpoint_lines(cp):
    """check_exe's checkpoint record as link.py prints it last: the two values, then "equal", or every run that
    differs in the masked bytes by offset, size and what it is in your image."""
    lines = ['the whole-image checkpoint (docs/rebuild.md step 7):']
    for label, key in (('the relink', 'relink'), ('your image', 'original')):
        lines.append('  %s  %s' % (label, cp.get(key) or 'none: %s' % cp.get(key + '_refused')))
    d = cp.get('differing')
    if cp.get('equal'):
        lines.append('  equal')
    elif d:
        lines.append('  NOT EQUAL: %d runs, %d bytes differ in the masked bytes (%d and %d bytes long); by offset, '
                     'size and what it is in your image:' % (d['runs'], d['bytes'], d['masked_bytes'][0],
                                                             d['masked_bytes'][1]))
        lines += ['    %s %6d  %s' % tuple(row) for row in d['rows']]
        if d['runs'] > len(d['rows']):
            lines.append('    ... %d runs more' % (d['runs'] - len(d['rows'])))
        lines.append('  (docs/rebuild.md step 7 names the one legitimate cause the kit knows: import hints read from '
                     'other copies of the DLLs)')
    else:
        lines.append('  NOT EQUAL: %s' % cp.get('error'))
    lines.append('  the five-field checkpoint of stages 3c1b to 3e: %s' % cp.get('five_fields'))
    return '\n'.join(lines)


def checkpoint_main(args):
    """--checkpoint FILE [FILE ...] and --checkpoint-five FILE [FILE ...]: one line per file, the value and the path;
    with two files or more, whether the values are equal and, for the whole-image checkpoint, every run that still
    differs between the first file's masked bytes and another's, by offset, size and what it is in the first file.
    Reads the files only."""
    rc = 0
    for paths, five in ((args.checkpoint or [], False), (args.checkpoint_five or [], True)):
        values = []
        for path in paths:
            with open(path, 'rb') as f:
                data = f.read()
            try:
                value = checkpoint_five(data) if five else checkpoint(data)
            except ValueError as x:
                print('%s: no checkpoint: %s' % (path, x))
                rc = 2
                continue
            values.append((value, path, data))
            print('%s  %s' % (value, path))
        if len(values) > 1:
            if len({v for v, p, d in values}) == 1:
                print('the %d values are equal' % len(values))
                continue
            print('the values DIFFER')
            rc = max(rc, 1)
            if five:
                continue
            first = Image(values[0][1])
            for v, path, data in values[1:]:
                d = checkpoint_runs(values[0][2], data, first)
                print('%s against %s: %d runs, %d bytes differ in the masked bytes%s; by offset, size and what it is '
                      'in the first:' % (path, values[0][1], d['runs'], d['bytes'],
                                         '' if len(set(d['masked_bytes'])) == 1 else
                                         ' (the masked lengths differ: %d and %d)' % tuple(d['masked_bytes'])))
                for row in d['rows']:
                    print('  %s %6d  %s' % tuple(row))
                if d['runs'] > len(d['rows']):
                    print('  ... %d runs more' % (d['runs'] - len(d['rows'])))
    return rc


# -- the order measures -----------------------------------------------------------------------------------------------

def lis_length(values):
    tails = []
    for v in values:
        i = bisect.bisect_left(tails, v)
        if i == len(tails):
            tails.append(v)
        else:
            tails[i] = v
    return len(tails)


def inversions(values):
    """Pairs i < j with values[i] > values[j] (a Fenwick tree over the ranks)."""
    ranks = {v: i + 1 for i, v in enumerate(sorted(set(values)))}
    tree = [0] * (len(ranks) + 1)
    count = 0
    for k, v in enumerate(values):
        r = ranks[v]
        seen, i = 0, r
        while i > 0:
            seen += tree[i]
            i -= i & -i
        count += k - seen
        i = r
        while i < len(tree):
            tree[i] += 1
            i += i & -i
    return count


def order_measures(rows, label_of, between):
    """rows: [(original address, relink address or None, size, label)] in original order. The at-address count, the
    displacement, runs of one displacement, LIS, inversions and the first break."""
    placed = [r for r in rows if r[1] is not None]
    deltas = collections.Counter()
    for a, r, n, _ in placed:
        d = r - a
        deltas['0' if d == 0 else ('-' if d < 0 else '+') + ('<4K' if abs(d) < 4096 else '<64K' if abs(d) < 65536
                                                              else '<1M' if abs(d) < 1 << 20 else '>=1M')] += 1
    runs = []
    for a, r, n, lab in placed:
        d = r - a
        if runs and runs[-1]['delta'] == d:
            runs[-1]['n'] += 1
            runs[-1]['bytes'] += n
            runs[-1]['end'] = a + n
        else:
            runs.append(dict(start=a, end=a + n, delta=d, n=1, bytes=n, first=lab))
    longest = sorted(runs, key=lambda x: -x['bytes'])[:5]
    rel = [r for _, r, _, _ in placed]
    at = sum(1 for a, r, _, _ in placed if a == r)
    first_off = next((i for i, (a, r, n, lab) in enumerate(rows) if r != a), None)
    first_break = None
    if first_off is not None:
        a, r, n, lab = rows[first_off]
        first_break = dict(index=first_off, address=hx(a), name=lab, relink=hx(r),
                           delta=None if r is None else r - a, in_place_before=first_off,
                           at_its_original_address_in_the_relink=between(a))
    first_jump = None       # the first change of displacement between two placed neighbours
    for (a0, r0, n0, l0), (a1, r1, n1, l1) in zip(placed, placed[1:]):
        if r1 - a1 != r0 - a0:
            first_jump = dict(after=hx(a0), after_name=l0, at=hx(a1), name=l1, delta_before=r0 - a0,
                              delta_after=r1 - a1, relink_between=between(r0 + n0, r1) if r1 > r0 else None)
            break
    return dict(listed=len(rows), placed=len(placed), not_placed=len(rows) - len(placed), at_original_address=at,
                at_original_bytes=sum(n for a, r, n, _ in placed if a == r), displacement=dict(sorted(deltas.items())),
                by_displacement=by_displacement(r - a for a, r, n, _ in placed),
                runs=len(runs), runs_of_2_or_more=sum(1 for x in runs if x['n'] > 1),
                longest_runs=[dict(start=hx(x['start']), end=hx(x['end']), functions=x['n'], bytes=x['bytes'],
                                   delta=x['delta'], first=x['first']) for x in longest],
                lis=lis_length(rel), must_move=len(rel) - lis_length(rel), inversions=inversions(rel),
                inversion_share=round(inversions(rel) / max(1, len(rel) * (len(rel) - 1) // 2), 4),
                first_break=first_break, first_displacement_change=first_jump)


# -- the comparison ---------------------------------------------------------------------------------------------------

class Layout:
    def __init__(self, args):
        self.args = args
        self.orig, self.new = Image(args.image), Image(args.relink)
        self.groups, self.syms, self.entry = read_map(args.map, self.new)
        self.by_name = collections.defaultdict(list)
        self.at = collections.defaultdict(list)
        for name, va, obj, static, fn in self.syms:
            self.by_name[name].append((va, obj, static))
            self.at[va].append((name, obj))
        self.at_sorted = sorted(self.at)
        self.group_starts = sorted((g[0], g[0] + g[1], g[2]) for g in self.groups if g[1])
        with open(os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json'), encoding='utf-8') as f:
            self.units = json.load(f)['units']
        with open(os.path.join(args.objs, 'objs.json'), encoding='utf-8') as f:
            manifest = json.load(f)['units']
        self.unit_object = {e['unit']: os.path.basename(e['object']).lower() for e in manifest}
        with open(args.scope, encoding='utf-8') as f:
            self.scope = json.load(f)
        self.islands = self.load(args.islands)
        self.gmap = self.load(args.globals_map)
        record = (self.load(args.places) or {}) if args.places != 'none' else {}
        self.places = record.get('objects', {})
        self.library_twins = {int(a, 16): n for a, n in record.get('library_twins', {}).items()}
        self.alias_names = self.aliases_of(os.path.dirname(os.path.abspath(args.relink)))
        self.relocs_orig, self.relocs_new = base_relocations(self.orig), base_relocations(self.new)
        self.relocs_both = self.relocs_orig & self.relocs_new

    @staticmethod
    def aliases_of(folder):
        """Names the link resolves to another definition: aliases.obj's weak externals and globals.obj's
        /ALTERNATENAME directives (link.py's and A1.4's aliases). The map lists each at its definition's address and
        under its definition's object, so they are names, not storage of that object."""
        import coff_lib
        names = set()
        for f in ('aliases.obj', 'globals.obj'):
            p = os.path.join(folder, f)
            if not os.path.exists(p):
                continue
            with open(p, 'rb') as fh:
                coff = coff_lib.CoffObject(fh.read(), p)
            names |= {s.name for s in coff.symbols.values() if s.storage == 105}
            for sec in coff.sections[1:]:
                if sec.name == '.drectve':
                    names |= {t.split(':', 1)[1].split('=', 1)[0] for t in sec.data.decode('latin-1').split()
                              if t.upper().startswith('/ALTERNATENAME:')}
        return names

    @staticmethod
    def load(path):
        if path and os.path.exists(path):
            with open(path, encoding='utf-8') as f:
                return json.load(f)
        return None

    def key_index(self):
        """[(original address, relink address, length)] of the relink's keyed code groups (.text$<address>), sorted,
        and K: the plain .text group's length rounded up to 16 (stage 3b1 on; K 0 and no keys before)."""
        if not hasattr(self, '_keys'):
            rows = sorted((int(m.group(1), 16), va, n) for va, n, name in self.groups
                          for m in [self.KEY.match(name)] if m)
            plain = [n for va, n, name in self.groups if name == '.text']
            self._keys = rows
            self._key_starts = [r[0] for r in rows]
            self.k = ((plain[0] + 15) & ~15) if plain and rows else 0
        return self._keys

    def relink_of(self, a):
        """The relink address of original code address a by the key whose span holds it, or None."""
        rows = self.key_index()
        i = bisect.bisect_right(self._key_starts, a) - 1
        if i >= 0 and rows[i][0] <= a < rows[i][0] + max(rows[i][2], 1):
            return rows[i][1] + a - rows[i][0]
        return None

    def relink_group(self, va):
        i = bisect.bisect_right(self.group_starts, (va, 0xffffffff, '')) - 1
        if i >= 0 and self.group_starts[i][0] <= va < self.group_starts[i][1]:
            return family(self.group_starts[i][2])
        return None

    def between(self, lo, hi=None):
        """What the relink's map has at lo (or in [lo, hi)): a few names with their objects, and the group."""
        if hi is None:
            hi = lo + 1
        i = bisect.bisect_left(self.at_sorted, lo)
        names = []
        for va in self.at_sorted[i:i + 4]:
            if va >= hi:
                break
            names += ['%s %s (%s)' % (hx(va), n, o) for n, o in self.at[va][:2]]
        return dict(group=self.relink_group(lo), names=names[:6])

    def section_of(self, img, va):
        s = img.section_of(va - img.base)
        return s['name'] if s else None

    # -- headers and sections -------------------------------------------------------------------------------------
    def headers(self):
        o, n = self.orig, self.new
        fields = {k: dict(original=o.optional_header[k], relink=n.optional_header[k],
                          equal=o.optional_header[k] == n.optional_header[k]) for k in HEADER_FIELDS}
        for k in ('sections', 'timestamp', 'characteristics_raw'):
            fields['file.' + k] = dict(original=o.file_header[k], relink=n.file_header[k],
                                       equal=o.file_header[k] == n.file_header[k])
        dirs = []
        for (name, ra, rs), (_, na, ns) in zip(o.directories, n.directories):
            dirs.append(dict(name=name, original=[hx(o.base + ra) if ra and name != 'SECURITY' else ra, rs],
                             relink=[hx(n.base + na) if na and name != 'SECURITY' else na, ns],
                             original_section=self.section_of(o, o.base + ra) if ra and name != 'SECURITY' else None,
                             relink_section=self.section_of(n, n.base + na) if na and name != 'SECURITY' else None,
                             equal=(ra, rs) == (na, ns)))
        return dict(fields=fields, directories=dirs, map_entry_point=hx(self.entry))

    def sections(self):
        o, n = self.orig, self.new
        rows = []
        names = [s['name'] for s in o.sections] + [s['name'] for s in n.sections if s['name'] not in
                                                   {x['name'] for x in o.sections}]
        for name in names:
            so = next((s for s in o.sections if s['name'] == name), None)
            sn = next((s for s in n.sections if s['name'] == name), None)

            def desc(img, s):
                return None if s is None else dict(va=hx(img.base + s['rva']), virtual_size=s['vsize'],
                                                   raw_size=s['rawsize'], raw_pointer=hx(s['rawptr']),
                                                   characteristics=hx(s['characteristics']))
            row = dict(name=name, original=desc(o, so), relink=desc(n, sn))
            if so and sn:
                lo = max(so['rva'], sn['rva'])
                hi = min(so['rva'] + so['rawsize'], sn['rva'] + sn['rawsize'])
                row['bytes'] = dict(compared=0, equal=0, prefix=0, first_difference=hx(o.base + so['rva']),
                                    longest_run=0, longest_run_at=None, from_va=None, of_original_raw=so['rawsize'])
                if hi > lo:
                    x = o.data[so['rawptr'] + lo - so['rva']:so['rawptr'] + hi - so['rva']]
                    y = n.data[sn['rawptr'] + lo - sn['rva']:sn['rawptr'] + hi - sn['rva']]
                    c = compare_bytes(x, y)
                    base = o.base + lo
                    # Diagnostic only (the acceptance is raw): the bytes outside the dwords both images relocate.
                    # Code in place but with data elsewhere differs exactly there.
                    fields = sorted(v - base for v in self.relocs_both if base <= v < base + len(x) - 3)
                    masked = bytearray(len(x))
                    for f in fields:
                        masked[f:f + 4] = b'\1\1\1\1'
                    differ = sum(1 for i in range(len(x)) if x[i] != y[i] and not masked[i]) \
                        if c['equal'] < len(x) else 0
                    # (stage 3d: the relocated dwords themselves that differ, the data addresses code and data hold;
                    # 0 in every section once everything stands at its original address)
                    rdiff = sum(1 for f in fields if x[f:f + 4] != y[f:f + 4]) if c['equal'] < len(x) else 0
                    c.update(relocated_fields_in_both=len(fields), differing_outside_relocated_fields=differ,
                             relocated_fields_differing=rdiff)
                    c.update(first_difference=hx(base + c['first_difference']) if c['first_difference'] is not None
                             else None, longest_run_at=hx(base + c['longest_run_at']), from_va=hx(base),
                             of_original_raw=so['rawsize'])
                    row['bytes'] = c
                row['same_place_and_size'] = (so['rva'], so['vsize'], so['rawsize'], so['rawptr']) == \
                    (sn['rva'], sn['vsize'], sn['rawsize'], sn['rawptr'])
                # (stage 3c2: a section off its original address compared from each one's own start, over the
                # original's virtual size, and its characteristics: CONST stands where .data's end puts it until 3d)
                if so['rva'] != sn['rva']:
                    m = min(so['vsize'], so['rawsize'], sn['rawsize'])
                    x, y = o.data[so['rawptr']:so['rawptr'] + m], n.data[sn['rawptr']:sn['rawptr'] + m]
                    row['from_its_own_start'] = dict(compared=m, equal=sum(1 for a, b in zip(x, y) if a == b),
                                                     virtual_size_equal=so['vsize'] == sn['vsize'],
                                                     characteristics_equal=so['characteristics'] == sn['characteristics'])
            rows.append(row)
        return rows

    def file(self):
        a, b = bytearray(self.orig.data), bytearray(self.new.data)
        for img, buf in ((self.orig, a), (self.new, b)):
            p, = struct.unpack_from('<I', buf, 0x3c)
            buf[p + 8:p + 12] = bytes(4)
            buf[p + 88:p + 92] = bytes(4)
        c = compare_bytes(bytes(a), bytes(b))
        c.update(original_bytes=len(a), relink_bytes=len(b), first_difference=hx(c['first_difference']),
                 longest_run_at=hx(c['longest_run_at']), note='file offsets; time stamp and checksum zeroed')
        return c

    # -- stage 3e: the headers field by field, .rsrc by item, .reloc, and every differing run of the file -------------
    @staticmethod
    def where(img, off):
        """What a file offset of an image holds: a header field, a section's bytes (and how far into it), a section's
        file-alignment slack past its virtual size, or what follows the last section."""
        e, = struct.unpack_from('<I', img.data, 0x3c)
        if off < 0x3c:
            return 'DOS header'
        if off < 0x40:
            return 'e_lfanew'
        if off < e:
            return 'DOS stub and Rich header (0x40..e_lfanew)'
        nsec, = struct.unpack_from('<H', img.data, e + 6)
        optsize, = struct.unpack_from('<H', img.data, e + 20)
        table = e + 24 + optsize
        for name, at, size in PE_FIELDS:
            if e + at <= off < e + at + size:
                return name
        if table <= off < table + 40 * nsec:
            i, k = divmod(off - table, 40)
            field = next(n for n, at, size in SECTION_FIELDS if at <= k < at + size)
            return 'section header %s.%s' % (img.sections[i]['name'], field)
        if off < img.sections[0]['rawptr']:
            return 'headers, after the section table'
        for s in img.sections:
            if s['rawptr'] <= off < s['rawptr'] + s['rawsize']:
                k = off - s['rawptr']
                if k >= s['vsize']:
                    return '%s slack (past the virtual size)' % s['name']
                return s['name']
        return 'past the last section'

    def header_fields(self):
        """Every PE header field and section header field, original against relink, at its file offset in each."""
        o, n = self.orig, self.new
        eo, = struct.unpack_from('<I', o.data, 0x3c)
        en, = struct.unpack_from('<I', n.data, 0x3c)
        out = [dict(field='e_lfanew', offset=['0x3c', '0x3c'], original=hx(eo), relink=hx(en), equal=eo == en)]
        for name, at, size in PE_FIELDS:
            fmt = {1: '<B', 2: '<H', 4: '<I'}[size]
            vo, = struct.unpack_from(fmt, o.data, eo + at)
            vn, = struct.unpack_from(fmt, n.data, en + at)
            out.append(dict(field=name, offset=[hx(eo + at), hx(en + at)], original=hx(vo), relink=hx(vn),
                            equal=vo == vn))
        for i in range(max(len(o.sections), len(n.sections))):
            section = (o.sections[i] if i < len(o.sections) else n.sections[i])['name']
            for name, at, size in SECTION_FIELDS:
                vals = []
                for img, e in ((o, eo), (n, en)):
                    if i >= len(img.sections):
                        vals.append((None, None))
                        continue
                    optsize, = struct.unpack_from('<H', img.data, e + 20)
                    p = e + 24 + optsize + 40 * i + at
                    raw = img.data[p:p + size]
                    v = raw.rstrip(b'\0').decode('latin-1') if name == 'Name' else hx(int.from_bytes(raw, 'little'))
                    vals.append((hx(p), v))
                out.append(dict(field='section %d %s.%s' % (i + 1, section, name), offset=[vals[0][0], vals[1][0]],
                                original=vals[0][1], relink=vals[1][1], equal=vals[0][1] == vals[1][1]))
        return out

    def rich(self):
        """The relink's DOS stub and Rich header (link.exe's), and the DOS header before e_lfanew against the
        original's: the bytes from 0x40 to e_lfanew are a known difference (docs/milestone3_plan.md, Part 3)."""
        o, n = self.orig.data, self.new.data
        eo, = struct.unpack_from('<I', o, 0x3c)
        en, = struct.unpack_from('<I', n, 0x3c)
        at = n.find(b'Rich', 0x40, en)
        out = dict(e_lfanew=[hx(eo), hx(en)], dos_header_equal=o[:0x3c] == n[:0x3c],
                   area_bytes=[eo - 0x40, en - 0x40],
                   area_equal_bytes=sum(1 for i in range(0x40, min(eo, en)) if o[i] == n[i]))
        if at >= 0:
            key, = struct.unpack_from('<I', n, at + 4)
            dans = at - 4
            while dans >= 0x40 and struct.unpack_from('<I', n, dans)[0] ^ key != 0x536e6144:
                dans -= 4
            out.update(stub_bytes=dans, rich_header=[hx(dans), hx(at + 8)], records=(at - dans - 16) // 8,
                       zeros_before_the_pe_header=en - at - 8,
                       zeros=all(b == 0 for b in n[at + 8:en]))
        out['original_has_a_rich_signature'] = o.find(b'Rich', 0x40, eo) >= 0
        return out

    def rsrc_items(self):
        """.rsrc item by item at the same offset: every directory table, data entry, name string and data item of the
        original's directory, the gaps between them, the section's file-alignment slack."""
        o, n = self.orig, self.new
        rva, size = o.dir('RESOURCE')
        if not rva or not n.dir('RESOURCE')[0]:
            return {}
        items = []

        def walk(t):
            off = o.off(t)
            nn, ni = struct.unpack_from('<HH', o.data, off + 12)
            items.append(('table', t, 16 + 8 * (nn + ni)))
            for i in range(nn + ni):
                ident, child = struct.unpack_from('<II', o.data, off + 16 + 8 * i)
                if ident & 0x80000000:
                    k, = struct.unpack_from('<H', o.data, o.off(rva + (ident & 0x7fffffff)))
                    items.append(('string', rva + (ident & 0x7fffffff), 2 + 2 * k))
                if child & 0x80000000:
                    walk(rva + (child & 0x7fffffff))
                else:
                    items.append(('data entry', rva + child, 16))
                    d, length = struct.unpack_from('<II', o.data, o.off(rva + child))
                    items.append(('data', d, length))
        walk(rva)
        spans = sorted((a, a + k) for _, a, k in items)
        end = rva
        for a, b in spans:
            if a > end:
                items.append(('gap', end, a - end))
            end = max(end, b)
        if end < rva + size:
            items.append(('gap', end, rva + size - end))
        sec = o.section_of(rva)
        nsec = n.section_of(rva)
        counts = collections.OrderedDict()
        for kind, a, k in items:
            x = o.data[o.off(a):o.off(a) + k]
            try:
                y = n.data[n.off(a):n.off(a) + k]
            except ValueError:
                y = b''
            c = counts.setdefault(kind, dict(items=0, equal=0, bytes=0, equal_bytes=0))
            c['items'] += 1
            c['equal'] += x == y
            c['bytes'] += k
            c['equal_bytes'] += sum(1 for p, q in zip(x, y) if p == q)
        slack_o = o.data[sec['rawptr'] + sec['vsize']:sec['rawptr'] + sec['rawsize']]
        slack_n = n.data[nsec['rawptr'] + nsec['vsize']:nsec['rawptr'] + nsec['rawsize']] if nsec else b''
        return dict(items=counts, slack=dict(original=len(slack_o), relink=len(slack_n),
                                             equal_bytes=sum(1 for p, q in zip(slack_o, slack_n) if p == q),
                                             relink_zeros=all(b == 0 for b in slack_n)))

    def reloc_section(self):
        """.reloc: the base relocation directory's bytes, and what follows it to the section's end in each image."""
        out = {}
        for label, img in (('original', self.orig), ('relink', self.new)):
            rva, size = img.dir('BASERELOC')
            s = img.section_of(rva)
            tail = img.data[s['rawptr'] + size:s['rawptr'] + s['rawsize']]
            out[label] = dict(directory=[hx(img.base + rva), size], virtual_size=s['vsize'], raw_size=s['rawsize'],
                              after_the_directory=s['vsize'] - size, zeros_after_the_directory=not any(tail))
        o, n = self.orig, self.new
        ro, so = o.dir('BASERELOC')
        rn, sn = n.dir('BASERELOC')
        out['directory_bytes_equal'] = (ro, so) == (rn, sn) and o.data[o.off(ro):o.off(ro) + so] == \
            n.data[n.off(rn):n.off(rn) + sn]
        return out

    def file_runs(self, limit=400):
        """Every run of differing bytes at the same file offset, nothing zeroed, each by what it is in the original
        (where()), and the original's bytes past the relink's end: the list of differences stage 3f's checkpoint
        reads (docs/milestone3_plan.md, 3f)."""
        a, b = self.orig.data, self.new.data
        n = min(len(a), len(b))
        runs, start = [], None
        block = 4096
        for s in range(0, n, block):
            x, y = a[s:min(s + block, n)], b[s:min(s + block, n)]
            if x == y and start is None:
                continue
            for i in range(len(x)):
                if x[i] != y[i]:
                    if start is None:
                        start = s + i
                elif start is not None:
                    runs.append((start, s + i))
                    start = None
        if start is not None:
            runs.append((start, n))
        by = collections.OrderedDict()
        rows = []
        for lo, hi in runs:
            what = self.where(self.orig, lo)
            what_end = self.where(self.orig, hi - 1)
            label = what if what == what_end else '%s .. %s' % (what, what_end)
            d = by.setdefault(label, dict(runs=0, bytes=0))
            d['runs'] += 1
            d['bytes'] += hi - lo
            rows.append([hx(lo), hi - lo, label])
        tail = len(a) - n
        if tail:
            by['the original past the relink\'s end (%s)' % self.where(self.orig, n)] = dict(runs=1, bytes=tail)
        return dict(runs=len(runs), bytes=sum(hi - lo for lo, hi in runs), original_past_the_relink=tail,
                    relink_past_the_original=len(b) - n, by_what=by, rows=rows[:limit])

    # -- stage 3f: the whole-image checkpoint ---------------------------------------------------------------------
    def checkpoint(self):
        """Stage 3f: each image's known differences (known_differences: each item's offset, size, the header field it
        is read from and its cause), its whole-image checkpoint and its five-field one; the masked bytes compared at
        the same offset (every run that still differs, by what it is in the original); and the raw comparison's runs
        (file_runs, nothing zeroed) byte by byte by the item that covers them: none may lie outside the list."""
        out = collections.OrderedDict()
        bufs = {}
        for label, img in (('original', self.orig), ('relink', self.new)):
            b, items, cut, after = masked(img.data)
            bufs[label] = (b, items, cut)
            try:
                value = checkpoint(img.data)
            except ValueError as x:
                value = 'none: %s' % x
            out[label] = dict(checkpoint=value, five_fields=checkpoint_five(img.data), cut=hx(cut), bytes=len(b),
                              after=after, items=[dict(what=w, offset=hx(o), bytes=n, read_from=s, cause=c)
                                                  for w, o, n, s, c in items])
        (a, ia, cut), (b, ib, _) = bufs['original'], bufs['relink']
        out['equal'] = out['original']['checkpoint'] == out['relink']['checkpoint']
        out['items_at_the_same_offsets'] = [x[:3] for x in ia] == [x[:3] for x in ib]
        out['runs_that_still_differ'] = [[hx(lo), hi - lo, self.where(self.orig, lo)]
                                         for lo, hi in differing_runs(a, b)][:400]
        by_item = collections.OrderedDict((w, dict(runs=0, bytes=0)) for w, o, n, s, c in ia)
        by_item['past the cut'] = dict(runs=0, bytes=0)
        outside = []
        for lo, hi in differing_runs(self.orig.data, self.new.data):
            covered = 0
            for w, o, n, s, c in ia:
                k = min(hi, o + n) - max(lo, o)
                if k > 0:
                    by_item[w]['runs'] += 1
                    by_item[w]['bytes'] += k
                    covered += k
            k = hi - max(lo, cut)
            if k > 0:
                by_item['past the cut']['runs'] += 1
                by_item['past the cut']['bytes'] += k
                covered += k
            if covered < hi - lo:
                outside.append([hx(lo), hi - lo, self.where(self.orig, lo)])
        out['raw_runs_by_item'] = by_item
        out['raw_runs_outside_the_list'] = outside
        out['original_past_the_relink'] = len(self.orig.data) - len(self.new.data)
        return out

    # -- the original's .text groups ----------------------------------------------------------------------------
    def text_pieces(self):
        """[(start, end, kind, label)] of the original .text: listed functions and EH tails, inventory items."""
        out = []
        for ui, u in enumerate(self.units):
            for fn in u['functions']:
                a = int(fn['address'], 16)
                out.append((a, a + fn['size'], 'listed', fn['symbol']))
            for t in u.get('eh_tails', []):
                a = int(t['address'], 16)
                out.append((a, a + t['size'], 'eh', 'tail of %s' % u['source']))
        for it in self.scope['items']:
            kind = it['cls']
            if kind == 'library':
                kind = 'library' + (it.get('section', '.text').replace('.text', '') or '')
            out.append((int(it['start'], 16), int(it['end'], 16), kind, it['provider']))
        out.sort()
        return out

    def original_groups(self, pieces):
        """The original's .text groups from anchors: EH (.text$x), initialisers (.text$yc), atexit (.text$yd), and the
        library sections of each name. The rest of .text before .text$x is the plain .text group."""
        anchors = collections.defaultdict(list)
        for a, e, kind, _ in pieces:
            g = {'eh': '.text$x', 'library$x': '.text$x', 'initializer': '.text$yc', 'library$yc': '.text$yc',
                 'atexit': '.text$yd', 'library$yd': '.text$yd'}.get(kind)
            if g:
                anchors[g].append((a, e))
        text_lo = self.orig.base + self.orig.sections[0]['rva']
        text_hi = text_lo + self.orig.sections[0]['vsize']
        # A group holds the objects' contributions, then the libraries': its last anchor (a library section of that
        # name) ends it, and the next group starts there. Listed functions between two anchors of different groups
        # (the generated initialisers after the last funclet) belong to the next group.
        x_lo = min(a for a, e in anchors['.text$x'])
        x_hi = max(e for a, e in anchors['.text$x'])
        yc_hi = max(e for a, e in anchors['.text$yc'])
        bounds = [('.text', text_lo, x_lo), ('.text$x', x_lo, x_hi), ('.text$yc', x_hi, yc_hi),
                  ('.text$yd', yc_hi, text_hi)]
        # an anchor outside its own group's bounds would mean the groups interleave: report it
        stray = collections.Counter()
        for g, spans in anchors.items():
            lo, hi = next((b[1], b[2]) for b in bounds if b[0] == g)
            stray[g] = sum(1 for a, e in spans if not lo <= a < hi)
        return bounds, dict(stray)

    def original_group(self, bounds, va):
        for name, lo, hi in bounds:
            if lo <= va < hi:
                return name
        return None

    # -- functions --------------------------------------------------------------------------------------------------
    def find(self, name, objname, address, other_objects=False):
        """The relink's address of a listed function's own symbol in its unit's object (link.py renames a second
        unit's function of the same name <name>$fnv<address>, and a changed function under --placement append
        <name>$fnvnew, its new copy, whose old name the hold at the original address takes); with other_objects, of
        the name in any object (a COMDAT link.exe kept from another object that defines the same name)."""
        for n in (name, '%s$fnv%08x' % (name, address), name + '$fnvnew'):
            for va, obj, static in self.by_name.get(n, ()):
                if obj.lower() == objname or (other_objects and not static):
                    return va
        return None

    def functions(self, bounds):
        listed = collections.defaultdict(list)
        for ui, u in enumerate(self.units):
            for fn in u['functions']:
                listed[int(fn['address'], 16)].append((ui, fn['symbol'], fn['size']))
        rows, matrix, other_name, other_object, runtime = [], collections.Counter(), 0, 0, 0
        for a in sorted(listed):
            va, size, label = None, listed[a][0][2], listed[a][0][1]
            for other in (False, True):
                for ui, sym, n in listed[a]:
                    va = self.find(sym, self.unit_object.get(ui, ''), a, other)
                    if va is not None:
                        size, label = n, sym
                        break
                if va is not None:
                    other_object += other
                    break
            if va is None and a in self.library_twins:
                # byte for byte the runtime's code: link.py gives the address to the library (docs/link.md, step 1),
                # so the runtime member's copy is the function, under the library's name
                va = next((v for v, obj, st in self.by_name.get(self.library_twins[a], ()) if ':' in obj), None)
                runtime += va is not None
            if va is None and a in self.at:
                other_name += 1
            rows.append((a, va, size, label))
            matrix['%s -> %s' % (self.original_group(bounds, a), self.relink_group(va) if va else 'not placed')] += 1
        self.listed_vas = {va for a, va, n, lab in rows if va is not None and a not in self.library_twins}
        out = order_measures(rows, None, self.between)
        out['at_original_plus_k'] = sum(1 for a, va, n, lab in rows if va is not None and va - a == self.k)
        out['breaks'] = self.breaks(rows)
        # folds: one relink address standing for two listed addresses (identical-code folding, or one copy kept for
        # two listed functions); the original's own are the addresses two units list (one function, two names)
        shared = collections.defaultdict(list)
        for a, va, n, lab in rows:
            if va is not None:
                shared[va].append(a)
        folds = {va: v for va, v in shared.items() if len(v) > 1}
        out['folds'] = dict(relink_addresses_with_two_or_more_listed_addresses=len(folds),
                            listed_addresses_folded=sum(len(v) for v in folds.values()),
                            examples=[[hx(va)] + [hx(a) for a in v[:3]] for va, v in sorted(folds.items())[:8]],
                            original_addresses_listed_by_two_units=sum(1 for v in listed.values() if len(v) > 1))
        out['placed_through_another_objects_copy_of_the_name'] = other_object
        out['placed_by_the_runtime_member_link_py_gives_the_address_to'] = runtime
        out['not_placed_but_some_symbol_at_the_original_address'] = other_name
        out['groups'] = dict(sorted(matrix.items(), key=lambda kv: -kv[1]))
        return out

    def islands_measure(self):
        if not self.islands:
            return None
        rows = []
        for it in self.islands['islands']:
            a = int(it['start'], 16)
            name = '_fnv_code_%08x' % a
            va = next((v for v, obj, st in self.by_name.get(name, ())), None)
            if va is None:              # (stage 3b1 on: an island nothing references exports no name; its key)
                va = self.relink_of(a)
            rows.append((a, va, it['bytes'], name))
        rows.sort()
        out = order_measures(rows, None, self.between)
        out['by_class'] = dict(collections.Counter(it['cls'] for it in self.islands['islands']))
        out['at_original_plus_k'] = sum(1 for a, va, n, lab in rows if va is not None and va - a == self.k)
        return out

    def breaks(self, rows):
        """Every change of displacement between two placed listed neighbours (original order), by its cause: what the
        original has between them that the relink lacks, or what the relink has there that the original lacks. The
        causes, tried in this order: the second is placed before the first (out of order); the original has a listed
        function there the relink does not place; the original has an inventory item there (an island, a runtime
        section, an import thunk); the relink has other symbols in between (code the original does not have there);
        the shift is under 16 bytes with nothing in between (alignment); else other."""
        starts = [p[0] for p in self.pieces]
        placed_at = {a for a, va, n, lab in rows if va is not None}
        causes, shift, examples = collections.Counter(), collections.Counter(), collections.defaultdict(list)
        placed = [r for r in rows if r[1] is not None]
        for (a0, r0, n0, l0), (a1, r1, n1, l1) in zip(placed, placed[1:]):
            d0, d1 = r0 - a0, r1 - a1
            if d0 == d1:
                continue
            i = bisect.bisect_left(starts, a0 + n0)
            between = []
            while i < len(self.pieces) and self.pieces[i][0] < a1:
                p = self.pieces[i]
                if p[0] >= a0 + n0 and not (p[2] == 'listed' and p[0] in placed_at):
                    between.append(p)
                i += 1
            kinds = {p[2] for p in between}
            if r1 < r0:
                cause = 'out of order'
            elif 'listed' in kinds:
                cause = 'a listed function the relink does not place is there in the original'
            elif kinds:
                cause = 'the original has an item there: ' + ','.join(sorted(kinds))
            else:
                j = bisect.bisect_right(self.at_sorted, r0 + n0 - 1)
                extra = j < len(self.at_sorted) and self.at_sorted[j] < r1
                if extra:
                    cause = 'the relink has other symbols in between'
                elif abs(d1 - d0) < 16:
                    cause = 'alignment (under 16 bytes, nothing in between)'
                else:
                    cause = 'other'
            causes[cause] += 1
            shift[cause] += abs(d1 - d0)
            if len(examples[cause]) < 4:
                examples[cause].append(dict(after=hx(a0), at=hx(a1), name=l1, delta_change=d1 - d0,
                                            original_between=['%s..%s %s %s' % (hx(p[0]), hx(p[1]), p[2], p[3][:60])
                                                              for p in between[:3]],
                                            relink_between=self.between(r0 + n0, r1)['names'][:3] if r1 > r0 else []))
        return dict(total=sum(causes.values()), by_cause=dict(causes.most_common()), shift_bytes=dict(shift),
                    examples=dict(examples))

    # -- the keys (stage 3b1 on) --------------------------------------------------------------------------------
    KEY = re.compile(r'^\.text\$([0-9a-f]{8})$')
    STAGE_3B2 = ('library', 'import-thunk', 'third-party')     # what stage 3b2 keys or generates

    def keys(self, pieces):
        """The relink's keyed code: one group .text$<original address> per kept code section of the objects and per
        island of code.obj (link.py's keys, stage 3b1), read from the map's group table, each against its original
        address. K is the plain .text before every key (the runtime's code and link.exe's import thunks until stage
        3b2 keys them), its length rounded up to 16; a key is in place when it sits at its original address plus
        K. Runs of one displacement, and every change of displacement by what the original has between the two
        keys that the relink does not key there: the runtime, import thunks, NVAPI's stubs, DirectInput's data
        (stage 3b2's), an unkeyed piece (an island not written, an EH piece whose section is not keyed), or an
        extent (the relink's section longer than the original's span to the next key), or alignment. Plain .text by
        what the map names there: the prefix K stands for."""
        rows = []
        for va, n, name in self.groups:
            m = self.KEY.match(name)
            if m:
                rows.append((int(m.group(1), 16), va, n))
        rows.sort()
        # code.obj's placeholders (link.py --placeholders): INT3 at the original address of what stage 3b2 provides
        held = sorted((int(p['start'], 16), int(p['end'], 16)) for p in (self.islands or {}).get('placeholders', []))
        self.placeholder_spans = held
        plain = [(va, n) for va, n, name in self.groups if name == '.text']
        text_lo = self.new.base + self.new.sections[0]['rva']
        k = ((plain[0][1] + 15) & ~15) if plain else 0
        if not rows:
            return None
        k_first = rows[0][1] - rows[0][0]
        starts = [p[0] for p in pieces]
        runs, breaks, examples = [], collections.Counter(), collections.defaultdict(list)
        shift = collections.Counter()
        for i, (a, va, n) in enumerate(rows):
            d = va - a
            if runs and runs[-1]['delta'] == d:
                runs[-1].update(end=a + n, last=i)
                continue
            if runs:
                pa, pva, pn = rows[i - 1]
                lo = pa + pn
                j = bisect.bisect_left(starts, lo)
                between = []
                while j < len(pieces) and pieces[j][0] < a:
                    between.append(pieces[j])
                    j += 1
                kinds = sorted({p[2].split('$')[0] for p in between})
                if pa + pn > a:
                    cause = "extent: the relink's section is longer than the original's span to the next key"
                elif any(x.startswith(self.STAGE_3B2) for x in kinds):
                    cause = 'stage 3b2: the original has there ' + ','.join(kinds)
                elif kinds:
                    cause = 'the original has there an unkeyed ' + ','.join(kinds)
                elif abs(d - runs[-1]['delta']) < 16:
                    cause = 'alignment (under 16 bytes, nothing in between)'
                else:
                    cause = 'other'
                breaks[cause] += 1
                shift[cause] += d - runs[-1]['delta']
                if len(examples[cause]) < 12:
                    examples[cause].append(dict(after=hx(pa), at=hx(a), delta_change=d - runs[-1]['delta'],
                                                original_between=['%s..%s %s %s' % (hx(p[0]), hx(p[1]), p[2], p[3][:50])
                                                                  for p in between[:3]] + (
                                                    ['... %d pieces, %d bytes' % (len(between),
                                                                                 sum(p[1] - p[0] for p in between))]
                                                    if len(between) > 3 else [])))
            runs.append(dict(start=a, end=a + n, delta=d, first=i, last=i))
        shifted = self.shifted_code(runs, pieces)
        rebinds = self.owner_rebinds()
        # plain .text by what the map names there (the prefix K stands for)
        prefix = collections.Counter()
        if plain:
            lo, hi = plain[0][0], plain[0][0] + plain[0][1]
            syms = sorted((va, obj) for name, va, obj, static, fn in self.syms if lo <= va < hi
                          and name not in self.alias_names)
            for i, (va, obj) in enumerate(syms):
                nxt = syms[i + 1][0] if i + 1 < len(syms) else hi
                prefix[obj] += nxt - va
        by_source = collections.Counter()
        for obj, size in prefix.items():
            lib = obj.split(':')[0].lower() if ':' in obj else None
            by_source['runtime (%s)' % lib if lib in ('libcmt', 'libcpmt', 'oldnames') else
                      "link.exe's import thunks" if lib else 'objects (none expected)'] += size
        longest = sorted(runs, key=lambda r: -(r['end'] - r['start']))[:6]
        held_starts = {s for s, e in held}
        real = [(a, va, n) for a, va, n in rows if a not in held_starts]
        text_hi = text_lo + self.new.sections[0]['vsize']
        return dict(keys=len(real), placeholders=len(held), placeholder_bytes=sum(e - s for s, e in held),
                    placeholders_at_original_plus_k=sum(1 for a, va, n in rows if a in held_starts and va - a == k),
                    k=k, k_hex=hx(k), k_by_the_first_key=k_first, plain_text_bytes=plain[0][1] if plain else 0,
                    plain_text_start=hx(plain[0][0]) if plain else None, text_start=hx(text_lo),
                    at_original_plus_k=sum(1 for a, va, n in real if va - a == k),
                    at_original_plus_k_bytes=sum(n for a, va, n in real if va - a == k),
                    # (a modified build: keys in place up to their run's displacement, and the appended pieces)
                    by_displacement_minus_k=by_displacement(va - a - k for a, va, n in real),
                    appended=appended_pieces(self.groups, self.syms, text_lo, text_hi),
                    runs=len(runs), breaks=sum(breaks.values()), breaks_by_cause=dict(breaks.most_common()),
                    shift_by_cause=dict(shift), examples=dict(examples),
                    longest_runs=[dict(start=hx(r['start']), end=hx(r['end']), keys=r['last'] - r['first'] + 1,
                                       delta=r['delta'], delta_minus_k=r['delta'] - k) for r in longest],
                    run_spans=[[hx(r['start']), hx(r['end']), r['last'] - r['first'] + 1, r['delta'] - k] for r in runs],
                    shifted_code=shifted, owner_rebinds=rebinds, plain_text_by_source=dict(by_source.most_common()),
                    plain_text_members=dict(prefix.most_common()))

    def shifted_code(self, runs, pieces):
        """Each run of keys of one displacement d compared byte for byte with the original's span it stands for, raw
        and then outside the fields that must differ while the rest of the image is not in place: the dwords either
        image relocates (data addresses, and code addresses that moved by d), the rel32 fields whose original target
        lies outside the run or in a placeholder (a call into the runtime, a jump into another run), and code.obj's
        placeholders themselves (INT3 where the original has what stage 3b2 provides). The rel32 fields come from
        decoding the original's pieces in the run from their starts (tools/x86_len.py; a base relocation at an
        instruction boundary is a jump table, where decoding stops). A rel32 field inside the run that differs and
        lands in the relink on code.obj's runtime-name thunks (.text$fnvthunk, stage 3b2's) is counted apart.
        Counts and addresses only."""
        from x86_len import decode_one, DecodeError
        out = collections.Counter()
        first_diffs, pointer_diffs = [], []
        sites_listed = collections.defaultdict(list)     # (original site, original target, relink target, its name)
        starts = [p[0] for p in pieces]
        o_img, n_img = self.orig, self.new
        ro, rn = sorted(self.relocs_orig), sorted(self.relocs_new)
        held = getattr(self, 'placeholder_spans', [])
        held_starts = [s for s, e in held]
        thunks = [(va, va + n) for va, n, name in self.groups if name == '.text$fnvthunk']
        plain = [(va, va + n) for va, n, name in self.groups if name == '.text']

        def in_held(t):
            i = bisect.bisect_right(held_starts, t) - 1
            return i >= 0 and held[i][0] <= t < held[i][1]

        def within(sites, lo, hi):
            return sites[bisect.bisect_left(sites, lo):bisect.bisect_left(sites, hi)]
        for r in runs:
            s, e, d = r['start'], r['end'], r['delta']
            if e <= s:
                continue
            x = o_img.data[o_img.off(s - o_img.base):o_img.off(s - o_img.base) + e - s]
            y = n_img.data[n_img.off(s + d - n_img.base):n_img.off(s + d - n_img.base) + e - s]
            if len(x) != e - s or len(y) != e - s:
                out['runs outside the file'] += 1
                continue
            out['bytes compared'] += e - s
            if x == y:
                out['bytes equal raw'] += e - s
                out['runs equal raw'] += 1
                continue
            mask = bytearray(e - s)
            sites_o = set(within(ro, s, e))
            sites_n = {v - d for v in within(rn, s + d, e + d)}
            out['relocated dwords only in the original'] += len(sites_o - sites_n)
            out['relocated dwords only in the relink'] += len(sites_n - sites_o)
            for v in sites_o | sites_n:
                mask[v - s:v - s + 4] = b'\1\1\1\1'
            for hs, he in held:                 # a placeholder: INT3 where the original has stage 3b2's code
                lo_, hi_ = max(hs, s), min(he, e)
                if lo_ < hi_:
                    mask[lo_ - s:hi_ - s] = b'\1' * (hi_ - lo_)
                    out['placeholder bytes set aside'] += hi_ - lo_
            j = bisect.bisect_left(starts, s)
            while j < len(pieces) and pieces[j][0] < e:
                p0, p1, kind = pieces[j][0], min(pieces[j][1], e), pieces[j][2]
                j += 1
                if kind.startswith(('library', 'import-thunk', 'third-party')) or in_held(p0):
                    continue
                i = p0 - s
                while i < p1 - s:
                    if s + i in sites_o:        # a jump table: the rest of the piece is its entries
                        break
                    try:
                        n, br = decode_one(x, i)
                    except DecodeError:
                        out['bytes not decoded'] += p1 - s - i
                        break
                    if br and br[1] == 4:
                        f = i + br[0]
                        t = s + i + n + int.from_bytes(x[f:f + 4], 'little', signed=True)
                        tn = s + d + i + n + int.from_bytes(y[f:f + 4], 'little', signed=True)
                        if not s <= t < e or in_held(t):
                            mask[f:f + 4] = b'\1\1\1\1'
                            if not s <= t < e:
                                out['rel32 fields to outside the run'] += 1
                            else:   # the original's target is stage 3b2's code: where the relink's goes instead
                                out['rel32 fields into a placeholder (stage 3b2)'] += 1
                                out['... of them bound in the relink to %s' % (
                                    'plain .text (the runtime at the front, link.exe\'s import thunks)'
                                    if any(lo_ <= tn < hi_ for lo_, hi_ in plain) else
                                    "code.obj's runtime-name thunks" if any(lo_ <= tn < hi_ for lo_, hi_ in thunks)
                                    else 'a placeholder (never)' if in_held(tn - d) else 'other code')] += 1
                        elif x[f:f + 4] != y[f:f + 4]:
                            where = None
                            if any(lo_ <= tn < hi_ for lo_, hi_ in thunks):
                                where = "rel32 fields through code.obj's runtime-name thunks (stage 3b2)"
                            elif any(lo_ <= tn < hi_ for lo_, hi_ in plain):
                                # (a call the original makes to a listed import-thunk function, 0x00ee6dce say,
                                # that the relink makes to link.exe's own import thunk, in plain .text)
                                where = 'rel32 fields into plain .text where the original stays in the run (stage 3b2)'
                            if where:
                                mask[f:f + 4] = b'\1\1\1\1'
                                out[where] += 1
                                sites_listed[where].append([hx(s + i), hx(t), hx(tn), self.name_at(tn)])
                    i += n
            # the code pointers among the relocated dwords: where the original's points into this run's code (not a
            # placeholder), the relink's must point at the same place shifted by d
            for v in sorted(sites_o & sites_n):
                ov = int.from_bytes(x[v - s:v - s + 4], 'little')
                nv = int.from_bytes(y[v - s:v - s + 4], 'little')
                if s <= ov < e and not in_held(ov):
                    out['code pointers in the run (relocated dwords into its code)'] += 1
                    if nv - d != ov:
                        out['code pointers in the run that point elsewhere'] += 1
                        if len(pointer_diffs) < 20:
                            pointer_diffs.append([hx(v), hx(ov), hx(nv), self.name_at(nv)])
            equal = sum(1 for a, b in zip(x, y) if a == b)
            out['bytes equal raw'] += equal
            differ = [i for i in range(e - s) if x[i] != y[i] and not mask[i]]
            out['bytes differing outside the masked fields'] += len(differ)
            out['runs differing outside the masked fields' if differ else 'runs equal outside the masked fields'] += 1
            if differ and len(first_diffs) < 20:
                first_diffs.append(dict(run=[hx(s), hx(e)], delta=d, first_difference=hx(s + differ[0]),
                                        bytes=len(differ)))
        return dict(out, examples=first_diffs, code_pointers_elsewhere=pointer_diffs, listed=dict(sites_listed))

    def owner_rebinds(self):
        """The references link.py's owner rules rebound (link_keys.json's owner_rebinds: a parent's handler push, an
        EH table's funclet pointer, a call to a copy), checked at the site: in kept code, the relink's field (a dword, or
        a rel32's target) reaches the relink's address of the original's target, by the keys; in data, counted by
        whether the piece stayed. Counts and addresses only."""
        rows = (self.load(getattr(self.args, 'keys', None)) or {}).get('owner_rebinds', [])
        out = collections.Counter()
        bad = []
        img = self.new
        for r in rows:
            if not r['kept']:
                out['in a piece that left the image (a copy)'] += 1
                continue
            if not r['code']:
                out['in kept data (stage 3c1 places it)'] += 1
                continue
            if r['site'] is None:
                out['in kept code at a site whose place is not verified (bound by its target)'] += 1
                continue
            site, target = int(r['site'], 16), int(r['target'], 16)
            ns, nt = self.relink_of(site), self.relink_of(target)
            if ns is None or nt is None:
                out['in kept code, the site or the target not keyed'] += 1
                bad.append([r['site'], r['target'], 'not keyed'])
                continue
            v, = struct.unpack_from('<I', img.data, img.off(ns - img.base))
            got = (ns + 4 + (v - (1 << 32) if v >= 1 << 31 else v)) & 0xffffffff if r['type'] == 'rel32' else v
            if got == nt:
                out['in kept code, verified at the site'] += 1
            else:
                out['in kept code, reaching elsewhere'] += 1
                if len(bad) < 20:
                    bad.append([r['site'], r['target'], hx(got), self.name_at(got)])
        return dict(out, rebound=len(rows), examples=bad)

    def name_at(self, va):
        """The relink map's name at or just before va (for listing a call site's target)."""
        i = bisect.bisect_right(self.at_sorted, va) - 1
        if i < 0:
            return None
        names = self.at[self.at_sorted[i]]
        return '%s%s' % (names[0][0][:80], '' if self.at_sorted[i] == va else '+0x%x' % (va - self.at_sorted[i]))

    EH_PREFIXES = ('__unwindfunclet$', '__catch$', '__ehhandler$')
    EH_PARENT = re.compile(r'\.text\$x of (0x[0-9a-f]{8})')

    def eh(self):
        """The EH pieces of listed functions (the recipe's EH tails and the inventory's other EH pieces), per parent:
        the original's first piece against the relink's first: code.obj's island at that address when there is one,
        else the lowest of the parent's own funclets in its unit's object (__unwindfunclet$<parent>$n, __catch$...,
        __ehhandler$<parent>)."""
        parent_of = {}
        for ui, u in enumerate(self.units):
            for fn in u['functions']:
                parent_of.setdefault(int(fn['address'], 16), (fn['symbol'], self.unit_object.get(ui, '')))
        starts = collections.defaultdict(list)
        for u in self.units:
            for t in u.get('eh_tails', []):
                starts[int(t['parent'], 16)].append(int(t['address'], 16))
        unlisted = 0
        for it in self.scope['items']:
            if it['cls'] == 'eh':
                m = self.EH_PARENT.search(it['provider'])
                if m:
                    starts[int(m.group(1), 16)].append(int(it['start'], 16))
                else:
                    unlisted += 1
        funclets = collections.defaultdict(list)
        for name, va, obj, static, fn in self.syms:
            for pre in self.EH_PREFIXES:
                if name.startswith(pre):
                    parent = re.sub(r'\$\d+$', '', name[len(pre):]) if pre != '__ehhandler$' else name[len(pre):]
                    funclets[parent].append((va, obj.lower()))
        rows, how = [], collections.Counter()
        for p, ss in starts.items():
            if p not in parent_of:
                how['parent not listed'] += 1
                continue
            sym, objn = parent_of[p]
            first = min(ss)
            isl = next((va for va, obj, st in self.by_name.get('_fnv_code_%08x' % first, ())), None)
            keyed = self.relink_of(first)
            if keyed is not None:       # (stage 3b1 on: the key that holds it, a unit's piece, a copy's owner, an island)
                va = keyed
                how['by its key'] += 1
            elif isl is not None:
                va = isl
                how['from code.obj'] += 1
            else:
                vas = [va for va, obj in funclets.get(sym, ()) if obj == objn]
                va = min(vas) if vas else None
                how['from the parent\'s object' if vas else 'not found'] += 1
            rows.append((first, va, 0, sym))
        rows.sort()
        out = order_measures(rows, None, self.between)
        out.update(parents=dict(how), eh_pieces_of_unlisted_parents=unlisted,
                   at_original_plus_k=sum(1 for a, va, n, lab in rows if va is not None and va - a == self.k))
        return out

    def code_attribution(self):
        """The relink's code groups by what the map names there: a listed function's own symbol, code.obj (islands,
        thunks, trap), a runtime member, an import thunk, an object's code link.py verified at an original address
        (an unlisted function a listed one points at, byte for byte the original's there: link.py's places), or
        another symbol of an object (EH funclets in .text$x, and code the original does not have: decomp-only
        functions, renamed duplicate copies). Each symbol's bytes run to the next symbol of its group (alignment
        padding counts with the symbol before it)."""
        syms = sorted((va, name, obj) for name, va, obj, static, fn in self.syms
                      if (self.relink_group(va) or '').startswith('.text') and name not in self.alias_names)
        out = collections.defaultdict(collections.Counter)
        examples = collections.defaultdict(list)
        ends = {}
        for va, end, name in self.group_starts:
            if name.startswith('.text'):
                ends[(va, end)] = family(name)
        bounds = sorted(ends)
        for i, (va, name, obj) in enumerate(syms):
            j = bisect.bisect_right(bounds, (va, 0xffffffff)) - 1
            gend = bounds[j][1] if j >= 0 else va
            nxt = syms[i + 1][0] if i + 1 < len(syms) else gend
            size = max(0, min(nxt, gend) - va)
            g = self.relink_group(va)
            o = obj.lower()
            if va in self.listed_vas:
                cls = 'listed function'
            elif o == 'code.obj':
                cls = 'code.obj'
            elif o == 'globals.obj':        # (stage 3b2: DirectInput's tables, the original's data in .text)
                cls = 'globals.obj (DirectInput\'s tables)'
            elif ':' in o and o.split(':')[0] in ('libcmt', 'libcpmt', 'oldnames'):
                cls = 'runtime'
            elif ':' in o:
                cls = 'import thunk'
            elif '$fnvdup' in name:
                cls = 'object: a renamed duplicate copy'
            elif name in self.places.get(o, ()):
                cls = "object: at an original address by link.py's places (verified, not listed)"
            else:
                cls = 'object: another symbol'
            out[g][cls] += size
            if cls == 'object: another symbol' and len(examples[g]) < 5 and size >= 16:
                examples[g].append('%s %s (%s) %d' % (hx(va), name, obj, size))
        return dict(bytes={g: dict(c) for g, c in out.items()}, examples=dict(examples),
                    totals={cls: sum(c[cls] for c in out.values()) for cls in
                            sorted({k for c in out.values() for k in c})})

    # -- runtime ----------------------------------------------------------------------------------------------------
    def runtime(self):
        """The original's members are those with code in its .text (the inventory places code only); the relink's are
        compared the same way, members with code in a .text group, and the members with data only are counted."""
        original = {m['member'].lower(): m for m in self.scope['library_members']}
        relink, data_only = collections.defaultdict(list), collections.defaultdict(list)
        for name, va, obj, static, fn in self.syms:
            if ':' in obj and obj.split(':')[0].lower() in ('libcmt', 'libcpmt', 'oldnames'):
                lib, member = obj.split(':', 1)
                key = '%s.lib(%s)' % (lib.lower(), member.lower())
                ((relink if (self.relink_group(va) or '').startswith('.text') else data_only)[key]).append(va)
        data_only = {k: v for k, v in data_only.items() if k not in relink}
        rows = []

        def member_of(obj):
            """libcmt:crt0dat.obj -> libcmt.lib(crt0dat.obj); a member linked as an object (crt0dat.obj) -> its name."""
            if ':' in obj:
                return '%s.lib(%s)' % tuple(x.lower() for x in obj.split(':', 1))
            return obj.lower()
        for it in self.scope['items']:
            if it['cls'] != 'library':
                continue
            member = it['provider'].lower()
            base = member.split('(', 1)[1].rstrip(')')
            vas = [va for n in it['names'] for va, obj, st in self.by_name.get(n, ())
                   if member_of(obj) in (member, base)]
            rows.append((int(it['start'], 16), min(vas) if vas else None, int(it['end'], 16) - int(it['start'], 16),
                         '%s %s' % (it['provider'], (it['names'] or ['?'])[0])))
        rows.sort()
        out = order_measures(rows, None, self.between)
        # (stage 3b2 on: each of the inventory's placements compared at its own address, raw and outside the dwords
        # either image relocates; 98 placements define no name the map could show, and link.py moves a few to the
        # member that holds the same bytes, so the bytes are the measure)
        o_img, n_img = self.orig, self.new
        ro, rn = sorted(self.relocs_orig), sorted(self.relocs_new)
        same = collections.Counter()
        unequal = []
        for it in self.scope['items']:
            if it['cls'] != 'library':
                continue
            s, e = int(it['start'], 16), int(it['end'], 16)
            x = o_img.data[o_img.off(s - o_img.base):o_img.off(s - o_img.base) + e - s]
            try:
                y = n_img.data[n_img.off(s - n_img.base):n_img.off(s - n_img.base) + e - s]
            except Exception:
                y = b''
            if x == y:
                same['equal raw'] += 1
                continue
            mask = bytearray(e - s)
            for v in ro[bisect.bisect_left(ro, s - 3):bisect.bisect_left(ro, e)] + \
                    rn[bisect.bisect_left(rn, s - 3):bisect.bisect_left(rn, e)]:
                for i in range(max(v, s), min(v + 4, e)):
                    mask[i - s] = 1
            if len(y) == e - s and all(mask[i] or x[i] == y[i] for i in range(e - s)):
                same['equal outside relocated dwords'] += 1
            else:
                same['differ'] += 1
                if len(unequal) < 12:
                    unequal.append('%s %s %s' % (it['start'], it['provider'], it['names'][0][:60]))
        out['sections_at_their_address_by_bytes'] = dict(same, of=sum(same.values()), examples=unequal)
        extracted = {m for m in original if m.split('(', 1)[1].rstrip(')') in
                     {obj.lower() for name, va, obj, static, fn in self.syms if ':' not in obj}}
        out['original_members_linked_as_objects'] = len(extracted)
        lo = min(int(r[0], 16) for m in original.values() for r in [m['ranges'].get('.text')] if r)
        hi = max(int(r[1], 16) for m in original.values() for r in [m['ranges'].get('.text')] if r)
        text_vas = [va for vas in relink.values() for va in vas if self.relink_group(va) == '.text']
        out.update(members_original=len(original), members_relink=len(relink),
                   only_original=sorted(set(original) - set(relink)), only_relink=sorted(set(relink) - set(original)),
                   members_relink_with_data_only=sorted(data_only),
                   original_text_span=[hx(lo), hx(hi)],
                   relink_text_span=[hx(min(text_vas)), hx(max(text_vas))] if text_vas else None)
        return out

    # -- data -------------------------------------------------------------------------------------------------------
    def runtime_data_addresses(self):
        """{name: original address} of the runtime's data that A1.3's inventory places (tools/out/undefined.json,
        data_placements: what the original's runtime code addresses there, by name): the runtime members' data symbols
        count with an original address from stage 3c1 on, as the members' code does by the inventory; from stage 3d on
        the members' writable names by the base link.py binds their sections at (link_data_keys.json, writable_names)
        before the inventory's."""
        if not hasattr(self, '_rt_data'):
            self._rt_data = {}
            # (stage 3d, the manager's D3: the runtime's writable names by the base link.py binds their sections at,
            # first: the inventory places a name by the code that reads it, and where that code is a twin's, the
            # narrow _Init_cerr placed as wcerr.obj's _Init_wcerr, its names are the twin's)
            rec = self.load(getattr(self.args, 'data_keys', None)) or {}
            for name, a in rec.get('writable_names', {}).items():
                self._rt_data[name] = int(a, 16)
            path = getattr(self.args, 'undefined', None)
            if path and os.path.exists(path):
                with open(path, encoding='utf-8') as f:
                    for a, size, name, external, where in json.load(f).get('data_placements', []):
                        if name and where.endswith(')'):        # libcmt.lib(member.obj): the runtime's
                            self._rt_data.setdefault(name, int(a, 16))
        return self._rt_data

    def data(self):
        unit_maps = collections.defaultdict(dict)
        for ui, u in enumerate(self.units):
            unit_maps[self.unit_object.get(ui, '')].update({k: int(v, 16) for k, v in u['symbols'].items()})
        gsyms = (self.gmap or {}).get('symbols', {})
        rt_data = self.runtime_data_addresses()
        data_sections = {s['name'] for s in self.orig.sections if not s['characteristics'] & 0x20}
        rows = collections.defaultdict(list)
        unknown = collections.Counter()
        kept = collections.Counter()        # the kept set's data side: (relink section, provider, known address?)
        seen = set()
        for name, va, obj, static, fn in self.syms:
            if fn or self.section_of(self.new, va) in (None, '.text'):
                continue
            ol = obj.lower()
            a = None
            m = GENERATED.match(name)
            if m:
                a = int(m.group(2), 16)
            elif ol == 'globals.obj' and name in gsyms:
                a = int(gsyms[name]['address'], 16)
            elif ol in unit_maps and name in unit_maps[ol]:
                a = unit_maps[ol][name]
            prov = self.provider('x (%s)' % obj)
            if a is None and prov == 'runtime' and name in rt_data:
                a = rt_data[name]               # (the inventory's data placement: stage 3c1 on)
            # (an object's address from its unit's map is named as such: the map says where the unit put the name,
            # the bytes there are not compared; link.py's places are the verified ones. A symbol inside a verified
            # piece of its section is one of those places, so "without" means outside every verified piece)
            known = ("with an original address: its unit's map (bytes not verified)" if a is not None and
                     prov == 'object' and not m else
                     "with an original address: the inventory's data placement" if a is not None and prov == 'runtime'
                     else 'with an original address' if a is not None else
                     'at an original address by construction (a name its map does not list)' if prov == 'globals.obj'
                     else "with an original address by link.py's places (a verified place, a kept literal)"
                     if name in self.places.get(ol, ()) else
                     "an alias (aliases.obj, globals.obj's /ALTERNATENAME): another name of the definition there"
                     if name in self.alias_names else 'without (outside every verified piece of its section)'
                     if prov == 'object' else 'without')
            kept['%s %s %s' % (self.section_of(self.new, va), prov, known)] += 1
            if a is None:
                unknown[self.section_of(self.new, va)] += 1
                continue
            sec = self.section_of(self.orig, a)
            if sec not in data_sections or (a, name) in seen:
                continue
            seen.add((a, name))
            rows[sec].append((a, va, 0, '%s (%s)' % (name, obj)))
        out = {}
        for sec, rs in sorted(rows.items()):
            rs.sort()
            # one row per original address: the first name the relink places there
            one = []
            for r in rs:
                if one and one[-1][0] == r[0]:
                    continue
                one.append(r)
            sized = [(a, va, (one[i + 1][0] - a) if i + 1 < len(one) else 0, lab) for i, (a, va, _, lab) in enumerate(one)]
            m = order_measures(sized, None, self.between)
            m.pop('at_original_bytes')
            m['breaks_by_provider'] = self.data_breaks(sized)
            m['not_at_it'] = ['%s %s relink %s' % (hx(a), lab, hx(va)) for a, va, _, lab in one if a != va][:40]
            out[sec] = m
            if sec == '.data':
                # (stage 3d: by the part of .data the original has the address in; .bss has no bytes, so its symbols at
                # their original address, with the virtual size, are what says it is in place)
                so = next(s for s in self.orig.sections if s['name'] == '.data')
                raw_end = self.orig.base + so['rva'] + min(so['rawsize'], so['vsize'])
                parts = {}
                for part, rs in (('D (initialised)', [r for r in one if r[0] < raw_end]),
                                 ('B (.bss)', [r for r in one if r[0] >= raw_end])):
                    parts[part] = dict(listed=len(rs), at_original_address=sum(1 for a, va, _, lab in rs if a == va),
                                       not_at_it=[('%s %s relink %s' % (hx(a), lab, hx(va))) for a, va, _, lab in rs
                                                  if a != va][:12])
                out['.data parts'] = parts
        out['symbols_without_a_known_original_address'] = dict(unknown)
        out['kept_data_symbols'] = dict(sorted(kept.items()))
        if self.gmap:
            spans = collections.Counter()
            for isl in self.gmap['islands']:
                spans[isl['kind']] += int(isl['end'], 16) - int(isl['start'], 16)
            out['globals_obj_islands'] = dict(islands=len(self.gmap['islands']), bytes_by_kind=dict(spans))
        return out

    @staticmethod
    def provider(label):
        """globals.obj, code.obj, a runtime member (lib:member or a member linked as an object is not told apart from
        an object here), or an object, from a data row's label 'name (object)'."""
        obj = label.rsplit('(', 1)[-1].rstrip(')').lower()
        if obj in ('globals.obj', 'code.obj'):
            return obj
        if ':' in obj or obj == '<common>':      # (<common>: link.exe's block of the runtime's COMMON variables)
            return 'runtime'
        return 'object'

    def data_breaks(self, rows):
        """Every change of displacement between two data neighbours (original order), by the providers of the two:
        out of order, a change of provider (globals.obj's islands against an object's data, say), or the same
        provider with another gap."""
        causes = collections.Counter()
        examples = collections.defaultdict(list)
        placed = [r for r in rows if r[1] is not None]
        for (a0, r0, n0, l0), (a1, r1, n1, l1) in zip(placed, placed[1:]):
            if r1 - a1 == r0 - a0:
                continue
            p0, p1 = self.provider(l0), self.provider(l1)
            if r1 < r0:
                cause = 'out of order (%s, %s)' % (p0, p1)
            elif p0 != p1:
                cause = 'provider change: %s -> %s' % (p0, p1)
            else:
                cause = 'same provider (%s), another gap' % p0
            causes[cause] += 1
            if len(examples[cause]) < 3:
                examples[cause].append('%s %s -> %s %s, change %d' % (hx(a0), l0[:60], hx(a1), l1[:60],
                                                                      (r1 - a1) - (r0 - a0)))
        return dict(by_cause=dict(causes.most_common()), examples=dict(examples))

    # -- the data keys (stage 3c1 on) ---------------------------------------------------------------------------
    KEY_DATA = re.compile(r'^(\.rdata\$G|\.rdata\$r|\.xdata\$x)([0-9a-f]{8})$')
    OWN_GROUPS = ('.idata$', '.CRT$', '.rdata$T', '.rdata$debug', '.rtc$', '.edata')

    def data_groups(self):
        """Stage 3c1: .rdata by the original's groups (link.py's record of them, tools/out/link_data_keys.json: the IAT,
        the CRT tables, the debug directory, G, the TLS directory, the CodeView record, r, the .rtc pointers, x, the
        imports) against the relink. For each group: where it starts in both (the directories, the map's groups, the
        first key); its keyed pieces (.rdata$G<address>, .rdata$r<address>, .xdata$x<address>, the map's group table)
        at their original address, their runs of one displacement and every break by its cause (out of order; an
        extent: the piece before is longer than the original's span to this one; a hole: the original has bytes there
        no key holds; an unkeyed contribution of the relink in between; alignment); the relink's unkeyed
        contributions (plain .rdata before every key, a bare .rdata$r or .xdata$x, a name of no address such as the
        trap's .rdata$Gfnvtrap) with what the map names in them; and its raw bytes compared at the same address, and
        outside the dwords both images relocate."""
        rec = self.load(getattr(self.args, 'data_keys', None))
        if not rec:
            return None
        o, n = self.orig, self.new
        sec = next((s for s in n.sections if s['name'] == '.rdata'), None)
        if sec is None:
            return None
        lo_r, hi_r = n.base + sec['rva'], n.base + sec['rva'] + sec['vsize']
        groups = sorted((va, ln, name) for va, ln, name in self.groups if lo_r <= va < hi_r or (va == hi_r and not ln))
        keys = sorted((int(m.group(2), 16), va, ln, m.group(1)) for va, ln, name in groups
                      for m in [self.KEY_DATA.match(name)] if m)
        unkeyed = [(va, ln, name) for va, ln, name in groups if not self.KEY_DATA.match(name)
                   and not APPENDED_KEY.match(name)]

        def directory(img, d):
            rva, size = img.dir(d)
            return img.base + rva if rva else None

        def record_va(img):
            rva, size = img.dir('DEBUG')
            if not rva:
                return None
            ln, at = struct.unpack_from('<II', img.data, img.off(rva) + 16)
            return img.base + at

        def first(prefix):
            return min((va for va, ln, name in groups if name.startswith(prefix)), default=None)
        relink_start = {'IAT': directory(n, 'IAT'), 'CRT': first('.CRT$'), 'debug directory': directory(n, 'DEBUG'),
                        'G': min((va for a, va, ln, p in keys if p == '.rdata$G'), default=None),
                        'TLS directory': directory(n, 'TLS'), 'record': record_va(n),
                        'r': min((va for a, va, ln, p in keys if p == '.rdata$r'), default=None),
                        'rtc': first('.rtc$'),
                        'x': min((va for a, va, ln, p in keys if p == '.xdata$x'), default=None),
                        'imports': directory(n, 'IMPORT')}
        prefix_of = {'G': '.rdata$G', 'r': '.rdata$r', 'x': '.xdata$x'}
        out = []
        for g in rec['groups']:
            lo, hi, name = int(g['start'], 16), int(g['end'], 16), g['group']
            row = dict(group=name, original=[hx(lo), hx(hi)], bytes=hi - lo, relink_start=hx(relink_start.get(name)),
                       at_its_original_address=relink_start.get(name) == lo)
            if name in prefix_of:
                ks = [(a, va, ln) for a, va, ln, p in keys if p == prefix_of[name]]
                row.update(self.data_key_runs(ks, unkeyed))
            # raw bytes of the group at the same address, and outside the dwords both images relocate
            ob, nb = self.image_bytes(o, lo, hi - lo), self.image_bytes(n, lo, hi - lo)
            if ob and len(nb) == len(ob):
                c = compare_bytes(ob, nb)
                fields = sorted(v - lo for v in self.relocs_both if lo <= v < hi - 3)
                masked = bytearray(len(ob))
                for f in fields:
                    masked[f:f + 4] = b'\1\1\1\1'
                differ = sum(1 for i in range(len(ob)) if ob[i] != nb[i] and not masked[i]) if c['equal'] < len(ob) else 0
                row.update(bytes_equal_raw=c['equal'], first_difference=hx(lo + c['first_difference'])
                           if c['first_difference'] is not None else None,
                           differing_outside_relocated_dwords=differ, relocated_dwords_in_both=len(fields))
            out.append(row)
        # the relink's unkeyed contributions to .rdata, by what the map names in them
        contrib = []
        for va, ln, name in unkeyed:
            if not ln:
                continue
            own = name.startswith(self.OWN_GROUPS)
            syms = sorted((v, obj) for nm, v, obj, static, fn in self.syms if va <= v < va + ln and nm not in self.alias_names)
            by = collections.Counter()
            for i, (v, obj) in enumerate(syms):
                by[self.provider('x (%s)' % obj)] += (syms[i + 1][0] if i + 1 < len(syms) else va + ln) - v
            if syms and syms[0][0] > va:
                by["(before the first name: link.exe's own or nameless)"] += syms[0][0] - va
            contrib.append(dict(group=name, start=hx(va), bytes=ln, linkers_own_group=own, by_provider=dict(by),
                                first_names=['%s (%s)' % (nm, obj) for nm, v, obj, static, fn in self.syms
                                             if va <= v < va + ln][:4]))
        return dict(groups=out, keys=len(keys), keys_at_original_address=sum(1 for a, va, ln, p in keys if a == va),
                    keys_at_original_address_bytes=sum(ln for a, va, ln, p in keys if a == va),
                    keys_by_displacement=by_displacement(va - a for a, va, ln, p in keys),
                    appended=appended_pieces(groups, self.syms),
                    unkeyed_contributions=[c for c in contrib if not c['linkers_own_group']],
                    linkers_own_groups=[c for c in contrib if c['linkers_own_group']],
                    census=rec.get('stats'))

    def orig_bytes(self, va, n):
        return self.image_bytes(self.orig, va, n)

    @staticmethod
    def image_bytes(img, va, n):
        """n file-backed bytes of img at va, or b'' where they are not all in the file."""
        try:
            at, end = img.off(va - img.base), img.off(va + n - 1 - img.base) + 1
        except ValueError:
            return b''
        return bytes(img.data[at:end]) if n > 0 and end - at == n else b''

    def data_key_runs(self, ks, unkeyed):
        """The keys of one group in original order: at their original address, runs of one displacement, and every
        break by its cause."""
        ustarts = sorted((va, va + ln, name) for va, ln, name in unkeyed if ln)
        runs, causes, examples, shift = [], collections.Counter(), collections.defaultdict(list), collections.Counter()
        for i, (a, va, ln) in enumerate(ks):
            d = va - a
            if runs and runs[-1]['delta'] == d:
                runs[-1].update(end=a + ln, last=i)
                continue
            if runs:
                pa, pva, pln = ks[i - 1]
                inside = [u for u in ustarts if pva + pln <= u[0] < va]
                if va < pva:
                    cause = 'out of order'
                elif pa + pln > a:
                    cause = "extent: the piece before is longer than the original's span to this one"
                elif inside:
                    cause = 'the relink has an unkeyed contribution in between: ' + inside[0][2]
                elif a - (pa + pln) >= 16 or self.orig_bytes(pa + pln, a - pa - pln).strip(b'\0'):
                    cause = 'a hole: the original has bytes there no key holds'
                elif abs(d - runs[-1]['delta']) < 16:
                    cause = 'alignment (under 16 bytes, nothing in between)'
                else:
                    cause = 'other'
                causes[cause] += 1
                shift[cause] += d - runs[-1]['delta']
                if len(examples[cause]) < 8:
                    examples[cause].append(dict(after=hx(pa), after_bytes=pln, at=hx(a), delta_change=d - runs[-1]['delta'],
                                                relink_between=self.between(pva + pln, va)['names'][:3] if va > pva else []))
            runs.append(dict(start=a, end=a + ln, delta=d, first=i, last=i))
        longest = sorted(runs, key=lambda r: -(r['end'] - r['start']))[:5]
        return dict(keys=len(ks), at_original_address=sum(1 for a, va, ln in ks if a == va),
                    at_original_address_bytes=sum(ln for a, va, ln in ks if a == va), runs=len(runs),
                    breaks=sum(causes.values()), breaks_by_cause=dict(causes.most_common()), shift_by_cause=dict(shift),
                    examples=dict(examples),
                    longest_runs=[dict(start=hx(r['start']), end=hx(r['end']), keys=r['last'] - r['first'] + 1,
                                       delta=r['delta']) for r in longest])

    # -- the writable data keys (stage 3d on) --------------------------------------------------------------------
    KEY_WRITABLE = re.compile(r'^(\.data\$G|\.bss\$G)([0-9a-f]{8})$')

    def writable_parts(self):
        """Stage 3d: the original's .data image section by its two parts, its initialised data 'D' (to the end of its
        raw data) and its uninitialised data 'B' (.bss, to its virtual size), against the relink: each part's keyed
        pieces (.data$G<address>, .bss$G<address>: the map's group table) at their original address, their runs and
        every break by its cause; keys of one part at an address of the other (an initialised piece where the original
        has .bss, or the reverse: it moves the raw size); the relink's unkeyed contributions to .data (plain .data and
        .bss before every key, .bss$Gplaceholders after them, link.exe's <common> block) with what the map names in
        them; the raw and virtual sizes against the original's; and the addresses .tls and CONST stand at. The .bss
        part has no bytes to compare: data(), '.data parts', counts its symbols at their original address, so that an
        'equal' of zero fill says nothing it cannot."""
        o, n = self.orig, self.new
        so = next((s for s in o.sections if s['name'] == '.data'), None)
        sn = next((s for s in n.sections if s['name'] == '.data'), None)
        if so is None or sn is None:
            return None
        lo = o.base + so['rva']
        raw_end, end = lo + min(so['rawsize'], so['vsize']), lo + so['vsize']
        nlo, nhi = n.base + sn['rva'], n.base + sn['rva'] + sn['vsize']
        groups = sorted((va, ln, name) for va, ln, name in self.groups if nlo <= va < nhi or (va == nhi and not ln))
        keys = sorted((int(m.group(2), 16), va, ln, m.group(1)) for va, ln, name in groups
                      for m in [self.KEY_WRITABLE.match(name)] if m)
        unkeyed = [(va, ln, name) for va, ln, name in groups if not self.KEY_WRITABLE.match(name)
                   and not APPENDED_KEY.match(name)]
        parts = []
        for part, plo, phi, prefix in (('D', lo, raw_end, '.data$G'), ('B', raw_end, end, '.bss$G')):
            ks = [(a, va, ln) for a, va, ln, p in keys if p == prefix]
            row = dict(part=part, original=[hx(plo), hx(phi)], bytes=phi - plo)
            row.update(self.data_key_runs(ks, unkeyed))
            other = [a for a, va, ln in ks if not plo <= a < phi]
            row.update(keys_of_the_other_part=len(other), keys_of_the_other_part_examples=[hx(a) for a in other[:8]])
            parts.append(row)
        contrib = []
        for va, ln, name in unkeyed:
            if not ln:
                continue
            syms = sorted((v, obj) for nm, v, obj, static, fn in self.syms if va <= v < va + ln and nm not in self.alias_names)
            by = collections.Counter()
            for i, (v, obj) in enumerate(syms):
                by[self.provider('x (%s)' % obj)] += (syms[i + 1][0] if i + 1 < len(syms) else va + ln) - v
            if syms and syms[0][0] > va:
                by["(before the first name: link.exe's own or nameless)"] += syms[0][0] - va
            common = sum(1 for nm, v, obj, static, fn in self.syms if va <= v < va + ln and obj == '<common>')
            contrib.append(dict(group=name, start=hx(va), bytes=ln, by_provider=dict(by), common_names=common,
                                first_names=['%s (%s)' % (nm, obj) for nm, v, obj, static, fn in self.syms
                                             if va <= v < va + ln][:4]))

        def at(name):
            s = next((x for x in n.sections if x['name'] == name), None)
            t = next((x for x in o.sections if x['name'] == name), None)
            return dict(relink=hx(n.base + s['rva']) if s else None, original=hx(o.base + t['rva']) if t else None,
                        in_place=bool(s and t and s['rva'] == t['rva']))
        return dict(parts=parts, unkeyed_contributions=contrib, appended=appended_pieces(groups, self.syms),
                    keys_by_displacement=by_displacement(va - a for a, va, ln, p in keys),
                    sizes=dict(raw=[so['rawsize'], sn['rawsize']], virtual=[so['vsize'], sn['vsize']],
                               raw_equal=so['rawsize'] == sn['rawsize'], virtual_equal=so['vsize'] == sn['vsize']),
                    tls=at('.tls'), const=at('CONST'))

    # -- the hold report (A3 pass 2) ------------------------------------------------------------------------------
    KEY_ANY_DATA = re.compile(r'^(\.rdata\$G|\.rdata\$r|\.xdata\$x|\.data\$G|\.bss\$G|\.tls\$G)([0-9a-f]{8})$')

    def holds(self, fn, data):
        """A modified build's hold report (docs/a3_linker_pass2.md), from the map, link.py's record of the keys
        (link_keys.json: the placement policy and the holds) and the two images:
          1. the original pieces at their address with their bytes: code keys (.text$<address>, the holds apart) and
             data keys (.rdata$G, .rdata$r, .xdata$x, .data$G, .bss$G, .tls$G) at their original address, and of them
             those whose raw bytes over the key's span equal the original's (a .bss key has no bytes: its address is
             its measure); the listed functions and the data symbols at their original address (functions(), data());
          2. the changed extents: each hold's address, size and names, and what holds it, read back from the relink:
             a stub (E9, its target named from the map, the rest INT3) or fill;
          3. the appended pieces: every tilde key (APPENDED_KEY) with its address, bytes, first names, image section;
          4. what moved: original pieces off their address (keys, listed functions but the changed ones, data
             symbols), and the data directories that differ from the original's;
          5. the section table against the original's (VA and VirtualSize; raw size and raw pointer apart: the file
             layout may move where no address does), the entry point, and the 5 bytes at NVSE_WINMAIN_CALL."""
        o, n = self.orig, self.new
        rec = self.load(getattr(self.args, 'keys', None)) or {}
        hold_recs = rec.get('holds', [])
        # (Part B: a changed function's EH extents held by fill, rule a; a changed data item placed at its address,
        # rule b: changed extents too, so the original-piece counts leave them out)
        fill_recs = rec.get('fills', [])
        data_recs = rec.get('changed_data', [])
        place_recs = rec.get('in_place', [])        # (A3 pass 4, Part B: changed in place, the original's shape)
        held = {int(h['address'], 16): h for h in hold_recs + fill_recs + data_recs + place_recs}
        out = collections.OrderedDict(placement=rec.get('placement'))
        # 1. the original pieces
        code = collections.Counter()
        moved_code = []
        for a, va, ln in self.key_index():
            if a in held:
                continue
            code['keys'] += 1
            if va != a:
                moved_code.append('%s at %s' % (hx(a), hx(va)))
                continue
            code['at their address'] += 1
            code['with their bytes'] += self.image_bytes(o, a, ln) == self.image_bytes(n, va, ln)
        dk = collections.Counter()
        moved_data = []
        for va, ln, name in self.groups:
            m = self.KEY_ANY_DATA.match(name)
            if not m:
                continue
            a = int(m.group(2), 16)
            if a in held or any(int(d['address'], 16) in range(a, a + max(ln, 1)) for d in data_recs):
                continue
            dk['keys'] += 1
            if va != a:
                moved_data.append('%s%s at %s' % (m.group(1), m.group(2), hx(va)))
                continue
            dk['at their address'] += 1
            if m.group(1) == '.bss$G':
                dk['.bss keys (no bytes)'] += 1
            elif self.image_bytes(o, a, ln) == self.image_bytes(n, va, ln):
                dk['with their bytes'] += 1
        changed_vas = {va for va, objn, st in (x for h in hold_recs for x in self.by_name.get(h['new_copy'], ()))}
        syms = {sec: dict(listed=d['listed'], at_their_address=d['at_original_address'])
                for sec, d in data.items() if isinstance(d, dict) and 'listed' in d}
        out['original_pieces'] = dict(code_keys=dict(code), data_keys=dict(dk), listed_functions=dict(
            listed=fn['listed'], at_their_address=fn['at_original_address'],
            changed=len(hold_recs)), data_symbols=syms)
        # 2. the changed extents
        rows = []
        for h in hold_recs:
            a, size = int(h['address'], 16), h['size']
            b = self.image_bytes(n, a, size)
            row = dict(address=h['address'], size=size, names=h['names'], key=h['key'], held_by='?')
            g = next(((va, ln) for va, ln, name in self.groups if name == h['key']), None)
            row['key_in_the_map'] = [hx(g[0]), g[1]] if g else None
            if len(b) == size and b[:1] == b'\xe9':
                t = (a + 5 + struct.unpack_from('<i', b, 1)[0]) & 0xffffffff
                row.update(held_by='stub', jmp_to=hx(t), jmp_target_names=[x for x, objn in self.at.get(t, [])][:3],
                           int3_after_the_jmp=sum(1 for x in b[5:] if x == 0xcc), of=size - 5,
                           jmp_reaches_the_new_copy=t in changed_vas)
            elif b and all(x in (0xcc, 0) for x in b):
                row.update(held_by='fill', fill_bytes=len(b))
            rows.append(row)
        for f in fill_recs:                 # (rule a: a changed function's EH extent, held by fill; rule 3: an item's)
            a, size = int(f['address'], 16), f['size']
            b = self.image_bytes(n, a, size)
            code = f['kind'].startswith('code')
            g = next(((va, ln) for va, ln, name in self.groups if name == f['key']), None)
            held = 'fill' if b and all(x == (0xcc if code else 0) for x in b) else 'NOT fill'
            if f['key'].startswith('.bss$') and not b and g == (a, size):
                # (A3 pass 4: an uninitialised item's original extent has no file bytes; its key holds the address)
                held = 'fill (uninitialised: no file bytes, its key at its address with its size)'
            rows.append(dict(address=f['address'], size=size, names=['%s (%s)' % (
                f.get('what', 'the EH of a changed function'), f['kind'])],
                key=f['key'], key_in_the_map=[hx(g[0]), g[1]] if g else None,
                held_by=held, fill_bytes=len(b)))
        for d in data_recs:                 # (rules b and 3: a changed data item, placed at its address, not verified)
            a, size = int(d['address'], 16), d['bytes']
            if d.get('rule') == 'larger':   # (rule 3, A3 pass 3: a new piece; its original extent is a fill row)
                at = sorted(va for va, objn, st in self.by_name.get(d.get('name') or d['symbol'], ()) if va != a)
                rows.append(dict(address=d['address'], size=d.get('original_extent'), names=[d['symbol']],
                                 key=d.get('key'), held_by='fill: the item, %d bytes (%d in the plain object), moved to '
                                 '%s (%s)' % (size, d.get('plain_bytes', 0), hx(at[0]) if at else None,
                                              self.section_of(n, at[0]) if at else None),
                                 moved_to=hx(at[0]) if at else None))
                continue
            nb, ob = self.image_bytes(n, a, size), self.image_bytes(o, a, size)
            rows.append(dict(address=d['address'], size=size, names=[d['symbol']], key=d.get('key'),
                             held_by='the changed item itself, at its address (%s%s)' % (
                                 d.get('rule', 'same size'), ', %d of the original\'s %d bytes, the rest fill' % (
                                     size, d['original_extent']) if d.get('fill') else ''),
                             bytes_differing_from_the_original=sum(1 for x, y in zip(nb, ob) if x != y)))
        # (A3 pass 4, Part B) the third kind: changed in place, the original's shape. The static proof: the image's
        # and the relink's bytes there decode to the same boundaries and heads (x86_len.decode_fields; a jump table's
        # relocated dwords on, the bytes but the relocated fields), and every byte outside a field is the image's
        for r in place_recs:
            a, size = int(r['address'], 16), r['size']
            rows.append(dict(address=r['address'], size=size, names=[r.get('symbol')], key='.text$%08x' % a,
                             held_by="changed in place, the original's shape", eh=r.get('eh'),
                             link_fields=r.get('fields'), link_bytes_differing=r.get('bytes_differing'),
                             proof=self.in_place_proof(a, size)))
        out['changed_extents'] = rows
        out['in_place'] = dict(functions=len(place_recs), proved=sum(1 for r in rows if isinstance(r.get('proof'), dict)
                                                                     and r['proof'].get('ok')))
        # (A3 pass 4) K4's copies left as the original's (by unit), the binding rule's counts and its gate, and where
        # new read-only and uninitialised data went
        out['copies_left_as_the_original'] = rec.get('copies', [])
        out['copies_refused'] = rec.get('copies_refused', [])
        out['bindings'] = {k: v for k, v in (rec.get('bindings') or {}).items() if k != 'rows'}
        out['binding_gate'] = rec.get('binding_gate')
        out['appended_data'] = rec.get('appended_data')
        # 3. the appended pieces
        app = appended_pieces(self.groups, self.syms)
        for p in app:
            p['section'] = self.section_of(n, int(p['start'], 16))
        out['appended'] = app
        # 4. what moved
        dirs = [dict(name=dn, original=[hx(o.base + ra) if ra and dn != 'SECURITY' else ra, rs],
                     relink=[hx(n.base + na) if na and dn != 'SECURITY' else na, ns])
                for (dn, ra, rs), (_, na, ns) in zip(o.directories, n.directories) if (ra, rs) != (na, ns)]
        out['moved'] = dict(code_keys=len(moved_code), code_key_examples=moved_code[:8], data_keys=len(moved_data),
                            data_key_examples=moved_data[:8],
                            listed_functions_but_the_changed=fn['listed'] - fn['at_original_address'] - len(
                                [v for v in changed_vas if v is not None]),
                            data_symbols={sec: d['listed'] - d['at_their_address'] for sec, d in syms.items()},
                            directories_that_differ=dirs)
        # 5. the section table, the entry point, the call NVSE's loader rewrites
        secs = []
        for so in o.sections:
            sn = next((s for s in n.sections if s['name'] == so['name']), None)
            secs.append(dict(name=so['name'], va=[hx(o.base + so['rva']), hx(n.base + sn['rva']) if sn else None],
                             virtual_size=[so['vsize'], sn['vsize'] if sn else None],
                             raw_size=[so['rawsize'], sn['rawsize'] if sn else None],
                             raw_pointer=[hx(so['rawptr']), hx(sn['rawptr']) if sn else None],
                             characteristics=[hx(so['characteristics']), hx(sn['characteristics']) if sn else None]))
        # (A3 pass 3: the sections the original lacks, after CONST, and what they moved: .rsrc and .reloc by whole pages,
        # which nothing addresses by number, found through RESOURCE and BASERELOC; every other section where it was)
        names = {so['name'] for so in o.sections}
        for sn in n.sections:
            if sn['name'] not in names:
                secs.append(dict(name=sn['name'], va=[None, hx(n.base + sn['rva'])], virtual_size=[None, sn['vsize']],
                                 raw_size=[None, sn['rawsize']], raw_pointer=[None, hx(sn['rawptr'])],
                                 characteristics=[None, hx(sn['characteristics'])], new=True))
        moved_secs = {}
        for s in secs:
            if s.get('new') or not s['va'][1]:
                continue
            d = int(s['va'][1], 16) - int(s['va'][0], 16)
            if d:
                moved_secs[s['name']] = dict(bytes=d, pages=d / 0x1000)
        new_names = [sn['name'] for sn in n.sections if sn['name'] not in names]
        out['new_sections'] = dict(
            names=new_names, number_of_sections=[o.file_header['sections'], n.file_header['sections']],
            size_of_code=[o.optional_header['size_of_code'], n.optional_header['size_of_code']],
            moved_sections=moved_secs, appended_section=rec.get('appended_section'),
            only_rsrc_and_reloc_moved=set(moved_secs) <= {'.rsrc', '.reloc', '.bind'} and all(
                float(v['pages']).is_integer() for v in moved_secs.values()))
        entry = int(n.optional_header['entry_point'], 16)
        crt = next((int(it['start'], 16) for it in self.scope['items'] if '_WinMainCRTStartup' in it.get('names', [])),
                   None)
        call = [self.image_bytes(img, NVSE_WINMAIN_CALL, 5).hex() for img in (o, n)]
        out['sections'] = secs
        out['entry_point'] = dict(relink=hx(entry) if entry else None, names=[x for x, objn in self.at.get(entry, [])][:3],
                                  the_original_crt_entry=hx(crt), equal=entry == crt)
        out['nvse_winmain_call'] = dict(address=hx(NVSE_WINMAIN_CALL), original=call[0], relink=call[1],
                                        equal=call[0] == call[1])
        return out

    def in_place_proof(self, a, size):
        """A3 pass 4, Part B's static proof for one in-place function at original address a: the image's bytes and
        the relink's there decode to the same instruction boundaries with the same heads, and the bytes that differ lie
        in displacement, immediate or branch fields (or in relocated dwords of either image). dict(ok, instructions,
        bytes_differing, in_fields {kind: bytes}, outside_fields)."""
        from x86_len import decode_fields, DecodeError
        o, n = self.image_bytes(self.orig, a, size), self.image_bytes(self.new, a, size)
        if len(o) != size or len(n) != size:
            return dict(ok=False, why='not readable')
        sites = set()
        for img in (self.orig, self.new):
            for p in self.reloc_sites(img, a, a + size):
                sites |= {p - a + k for k in range(4)}
        i, count, fields, outside = 0, 0, collections.Counter(), 0
        while i < size:
            if i in sites and (i - 1) not in sites:     # (a relocated dword at a boundary: a jump table from here)
                outside += sum(1 for k in range(i, size) if o[k] != n[k] and k not in sites)
                break
            try:
                m, head, fl = decode_fields(o, i)
                m2, head2, fl2 = decode_fields(n, i)
            except DecodeError as e:
                return dict(ok=False, why='does not decode at +0x%x: %s' % (i, e))
            if m != m2 or o[i:i + head] != n[i:i + head]:
                return dict(ok=False, why='another instruction at +0x%x' % i)
            covered = set()
            for kind, off, s in fl:
                d = sum(1 for k in range(i + off, i + off + s) if o[k] != n[k])
                fields[kind] += d
                count += d
                covered |= set(range(i + off, i + off + s))
            outside += sum(1 for k in range(i, i + m) if o[k] != n[k] and k not in covered and k not in sites)
            i += m
        return dict(ok=outside == 0, bytes_differing=count, in_fields=dict(fields),
                    outside_fields=outside)

    @staticmethod
    def reloc_sites(img, lo, hi):
        """The HIGHLOW base relocation sites of img in [lo, hi), as virtual addresses (read once per image)."""
        cache = getattr(img, '_sites', None)
        if cache is None:
            cache = img._sites = sorted(base_relocations(img))
        i = bisect.bisect_left(cache, lo)
        out = []
        while i < len(cache) and cache[i] < hi:
            out.append(cache[i])
            i += 1
        return out

    # -- fill -------------------------------------------------------------------------------------------------------
    def fill(self, pieces):
        merged = []
        for a, e, kind, lab in pieces:
            if merged and a <= merged[-1][1]:
                if e > merged[-1][1]:
                    merged[-1][1] = e
                continue
            merged.append([a, e, kind])
        classes = collections.Counter()
        count = collections.Counter()
        holes = []
        for (a0, e0, k0), (a1, e1, k1) in zip(merged, merged[1:]):
            gap = a1 - e0
            if gap <= 0:
                continue
            align = 16
            while align > 1 and a1 % align:
                align //= 2
            if gap < align:
                cls = 'alignment of the next piece to %d' % align
            else:
                cls = 'hole (more than the next piece\'s alignment)'
                holes.append((gap, e0, a1, k1))
            classes[cls] += gap
            count[cls] += 1
        holes.sort(reverse=True)
        return dict(fill_bytes=sum(classes.values()), inventory_int3_fill=self.scope['summary']['int3_fill_bytes'],
                    by_class=dict(classes), gaps_by_class=dict(count), holes=len(holes),
                    hole_bytes=sum(h[0] for h in holes),
                    largest_holes=[dict(bytes=g, start=hx(s), end=hx(e), next=k) for g, s, e, k in holes[:12]])

    # -- relocations, imports, resources ----------------------------------------------------------------------------
    def relocations(self):
        a, b = self.relocs_orig, self.relocs_new
        by = collections.defaultdict(collections.Counter)
        for va in a:
            by[self.section_of(self.orig, va)]['original'] += 1
            by[self.section_of(self.orig, va)]['both' if va in b else 'only original'] += 1
        for va in b - a:
            by[self.section_of(self.new, va)]['only relink'] += 1
        return dict(original=len(a), relink=len(b), both=len(a & b), only_original=len(a - b), only_relink=len(b - a),
                    by_section={k: dict(v) for k, v in sorted(by.items(), key=lambda kv: str(kv[0]))})

    def imports(self):
        def slots(img):
            out = collections.OrderedDict()
            for d in imports(img):
                for x in d['functions']:
                    out[int(x['iat'], 16)] = (d['dll'].lower(), x.get('name') or '#%d' % x['ordinal'])
            return out
        a, b = slots(self.orig), slots(self.new)
        fa = collections.Counter(v for v in a.values())
        fb = collections.Counter(v for v in b.values())
        ia, ib = (min(x) if x else 0 for x in (a, b))
        rel_b = {k - ib: v for k, v in b.items()}
        # (stage 3c2: each named import's hint against the original's, per DLL)
        hb = {(d['dll'].lower(), x['name']): x['hint'] for d in imports(self.new) for x in d['functions'] if 'name' in x}
        hints = collections.OrderedDict()
        for d in imports(self.orig):
            named = [x for x in d['functions'] if 'name' in x]
            if not named:
                continue
            differ = ['%s %d (relink %s)' % (x['name'], x['hint'], hb.get((d['dll'].lower(), x['name'])))
                      for x in named if hb.get((d['dll'].lower(), x['name'])) != x['hint']]
            hints[d['dll'].lower()] = dict(named=len(named), equal=len(named) - len(differ), differ=differ)
        return dict(original=len(a), relink=len(b), same_slot=sum(1 for k, v in a.items() if b.get(k) == v),
                    hints=hints, hints_equal=sum(h['equal'] for h in hints.values()),
                    hints_named=sum(h['named'] for h in hints.values()),
                    same_slot_from_the_iat_start=sum(1 for k, v in a.items() if rel_b.get(k - ia) == v),
                    dll_order_original=list(collections.OrderedDict.fromkeys(v[0] for v in a.values())),
                    dll_order_relink=list(collections.OrderedDict.fromkeys(v[0] for v in b.values())),
                    only_original=sorted('%s!%s' % k for k in fa if k not in fb),
                    only_relink=sorted('%s!%s' % k for k in fb if k not in fa),
                    first_iat=[hx(min(a)) if a else None, hx(min(b)) if b else None],
                    import_directory=[hx(self.orig.base + self.orig.dir('IMPORT')[0]),
                                      hx(self.new.base + self.new.dir('IMPORT')[0])])

    def resources(self):
        ra, la = resource_tree(self.orig)
        rb, lb = resource_tree(self.new)
        bpath = {p: (va, n) for p, va, n, e in rb}
        rows = []
        for p, va, n, e in ra:
            other = bpath.get(p)
            rows.append(dict(resource='/'.join(map(str, p)), original=[hx(va), n],
                             relink=[hx(other[0]), other[1]] if other else None,
                             same_size=bool(other and other[1] == n),
                             same_offset=bool(other and other[0] - lb_base(self.new) == va - lb_base(self.orig))))
        return dict(original=la, relink=lb, resources=len(ra), resources_relink=len(rb),
                    same_size=sum(r['same_size'] for r in rows), same_offset_in_rsrc=sum(r['same_offset'] for r in rows),
                    rows=rows)

    def run(self):
        self.key_index()                # K and the keyed groups (stage 3b1 on), for every measure below
        pieces = self.pieces = self.text_pieces()
        bounds, stray = self.original_groups(pieces)
        groups = collections.OrderedDict()
        for va, n, name in sorted(self.groups):
            f = family(name)
            g = groups.setdefault(f, dict(start=va, end=va + n, sections=0, bytes=0))
            g['end'] = max(g['end'], va + n)
            g['sections'] += 1
            g['bytes'] += n
        fn, data = self.functions(bounds), self.data()     # (before code_attribution: functions sets listed_vas)
        out = collections.OrderedDict(
            label=self.args.label, relink=self.args.relink, headers=self.headers(), sections=self.sections(),
            file=self.file(),
            header_fields=self.header_fields(), rich=self.rich(), rsrc_items=self.rsrc_items(),
            reloc=self.reloc_section(), file_runs=self.file_runs(), checkpoint=self.checkpoint(),
            groups=dict(relink=[dict(name=k, start=hx(v['start']), end=hx(v['end']), sections=v['sections'],
                                     bytes=v['bytes']) for k, v in groups.items()],
                        original_text=[dict(name=n, start=hx(lo), end=hx(hi), bytes=hi - lo) for n, lo, hi in bounds],
                        original_anchors_outside_their_group=stray),
            functions=fn, eh=self.eh(), code=self.code_attribution(), islands=self.islands_measure(),
            keys=self.keys(pieces),
            runtime=self.runtime(),
            data=data, data_groups=self.data_groups(), writable=self.writable_parts(), holds=self.holds(fn, data),
            fill=self.fill(pieces),
            relocations=self.relocations(),
            imports=self.imports(),
            resources=self.resources(),
            debug=dict(original=debug_directory(self.orig), relink=debug_directory(self.new)),
            tls=dict(original=tls_directory(self.orig), relink=tls_directory(self.new)))
        return out


def lb_base(img):
    return img.base + img.dir('RESOURCE')[0]


def summary(r):
    """The table printed after every measurement (and the plan's per-stage numbers)."""
    lines = []
    lines.append('%-10s %10s %10s %10s | %10s %10s %10s | %s' % ('section', 'orig va', 'vsize', 'raw', 'relink va',
                                                              'vsize', 'raw', 'raw bytes equal at the same address'))
    for s in r['sections']:
        o, n, b = s['original'], s['relink'], s.get('bytes')
        lines.append('%-10s %10s %10s %10s | %10s %10s %10s | %s' % (
            s['name'], o['va'] if o else '-', o['virtual_size'] if o else '-', o['raw_size'] if o else '-',
            n['va'] if n else '-', n['virtual_size'] if n else '-', n['raw_size'] if n else '-',
            ('%d of %d, prefix %d, longest run %d at %s%s' % (
                b['equal'], b['compared'], b['prefix'], b['longest_run'], b['longest_run_at'],
                '; %d differ outside the %d dwords both relocate (%d of those dwords differ)' % (
                    b['differing_outside_relocated_fields'], b['relocated_fields_in_both'],
                    b.get('relocated_fields_differing', 0))
                if 'differing_outside_relocated_fields' in b else '')) if b else '-'))
    own = ['%s %d of %d bytes equal, virtual size %s, characteristics %s' % (
        s['name'], s['from_its_own_start']['equal'], s['from_its_own_start']['compared'],
        'equal' if s['from_its_own_start']['virtual_size_equal'] else 'differs',
        'equal' if s['from_its_own_start']['characteristics_equal'] else 'differ')
        for s in r['sections'] if 'from_its_own_start' in s]
    if own:
        lines.append('sections off their original address, compared from their own start: %s' % '; '.join(own))
    f = r['file']
    lines.append('file: %d of %d bytes equal at the same offset (relink %d bytes), equal prefix %d, first difference '
                 'at offset %s' % (f['equal'], f['original_bytes'], f['relink_bytes'], f['prefix'],
                                    f['first_difference']))
    fn = r['functions']
    lines.append('listed functions: %d addresses, %d placed by their own symbol, %d at the original address (%d bytes); '
                 '%d runs of one displacement (%d of 2+), longest %d functions / %d bytes; LIS %d (must move %d); '
                 'inversions %d (%.4f of pairs)' % (
                     fn['listed'], fn['placed'], fn['at_original_address'], fn['at_original_bytes'], fn['runs'],
                     fn['runs_of_2_or_more'], fn['longest_runs'][0]['functions'] if fn['longest_runs'] else 0,
                     fn['longest_runs'][0]['bytes'] if fn['longest_runs'] else 0, fn['lis'], fn['must_move'],
                     fn['inversions'], fn['inversion_share']))
    lines.append('  by displacement (in place up to a run\'s displacement): %s' % dict(fn['by_displacement']))
    if fn['first_break']:
        b = fn['first_break']
        lines.append('  first function not in place: %s %s (relink %s), %d in place before it; the relink has there: %s'
                     % (b['address'], b['name'], b['relink'], b['in_place_before'],
                        b['at_its_original_address_in_the_relink']))
    lines.append('  displacement changes by cause: %s' % fn['breaks']['by_cause'])
    lines.append('  original group -> relink group: %s' % fn['groups'])
    lines.append('  folds: %d relink addresses carry %d listed addresses (the recipe lists %d addresses twice); %d placed '
                 'through another object\'s copy of the name; %d by the runtime member link.py gives the address to' % (
                     fn['folds']['relink_addresses_with_two_or_more_listed_addresses'],
                     fn['folds']['listed_addresses_folded'], fn['folds']['original_addresses_listed_by_two_units'],
                     fn['placed_through_another_objects_copy_of_the_name'],
                     fn.get('placed_by_the_runtime_member_link_py_gives_the_address_to', 0)))
    lines.append('relink code by what the map names (bytes): %s' % r['code']['totals'])
    e = r['eh']
    lines.append('EH of listed functions: %d parents (%s), %d at the original address, %d at it + K; %d runs, LIS %d, '
                 'inversions %d; by displacement %s' % (e['listed'], e['parents'], e['at_original_address'],
                                                       e.get('at_original_plus_k', 0), e['runs'], e['lis'],
                                                       e['inversions'], dict(e['by_displacement'])))
    lines.append('listed functions at the original address + K: %d' % fn.get('at_original_plus_k', 0))
    i = r['islands']
    if i:
        lines.append('code islands: %d, %d placed, %d at the original address, %d at it + K; by displacement %s' % (
            i['listed'], i['placed'], i['at_original_address'], i.get('at_original_plus_k', 0),
            dict(i['by_displacement'])))
    kz = r.get('keys')
    if kz:
        sc = kz['shifted_code']
        lines.append('keys: %d keyed code sections (.text$<address>); K = %d (%s: plain .text %d bytes from %s, rounded '
                     'up to 16; the first key says %d); %d at the original address + K (%d bytes); %d runs of one '
                     'displacement, %d breaks: %s' % (kz['keys'], kz['k'], kz['k_hex'], kz['plain_text_bytes'],
                                                     kz['plain_text_start'], kz['k_by_the_first_key'],
                                                     kz['at_original_plus_k'], kz['at_original_plus_k_bytes'],
                                                     kz['runs'], kz['breaks'], kz['breaks_by_cause']))
        lines.append('  by displacement - K: %s; appended pieces (a modified build\'s, after every key): %s' % (
            dict(kz['by_displacement_minus_k']), ['%s at %s, %d bytes %s' % (p['key'], p['start'], p['bytes'],
                                                                             p['first_names'][:1])
                                                  for p in kz['appended']]))
        lines.append('  placeholders (code.obj, INT3 where the original has stage 3b2\'s code): %d, %d bytes, %d at the '
                     'original address + K' % (kz['placeholders'], kz['placeholder_bytes'],
                                               kz['placeholders_at_original_plus_k']))
        lines.append('  runs (start, end, keys, displacement - K): %s' % kz['run_spans'][:12])
        lines.append('  shifted code: %d bytes compared in the runs, %d equal raw; %d differ outside the relocated '
                     'dwords, the %d rel32 fields to outside their run, the %d into a placeholder, the %d through '
                     'code.obj\'s runtime-name thunks, the %d into plain .text and the %d placeholder bytes (%d runs '
                     'equal there, %d not; %d bytes not decoded)' % (
                         sc.get('bytes compared', 0), sc.get('bytes equal raw', 0),
                         sc.get('bytes differing outside the masked fields', 0),
                         sc.get('rel32 fields to outside the run', 0),
                         sc.get('rel32 fields into a placeholder (stage 3b2)', 0),
                         sc.get("rel32 fields through code.obj's runtime-name thunks (stage 3b2)", 0),
                         sc.get('rel32 fields into plain .text where the original stays in the run (stage 3b2)', 0),
                                       sc.get('placeholder bytes set aside', 0),
                                       sc.get('runs equal outside the masked fields', 0) + sc.get('runs equal raw', 0),
                                       sc.get('runs differing outside the masked fields', 0),
                                       sc.get('bytes not decoded', 0)))
        lines.append('  rel32 into a placeholder, bound in the relink to: %s' % {
            k.split(' to ', 1)[1]: v for k, v in sc.items() if k.startswith('... of them bound in the relink to')})
        lines.append('  code pointers among the relocated dwords: %d into the run\'s code, %d of them pointing elsewhere'
                     % (sc.get('code pointers in the run (relocated dwords into its code)', 0),
                        sc.get('code pointers in the run that point elsewhere', 0)))
        ob = kz.get('owner_rebinds') or {}
        lines.append('  owner rules\' rebound references: %d; %s' % (ob.get('rebound', 0),
                                                                    {k: v for k, v in ob.items()
                                                                     if k not in ('rebound', 'examples')}))
        lines.append('  plain .text by source: %s' % kz['plain_text_by_source'])
    rt = r['runtime']
    lines.append('runtime: members %d original, %d relink (only original %d, only relink %d); sections %d, %d at the '
                 'original address; .text span original %s, relink %s' % (
                     rt['members_original'], rt['members_relink'], len(rt['only_original']), len(rt['only_relink']),
                     rt['listed'], rt['at_original_address'], rt['original_text_span'], rt['relink_text_span']))
    if 'sections_at_their_address_by_bytes' in rt:
        lines.append('  runtime sections at their original address by bytes: %s' % rt['sections_at_their_address_by_bytes'])
    for sec, d in r['data'].items():
        if isinstance(d, dict) and 'listed' in d:
            lines.append('data %-7s %6d addresses with a known name, %6d at the original address, %5d runs, LIS %d, '
                         'inversions %d; by displacement %s' % (sec, d['listed'], d['at_original_address'], d['runs'],
                                                               d['lis'], d['inversions'], dict(d['by_displacement'])))
            lines.append('  breaks by provider: %s' % d['breaks_by_provider']['by_cause'])
    lines.append('kept data symbols (relink section, provider, original address known): %s'
                 % r['data']['kept_data_symbols'])
    dg = r.get('data_groups')
    if dg:
        lines.append('data keys: %d (.rdata$G, .rdata$r, .xdata$x), %d at the original address (%d bytes); by '
                     'displacement %s; appended pieces (a modified build\'s): %s' % (
                         dg['keys'], dg['keys_at_original_address'], dg['keys_at_original_address_bytes'],
                         dict(dg['keys_by_displacement']), ['%s at %s, %d bytes %s' % (
                             p['key'], p['start'], p['bytes'], p['first_names'][:1]) for p in dg['appended']]))
        for g in dg['groups']:
            lines.append('  %-16s original %s..%s, relink starts at %s%s%s%s' % (
                g['group'], g['original'][0], g['original'][1], g['relink_start'],
                ' (in place)' if g['at_its_original_address'] else '',
                '; %d keys, %d at the original address, %d runs, %d breaks %s' % (
                    g['keys'], g['at_original_address'], g['runs'], g['breaks'], g['breaks_by_cause'])
                if 'keys' in g else '',
                '; bytes equal raw %d of %d, %d differ outside the relocated dwords' % (
                    g['bytes_equal_raw'], g['bytes'], g['differing_outside_relocated_dwords'])
                if 'bytes_equal_raw' in g else ''))
        lines.append('  unkeyed contributions: %s' % ['%s %d bytes %s' % (c['group'], c['bytes'], c['by_provider'])
                                                    for c in dg['unkeyed_contributions']])
    wr = r.get('writable')
    if wr:
        sz = wr['sizes']
        lines.append('writable data (stage 3d): .data raw %d [%d], virtual %d [%d]; .tls at %s [%s]%s; CONST at %s [%s]%s'
                     % (sz['raw'][1], sz['raw'][0], sz['virtual'][1], sz['virtual'][0], wr['tls']['relink'],
                        wr['tls']['original'], ' (in place)' if wr['tls']['in_place'] else '', wr['const']['relink'],
                        wr['const']['original'], ' (in place)' if wr['const']['in_place'] else ''))
        for p in wr['parts']:
            lines.append('  %s original %s..%s: %d keys, %d at the original address (%d bytes), %d runs, %d breaks %s; '
                         '%d keys at an address of the other part' % (
                             p['part'], p['original'][0], p['original'][1], p['keys'], p['at_original_address'],
                             p['at_original_address_bytes'], p['runs'], p['breaks'], p['breaks_by_cause'],
                             p['keys_of_the_other_part']))
        parts = r['data'].get('.data parts') or {}
        lines.append('  .data symbols by part: %s' % {k: '%d of %d at their original address' % (
            v['at_original_address'], v['listed']) for k, v in parts.items()})
        lines.append('  unkeyed contributions: %s' % ['%s %d bytes %s%s' % (
            c['group'], c['bytes'], c['by_provider'], ', %d <common> names' % c['common_names'] if c['common_names']
            else '') for c in wr['unkeyed_contributions']])
        lines.append('  keys by displacement %s; appended pieces (a modified build\'s): %s' % (
            dict(wr['keys_by_displacement']), ['%s at %s, %d bytes %s' % (p['key'], p['start'], p['bytes'],
                                                                          p['first_names'][:1])
                                               for p in wr['appended']]))
    hd = r.get('holds')
    if hd and (hd.get('placement') or hd['changed_extents'] or hd['appended']):
        op = hd['original_pieces']
        ck, dk, lf = op['code_keys'], op['data_keys'], op['listed_functions']
        lines.append('hold report (placement %s): original pieces at their address with their bytes: code keys %d of %d '
                     'at their address, %d with their bytes raw; data keys %d of %d, %d with their bytes raw (+%d .bss '
                     'keys: no bytes); listed functions %d of %d at their address (%d changed); data symbols at their '
                     'address %s' % (hd.get('placement'), ck.get('at their address', 0), ck.get('keys', 0),
                                     ck.get('with their bytes', 0), dk.get('at their address', 0), dk.get('keys', 0),
                                     dk.get('with their bytes', 0), dk.get('.bss keys (no bytes)', 0),
                                     lf['at_their_address'], lf['listed'], lf['changed'],
                                     {s: '%d of %d' % (d['at_their_address'], d['listed'])
                                      for s, d in op['data_symbols'].items()}))
        lines.append('  changed extents: %s' % ['%s %d bytes %s, held by %s%s' % (
            c['address'], c['size'], c['names'][:1], c['held_by'],
            ': jmp %s %s, %d of %d after it INT3%s' % (c['jmp_to'], c['jmp_target_names'][:1], c['int3_after_the_jmp'],
                                                     c['of'], '' if c['jmp_reaches_the_new_copy'] else
                                                     ' (NOT the new copy)')
            if c['held_by'] == 'stub' else ' (%d bytes differ from the original)' % c['bytes_differing_from_the_original']
            if 'bytes_differing_from_the_original' in c else ' under %s' % c.get('key') if c.get('key') else '')
            for c in hd['changed_extents']])
        lines.append('  appended pieces: %s' % ['%s at %s, %d bytes (%s) %s' % (
            p['key'], p['start'], p['bytes'], p['section'], p['first_names'][:1]) for p in hd['appended']])
        mv = hd['moved']
        lines.append('  moved: code keys %d, data keys %d, listed functions but the changed %d, data symbols %s; '
                     'directories that differ: %s' % (
                         mv['code_keys'], mv['data_keys'], mv['listed_functions_but_the_changed'], mv['data_symbols'],
                         ['%s %s [%s]' % (d['name'], d['relink'], d['original']) for d in mv['directories_that_differ']]))
        lines.append('  section table, VA, VirtualSize and characteristics [original]: %s' % '; '.join(
            '%s %s %s %s [%s %s %s]' % (s['name'], s['va'][1], s['virtual_size'][1], s['characteristics'][1], s['va'][0],
                                        s['virtual_size'][0], s['characteristics'][0])
            for s in hd['sections']))
        lines.append('  ... raw size and raw pointer [original]: %s' % '; '.join(
            '%s %s %s [%s %s]' % (s['name'], s['raw_size'][1], s['raw_pointer'][1], s['raw_size'][0], s['raw_pointer'][0])
            for s in hd['sections']))
        ns = hd.get('new_sections')
        if ns:
            ap = ns.get('appended_section') or {}
            lines.append('  new sections (A3 pass 3): %s; NumberOfSections %s [%s]; SizeOfCode %s [%s]; sections moved: '
                         '%s (%s); the appended code in %s (%s; --appended-section %s)' % (
                             ns['names'] or 'none', ns['number_of_sections'][1], ns['number_of_sections'][0],
                             ns['size_of_code'][1], ns['size_of_code'][0],
                             {k: '%+d (%g pages)' % (v['bytes'], v['pages']) for k, v in ns['moved_sections'].items()}
                             or 'none', 'only .rsrc and .reloc, by whole pages' if ns['only_rsrc_and_reloc_moved']
                             else 'MORE THAN .rsrc AND .reloc', ap.get('code_in'), ap.get('why'), ap.get('option')))
        if hd.get('in_place', {}).get('functions') or hd.get('bindings') or hd.get('copies_left_as_the_original') or \
                hd.get('copies_refused') or hd.get('appended_data'):
            # (A3 pass 4: changed in place, the binding rule and its gate, K4's copies, where new data went)
            ip, gate = hd.get('in_place') or {}, hd.get('binding_gate') or {}
            lines.append("  changed in place, the original's shape (pass 4): %d functions, %d proved (same boundaries "
                         "and heads, every byte outside a field the image's)" % (ip.get('functions', 0), ip.get('proved', 0)))
            lines.append('  bindings of changed pieces (pass 4): %s; the gate: %s references checked, %d drift, %s not '
                         'found' % ({k.split(': ', 1)[-1]: v for k, v in (hd.get('bindings') or {}).items()},
                                    gate.get('checked'), len(gate.get('drift') or ()), gate.get('not_found')))
            lines.append("  copies (K4): %d rows (left as the original's, or of another compile), %d refused; "
                         "appended data: %s" % (len(hd.get('copies_left_as_the_original') or ()),
                                                len(hd.get('copies_refused') or ()),
                                                {k: '%s (%s)' % (v.get('section'), v.get('why'))
                                                 for k, v in (hd.get('appended_data') or {}).items()}))
        ep, nv = hd['entry_point'], hd['nvse_winmain_call']
        lines.append('  entry point %s %s (the original\'s CRT entry %s: %s); the call NVSE\'s loader rewrites, %s: %s '
                     '[%s] %s' % (ep['relink'], ep['names'][:1], ep['the_original_crt_entry'],
                                  'equal' if ep['equal'] else 'DIFFERS', nv['address'], nv['relink'], nv['original'],
                                  'equal' if nv['equal'] else 'DIFFERS'))
    fl = r['fill']
    lines.append('fill: %d bytes between pieces of the original .text (inventory INT3 fill %d): %s; %d holes, %d bytes'
                 % (fl['fill_bytes'], fl['inventory_int3_fill'], fl['by_class'], fl['holes'], fl['hole_bytes']))
    rl = r['relocations']
    lines.append('base relocations: original %d, relink %d, at the same address %d (only original %d, only relink %d)'
                 % (rl['original'], rl['relink'], rl['both'], rl['only_original'], rl['only_relink']))
    im = r['imports']
    lines.append('imports: %d slots original, %d relink, %d the same import at the same slot (%d counted from the IAT '
                 'start); missing %s; extra %s' % (im['original'], im['relink'], im['same_slot'],
                                                   im['same_slot_from_the_iat_start'], im['only_original'],
                                                   im['only_relink']))
    lines.append('  DLL order: original %s; relink %s' % (','.join(d.split('.')[0] for d in im['dll_order_original']),
                                                          ','.join(d.split('.')[0] for d in im['dll_order_relink'])))
    if 'hints' in im:
        lines.append('  hints: %d of %d named imports equal to the original\'s; differ: %s' % (
            im['hints_equal'], im['hints_named'], {d: h['differ'] for d, h in im['hints'].items() if h['differ']}))
    lines.append('runtime order: %d runs, LIS %d of %d placed sections, inversions %d' % (
        rt['runs'], rt['lis'], rt['placed'], rt['inversions']))
    rs = r['resources']
    lines.append('resources: %d, %d of the same size, %d at the same offset in .rsrc; directory: original %s, relink %s'
                 % (rs['resources'], rs['same_size'], rs['same_offset_in_rsrc'],
                    {k: rs['original'][k] for k in ('table_bytes', 'string_bytes', 'first_data', 'data_bytes',
                                                     'padding_between_data')},
                    {k: rs['relink'][k] for k in ('table_bytes', 'string_bytes', 'first_data', 'data_bytes',
                                                   'padding_between_data')}))
    lines.append('debug directory: original %d entries, relink %d' % (len(r['debug']['original']),
                                                                     len(r['debug']['relink'])))
    # stage 3e: the headers, .rsrc by item, .reloc, and every differing run of the file
    rh = r.get('rich')
    if rh:
        lines.append('headers (stage 3e): e_lfanew %s [%s]; the DOS header before it %s; 0x40..e_lfanew %d bytes [%d], '
                     '%d equal; the relink\'s stub %s bytes, its Rich header %s with %s records, then %s zeros%s' % (
                         rh['e_lfanew'][1], rh['e_lfanew'][0], 'equal' if rh['dos_header_equal'] else 'differs',
                         rh['area_bytes'][1], rh['area_bytes'][0], rh['area_equal_bytes'], rh.get('stub_bytes'),
                         rh.get('rich_header'), rh.get('records'), rh.get('zeros_before_the_pe_header'),
                         '; the original has no Rich signature' if not rh['original_has_a_rich_signature'] else ''))
        differ = [f for f in r['header_fields'] if not f['equal']]
        lines.append('  header fields that differ (%d of %d): %s' % (len(differ), len(r['header_fields']), '; '.join(
            '%s at %s: %s [%s]' % (f['field'], f['offset'][1] if f['offset'][0] == f['offset'][1] else
                                   '%s [%s]' % (f['offset'][1], f['offset'][0]), f['relink'], f['original'])
            for f in differ)))
    ri = r.get('rsrc_items')
    if ri:
        lines.append('  .rsrc by item at the same offset: %s; the slack past the virtual size: %d of %d bytes equal%s' % (
            '; '.join('%s %d of %d equal (%d of %d bytes)' % (k, v['equal'], v['items'], v['equal_bytes'], v['bytes'])
                      for k, v in ri['items'].items()),
            ri['slack']['equal_bytes'], ri['slack']['original'],
            ' (the relink\'s is zeros)' if ri['slack']['relink_zeros'] else ''))
    rl = r.get('reloc')
    if rl:
        lines.append('  .reloc: the base relocation directory %s; after it, to the virtual size: %d bytes [%d], zeros %s '
                     '[%s]; virtual size %d [%d], raw %d [%d]' % (
                         'equal' if rl['directory_bytes_equal'] else 'differs', rl['relink']['after_the_directory'],
                         rl['original']['after_the_directory'], rl['relink']['zeros_after_the_directory'],
                         rl['original']['zeros_after_the_directory'], rl['relink']['virtual_size'],
                         rl['original']['virtual_size'], rl['relink']['raw_size'], rl['original']['raw_size']))
    fr = r.get('file_runs')
    if fr:
        lines.append('  every differing run at the same file offset (nothing zeroed): %d runs, %d bytes; the original\'s '
                     '%d bytes past the relink\'s end; by what: %s' % (
                         fr['runs'], fr['bytes'], fr['original_past_the_relink'],
                         '; '.join('%s %d/%d' % (k, v['runs'], v['bytes']) for k, v in fr['by_what'].items())))
    # stage 3f: the whole-image checkpoint
    cp = r.get('checkpoint')
    if cp:
        o, n = cp['original'], cp['relink']
        lines.append('checkpoint (stage 3f): %s [%s]: %s; the five-field checkpoint %s [%s]' % (
            n['checkpoint'], o['checkpoint'], 'EQUAL' if cp['equal'] else 'DIFFER', n['five_fields'], o['five_fields']))
        lines.append('  each file to %s, the end of its base relocation directory: %d bytes [%d]; left out past it: the '
                     'relink\'s %d bytes of .reloc (%d not zero) and %d after .reloc, the original\'s %d (%d not zero) '
                     'and %d after .reloc (%s)' % (
                         n['cut'], n['bytes'], o['bytes'], n['after']['rest_of_reloc'],
                         n['after']['rest_of_reloc_nonzero'], n['after']['past_reloc'], o['after']['rest_of_reloc'],
                         o['after']['rest_of_reloc_nonzero'], o['after']['past_reloc'],
                         ', '.join(o['after']['sections_past_reloc']) + ' and the signature'))
        lines.append('  zeroed, %d items %s: %s' % (
            len(o['items']), 'at the same offsets in both' if cp['items_at_the_same_offsets'] else 'at OTHER offsets',
            '; '.join('%s at %s, %d bytes (%s)' % (i['what'], i['offset'], i['bytes'], i['read_from'])
                      for i in o['items'])))
        lines.append('  the raw comparison\'s runs by item, runs/bytes: %s; outside the list: %d; runs that still differ '
                     'in the masked bytes: %d; the original\'s %d bytes past the relink\'s end' % (
                         '; '.join('%s %d/%d' % (k, v['runs'], v['bytes']) for k, v in cp['raw_runs_by_item'].items()),
                         len(cp['raw_runs_outside_the_list']), len(cp['runs_that_still_differ']),
                         cp['original_past_the_relink']))
        for row in (cp['raw_runs_outside_the_list'] + cp['runs_that_still_differ'])[:20]:
            lines.append('    %s %d %s' % tuple(row))
    return '\n'.join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--relink', default=RELINK)
    ap.add_argument('--map', help='the relink\'s map (default: next to the relink)')
    ap.add_argument('--scope', default=os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'))
    ap.add_argument('--islands', default=os.path.join(ROOT, 'tools', 'out', 'code_islands.json'))
    ap.add_argument('--globals-map', default=os.path.join(ROOT, 'tools', 'out', 'link_globals_map.json'))
    ap.add_argument('--places', default=os.path.join(ROOT, 'tools', 'out', 'link_places.json'),
                    help="link.py's record of the kept sections' symbols at a known original address (stage 3a on); "
                         "none: the units' maps only, as for a relink of before 3a")
    ap.add_argument('--keys', default=os.path.join(ROOT, 'tools', 'out', 'link_keys.json'),
                    help="link.py's record of the keys, the split sections and the owner rules' rebound sites (stage 3b1)")
    ap.add_argument('--data-keys', default=os.path.join(ROOT, 'tools', 'out', 'link_data_keys.json'),
                    help="link.py's record of the original's groups of .rdata and the data keys (stage 3c1)")
    ap.add_argument('--undefined', default=os.path.join(ROOT, 'tools', 'out', 'undefined.json'),
                    help="the inventory's data placements, for the runtime's data symbols (stage 3c1)")
    ap.add_argument('--objs', default=TOOLCHAIN + '/obj')
    ap.add_argument('--out', default=os.path.join(ROOT, 'tools', 'out', 'layout_diff.json'))
    ap.add_argument('--label', default=None)
    ap.add_argument('--checkpoint', nargs='+', metavar='FILE',
                    help='stage 3f: print the whole-image checkpoint of each file, the SHA-256 of the file to the end of '
                         'its base relocation directory with the known differences zeroed (docs/rebuild.md step 7); '
                         'with two files or more, whether the values are equal and where the masked bytes differ. '
                         'Reads those files only')
    ap.add_argument('--checkpoint-five', nargs='+', metavar='FILE',
                    help="the five-field checkpoint of stages 3c1b to 3e, which step 7's stage rows cite")
    args = ap.parse_args()
    if args.checkpoint or args.checkpoint_five:
        return checkpoint_main(args)
    args.map = args.map or os.path.splitext(args.relink)[0] + '.map'
    r = Layout(args).run()
    os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(r, f, indent=1)
    print(summary(r))
    print('wrote', args.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
