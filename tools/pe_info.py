#!/usr/bin/env python3
"""Plan A1, second item: everything the link step must reproduce, read from the plain image.

Reads a PE32 file (your plain FalloutNV.exe from tools/dump_image.py) with a small self-contained parser and
writes tools/out/linkinfo.json: file/optional header fields (linker version, timestamp, entry point, alignments,
subsystem, stack/heap sizes, DLL characteristics), the 16 data directories, the section table with entropy,
the import table (DLL, function or ordinal, IAT slot), exports, TLS directory and callbacks, relocation counts
by section, the load-config directory (/GS cookie, SafeSEH table), the debug directory (CodeView PDB record)
and the resource tree's top level.

linkinfo.json is derived from your own executable: .gitignore excludes it, and it stays under tools/out/.
The summary printed to the terminal holds no bytes of the game, only sizes, counts and addresses.

usage: python tools/pe_info.py --image C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe [--out tools/out/linkinfo.json]
"""
import argparse
import collections
import datetime
import json
import math
import os
import struct
import sys

DIRECTORY_NAMES = ['EXPORT', 'IMPORT', 'RESOURCE', 'EXCEPTION', 'SECURITY', 'BASERELOC', 'DEBUG', 'ARCHITECTURE',
                   'GLOBALPTR', 'TLS', 'LOAD_CONFIG', 'BOUND_IMPORT', 'IAT', 'DELAY_IMPORT', 'COM_DESCRIPTOR', 'RESERVED']
SECTION_FLAGS = {0x20: 'CODE', 0x40: 'INITIALIZED_DATA', 0x80: 'UNINITIALIZED_DATA', 0x02000000: 'DISCARDABLE',
                 0x04000000: 'NOT_CACHED', 0x08000000: 'NOT_PAGED', 0x10000000: 'SHARED', 0x20000000: 'EXECUTE',
                 0x40000000: 'READ', 0x80000000: 'WRITE'}
DLL_CHARACTERISTICS = {0x40: 'DYNAMIC_BASE', 0x80: 'FORCE_INTEGRITY', 0x100: 'NX_COMPAT', 0x200: 'NO_ISOLATION',
                       0x400: 'NO_SEH', 0x800: 'NO_BIND', 0x2000: 'WDM_DRIVER', 0x8000: 'TERMINAL_SERVER_AWARE'}
FILE_CHARACTERISTICS = {0x1: 'RELOCS_STRIPPED', 0x2: 'EXECUTABLE_IMAGE', 0x4: 'LINE_NUMS_STRIPPED',
                        0x8: 'LOCAL_SYMS_STRIPPED', 0x20: 'LARGE_ADDRESS_AWARE', 0x100: '32BIT_MACHINE',
                        0x200: 'DEBUG_STRIPPED'}
RELOC_TYPES = {0: 'ABSOLUTE', 3: 'HIGHLOW', 10: 'DIR64'}
RESOURCE_TYPES = {1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 9: 'ACCELERATOR',
                  10: 'RCDATA', 12: 'GROUP_CURSOR', 14: 'GROUP_ICON', 16: 'VERSION', 24: 'MANIFEST'}


def flags(value, table):
    return [name for bit, name in sorted(table.items()) if value & bit]


def entropy(b):
    if not b:
        return 0.0
    counts = collections.Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in counts.values())


class Image:
    def __init__(self, path):
        self.data = open(path, 'rb').read()
        d = self.data
        pe, = struct.unpack_from('<I', d, 0x3c)
        if d[pe:pe + 4] != b'PE\0\0':
            raise ValueError('not a PE file')
        (machine, nsec, stamp, symtab, nsyms, optsize, fchars) = struct.unpack_from('<HHIIIHH', d, pe + 4)
        o = pe + 24
        (magic, lmaj, lmin, size_code, size_idata, size_udata, entry, base_code, base_data, image_base,
         sec_align, file_align, osmaj, osmin, imgmaj, imgmin, ssmaj, ssmin, win32ver, size_image, size_headers,
         checksum, subsystem, dllchars, stack_res, stack_com, heap_res, heap_com, loader_flags, ndirs) = \
            struct.unpack_from('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII', d, o)
        if magic != 0x10b or machine != 0x14c:
            raise ValueError('expected a PE32 i386 image')
        self.base = image_base
        self.file_header = {
            'machine': '0x%x' % machine, 'sections': nsec, 'timestamp': stamp,
            'timestamp_utc': datetime.datetime.utcfromtimestamp(stamp).strftime('%Y-%m-%d %H:%M:%S'),
            'characteristics': flags(fchars, FILE_CHARACTERISTICS), 'characteristics_raw': '0x%x' % fchars,
        }
        self.optional_header = {
            'linker_version': '%d.%d' % (lmaj, lmin), 'size_of_code': size_code,
            'size_of_initialized_data': size_idata, 'size_of_uninitialized_data': size_udata,
            'entry_point': '0x%08x' % (image_base + entry), 'base_of_code': '0x%08x' % (image_base + base_code),
            'base_of_data': '0x%08x' % (image_base + base_data), 'image_base': '0x%08x' % image_base,
            'section_alignment': '0x%x' % sec_align, 'file_alignment': '0x%x' % file_align,
            'os_version': '%d.%d' % (osmaj, osmin), 'image_version': '%d.%d' % (imgmaj, imgmin),
            'subsystem_version': '%d.%d' % (ssmaj, ssmin), 'size_of_image': '0x%x' % size_image,
            'size_of_headers': '0x%x' % size_headers, 'checksum': '0x%08x' % checksum,
            'subsystem': {2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI'}.get(subsystem, subsystem),
            'dll_characteristics': flags(dllchars, DLL_CHARACTERISTICS), 'dll_characteristics_raw': '0x%x' % dllchars,
            'stack_reserve': '0x%x' % stack_res, 'stack_commit': '0x%x' % stack_com,
            'heap_reserve': '0x%x' % heap_res, 'heap_commit': '0x%x' % heap_com, 'number_of_directories': ndirs,
        }
        self.directories = []
        for i in range(ndirs):
            rva, size = struct.unpack_from('<II', d, o + 96 + 8 * i)
            self.directories.append((DIRECTORY_NAMES[i] if i < 16 else str(i), rva, size))
        self.sections = []
        for i in range(nsec):
            name, vsize, va, rawsize, rawptr, relptr, lnptr, nrel, nln, ch = struct.unpack_from('<8sIIIIIIHHI', d, o + optsize + 40 * i)
            self.sections.append(dict(name=name.rstrip(b'\0').decode(errors='replace'), rva=va, vsize=vsize,
                                      rawsize=rawsize, rawptr=rawptr, characteristics=ch))

    def section_of(self, rva):
        for s in self.sections:
            if s['rva'] <= rva < s['rva'] + max(s['vsize'], s['rawsize']):
                return s
        return None

    def off(self, rva):
        s = self.section_of(rva)
        if s is None or rva - s['rva'] >= s['rawsize']:
            raise ValueError('rva 0x%x not in file-backed data' % rva)
        return s['rawptr'] + rva - s['rva']

    def u32(self, rva):
        return struct.unpack_from('<I', self.data, self.off(rva))[0]

    def u16(self, rva):
        return struct.unpack_from('<H', self.data, self.off(rva))[0]

    def cstr(self, rva, limit=512):
        o = self.off(rva)
        end = self.data.find(b'\0', o, o + limit)
        return self.data[o:end if end >= 0 else o + limit].decode('latin-1')

    def dir(self, name):
        for n, rva, size in self.directories:
            if n == name:
                return rva, size
        return 0, 0


def imports(img):
    rva, size = img.dir('IMPORT')
    out = []
    if not rva:
        return out
    while True:
        ilt, stamp, fwd, name_rva, iat = struct.unpack_from('<IIIII', img.data, img.off(rva))
        if not (ilt or name_rva or iat):
            break
        entries = []
        thunk = ilt or iat
        slot = iat
        while True:
            v = img.u32(thunk)
            if not v:
                break
            if v & 0x80000000:
                entries.append({'ordinal': v & 0xffff, 'iat': '0x%08x' % (img.base + slot)})
            else:
                entries.append({'name': img.cstr(v + 2), 'hint': img.u16(v), 'iat': '0x%08x' % (img.base + slot)})
            thunk += 4
            slot += 4
        out.append({'dll': img.cstr(name_rva), 'count': len(entries), 'bound_timestamp': stamp,
                    'iat_start': '0x%08x' % (img.base + iat), 'functions': entries})
        rva += 20
    return out


def exports(img):
    rva, size = img.dir('EXPORT')
    if not rva:
        return {'count': 0}
    (_, _, _, _, name_rva, base, nfuncs, nnames, funcs, names, ords) = struct.unpack_from('<IIHHIIIIIII', img.data, img.off(rva))
    out = []
    for i in range(nnames):
        n = img.u32(names + 4 * i)
        o = img.u16(ords + 2 * i)
        out.append({'name': img.cstr(n), 'ordinal': base + o, 'address': '0x%08x' % (img.base + img.u32(funcs + 4 * o))})
    return {'module': img.cstr(name_rva) if name_rva else None, 'count': nfuncs, 'named': out}


def tls(img):
    rva, size = img.dir('TLS')
    if not rva:
        return None
    start, end, index, callbacks, zero_fill, chars = struct.unpack_from('<IIIIII', img.data, img.off(rva))
    cbs = []
    if callbacks:
        p = callbacks - img.base
        while True:
            v = img.u32(p)
            if not v:
                break
            cbs.append('0x%08x' % v)
            p += 4
    return {'directory': '0x%08x' % (img.base + rva), 'raw_data': ['0x%08x' % start, '0x%08x' % end],
            'index_variable': '0x%08x' % index, 'callbacks_table': '0x%08x' % callbacks, 'callbacks': cbs,
            'size_of_zero_fill': zero_fill, 'characteristics': '0x%x' % chars}


def relocations(img):
    rva, size = img.dir('BASERELOC')
    if not rva:
        return {'total': 0}
    by_section = collections.Counter()
    by_type = collections.Counter()
    blocks = 0
    end = rva + size
    while rva < end:
        page, block = struct.unpack_from('<II', img.data, img.off(rva))
        if block < 8:
            break
        blocks += 1
        o = img.off(rva) + 8
        for _ in range((block - 8) // 2):
            e, = struct.unpack_from('<H', img.data, o)
            o += 2
            t = e >> 12
            by_type[RELOC_TYPES.get(t, str(t))] += 1
            if t:
                s = img.section_of(page + (e & 0xfff))
                by_section[s['name'] if s else '?'] += 1
        rva += block
    return {'blocks': blocks, 'total': sum(by_type.values()), 'by_type': dict(by_type), 'by_section': dict(by_section)}


def load_config(img):
    rva, size = img.dir('LOAD_CONFIG')
    if not rva:
        return None
    o = img.off(rva)
    fields = struct.unpack_from('<IIHHIIIIIIIIIHHIIIIIII', img.data, o)
    out = {'size': fields[0], 'security_cookie': '0x%08x' % fields[15], 'se_handler_table': '0x%08x' % fields[16],
           'se_handler_count': fields[17], 'global_flags_clear': '0x%x' % fields[4], 'global_flags_set': '0x%x' % fields[5],
           'process_heap_flags': '0x%x' % fields[10]}
    return out


def debug(img):
    rva, size = img.dir('DEBUG')
    out = []
    for i in range(size // 28):
        (chars, stamp, maj, mnr, typ, dsize, addr, ptr) = struct.unpack_from('<IIHHIIII', img.data, img.off(rva) + 28 * i)
        entry = {'type': {2: 'CODEVIEW', 4: 'MISC', 10: 'RESERVED10', 12: 'VC_FEATURE', 13: 'POGO', 16: 'REPRO'}.get(typ, typ),
                 'timestamp': stamp, 'size': dsize, 'file_offset': ptr}
        if typ == 2 and dsize >= 24 and img.data[ptr:ptr + 4] == b'RSDS':
            guid = img.data[ptr + 4:ptr + 20]
            age, = struct.unpack_from('<I', img.data, ptr + 20)
            end = img.data.find(b'\0', ptr + 24)
            entry.update({'pdb_guid': guid.hex(), 'pdb_age': age, 'pdb_path': img.data[ptr + 24:end].decode('latin-1')})
        out.append(entry)
    return out


def resources(img):
    rva, size = img.dir('RESOURCE')
    if not rva:
        return None
    nnamed, nid = struct.unpack_from('<HH', img.data, img.off(rva) + 12)
    types = []
    for i in range(nnamed + nid):
        ident, offset = struct.unpack_from('<II', img.data, img.off(rva) + 16 + 8 * i)
        if offset & 0x80000000:
            sub = rva + (offset & 0x7fffffff)
            sn, si = struct.unpack_from('<HH', img.data, img.off(sub) + 12)
            count = sn + si
        else:
            count = 1
        if ident & 0x80000000:
            name_off = rva + (ident & 0x7fffffff)
            n = img.u16(name_off)
            o = img.off(name_off) + 2
            label = img.data[o:o + 2 * n].decode('utf-16-le', errors='replace')
        else:
            label = RESOURCE_TYPES.get(ident, str(ident))
        types.append({'type': label, 'entries': count})
    return {'directory': '0x%08x' % (img.base + rva), 'size': size, 'types': types}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--image', required=True)
    ap.add_argument('--out', default=os.path.join('tools', 'out', 'linkinfo.json'))
    args = ap.parse_args()
    img = Image(args.image)

    sections = []
    for s in img.sections:
        raw = img.data[s['rawptr']:s['rawptr'] + s['rawsize']]
        sections.append({'name': s['name'], 'va': '0x%08x' % (img.base + s['rva']), 'virtual_size': s['vsize'],
                         'raw_pointer': '0x%x' % s['rawptr'], 'raw_size': s['rawsize'],
                         'characteristics': flags(s['characteristics'], SECTION_FLAGS),
                         'characteristics_raw': '0x%08x' % s['characteristics'], 'entropy': round(entropy(raw), 2)})
    dirs = []
    for name, rva, size in img.directories:
        if name == 'SECURITY':  # the one directory that holds a file offset, not an RVA (Authenticode table)
            dirs.append({'name': name, 'file_offset': '0x%x' % rva if rva else None, 'size': size,
                         'beyond_end_of_file': bool(rva) and rva + size > len(img.data)})
            continue
        s = img.section_of(rva) if rva else None
        dirs.append({'name': name, 'va': '0x%08x' % (img.base + rva) if rva else None, 'size': size,
                     'section': s['name'] if s else None})
    imp = imports(img)
    out = {
        'note': 'Derived from the owner\'s own plain image by tools/pe_info.py; never commit (gitignored).',
        'file': os.path.basename(args.image), 'file_size': len(img.data),
        'file_header': img.file_header, 'optional_header': img.optional_header,
        'data_directories': dirs, 'sections': sections,
        'imports': imp, 'exports': exports(img), 'tls': tls(img), 'relocations': relocations(img),
        'load_config': load_config(img), 'debug': debug(img), 'resources': resources(img),
    }
    os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=1)

    fh, oh = img.file_header, img.optional_header
    print('%s: %d bytes, linked %s UTC with linker %s; entry %s, base %s, subsystem %s' % (
        out['file'], out['file_size'], fh['timestamp_utc'], oh['linker_version'], oh['entry_point'], oh['image_base'], oh['subsystem']))
    print('file characteristics: %s; dll characteristics: %s' % (', '.join(fh['characteristics']), ', '.join(oh['dll_characteristics']) or 'none'))
    print('alignment section %s file %s; image %s headers %s; stack %s/%s heap %s/%s; checksum %s' % (
        oh['section_alignment'], oh['file_alignment'], oh['size_of_image'], oh['size_of_headers'],
        oh['stack_reserve'], oh['stack_commit'], oh['heap_reserve'], oh['heap_commit'], oh['checksum']))
    print('%-8s %10s %9s %9s %9s  %-30s %s' % ('section', 'va', 'vsize', 'rawsize', 'rawptr', 'flags', 'entropy'))
    for s in sections:
        print('%-8s %10s %9d %9d %9s  %-30s %.2f' % (s['name'], s['va'], s['virtual_size'], s['raw_size'], s['raw_pointer'],
                                                   ','.join(f for f in s['characteristics'] if f not in ('READ',)), s['entropy']))
    print('directories: ' + ', '.join('%s=%s+%d(%s)' % (d['name'], d.get('va') or d.get('file_offset'), d['size'],
                                                       d.get('section') or ('file offset, past EOF' if d.get('beyond_end_of_file') else 'file offset'))
                                      for d in dirs if d.get('va') or d.get('file_offset')))
    print('imports: %d DLLs, %d functions: %s' % (len(imp), sum(i['count'] for i in imp),
                                                 ', '.join('%s(%d)' % (i['dll'], i['count']) for i in imp)))
    ex = out['exports']
    print('exports: %d' % ex['count'] + (' (%s)' % ', '.join(e['name'] for e in ex.get('named', [])[:8]) if ex['count'] else ''))
    print('tls:', json.dumps(out['tls']) if out['tls'] else 'none')
    print('relocations:', json.dumps(out['relocations']))
    print('load_config:', json.dumps(out['load_config']))
    print('debug:', json.dumps(out['debug']))
    print('resources:', json.dumps(out['resources']['types']) if out['resources'] else 'none')
    print('wrote', args.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
