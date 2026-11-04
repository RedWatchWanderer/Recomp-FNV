#!/usr/bin/env python3
"""Two Fallout: New Vegas saves (.fos) compared by structure, never byte for byte (static check W6, stage 3).

  python tools/image_diff/fos_diff.py A.fos B.fos [--json OUT]

The layout is the one the game's writer produces (`BGSSaveLoadGame`, read in the decomp):
  "FO3SAVEGAME", u32 header size, the header      0x0084d4b0: every field is followed by '|' (0x0086ce0); a
                                                    string is u16 length '|' bytes '|'
    version, language[64], width, height, save number, player name, status, level, location, play time
  the screenshot                                   width x height x 3 bytes, RGB, no size of its own
  form version                                     1 byte (27)
  u32 size, the plugin list                        0x00847590: u8 count '|', then each name as a string
  the location table                               110 bytes at a known place, zero first and written again at
                                                    the end (0x00847850): +0x00 form ID arrays, +0x04 history,
                                                    +0x08 global data 1, +0x0c change forms, +0x10 global data
                                                    2 (offsets), +0x14, +0x18, +0x1c their counts
  global data 1 and 2                              types 0-11 and 1000 (0x00847d70, 0x00847d90): u32 type, u32
                                                    size, the data
  change forms                                     0x00865a30: 3-byte form ID index, u32 change flags, u8 type
                                                    (6 bits of the save's change-form type, 2 bits saying how long
                                                    the length is), u8 version, a 1, 2 or 4-byte length, the data
  two form ID arrays                               0x00846e00: u32 count, count x u32
  the history                                      u32 size, the data
Each part must end where the next one starts and the history at the end of the file; a save that does not is
reported as such. What is compared: the header's fields, the plugin list, each global data type by size, the change
forms by form type (count and bytes), the form ID arrays' sizes, the history's size, the file's size. Nothing of a
save is printed or written beyond those (the saves themselves stay outside the repository).
"""
import argparse
import collections
import json
import os
import struct
import sys

# A change form's type is the save's own index (what the writer's FNV_GetFormType returns), not the form's type ID.
# Matched against FalloutNV.esm (a record's 3-byte reference is a 1-based index into the first form ID array; bit 23
# marks a created form), type 0 holds placed objects (REFR), 1 placed NPCs (ACHR, the player's among them), 2 placed
# creatures (ACRE), 7 cells, 8 dialogue responses (INFO), 10 NPCs (the player's base). The indices are reported as
# numbers.


class Bad(Exception):
    pass


class Reader:
    def __init__(self, data, at=0, end=None):
        self.data, self.p, self.end = data, at, len(data) if end is None else end

    def take(self, n):
        if self.p + n > self.end:
            raise Bad('runs past its end at 0x%x (+%d)' % (self.p, n))
        b = self.data[self.p:self.p + n]
        self.p += n
        return b

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack('<H', self.take(2))[0]

    def u32(self):
        return struct.unpack('<I', self.take(4))[0]

    def bar(self):
        """The '|' after a field (the loader checks it and goes on if it is not there; so do we, counting)."""
        if self.take(1) != b'|':
            self.bad_bars = getattr(self, 'bad_bars', 0) + 1

    def string(self):
        n = self.u16()
        self.bar()
        if not n:
            return ''
        s = self.take(n)
        self.bar()
        return s.decode('latin-1')


def parse(path):
    """The structure of one save, as a dict of plain values (names, numbers, sizes)."""
    with open(path, 'rb') as f:
        data = f.read()
    out = dict(file=os.path.basename(path), size=len(data), problems=[])
    r = Reader(data)
    if r.take(11) != b'FO3SAVEGAME':
        raise Bad('not a Fallout 3 / New Vegas save')
    hsize = r.u32()
    h = Reader(data, r.p, r.p + hsize)
    head = collections.OrderedDict()
    head['version'] = h.u32(); h.bar()
    head['language'] = h.take(64).split(b'\0')[0].decode('latin-1'); h.bar()
    head['width'] = h.u32(); h.bar()
    head['height'] = h.u32(); h.bar()
    head['save_number'] = h.u32(); h.bar()
    head['player'] = h.string()
    head['status'] = h.string()
    head['level'] = h.u32(); h.bar()
    head['location'] = h.string()
    head['play_time'] = h.string()
    if h.p != h.end:
        out['problems'].append('header: %d bytes not accounted for' % (h.end - h.p))
    if getattr(h, 'bad_bars', 0):
        out['problems'].append('header: %d fields without their delimiter' % h.bad_bars)
    out['header'] = head
    r.p = h.end
    out['screenshot'] = dict(offset=r.p, bytes=head['width'] * head['height'] * 3)
    r.take(head['width'] * head['height'] * 3)
    out['form_version'] = r.u8()
    psize = r.u32()
    pl = Reader(data, r.p, r.p + psize)
    count = pl.u8(); pl.bar()
    out['plugins'] = [pl.string() for _ in range(count)]
    if pl.p != pl.end:
        out['problems'].append('plugin list: %d bytes not accounted for' % (pl.end - pl.p))
    r.p = pl.end
    table_at = r.p
    t = struct.unpack('<27IH', r.take(110))
    off = dict(form_ids=t[0], history=t[1], global1=t[2], changes=t[3], global2=t[4])
    counts = dict(global1=t[5], global2=t[6], changes=t[7])
    out['table'] = dict(offset=table_at, offsets=off, counts=counts, other_nonzero=sum(1 for x in t[8:] if x))
    order = [('global1', off['global1']), ('changes', off['changes']), ('global2', off['global2']),
             ('form_ids', off['form_ids']), ('history', off['history']), ('end', len(data))]
    if off['global1'] != r.p:
        out['problems'].append('global data 1 starts at 0x%x, not after the table (0x%x)' % (off['global1'], r.p))
    if [o for _, o in order] != sorted(o for _, o in order):
        out['problems'].append('the sections are not in the writer\'s order')
    out['sections'] = {name: order[i + 1][1] - o for i, (name, o) in enumerate(order[:-1])}

    def global_data(name, start, end, n):
        g = Reader(data, start, end)
        types = collections.OrderedDict()
        for _ in range(n):
            ty = g.u32()
            size = g.u32()
            g.take(size)
            types[str(ty)] = types.get(str(ty), 0) + size
        if g.p != end:
            out['problems'].append('%s: %d bytes after its %d entries' % (name, end - g.p, n))
        return types
    out['global1'] = global_data('global data 1', off['global1'], off['changes'], counts['global1'])
    out['global2'] = global_data('global data 2', off['global2'], off['form_ids'], counts['global2'])
    c = Reader(data, off['changes'], off['global2'])
    by_type, created, sizes = collections.Counter(), 0, collections.Counter()
    flags = collections.defaultdict(collections.Counter)
    for i in range(counts['changes']):
        ref = c.take(3)
        fl = c.u32()
        ty = c.u8()
        c.u8()                                          # version
        size_class = ty >> 6
        length = c.u8() if size_class == 0 else c.u16() if size_class == 1 else c.u32()
        c.take(length)
        name = 'type %d' % (ty & 0x3f)
        by_type[name] += 1
        sizes[name] += length
        if ref[0] & 0x80:                               # bit 23 of the big-endian index: a created form
            created += 1
        for b in range(32):
            if fl & (1 << b):
                flags[name][b] += 1
    if c.p != off['global2']:
        out['problems'].append('change forms: %d bytes after its %d records' % (off['global2'] - c.p, counts['changes']))
    out['changes'] = dict(count=counts['changes'], created=created, by_type=dict(sorted(by_type.items())),
                          bytes_by_type=dict(sorted(sizes.items())),
                          flags_by_type={k: {str(b): n for b, n in sorted(v.items())} for k, v in sorted(flags.items())})
    f = Reader(data, off['form_ids'], off['history'])
    arrays = []
    while f.p < f.end and len(arrays) < 2:
        n = f.u32()
        f.take(4 * n)
        arrays.append(n)
    if f.p != off['history']:
        out['problems'].append('form ID arrays: %d bytes after them' % (off['history'] - f.p))
    out['form_id_arrays'] = arrays
    hs = Reader(data, off['history'])
    n = hs.u32()
    hs.take(n)
    if hs.p != len(data):
        out['problems'].append('history: %d bytes after it' % (len(data) - hs.p))
    out['history'] = n
    return out


def compare(a, b):
    """[(part, what differs)] between two parsed saves; play time, save number and offsets are reported, not judged."""
    diffs = []
    for k in a['header']:
        if a['header'][k] != b['header'][k]:
            diffs.append(('header', '%s: %r / %r' % (k, a['header'][k], b['header'][k])))
    if a['form_version'] != b['form_version']:
        diffs.append(('form version', '%d / %d' % (a['form_version'], b['form_version'])))
    if a['plugins'] != b['plugins']:
        diffs.append(('plugins', '%d / %d plugins, %s' % (len(a['plugins']), len(b['plugins']),
                                                           'other order' if sorted(a['plugins']) == sorted(b['plugins'])
                                                           else 'other names')))
    for g in ('global1', 'global2'):
        for ty in sorted(set(a[g]) | set(b[g]), key=int):
            x, y = a[g].get(ty), b[g].get(ty)
            if x != y:
                diffs.append(('%s type %s' % (g, ty), '%s / %s bytes' % (x, y)))
    for ty in sorted(set(a['changes']['by_type']) | set(b['changes']['by_type'])):
        x, y = a['changes']['by_type'].get(ty, 0), b['changes']['by_type'].get(ty, 0)
        xb, yb = a['changes']['bytes_by_type'].get(ty, 0), b['changes']['bytes_by_type'].get(ty, 0)
        if x != y or xb != yb:
            diffs.append(('changes %s' % ty, '%d / %d records, %d / %d bytes' % (x, y, xb, yb)))
    if a['changes']['created'] != b['changes']['created']:
        diffs.append(('changes created', '%d / %d' % (a['changes']['created'], b['changes']['created'])))
    if a['form_id_arrays'] != b['form_id_arrays']:
        diffs.append(('form ID arrays', '%s / %s entries' % (a['form_id_arrays'], b['form_id_arrays'])))
    if a['history'] != b['history']:
        diffs.append(('history', '%d / %d bytes' % (a['history'], b['history'])))
    if a['size'] != b['size']:
        diffs.append(('file', '%d / %d bytes' % (a['size'], b['size'])))
    for name, s in (('a', a), ('b', b)):
        for p in s['problems']:
            diffs.append(('structure of %s' % name, p))
    return diffs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('a')
    ap.add_argument('b', nargs='?')
    ap.add_argument('--json', help='write both structures and the differences here (outside the repository or in '
                    'tools/out/, which is gitignored)')
    args = ap.parse_args()
    a = parse(args.a)
    out = dict(a=a)
    if args.b:
        b = parse(args.b)
        out.update(b=b, differences=compare(a, b))
    for s in [out['a']] + ([out['b']] if 'b' in out else []):
        print('%s: %d bytes; version %d, form version %d, %dx%d, %s level %d at %s, %s; %d plugins; %d change forms '
              '(%d created); global data %d + %d types; form ID arrays %s; history %d bytes; %s' % (
                  s['file'], s['size'], s['header']['version'], s['form_version'], s['header']['width'],
                  s['header']['height'], s['header']['status'], s['header']['level'], s['header']['location'],
                  s['header']['play_time'], len(s['plugins']), s['changes']['count'], s['changes']['created'],
                  len(s['global1']), len(s['global2']), s['form_id_arrays'], s['history'],
                  'parsed to the last byte' if not s['problems'] else '; '.join(s['problems'])))
    for part, what in out.get('differences', []):
        print('  %-24s %s' % (part, what))
    if args.json:
        with open(args.json, 'w', encoding='utf-8', newline='') as f:
            json.dump(out, f, indent=1)
    return 0


if __name__ == '__main__':
    sys.exit(main())
