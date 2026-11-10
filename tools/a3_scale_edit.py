#!/usr/bin/env python3
"""A3 linker pass 4, the scale build S1 (docs/a3_linker_pass4.md, Part D): a few hundred functions changed by an edit
the game cannot notice, so that every problem the link meets is the linker's, not the edit's.

The edit is one store at the start of each chosen function's body, into that function's byte of a hit map:

    g_fnvScaleHits[<n>] = 1;

The map is defined once, as new initialised writable data (.fnvd) with a marker in its first 16 bytes, and dumped at
the end of a run: its non-zero bytes say which appended copies ran. Every chosen function grows by the store (7 bytes,
`mov byte ptr [map+n], 1`), so every one is changed, appended and held. The map is declared extern "C" (one name in C++
whatever namespace the function is in: a C linkage declaration in any namespace names the same entity), on the line of
the function's own `// @fnv` tag, or, for a function defined inside a class body, on the line where the outermost class
begins; the store goes right after the body's `{`. Nothing moves to another line, so no __LINE__ changes.

  select   choose the functions from the recipe's own records: fnv_decomp/build/units.json (the units, their listed
           functions and sizes), your plain image (its base relocations: EH stubs and FuncInfos, switch tables, vftable
           slots and other pointers to the function; tools/out/out_of_scope.json's EH items) and the plain objects'
           symbol tables (names several objects define: the inline copies the link binds to one owner). Only units
           whose source is one of the pre-flight scan's files (docs/scout/a3_preflight_scan_hits_2026-11-06.md, the
           second change's edit list). Writes the list (tools/a3_scale_list.txt): index, address, categories, the tag's
           file and line. Addresses, sizes, paths and categories only: none of the decomp's text, none of the image's
           bytes.
  apply    edit a decomp tree (your own clone on its own branch, never the shared clone) from the list, and define the
           map in the first entry's file. Prints what it did per entry, and the entries it could not edit and why.

usage: python tools/a3_scale_edit.py select [--tree <a clean decomp tree>] [--image <plain exe>] [--objs C:/fnv-toolchain/obj]
           [--list <path>]
       python tools/a3_scale_edit.py apply --tree <your decomp clone> [--list <path>]
"""
import argparse
import bisect
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import coff_lib                                                         # noqa: E402
from out_of_scope import Program                                        # noqa: E402
from undefined_symbols import TOOLCHAIN, IMAGE                          # noqa: E402

LIST = os.path.join(HERE, 'a3_scale_list.txt')
SCAN = os.path.join(ROOT, 'docs', 'scout', 'a3_preflight_scan_hits_2026-11-06.md')
MAP_NAME = 'g_fnvScaleHits'
MARKER = b'FNV-S1-HITMAP\0\0\0'                 # the map's first 16 bytes; entry n's byte is at 16 + n
FIRST = len(MARKER)
FOLDED_STUB, FOLDED_FUNCINFO = 0x00eeb0f0, 0x0113f3b0   # the original's folded EH (docs/a3_linker_pass2.md, rule a)
# The case "only one unit's copy changes while the owner at the address does not": a name the recipe lists in one unit
# (the owner, its @fnv tag) that another unit defines again with code of its own, which the link renames out of the
# way (plan_duplicates). The set edits the other unit's definition (its head line at 269ce01) and not the owner's
NOT_OWNER = ((0x0087d4a0, 'src/fallout_shared/tesdatahandler.cpp', 4537),
             (0x0055d520, 'src/fallout_shared/tesconditionfunctions.cpp', 13357))
TAG = re.compile(r'^(\s*)//\s*@fnv\s+0x([0-9a-fA-F]{8})\b')
FUNCINFO = {0x19930520: 28, 0x19930521: 32, 0x19930522: 36}
# How many functions of each category the set takes (gate G1), in this order; a function counts once, under the first
# category it is taken for, and lists every category it has
# (the hold needs 5 bytes before the next piece: no listed function of the recipe has less than 14, so "near the
# hold's limit" is a function shorter than the jmp, whose hold takes the fill after it, and none is below the limit;
# no function of the scan's units has try blocks, so the set takes those from other units, said as such)
QUOTAS = (('eh-try', 8), ('eh-unwind', 45), ('eh-folded', 40), ('shorter-than-the-jmp', 10), ('below-hold-limit', 1),
          ('switch', 25), ('virtual', 60), ('address-in-data', 25), ('copies-header', 12), ('copies', 12),
          ('plain', 150))


def scan_files():
    """The source files of the pre-flight scan's edit list (Category 1: the edit list by file)."""
    files, inside = set(), False
    for line in open(SCAN, encoding='utf-8'):
        if line.startswith('## '):
            inside = line.startswith('## Category 1: the edit list by file')
        m = inside and re.match(r'^\| ((?:src|include)/[^:|]+):\d', line)
        if m:
            files.add(m.group(1))
    return files


def index_tags(tree):
    """{address: [(file relative to the tree, line number)]} of every `// @fnv 0x...` tag under src/ and include/."""
    out = collections.defaultdict(list)
    for top in ('src', 'include'):
        for d, dirs, names in os.walk(os.path.join(tree, top)):
            dirs.sort()
            for n in sorted(names):
                if not n.lower().endswith(('.cpp', '.c', '.h', '.hpp', '.inl', '.inc')):
                    continue
                p = os.path.join(d, n)
                rel = os.path.relpath(p, tree).replace('\\', '/')
                with open(p, encoding='latin-1') as f:
                    for k, line in enumerate(f, 1):
                        m = TAG.match(line)
                        if m:
                            out[int(m.group(2), 16)].append((rel, k))
    return out


# -- a small C++ scanner: scopes and the function body after a tag ------------------------------------------------------
TOKEN = re.compile(r'[A-Za-z_]\w*|\d[\w.]*|::|->|[{}()\[\];,:<>=*&~!+\-/%^|?.#]')


class Scanner:
    """Walks a source file's code (comments, string and character literals and preprocessor lines skipped), keeping a
    stack of the braces it is inside, each with its kind (namespace, linkage, class, init, block) and the offset of the
    first token of the statement that opened it."""

    def __init__(self, text):
        self.text = text
        self.line_starts = [0] + [m.end() for m in re.finditer('\n', text)]

    def line_of(self, pos):
        return bisect.bisect_right(self.line_starts, pos)

    def tokens(self):
        """(offset, token) of the code; a string literal is the token '"' (with its text kept for extern "C")."""
        t, i, n = self.text, 0, len(self.text)
        at_line_start = True
        while i < n:
            c = t[i]
            if c == '\n':
                at_line_start = True
                i += 1
                continue
            if c in ' \t\r\f\v':
                i += 1
                continue
            if at_line_start and c == '#':        # a preprocessor line, with its continuations
                while i < n:
                    j = t.find('\n', i)
                    if j < 0:
                        i = n
                        break
                    k = j - 1
                    while k > i and t[k] in ' \t\r':
                        k -= 1
                    i = j + 1
                    if t[k] != '\\':
                        break
                continue
            at_line_start = False
            if t.startswith('//', i):
                j = t.find('\n', i)
                i = n if j < 0 else j
                continue
            if t.startswith('/*', i):
                j = t.find('*/', i + 2)
                i = n if j < 0 else j + 2
                continue
            if c in '"\'':
                j = i + 1
                while j < n and t[j] != c:
                    j += 2 if t[j] == '\\' else 1
                yield i, c + t[i + 1:j] if c == '"' else "'"
                i = j + 1
                continue
            m = TOKEN.match(t, i)
            if not m:
                i += 1
                continue
            yield i, m.group(0)
            i = m.end()

    def at_tags(self, tag_positions):
        """{tag offset: (stack at the tag [(kind, head offset)], body brace offset or None, why)} for the definition
        after each tag, in one pass over the file's tokens."""
        toks = list(self.tokens())
        want = sorted(tag_positions)
        out, w = {}, 0
        stack, head, head_pos = [], [], None
        for k, (pos, tok) in enumerate(toks + [(len(self.text), '')]):
            while w < len(want) and pos >= want[w]:
                out[want[w]] = (list(stack),) + self.body_after(toks, k)
                w += 1
            if w >= len(want):
                break
            if tok == '{':
                stack.append((self.kind(head), head_pos if head_pos is not None else pos))
                head, head_pos = [], None
            elif tok == '}':
                if stack:
                    stack.pop()
                head, head_pos = [], None
            elif tok == ';':
                head, head_pos = [], None
            elif tok:
                if head_pos is None:
                    head_pos = pos
                head.append(tok)
        return out

    @staticmethod
    def body_after(toks, k):
        """(body brace offset or None, why): the parameter list's ')' at depth 0 after token k, then the body's '{' (a
        ';' first: a declaration)."""
        depth, seen_params = 0, False
        for p, tk in toks[k:k + 400]:
            if tk == '(':
                depth += 1
            elif tk == ')':
                depth -= 1
                if depth == 0:
                    seen_params = True
            elif depth == 0 and tk == ';':
                return None, 'a declaration, not a definition, follows the tag'
            elif depth == 0 and tk == '{' and seen_params:
                return p, None
            elif depth == 0 and tk == '}':
                return None, 'the scope ends before a body'
        return None, 'no body found after the tag'

    @staticmethod
    def kind(head):
        if 'namespace' in head:
            return 'namespace'
        if head[:1] == ['extern'] and len(head) == 2 and head[1].startswith('"'):
            return 'linkage'
        if '(' not in head and any(k in head for k in ('class', 'struct', 'union', 'enum')):
            return 'class'
        if '=' in head and '(' not in head:
            return 'init'
        return 'block'


def body_edits(text, tag_lines):
    """{tag line: (declaration offset, body offset, why)}: where the map's declaration goes (the start of the tag's line,
    or of the line where the outermost class or block around the tag begins) and where the store goes (after the body's
    '{'), for each tag line given, in one pass over the file."""
    sc = Scanner(text)
    pos_of = {ln: sc.line_starts[ln - 1] for ln in tag_lines}
    found = sc.at_tags(pos_of.values())
    out = {}
    for ln, tag_pos in pos_of.items():
        stack, body, why = found[tag_pos]
        if body is None:
            out[ln] = (None, None, why)
            continue
        inner = [(k, p) for k, p in stack if k not in ('namespace', 'linkage')]
        if any(k == 'init' for k, p in inner):
            out[ln] = (None, None, 'inside an initializer')
            continue
        if re.search(r'__declspec\s*\(\s*naked|\b__asm\b|\b_asm\b', text[tag_pos:body + 1]) or \
                re.search(r'\b__asm\b|\b_asm\b', text[body:body + 4000].split('\n// @fnv', 1)[0]):
            out[ln] = (None, None, 'naked or inline assembly')
            continue
        decl = tag_pos if not inner else sc.line_starts[sc.line_of(inner[0][1]) - 1]
        out[ln] = (decl, body + 1, None)
    return out


# -- select ----------------------------------------------------------------------------------------------------------
def code_comdat_definitions(objdir, manifest):
    """{name: {object}} of code COMDAT definitions in the plain objects (the copies a link binds to one owner)."""
    out = collections.defaultdict(set)
    for e in manifest:
        if e['status'] != 'ok':
            continue
        with open(os.path.join(objdir, e['object']), 'rb') as f:
            c = coff_lib.CoffObject(f.read(), e['object'])
        for s in c.symbols.values():
            if s.storage == 2 and 0 < s.section < len(c.sections):
                sec = c.sections[s.section]
                if sec.flags & coff_lib.IMAGE_SCN_CNT_CODE and sec.is_comdat and s.name != sec.name:
                    out[s.name].add(e['object'])
    return out


def features(prog, items, units, unit_ids):
    """{address: dict} of every listed function of the given units: size, unit, symbol, the gap to the next original
    piece, its EH (none, unwind, try, folded), switch table entries, vftable slots and other data that hold its address."""
    spans = set()
    for u in units:
        for x in u['functions'] + u.get('eh_tails', []):
            a = int(x['address'], 16)
            spans.add((a, a + x['size']))
    spans |= {(s, e) for s, e, it in items}
    starts = sorted({s for s, e in spans})
    eh_at = {s: (s, e) for s, e, it in items if it['cls'] == 'eh'}
    out = {}
    for i in unit_ids:
        u = units[i]
        for fn in u['functions']:
            a, size = int(fn['address'], 16), fn['size']
            k = bisect.bisect_left(starts, a + size)
            gap = (starts[k] - a - size) if k < len(starts) else None
            sites = prog.sites_in(a, a + size)
            vals = [prog.u32(p) for p in sites]
            eh = 'none'
            stub = next((v for v in vals if v in eh_at), None)
            if stub is not None:
                lo, hi = eh_at[stub]
                fi = next((prog.u32(p) for p in prog.sites_in(lo, hi)
                           if prog.u32(prog.u32(p)) in FUNCINFO), None)
                if stub == FOLDED_STUB or fi == FOLDED_FUNCINFO or len(prog.refs.get(stub, ())) > 1 or \
                        (fi is not None and len(prog.refs.get(fi, ())) > 1):
                    eh = 'folded'
                elif fi is None:
                    eh = 'unknown'
                else:
                    eh = 'try' if prog.u32(fi + 12) else 'unwind' if prog.u32(fi + 4) else 'none'
            inner = sum(1 for v in vals if a <= v < a + size)
            held = prog.refs.get(a, ())
            vft = data = 0
            for p in held:
                sec = prog.section(p)
                if sec == '.text':
                    continue
                nb = [q for q in (p - 4, p + 4) if q in prog.site_set and prog.section(prog.u32(q)) == '.text']
                if sec == '.rdata' and nb:
                    vft += 1
                else:
                    data += 1
            out[a] = dict(size=size, unit=i, source=u['source'], symbol=fn['symbol'], gap=gap, eh=eh,
                          switch=inner, vftable_slots=vft, data_slots=data)
    return out


def categories(f, copies):
    cats = []
    if f['eh'] in ('try', 'unwind', 'folded'):
        cats.append('eh-' + f['eh'])
    if f['gap'] is not None and f['size'] + f['gap'] < 5:
        cats.append('below-hold-limit')
    elif f['size'] < 5:
        cats.append('shorter-than-the-jmp')
    if f['switch'] >= 2:
        cats.append('switch')
    if f['vftable_slots']:
        cats.append('virtual')
    if f['data_slots']:
        cats.append('address-in-data')
    if copies:
        cats.append(copies)
    return cats


def spread(cands, n):
    """n of the candidates, spread evenly over them in address order (deterministic)."""
    cands = sorted(cands)
    if len(cands) <= n:
        return cands
    return [cands[(k * len(cands)) // n] for k in range(n)]


def select(args):
    units = json.load(open(os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json'), encoding='utf-8'))['units']
    files = scan_files()
    sources = collections.Counter(u['source'] for u in units)
    unit_ids = [i for i, u in enumerate(units) if u['source'] in files and u['source'].endswith('.cpp')
                and sources[u['source']] == 1]
    print('%d scan files; %d units compile one of them (once, C++)' % (len(files), len(unit_ids)))
    prog = Program(args.image)
    scope = json.load(open(os.path.join(ROOT, 'tools', 'out', 'out_of_scope.json'), encoding='utf-8'))
    items = [(int(it['start'], 16), int(it['end'], 16), it) for it in scope['items']]
    feats = features(prog, items, units, unit_ids)
    print('%d listed functions in those units' % len(feats))
    others = [i for i, u in enumerate(units) if i not in set(unit_ids) and u['source'].endswith('.cpp')
              and sources[u['source']] == 1]
    extra = {a: f for a, f in features(prog, items, units, others).items() if f['eh'] == 'try'}
    print("%d functions with try blocks in the scan's units; %d in other units (the set takes eh-try from them)" % (
        sum(1 for f in feats.values() if f['eh'] == 'try'), len(extra)))
    if not any(f['eh'] == 'try' for f in feats.values()):
        for f in extra.values():
            f['other_unit'] = True      # (taken for eh-try only)
        feats.update(extra)
    manifest = json.load(open(os.path.join(args.objs, 'objs.json'), encoding='utf-8'))['units']
    defs = code_comdat_definitions(args.objs, manifest)
    tree = os.path.abspath(args.tree or os.path.join(ROOT, 'fnv_decomp'))
    tags = index_tags(tree)
    rows, why_not = {}, collections.Counter()
    wanted = collections.defaultdict(set)
    for a in feats:
        if len(tags.get(a, [])) == 1:
            rel, line = tags[a][0]
            wanted[rel].add(line)
    edits = {}
    for rel, lines in sorted(wanted.items()):
        text = open(os.path.join(tree, rel), encoding='latin-1').read()
        for line, e in body_edits(text, lines).items():
            edits[(rel, line)] = e
    for a, f in feats.items():
        where = tags.get(a, [])
        if len(where) != 1:
            why_not['tag: %s' % ('none' if not where else 'several')] += 1
            continue
        rel, line = where[0]
        decl, body, why = edits[(rel, line)]
        if body is None:
            why_not[why] += 1
            continue
        n = len(defs.get(f['symbol'], ()))
        copies = None
        if n > 1:
            copies = 'copies-header' if not rel.endswith('.cpp') else 'copies'
        f.update(file=rel, line=line, objects_defining=n, cats=categories(f, copies))
        rows[a] = f
    print('editable: %d; not: %s' % (len(rows), dict(why_not)))
    chosen, taken = {}, collections.Counter()
    for cat, n in QUOTAS:
        if cat == 'plain':
            cands = [a for a in rows if a not in chosen and not rows[a].get('other_unit')]
            per_unit = collections.Counter(rows[a]['unit'] for a in chosen)
            # (the rest spread over the units no category reached yet first, so that the set covers many units)
            fresh = [a for a in cands if not per_unit[rows[a]['unit']]]
            firsts = {}
            for a in sorted(fresh):
                firsts.setdefault(rows[a]['unit'], a)
            pick = spread(list(firsts.values()), n)
            pick += spread([a for a in cands if a not in pick], n - len(pick))
        else:
            pick = spread([a for a in rows if a not in chosen and cat in rows[a]['cats']
                           and (cat == 'eh-try' or not rows[a].get('other_unit'))], n)
        for a in pick:
            chosen[a] = cat
        taken[cat] = len(pick)
    for a, rel, line in NOT_OWNER:
        if a in chosen:
            taken[chosen.pop(a)] -= 1
        text = open(os.path.join(tree, rel), encoding='latin-1').read()
        if body_edits(text, [line])[line][1] is None:
            raise SystemExit('a3_scale_edit.py: no definition at %s:%d' % (rel, line))
        rows[a] = dict(feats[a], file=rel, line=line, cats=['copy-not-owner'])
        chosen[a] = 'copy-not-owner'
        taken['copy-not-owner'] += 1
    with open(args.list, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# tools/a3_scale_edit.py select: the scale build S1\'s functions (A3 linker pass 4). index, @fnv address, '
                'recipe size, the category it was taken for, every category it has, the tag\'s file and line.\n'
                '# Addresses and paths only. %d functions in %d units; taken: %s\n' % (
                    len(chosen), len({rows[a]['unit'] for a in chosen}), ', '.join('%s %d' % kv for kv in taken.items())))
        for k, a in enumerate(sorted(chosen)):
            r = rows[a]
            f.write('%d\t0x%08x\t%d\t%s\t%s\t%s:%d\n' % (k, a, r['size'], chosen[a], ','.join(r['cats']) or '-',
                                                       r['file'], r['line']))
    by_cat = collections.Counter(c for a in chosen for c in rows[a]['cats'])
    print('chosen %d functions in %d units -> %s' % (len(chosen), len({rows[a]['unit'] for a in chosen}), args.list))
    print('taken for: %s' % dict(taken))
    print('having (a function counts under each of its categories): %s' % dict(by_cat))
    print('available in the units: %s' % dict(collections.Counter(c for a in rows for c in rows[a]['cats'])))


# -- apply -------------------------------------------------------------------------------------------------------------
def read_list(path):
    rows = []
    for line in open(path, encoding='utf-8'):
        if line.startswith('#') or not line.strip():
            continue
        k, a, size, cat, cats, where = line.rstrip('\n').split('\t')
        rel, ln = where.rsplit(':', 1)
        rows.append(dict(index=int(k), address=int(a, 16), size=int(size), cat=cat, file=rel, line=int(ln)))
    return rows


def apply(args):
    rows = read_list(args.list)
    tree = os.path.abspath(args.tree)
    shared = os.path.normcase(os.path.abspath(os.path.join(ROOT, '..', '..', '..', 'fnv_decomp')))
    if os.path.normcase(os.path.realpath(tree)) == os.path.normcase(os.path.realpath(shared)):
        raise SystemExit('a3_scale_edit.py: that is the shared clone; edit your own')
    size = (FIRST + len(rows) + 15) & ~15
    decl_text = 'extern "C" unsigned char %s[]; ' % MAP_NAME
    by_file = collections.defaultdict(list)
    for r in rows:
        by_file[r['file']].append(r)
    done, failed = 0, []
    first_file = rows[0]['file'] if rows else None
    for rel, rs in sorted(by_file.items()):
        path = os.path.join(tree, rel)
        text = open(path, encoding='latin-1', newline='').read()
        decls, stores = set(), {}      # offsets of the map's declarations; offset -> the store after a body's '{'
        lines = text.split('\n')
        edits = body_edits(text, {r['line'] for r in rs if r['line'] <= len(lines)})
        for r in rs:
            m = TAG.match(lines[r['line'] - 1]) if r['line'] <= len(lines) else None
            if r['cat'] != 'copy-not-owner' and (not m or int(m.group(2), 16) != r['address']):
                failed.append((r, 'the tag is not on its line'))
                continue
            decl, body, why = edits[r['line']]
            if body is None:
                failed.append((r, why))
                continue
            decls.add(decl)
            stores[body] = ' %s[%d] = 1;' % (MAP_NAME, FIRST + r['index'])
            done += 1
        inserts = {pos: decl_text for pos in decls}
        if rel == first_file and decls:
            # the map, once, at the file's first declaration: initialised writable data in a COMDAT of its own
            # (selectany: a section of its own, the new piece .fnvd takes whole), the marker in its first bytes
            inserts[min(decls)] = 'extern "C" __declspec(selectany) unsigned char %s[%d] = {%s}; ' % (
                MAP_NAME, size, ', '.join(str(b) for b in MARKER))
        for pos, add in stores.items():
            inserts[pos] = inserts.get(pos, '') + add
        for pos in sorted(inserts, reverse=True):
            text = text[:pos] + inserts[pos] + text[pos:]
        with open(path, 'w', encoding='latin-1', newline='') as f:
            f.write(text)
    print('edited %d of %d functions in %d files; the map: %d bytes, defined in %s' % (
        done, len(rows), len(by_file), size, first_file))
    for r, why in failed:
        print('NOT EDITED %d 0x%08x %s:%d: %s' % (r['index'], r['address'], r['file'], r['line'], why))
    return 0 if not failed else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('mode', choices=('select', 'apply'))
    ap.add_argument('--image', default=IMAGE)
    ap.add_argument('--objs', default=TOOLCHAIN + '/obj')
    ap.add_argument('--list', default=LIST)
    ap.add_argument('--tree', help='apply: your own decomp clone; select: the tree whose tags and lines the list names '
                                   '(default fnv_decomp; the list is for the tree it was made from)')
    args = ap.parse_args()
    if args.mode == 'select':
        return select(args)
    if not args.tree:
        raise SystemExit('apply needs --tree')
    return apply(args)


if __name__ == '__main__':
    sys.exit(main())
