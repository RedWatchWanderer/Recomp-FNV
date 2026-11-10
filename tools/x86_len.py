#!/usr/bin/env python3
"""IA-32 instruction lengths, and where the relative branches are (plan A2.1, code islands).

tools/link.py copies code no unit compiles from the owner's image into a generated object. Absolute addresses in it are
known from the image's base relocations, but a `call rel32` or `jmp rel32` is position-relative and has no base
relocation: to move the code, every such field must become a REL32 relocation. That needs instruction boundaries, so
this decodes lengths (32-bit code, the subset a C++ compiler of 2008 emits: integer, x87, MMX/SSE/SSE2 two-byte
opcodes). It never guesses: an opcode it does not know raises, and tools/link.py then refuses to copy that code.

    decode(code, start=0, end=None) -> [(offset, length, branch)]   branch = (field offset, size) of a rel8/rel32
                                                                     displacement, or None
"""

PREFIXES = {0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3}


class DecodeError(ValueError):
    pass


def _modrm_length(code, i, addr16):
    """Bytes taken by the ModRM byte at i and its SIB/displacement."""
    if i >= len(code):
        raise DecodeError('truncated ModRM')
    m = code[i]
    mod, rm = m >> 6, m & 7
    if addr16:
        if mod == 3:
            return 1
        if mod == 0:
            return 3 if rm == 6 else 1
        return 2 if mod == 1 else 3
    n = 1
    if mod == 3:
        return n
    if rm == 4:
        if i + 1 >= len(code):
            raise DecodeError('truncated SIB')
        sib = code[i + 1]
        n += 1
        if mod == 0 and sib & 7 == 5:
            n += 4
    elif mod == 0 and rm == 5:
        n += 4
    if mod == 1:
        n += 1
    elif mod == 2:
        n += 4
    return n


# one-byte opcodes: 'm' ModRM, 'b' imm8, 'w' imm16, 'z' imm16/32, 'a' moffs, 'p' far pointer, 'r' rel8, 'R' rel16/32
ONE = {}
for base in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38):
    ONE[base] = ONE[base + 1] = ONE[base + 2] = ONE[base + 3] = 'm'
    ONE[base + 4] = 'b'
    ONE[base + 5] = 'z'
for op in (0x06, 0x07, 0x0e, 0x16, 0x17, 0x1e, 0x1f, 0x27, 0x2f, 0x37, 0x3f):
    ONE[op] = ''
for op in range(0x40, 0x60):
    ONE[op] = ''
ONE.update({0x60: '', 0x61: '', 0x62: 'm', 0x63: 'm', 0x68: 'z', 0x69: 'mz', 0x6a: 'b', 0x6b: 'mb',
            0x6c: '', 0x6d: '', 0x6e: '', 0x6f: ''})
for op in range(0x70, 0x80):
    ONE[op] = 'r'
ONE.update({0x80: 'mb', 0x81: 'mz', 0x82: 'mb', 0x83: 'mb'})
for op in range(0x84, 0x90):
    ONE[op] = 'm'
for op in range(0x90, 0x9a):
    ONE[op] = ''
ONE.update({0x9a: 'p', 0x9b: '', 0x9c: '', 0x9d: '', 0x9e: '', 0x9f: '',
            0xa0: 'a', 0xa1: 'a', 0xa2: 'a', 0xa3: 'a', 0xa4: '', 0xa5: '', 0xa6: '', 0xa7: '', 0xa8: 'b', 0xa9: 'z',
            0xaa: '', 0xab: '', 0xac: '', 0xad: '', 0xae: '', 0xaf: ''})
for op in range(0xb0, 0xb8):
    ONE[op] = 'b'
for op in range(0xb8, 0xc0):
    ONE[op] = 'z'
ONE.update({0xc0: 'mb', 0xc1: 'mb', 0xc2: 'w', 0xc3: '', 0xc4: 'm', 0xc5: 'm', 0xc6: 'mb', 0xc7: 'mz',
            0xc8: 'wb', 0xc9: '', 0xca: 'w', 0xcb: '', 0xcc: '', 0xcd: 'b', 0xce: '', 0xcf: '',
            0xd0: 'm', 0xd1: 'm', 0xd2: 'm', 0xd3: 'm', 0xd4: 'b', 0xd5: 'b', 0xd6: '', 0xd7: ''})
for op in range(0xd8, 0xe0):
    ONE[op] = 'm'
ONE.update({0xe0: 'r', 0xe1: 'r', 0xe2: 'r', 0xe3: 'r', 0xe4: 'b', 0xe5: 'b', 0xe6: 'b', 0xe7: 'b',
            0xe8: 'R', 0xe9: 'R', 0xea: 'p', 0xeb: 'r', 0xec: '', 0xed: '', 0xee: '', 0xef: '',
            0xf1: '', 0xf4: '', 0xf5: '', 0xf6: 'g', 0xf7: 'G', 0xf8: '', 0xf9: '', 0xfa: '', 0xfb: '', 0xfc: '', 0xfd: '',
            0xfe: 'm', 0xff: 'm'})

# two-byte opcodes (after 0x0f)
TWO = {}
for op in (0x00, 0x01, 0x02, 0x03, 0x0d):
    TWO[op] = 'm'
for op in (0x06, 0x08, 0x09, 0x0b, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x77, 0xa0, 0xa1, 0xa2, 0xa8, 0xa9, 0xaa):
    TWO[op] = ''
for op in list(range(0x10, 0x18)) + list(range(0x18, 0x20)) + list(range(0x20, 0x24)) + list(range(0x28, 0x30)):
    TWO[op] = 'm'
for op in range(0x40, 0x70):
    TWO[op] = 'm'
for op in (0x70, 0x71, 0x72, 0x73):
    TWO[op] = 'mb'
for op in (0x74, 0x75, 0x76, 0x7c, 0x7d, 0x7e, 0x7f):
    TWO[op] = 'm'
for op in range(0x80, 0x90):
    TWO[op] = 'R'
for op in range(0x90, 0xa0):
    TWO[op] = 'm'
TWO.update({0xa3: 'm', 0xa4: 'mb', 0xa5: 'm', 0xab: 'm', 0xac: 'mb', 0xad: 'm', 0xae: 'm', 0xaf: 'm'})
for op in range(0xb0, 0xc2):
    TWO[op] = 'm'
TWO[0xba] = 'mb'
TWO.update({0xc2: 'mb', 0xc3: 'm', 0xc4: 'mb', 0xc5: 'mb', 0xc6: 'mb', 0xc7: 'm'})
for op in range(0xc8, 0xd0):
    TWO[op] = ''
for op in range(0xd0, 0x100):
    TWO[op] = 'm'
TWO[0xff] = None    # ud0: never in compiled code


def decode_one(code, i):
    """(length, branch) of the instruction at i. branch is (field offset from i, field size) for a relative branch."""
    start = i
    opsize16 = addr16 = False
    while i < len(code) and code[i] in PREFIXES:
        if code[i] == 0x66:
            opsize16 = True
        elif code[i] == 0x67:
            addr16 = True
        i += 1
        if i - start > 4:
            raise DecodeError('too many prefixes')
    if i >= len(code):
        raise DecodeError('truncated instruction')
    op = code[i]
    i += 1
    branch = None
    if op == 0x0f:
        if i >= len(code):
            raise DecodeError('truncated two-byte opcode')
        op2 = code[i]
        i += 1
        if op2 in (0x38, 0x3a):     # three-byte opcodes (SSSE3/SSE4): ModRM, 0x3a adds imm8
            i += 1
            spec = 'mb' if op2 == 0x3a else 'm'
        else:
            spec = TWO.get(op2)
        if spec is None:
            raise DecodeError('unknown opcode 0f %02x' % op2)
    else:
        spec = ONE.get(op)
        if spec is None:
            raise DecodeError('unknown opcode %02x' % op)
    z = 2 if opsize16 else 4
    for c in spec:
        if c == 'm':
            i += _modrm_length(code, i, addr16)
        elif c == 'b':
            i += 1
        elif c == 'w':
            i += 2
        elif c == 'z':
            i += z
        elif c == 'a':
            i += 2 if addr16 else 4
        elif c == 'p':
            i += z + 2
        elif c == 'r':
            branch = (i - start, 1)
            i += 1
        elif c == 'R':
            branch = (i - start, z)
            i += z
        elif c in 'gG':     # group 3: TEST (reg field 0 or 1) takes an immediate, the others do not
            reg = (code[i] >> 3) & 7 if i < len(code) else 0
            i += _modrm_length(code, i, addr16)
            if reg in (0, 1):
                i += 1 if c == 'g' else z
    if i > len(code):
        raise DecodeError('truncated operands')
    return i - start, branch


def decode(code, start=0, end=None):
    end = len(code) if end is None else end
    out = []
    i = start
    while i < end:
        n, branch = decode_one(code, i)
        out.append((i, n, branch))
        i += n
    if i != end:
        raise DecodeError('the last instruction runs past the end (%d > %d)' % (i, end))
    return out


# -- A3 linker pass 4: where an instruction's fields are (tools/link.py's in-place rule, tools/layout_diff.py's proof) --
def _modrm_fields(code, i, addr16):
    """(head bytes, displacement size) of the ModRM byte at i and its SIB: _modrm_length split into the bytes that say
    what the operand is (ModRM, SIB) and the displacement after them."""
    if i >= len(code):
        raise DecodeError('truncated ModRM')
    mod, rm = code[i] >> 6, code[i] & 7
    if addr16:
        if mod == 3:
            return 1, 0
        if mod == 0:
            return 1, 2 if rm == 6 else 0
        return 1, 1 if mod == 1 else 2
    if mod == 3:
        return 1, 0
    head = 1
    disp = 0
    if rm == 4:
        if i + 1 >= len(code):
            raise DecodeError('truncated SIB')
        head = 2
        if mod == 0 and code[i + 1] & 7 == 5:
            disp = 4
    elif mod == 0 and rm == 5:
        disp = 4
    if mod == 1:
        disp = 1
    elif mod == 2:
        disp = 4
    return head, disp


def decode_fields(code, i):
    """(length, head, fields) of the instruction at i. head counts the bytes that say what the instruction is: its
    prefixes, opcode bytes, ModRM and SIB. fields [(kind, offset from i, size)] are the bytes after them, in order: 'disp'
    (a ModRM displacement), 'imm' (an immediate), 'rel' (a relative branch's displacement), 'moffs' (a direct memory
    offset), 'far' (a far pointer). head plus the fields' sizes is decode_one's length (checked over every listed
    function of the plain image, docs/a3_linker_pass4.md). Two instructions with the same head have the same length and
    fields: a change confined to the fields keeps every boundary."""
    start = i
    opsize16 = addr16 = False
    while i < len(code) and code[i] in PREFIXES:
        if code[i] == 0x66:
            opsize16 = True
        elif code[i] == 0x67:
            addr16 = True
        i += 1
        if i - start > 4:
            raise DecodeError('too many prefixes')
    if i >= len(code):
        raise DecodeError('truncated instruction')
    op = code[i]
    i += 1
    if op == 0x0f:
        if i >= len(code):
            raise DecodeError('truncated two-byte opcode')
        op2 = code[i]
        i += 1
        if op2 in (0x38, 0x3a):
            i += 1
            spec = 'mb' if op2 == 0x3a else 'm'
        else:
            spec = TWO.get(op2)
        if spec is None:
            raise DecodeError('unknown opcode 0f %02x' % op2)
    else:
        spec = ONE.get(op)
        if spec is None:
            raise DecodeError('unknown opcode %02x' % op)
    z = 2 if opsize16 else 4
    fields = []
    head = i - start
    for c in spec:
        if c in 'mgG':
            h, d = _modrm_fields(code, i, addr16)
            reg = (code[i] >> 3) & 7
            head += h
            i += h
            if d:
                fields.append(('disp', i - start, d))
                i += d
            if c in 'gG' and reg in (0, 1):
                n = 1 if c == 'g' else z
                fields.append(('imm', i - start, n))
                i += n
        elif c in 'bwz':
            n = {'b': 1, 'w': 2, 'z': z}[c]
            fields.append(('imm', i - start, n))
            i += n
        elif c == 'a':
            n = 2 if addr16 else 4
            fields.append(('moffs', i - start, n))
            i += n
        elif c == 'p':
            fields.append(('far', i - start, z + 2))
            i += z + 2
        elif c in 'rR':
            n = 1 if c == 'r' else z
            fields.append(('rel', i - start, n))
            i += n
    if i > len(code):
        raise DecodeError('truncated operands')
    return i - start, head, fields
