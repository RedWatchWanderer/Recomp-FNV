#!/usr/bin/env python3
"""Plan A2: start the relinked executable (or your plain image) once under a minimal debugger and record how far it gets.

It runs C:/fnv-toolchain/link/FalloutNV_relink.exe from where it is, with your game folder as the working directory
(the game finds Data\\ and its DLLs there; nothing is copied anywhere), SteamAppId set so steam_api initialises
without a steam_appid.txt, and Windows' crash dialogs off. Every exception is recorded with its address and the
symbol of the link map that holds it (a name the decomp gives, an island _fnv_code_<original address>, a runtime
function); the first unhandled one (second chance) ends the run, as does process exit or the time limit. The
process is always terminated at the end. Results go to tools/out/launch.json (addresses, names and the strings the
recorded registers point at; gitignored).

Some exits raise no exception: the runtime's invalid-parameter handler (_invoke_watson, exit code 0xC0000417) and
fatal runtime errors (_amsg_exit) end the process directly. So an INT3 is written at each of those functions of the map
and at ___crtExitProcess, which every runtime exit goes through; reaching one ends the run with the registers and the
call chain at that point.

Points name what they stand for in the original, so one command line works for both images (--exe <plain image> runs
the original the same way, for comparison):
  SPEC = a name of the link map or of the recipe (FUN_004da570, a decorated name), or an original address
         (0x004da570), either optionally +0x<offset>. In the plain image a name is the recipe's address. In the relink
         nothing is at its original address: a table built from the link map translates (every listed function and
         every data name globals.obj places keeps the original's bytes and layout, so an offset inside one is the same
         offset in the relink; names carrying their address, $fnv<address> and _fnv_code_/_fnv_data_<address>, too).
  --break SPEC       stop the run when SPEC is reached (repeatable), with the call chain and 64 stack dwords
  --trace SPEC       record each time SPEC is reached (registers, arguments, the strings they point at) and go on
  --trace-ret SPEC   the same, and also the value it returns (EAX at the return address)
  --hits N           at most N records per trace point; then it is removed (default 8)
  --watch ADDR[:LEN] every write to these bytes (a runtime address) is recorded with the instruction after it and
                     the call chain (a debug register on every thread)
  --watch-arm POINT,DUMP,OFF[,LEN[,HEX@AT]]  the same, armed inside the run: the first time trace point POINT
                     records dump DUMP whose bytes at AT are HEX, at DUMP's address + OFF. Heap addresses move with
                     the probe's own timing, so a heap object is best watched this way
  --dump SPEC[:N]    N bytes (default 16) at SPEC, read at every stop and record, with the strings its dwords point at;
                     @esp+0x20:28 (any register, an offset) is where the register points at that moment;
                     @[ebp-0x5c]+0x18:12 reads the dword at ebp-0x5c and dumps from it + 0x18

Your plain image keeps the Steam build's stub (`.bind`) as its entry point, and started this way the stub never hands
over: no Direct3D, no steam_api, nothing of the game runs (45 s measured). So for an image whose entry point is
outside `.text` the probe runs a copy that differs only in the header's entry point, set to the real one (--entry,
default 0x00ecc4db, findings section 11): <image>_oep.exe next to the image, outside the repository, made once.

The game writes your settings (Documents\\My Games\\FalloutNV\\*.ini) and can start other programs (its launcher). A
relink with a bug could write wrong settings, so every .ini there is copied to --backup-dir/<time>/ (by default under
C:/fnv-toolchain/link/prefs_backup) before the run and the report names any that changed; a game program (an .exe of
the game folder) that the run started is closed at the end and named in the report.

usage: python tools/launch_probe.py [--exe C:/fnv-toolchain/link/FalloutNV_relink.exe]
           [--game "E:/SteamLibrary/steamapps/common/Fallout New Vegas"] [--seconds 90]
           [--break SPEC ...] [--trace SPEC ...] [--trace-ret SPEC ...] [--hits 8] [--dump SPEC[:N] ...]
"""
import argparse
import bisect
import collections
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import re
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
GLOBALS_MAP = os.path.join(ROOT, 'tools', 'out', 'link_globals_map.json')
k32 = ctypes.WinDLL('kernel32', use_last_error=True)

DEBUG_ONLY_THIS_PROCESS = 0x2
CREATE_UNICODE_ENVIRONMENT = 0x400
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, CREATE_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT = 1, 2, 3, 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT = 6, 8
BREAKPOINTS = (0x80000003, 0x4000001F)           # int3, and WOW64's int3 of a 32-bit process
SINGLE_STEPS = (0x80000004, 0x4000001E)          # trap flag or debug register, and WOW64's
NAMES = {0xC0000005: 'access violation', 0x80000003: 'breakpoint', 0x4000001F: 'breakpoint (WOW64)',
         0xE06D7363: 'C++ exception', 0xC000001D: 'illegal instruction', 0xC0000094: 'integer divide by zero',
         0xC00000FD: 'stack overflow', 0xC0000409: 'stack buffer overrun (/GS)', 0x406D1388: 'thread name',
         0xC0000135: 'DLL not found', 0xC0000139: 'entry point not found', 0x80000004: 'single step',
         0x4000001E: 'single step (WOW64)', 0xC0000008: 'invalid handle'}
STEAM_REAL_ENTRY = 0x00ecc4db                    # libcmt _WinMainCRTStartup in the original (findings section 11)


class EXCEPTION_RECORD(ctypes.Structure):
    _fields_ = [('ExceptionCode', wt.DWORD), ('ExceptionFlags', wt.DWORD), ('ExceptionRecord', ctypes.c_void_p),
                ('ExceptionAddress', ctypes.c_void_p), ('NumberParameters', wt.DWORD),
                ('ExceptionInformation', ctypes.c_size_t * 15)]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [('ExceptionRecord', EXCEPTION_RECORD), ('dwFirstChance', wt.DWORD)]


class OUTPUT_DEBUG_STRING_INFO(ctypes.Structure):
    _fields_ = [('lpDebugStringData', ctypes.c_void_p), ('fUnicode', wt.WORD), ('nDebugStringLength', wt.WORD)]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [('hFile', wt.HANDLE), ('hProcess', wt.HANDLE), ('hThread', wt.HANDLE), ('lpBaseOfImage', ctypes.c_void_p),
                ('dwDebugInfoFileOffset', wt.DWORD), ('nDebugInfoSize', wt.DWORD), ('lpThreadLocalBase', ctypes.c_void_p),
                ('lpStartAddress', ctypes.c_void_p), ('lpImageName', ctypes.c_void_p), ('fUnicode', wt.WORD)]


class LOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [('hFile', wt.HANDLE), ('lpBaseOfDll', ctypes.c_void_p), ('dwDebugInfoFileOffset', wt.DWORD),
                ('nDebugInfoSize', wt.DWORD), ('lpImageName', ctypes.c_void_p), ('fUnicode', wt.WORD)]


class EXIT_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [('dwExitCode', wt.DWORD)]


class U(ctypes.Union):
    _fields_ = [('Exception', EXCEPTION_DEBUG_INFO), ('CreateProcessInfo', CREATE_PROCESS_DEBUG_INFO),
                ('LoadDll', LOAD_DLL_DEBUG_INFO), ('ExitProcess', EXIT_PROCESS_DEBUG_INFO),
                ('DebugString', OUTPUT_DEBUG_STRING_INFO)]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [('dwDebugEventCode', wt.DWORD), ('dwProcessId', wt.DWORD), ('dwThreadId', wt.DWORD), ('u', U)]


class WOW64_CONTEXT(ctypes.Structure):
    """The register state of a 32-bit thread (Wow64GetThreadContext). Dr holds Dr0-Dr3, Dr6, Dr7."""
    _fields_ = [('ContextFlags', wt.DWORD), ('Dr', wt.DWORD * 6), ('FloatSave', ctypes.c_byte * 112),
                ('SegGs', wt.DWORD), ('SegFs', wt.DWORD), ('SegEs', wt.DWORD), ('SegDs', wt.DWORD),
                ('Edi', wt.DWORD), ('Esi', wt.DWORD), ('Ebx', wt.DWORD), ('Edx', wt.DWORD), ('Ecx', wt.DWORD),
                ('Eax', wt.DWORD), ('Ebp', wt.DWORD), ('Eip', wt.DWORD), ('SegCs', wt.DWORD), ('EFlags', wt.DWORD),
                ('Esp', wt.DWORD), ('SegSs', wt.DWORD), ('ExtendedRegisters', ctypes.c_byte * 512)]


WOW64_CONTEXT_CONTROL_INTEGER = 0x00010003
WOW64_CONTEXT_DEBUG_REGISTERS = 0x00010010
THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_QUERY_INFORMATION = 0x0008, 0x0010, 0x0040
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.Wow64GetThreadContext.argtypes = [wt.HANDLE, ctypes.POINTER(WOW64_CONTEXT)]
k32.Wow64SetThreadContext.argtypes = [wt.HANDLE, ctypes.POINTER(WOW64_CONTEXT)]
REGISTERS = ('Eip', 'Esp', 'Ebp', 'Eax', 'Ebx', 'Ecx', 'Edx', 'Esi', 'Edi')


def get_context(tid, flags=WOW64_CONTEXT_CONTROL_INTEGER):
    h = k32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, False, tid)
    if not h:
        return None
    try:
        ctx = WOW64_CONTEXT()
        ctx.ContextFlags = flags
        return ctx if k32.Wow64GetThreadContext(h, ctypes.byref(ctx)) else None
    finally:
        k32.CloseHandle(h)


def set_context(tid, ctx):
    h = k32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, False, tid)
    if not h:
        return False
    try:
        return bool(k32.Wow64SetThreadContext(h, ctypes.byref(ctx)))
    finally:
        k32.CloseHandle(h)


class STARTUPINFO(ctypes.Structure):
    _fields_ = [('cb', wt.DWORD), ('lpReserved', wt.LPWSTR), ('lpDesktop', wt.LPWSTR), ('lpTitle', wt.LPWSTR),
                ('dwX', wt.DWORD), ('dwY', wt.DWORD), ('dwXSize', wt.DWORD), ('dwYSize', wt.DWORD),
                ('dwXCountChars', wt.DWORD), ('dwYCountChars', wt.DWORD), ('dwFillAttribute', wt.DWORD),
                ('dwFlags', wt.DWORD), ('wShowWindow', wt.WORD), ('cbReserved2', wt.WORD),
                ('lpReserved2', ctypes.c_void_p), ('hStdInput', wt.HANDLE), ('hStdOutput', wt.HANDLE),
                ('hStdError', wt.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', wt.HANDLE), ('hThread', wt.HANDLE), ('dwProcessId', wt.DWORD), ('dwThreadId', wt.DWORD)]


k32.WaitForDebugEvent.argtypes = [ctypes.POINTER(DEBUG_EVENT), wt.DWORD]
k32.ContinueDebugEvent.argtypes = [wt.DWORD, wt.DWORD, wt.DWORD]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                   ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualProtectEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]
k32.FlushInstructionCache.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t]
k32.CloseHandle.argtypes = [wt.HANDLE]
BREAK_DEFAULT = ['__invoke_watson', '__amsg_exit', '_abort', '___crtExitProcess']
k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
k32.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD,
                               ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(STARTUPINFO),
                               ctypes.POINTER(PROCESS_INFORMATION)]


def prefs_folder():
    """Documents\\My Games\\FalloutNV, with Documents where Windows says it is (it may be redirected)."""
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) != 0:     # CSIDL_PERSONAL
        return None
    return os.path.join(buf.value, 'My Games', 'FalloutNV')


def prefs_digest(folder):
    out = {}
    if folder and os.path.isdir(folder):
        for name in sorted(os.listdir(folder)):
            if name.lower().endswith('.ini'):
                with open(os.path.join(folder, name), 'rb') as f:
                    out[name] = hashlib.sha256(f.read()).hexdigest()
    return out


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD),
                ('th32DefaultHeapID', ctypes.c_size_t), ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
                ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long), ('dwFlags', wt.DWORD),
                ('szExeFile', ctypes.c_wchar * 260)]


k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]


def processes(names):
    """{pid: exe name} of running processes whose exe name is in names (lower case)."""
    out = {}
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)       # TH32CS_SNAPPROCESS
    if not snap or snap == wt.HANDLE(-1).value:
        return out
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            if e.szExeFile.lower() in names:
                out[e.th32ProcessID] = e.szExeFile
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def write_byte(hproc, addr, value):
    """value at addr in the debuggee's code (made writable for the write); True when it is there."""
    old = wt.DWORD()
    if not k32.VirtualProtectEx(hproc, ctypes.c_void_p(addr), 1, 0x40, ctypes.byref(old)):   # PAGE_EXECUTE_READWRITE
        return False
    done = ctypes.c_size_t()
    ok = k32.WriteProcessMemory(hproc, ctypes.c_void_p(addr), ctypes.c_char_p(bytes([value])), 1, ctypes.byref(done))
    k32.VirtualProtectEx(hproc, ctypes.c_void_p(addr), 1, old.value, ctypes.byref(old))
    k32.FlushInstructionCache(hproc, ctypes.c_void_p(addr), 1)
    return bool(ok) and done.value == 1


def read(hproc, addr, n):
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t()
    if not addr or not k32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        return b''
    return buf.raw[:got.value]


def dword(hproc, addr):
    raw = read(hproc, addr, 4)
    return int.from_bytes(raw, 'little') if len(raw) == 4 else None


def peek_string(hproc, addr, n=96):
    """The C string at addr when it looks like one (2+ printable characters), else None."""
    if not 0x10000 <= addr < 0x80000000:
        return None
    raw = read(hproc, addr, n)
    end = raw.find(b'\0')
    s = raw if end < 0 else raw[:end]
    if len(s) >= 2 and all(32 <= c < 127 or c in (9, 10, 13) for c in s):
        return s.decode('latin-1') + ('' if end >= 0 else '...')
    return None


def describe(hproc, value):
    """What a register or stack value points at: a string, or the strings among the first 4 dwords it points at."""
    s = peek_string(hproc, value)
    if s is not None:
        return repr(s)
    if not 0x10000 <= value < 0x80000000:
        return None
    raw = read(hproc, value, 16)
    parts = []
    for i in range(0, len(raw) - 3, 4):
        s = peek_string(hproc, int.from_bytes(raw[i:i + 4], 'little'))
        if s is not None:
            parts.append('[+%x]=%r' % (i, s))
    return ' '.join(parts) or None


class Symbols:
    """Names of the running image's addresses, and where an original address is in it.

    The relink is named from its link map; an original address is translated through the names that carry one: the
    recipe's listed functions (address and size), globals.obj's data names (tools/out/link_globals_map.json: address
    and size), $fnv<address> and _fnv_code_/_fnv_data_<address> names, and names whose own identifier is FUN_/DAT_/g_
    <address>. Listed functions and globals.obj islands keep the original's bytes and layout, so an offset inside one
    is the same offset in the relink. The plain image is named from the recipe and runs at the original addresses."""
    OWN = re.compile(r'^[?_]*(?:FUN|DAT|g|UNK|SUB|LAB|PTR|fnvFloat|_fnv_code|_fnv_data|fnv_code|fnv_data)_([0-9a-f]{8})(?:@|$)')
    LINE = re.compile(r'^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:f\s+)?(?:i\s+)?(\S+)\s*$', re.I)

    def __init__(self, exe, relink):
        self.relink = relink
        self.recipe = {}                                 # symbol -> {(original address, size)}
        self.recipe_rows = []                            # (original address, size, symbol, unit)
        named = collections.defaultdict(set)             # every name a unit's map binds -> addresses
        if os.path.exists(UNITS):
            with open(UNITS, encoding='utf-8') as f:
                for u in json.load(f)['units']:
                    for fn in u.get('functions', []):
                        a = int(fn['address'], 16)
                        self.recipe.setdefault(fn['symbol'], set()).add((a, fn.get('size') or 1))
                        self.recipe_rows.append((a, fn.get('size') or 1, fn['symbol'], u['source']))
                    for n, a in u.get('symbols', {}).items():
                        named[n].add(int(a, 16))
        # the names all units bind to one address (vftables, type descriptors, locators, variables): as
        # out_of_scope.Recipe.names; without them an object's vftable or descriptor had no original address here
        self.unit_names = {n: next(iter(at)) for n, at in named.items() if len(at) == 1}
        self.recipe_rows.sort()
        rows = []
        if relink:
            path = os.path.splitext(exe)[0] + '.map'
            if os.path.exists(path):
                with open(path, encoding='latin-1') as f:
                    for line in f:
                        m = self.LINE.match(line)
                        if m and int(m.group(2), 16):
                            rows.append((int(m.group(2), 16), m.group(1), m.group(3)))
        else:
            rows = [(a, s, u) for a, n, s, u in self.recipe_rows]
        rows.sort()
        self.rows = rows
        self.starts = [r[0] for r in rows]
        self.by_name = {}
        for a, n, o in rows:
            self.by_name.setdefault(n, a)
        self._pieces = None

    def at(self, a):
        """The name of the map that holds a; of several names at one address, one that stands for an original one."""
        i = bisect.bisect_right(self.starts, a) - 1
        if i < 0:
            return None
        j = i
        while self.relink and j > 0 and self.rows[j - 1][0] == self.rows[i][0] and i - j < 64:
            if self.original_of_name(self.rows[j][1]):
                break
            j -= 1
        if not self.original_of_name(self.rows[j][1]):
            j = i
        addr, name, obj = self.rows[j]
        return dict(symbol=name, offset=a - addr, object=obj)

    def original_of_name(self, name, taken=()):
        """(original address, size) the name stands for, or None."""
        m = re.search(r'\$fnv([0-9a-f]{8})$', name)
        if m:
            base = name[:m.start()]
            size = next((s for a, s in self.recipe.get(base, ()) if a == int(m.group(1), 16)), 1)
            return int(m.group(1), 16), size
        if name in self.recipe:
            cands = sorted(self.recipe[name] - set(taken)) or sorted(self.recipe[name])
            return cands[0]
        g = self.globals.get(name)
        if g:
            return g
        if name in self.unit_names:
            return self.unit_names[name], 1
        m = self.OWN.match(name)
        if m:
            return int(m.group(1), 16), 1
        return None

    @property
    def globals(self):
        if not hasattr(self, '_globals'):
            self._globals = {}
            if self.relink and os.path.exists(GLOBALS_MAP):
                with open(GLOBALS_MAP, encoding='utf-8') as f:
                    for n, v in json.load(f).get('symbols', {}).items():
                        self._globals[n] = (int(v['address'], 16), v.get('size') or 1)
        return self._globals

    def pieces(self):
        """Sorted (original address, size, address here, name) for every map name that stands for an original address."""
        if self._pieces is None:
            fnv = {}
            for a, n, o in self.rows:
                m = re.search(r'^(.*)\$fnv([0-9a-f]{8})$', n)
                if m:
                    fnv.setdefault(m.group(1), set()).add(int(m.group(2), 16))
            out, gen = [], []
            for a, n, o in self.rows:
                taken = [(x, s) for x, s in self.recipe.get(n, ()) if x in fnv.get(n, ())]
                orig = self.original_of_name(n, taken)
                if orig:
                    out.append((orig[0], orig[1], a, n))
                    if o == 'globals.obj':
                        gen.append((orig[0], a))
            # globals.obj's islands keep the original's layout from end to end: one piece each, placed through any
            # of its names (a name's own size says nothing about the bytes after it)
            gen.sort()
            starts = [p[0] for p in gen]
            for s, e in self.islands:
                i = bisect.bisect_left(starts, s)
                if i < len(gen) and gen[i][0] < e:
                    out.append((s, e - s, gen[i][1] - (gen[i][0] - s), 'island'))
            out.sort()
            self._pieces = out
            self._by_here = sorted((a, size, o) for o, size, a, n in out)
            self._here_starts = [p[0] for p in self._by_here]
        return self._pieces

    @property
    def islands(self):
        out = []
        if self.relink and os.path.exists(GLOBALS_MAP):
            with open(GLOBALS_MAP, encoding='utf-8') as f:
                out = [(int(i['start'], 16), int(i['end'], 16)) for i in json.load(f).get('islands', [])]
        return out

    def here(self, original):
        """The address in this image of an original address (None when the relink has nothing there)."""
        if not self.relink:
            return original
        ps = self.pieces()
        i = bisect.bisect_right(ps, (original, 1 << 40)) - 1
        for j in range(i, max(i - 64, -1), -1):          # the nearest starts below it: one of them holds it
            o, size, a, n = ps[j]
            if o <= original < o + max(size, 1):
                return a + original - o
        return None

    def original(self, a):
        """The original address an address of this image stands for (None when unknown)."""
        if not self.relink:
            return a
        self.pieces()
        i = bisect.bisect_right(self._here_starts, a) - 1
        best = None
        for j in range(i, max(i - 64, -1), -1):          # the pieces starting just below it: the longest holding it
            r, size, o = self._by_here[j]
            if r <= a < r + max(size, 1) and (best is None or size > best[0]):
                best = (size, o + a - r)
        return best[1] if best else None

    def resolve(self, spec):
        """SPEC -> (address here, how it was found) or (None, why not)."""
        m = re.match(r'^(.*?)(?:\+(0x[0-9a-fA-F]+|[0-9]+))?$', spec)
        base, off = m.group(1), int(m.group(2), 0) if m.group(2) else 0
        if re.match(r'^0x[0-9a-fA-F]+$', base):
            a = self.here(int(base, 16))
            return (a + off, 'original 0x%08x' % int(base, 16)) if a is not None else (None, 'no name here for it')
        if base in self.by_name:
            return self.by_name[base] + off, 'name'
        m = self.OWN.match(base)
        if m:
            a = self.here(int(m.group(1), 16))
            return (a + off, 'original 0x%s' % m.group(1)) if a is not None else (None, 'no name here for it')
        hits = [n for n in self.by_name if n.startswith('?%s@' % base) or n == '_' + base]
        if hits:
            return self.by_name[hits[0]] + off, 'name %s%s' % (hits[0], ' (of %d)' % len(hits) if len(hits) > 1 else '')
        return None, 'unknown name'

    def name(self, a):
        """'symbol+0xoff (original 0x...)' for an address of the image (None for one outside it: a DLL's)."""
        if not getattr(self, 'lo', 0) <= a < getattr(self, 'hi', 1 << 32):
            return None
        w = self.at(a)
        if not w:
            return None
        o = self.original(a) if self.relink else None
        return '%s+0x%x%s' % (w['symbol'], w['offset'], ' [0x%08x]' % o if o is not None else '')


def call_chain(hproc, ctx, syms, text, n=24):
    raw = read(hproc, ctx.Esp, 4 * 256)
    chain = []
    for i in range(0, len(raw) - 3, 4):
        v = int.from_bytes(raw[i:i + 4], 'little')
        if text[0] <= v < text[1]:
            chain.append(dict(stack='esp+0x%x' % i, address='0x%08x' % v, symbol=syms.name(v)))
            if len(chain) >= n:
                break
    return chain


def snapshot(hproc, ctx, syms, text, dumps, chain=8):
    """Registers, the first 12 stack dwords, what registers and arguments point at, the dumps, the call chain."""
    regs = {r: '0x%08x' % getattr(ctx, r) for r in REGISTERS}
    raw = read(hproc, ctx.Esp, 4 * 64)
    stack = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw) - 3, 4)]
    pointed = {}
    for r in ('Eax', 'Ecx', 'Edx', 'Ebx', 'Esi', 'Edi'):
        d = describe(hproc, getattr(ctx, r))
        if d:
            pointed[r.lower()] = d
    for i, w in enumerate(stack[:8]):
        d = describe(hproc, w)
        if d:
            pointed['esp+%x' % (4 * i)] = d
    this = read(hproc, ctx.Ecx, 32) if 0x10000 <= ctx.Ecx < 0x80000000 else b''
    deref = {}                                      # what the first stack dwords point at: an object's vftable, ...
    for i, w in enumerate(stack[:6]):
        raw = read(hproc, w, 16) if 0x10000 <= w < 0x80000000 else b''
        if raw:
            deref['esp+%x' % (4 * i)] = ['0x%08x' % int.from_bytes(raw[j:j + 4], 'little') for j in range(0, len(raw) - 3, 4)]
    out = dict(eip=syms.name(ctx.Eip), registers=regs, stack=['0x%08x' % w for w in stack[:12]], pointed=pointed,
               caller=syms.name(stack[0]) if stack else None,
               at_ecx=['0x%08x' % int.from_bytes(this[i:i + 4], 'little') for i in range(0, len(this) - 3, 4)],
               deref=deref)
    for spec, (a, n) in dumps.items():
        if isinstance(a, tuple):                    # @register+offset: where it points at this record
            reg, off, inner = a
            a = (getattr(ctx, reg) + off) & 0xffffffff
            if inner is not None:                   # @[register+offset]+inner: the dword there, plus inner
                a = ((dword(hproc, a) or 0) + inner) & 0xffffffff
        raw = read(hproc, a, n)
        out.setdefault('dumps', {})[spec] = dict(
            address='0x%08x' % a, bytes=raw.hex(),
            strings={'+%x' % i: peek_string(hproc, int.from_bytes(raw[i:i + 4], 'little'))
                     for i in range(0, len(raw) - 3, 4) if peek_string(hproc, int.from_bytes(raw[i:i + 4], 'little'))})
    if chain:
        out['chain'] = call_chain(hproc, ctx, syms, text, chain)
    return out


def game_window(pid):
    """The largest visible top-level window of process pid, or None."""
    u32 = ctypes.windll.user32
    found = []
    proc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def each(hwnd, _):
        owner = wt.DWORD()
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and u32.IsWindowVisible(hwnd):
            r = wt.RECT()
            u32.GetWindowRect(hwnd, ctypes.byref(r))
            found.append(((r.right - r.left) * (r.bottom - r.top), hwnd))
        return True
    u32.EnumWindows(proc(each), 0)
    return max(found)[1] if found else None


def screenshot(path, scale=6, hwnd=None):
    """The primary screen, every scale-th pixel, as a PNG at path (a picture of the game, kept outside the repository).
    A D3D9 game under the desktop's composition shows; a fullscreen-exclusive one may come out black."""
    import struct
    import zlib
    u32, g32 = ctypes.windll.user32, ctypes.windll.gdi32
    u32.SetProcessDPIAware()            # the whole physical screen, not a DPI-scaled corner of it
    w, h = u32.GetSystemMetrics(0), u32.GetSystemMetrics(1)
    if hwnd:                            # the window's own content, covered or not (PrintWindow, PW_RENDERFULLCONTENT)
        r = wt.RECT()
        u32.GetClientRect(hwnd, ctypes.byref(r))
        w, h = max(r.right, 1), max(r.bottom, 1)
    screen = u32.GetDC(0)
    dc = g32.CreateCompatibleDC(screen)
    bmp = g32.CreateCompatibleBitmap(screen, w, h)
    g32.SelectObject(dc, bmp)
    if hwnd:
        u32.PrintWindow(hwnd, dc, 0x1 | 0x2)                            # PW_CLIENTONLY | PW_RENDERFULLCONTENT
    else:
        g32.BitBlt(dc, 0, 0, w, h, screen, 0, 0, 0x00CC0020 | 0x40000000)     # SRCCOPY | CAPTUREBLT
    header = struct.pack('<IiiHHIIiiII', 40, w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * h * 4)
    g32.GetDIBits(dc, bmp, 0, h, buf, ctypes.c_char_p(header + bytes(1024)), 0)
    g32.DeleteObject(bmp)
    g32.DeleteDC(dc)
    u32.ReleaseDC(0, screen)
    raw, rows = buf.raw, []
    for y in range(0, h, scale):
        line = raw[y * w * 4:(y + 1) * w * 4]
        px = bytearray()
        for x in range(0, w, scale):
            b, g, r = line[4 * x], line[4 * x + 1], line[4 * x + 2]
            px += bytes((r, g, b))
        rows.append(b'\0' + bytes(px))
    ow, oh = (w + scale - 1) // scale, len(rows)

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', ow, oh, 8, 2, 0, 0, 0)) + \
        chunk(b'IDAT', zlib.compress(b''.join(rows), 6)) + chunk(b'IEND', b'')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(png)
    return path


def real_entry_copy(exe, img, entry):
    """<exe>_oep.exe: the image with AddressOfEntryPoint set to entry, written next to it (never in this repository)."""
    out = os.path.splitext(exe)[0] + '_oep.exe'
    if os.path.abspath(out).lower().startswith(ROOT.lower()):
        raise SystemExit('refusing to write a copy of the game inside the repository: %s' % out)
    if not os.path.exists(out) or os.path.getmtime(out) < os.path.getmtime(exe):
        data = bytearray(img.data)
        pe = int.from_bytes(data[0x3c:0x40], 'little')
        data[pe + 0x28:pe + 0x2c] = (entry - img.base).to_bytes(4, 'little')
        with open(out, 'wb') as f:
            f.write(data)
    return out


def thrown_types(hproc, throw_info):
    """The type names a C++ throw can be caught as: ThrowInfo -> CatchableTypeArray -> CatchableType -> TypeDescriptor."""
    cta = dword(hproc, throw_info + 12)
    n = dword(hproc, cta) if cta else None
    out = []
    for i in range(min(n or 0, 8)):
        ct = dword(hproc, cta + 4 + 4 * i)
        td = dword(hproc, ct + 4) if ct else None
        name = peek_string(hproc, td + 8, 160) if td else None
        out.append(name or '?')
    return out


class Point:
    def __init__(self, spec, kind, limit):
        self.spec, self.kind, self.limit, self.hits, self.saved = spec, kind, limit, 0, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--exe', default='C:/fnv-toolchain/link/FalloutNV_relink.exe')
    ap.add_argument('--game', default='E:/SteamLibrary/steamapps/common/Fallout New Vegas')
    ap.add_argument('--seconds', type=float, default=90)
    ap.add_argument('--out', default=os.path.join(ROOT, 'tools', 'out', 'launch.json'))
    ap.add_argument('--backup-dir', default='C:/fnv-toolchain/link/prefs_backup',
                    help='where the settings are copied before the run (outside the repository)')
    ap.add_argument('--break', dest='breaks', action='append', default=[], metavar='SPEC',
                    help='stop when SPEC is reached (repeatable; always also: %s)' % ', '.join(BREAK_DEFAULT))
    ap.add_argument('--trace', action='append', default=[], metavar='SPEC', help='record each time SPEC is reached')
    ap.add_argument('--trace-ret', action='append', default=[], metavar='SPEC', help='the same, with the return value')
    ap.add_argument('--hits', type=int, default=8, help='records per trace point before it is removed')
    ap.add_argument('--dump', action='append', default=[], metavar='SPEC[:N]', help='bytes read at every record')
    ap.add_argument('--watch', metavar='ADDR[:LEN]', help='a hardware write watchpoint: every write to these 1, 2 or 4 '
                    'bytes (a runtime address) is recorded, with the writer')
    ap.add_argument('--watch-arm', metavar='POINT,DUMP,OFF[,LEN[,HEX@AT]]',
                    help='arm the watchpoint inside the run: the first time trace point POINT records dump DUMP (both '
                         'given with --trace and --dump) whose bytes at AT are HEX, watch LEN bytes at its address + OFF')
    ap.add_argument('--windowed', action='store_true',
                    help="run the game in a window (bFull Screen=0 in FalloutPrefs.ini for this run only; your file "
                         "is put back from the backup afterwards) and take --shot pictures of its window")
    ap.add_argument('--shot', type=float, action='append', default=[], metavar='SECONDS',
                    help='a picture of the screen this many seconds into the run (C:/fnv-toolchain/link/shots)')
    ap.add_argument('--entry', type=lambda s: int(s, 0), default=STEAM_REAL_ENTRY,
                    help='real entry point of an image whose header entry is outside .text (the Steam stub)')
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)
    relink = os.path.exists(os.path.splitext(exe)[0] + '.map')
    syms = Symbols(exe, relink)
    sys.path.insert(0, HERE)
    from pe_info import Image
    img = Image(exe)
    sec = next((s for s in img.sections if s['name'] == '.text'), None)
    text = (img.base + sec['rva'], img.base + sec['rva'] + sec['vsize'])
    if not text[0] <= int(img.optional_header['entry_point'], 16) < text[1]:
        exe = real_entry_copy(exe, img, args.entry)
        img = Image(exe)
    syms.lo, syms.hi = img.base, img.base + int(img.optional_header['size_of_image'], 16)
    points, unresolved = {}, {}
    for kind, specs in (('stop', BREAK_DEFAULT + args.breaks), ('trace', args.trace), ('trace-ret', args.trace_ret)):
        for spec in specs:
            a, how = syms.resolve(spec)
            if a is None:
                if spec not in BREAK_DEFAULT or relink:
                    unresolved[spec] = how
                continue
            points[a] = Point(spec, kind, args.hits)
    dumps = {}
    for d in args.dump:
        spec, _, n = d.partition(':')
        m = re.match(r'^@(e[a-d]x|e[sd]i|e[sb]p)([+-]0x[0-9a-fA-F]+|[+-][0-9]+)?$', spec, re.I)
        if m:
            dumps[spec] = ((m.group(1).capitalize(), int(m.group(2) or '0', 0), None), int(n, 0) if n else 16)
            continue
        m = re.match(r'^@\[(e[a-d]x|e[sd]i|e[sb]p)([+-]0x[0-9a-fA-F]+|[+-][0-9]+)?\]([+-]0x[0-9a-fA-F]+|[+-][0-9]+)?$',
                     spec, re.I)
        if m:
            dumps[spec] = ((m.group(1).capitalize(), int(m.group(2) or '0', 0), int(m.group(3) or '0', 0)),
                           int(n, 0) if n else 16)
            continue
        a, how = syms.resolve(spec)
        if a is None:
            unresolved[d] = how
        else:
            dumps[spec] = (a, int(n, 0) if n else 16)
    for spec, how in unresolved.items():
        print('not placed: %s (%s)' % (spec, how))
    prefs = prefs_folder()
    before = prefs_digest(prefs)
    backup = None
    if before:
        backup = os.path.join(args.backup_dir, time.strftime('%Y%m%d-%H%M%S'))
        os.makedirs(backup, exist_ok=True)
        for name in before:
            shutil.copy2(os.path.join(prefs, name), backup)
    windowed = None
    if args.windowed and backup and 'FalloutPrefs.ini' in before:
        windowed = os.path.join(prefs, 'FalloutPrefs.ini')
        import atexit
        atexit.register(shutil.copy2, os.path.join(backup, 'FalloutPrefs.ini'), windowed)   # also if the run fails
        with open(windowed, 'rb') as f:
            text = f.read()
        with open(windowed, 'wb') as f:
            f.write(re.sub(rb'(?im)^(bFull Screen\s*=\s*)1', rb'\g<1>0', text))
    game_exes = {n.lower() for n in os.listdir(args.game) if n.lower().endswith('.exe')}
    running_before = set(processes(game_exes))
    k32.SetErrorMode(0x0001 | 0x0002 | 0x8000)       # no critical-error, GP-fault or open-file dialogs (inherited)
    env = dict(os.environ, SteamAppId='22380', SteamGameId='22380')
    block = ''.join('%s=%s\0' % kv for kv in sorted(env.items())) + '\0'
    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer('"%s"' % exe)
    if not k32.CreateProcessW(exe, cmd, None, None, False, DEBUG_ONLY_THIS_PROCESS | CREATE_UNICODE_ENVIRONMENT,
                              ctypes.create_unicode_buffer(block), args.game, ctypes.byref(si), ctypes.byref(pi)):
        raise SystemExit('CreateProcess failed: %d' % ctypes.get_last_error())
    t0 = time.time()
    events, dlls, strings, records = [], [], [], []
    outcome = None
    loader_breaks = set(BREAKPOINTS)
    pending = {}                         # thread -> point address to write back after its single step
    armed = []
    throws = 0
    watch = None
    if args.watch:
        a, _, n = args.watch.partition(':')
        watch = [int(a, 16), {1: 0, 2: 1, 4: 3}[int(n or '4', 0)], [0]]
    arming = None
    if args.watch_arm:
        f = args.watch_arm.split(',')
        hexpat, _, at = (f[4] if len(f) > 4 else '').partition('@')
        arming = dict(point=f[0], dump=f[1], off=int(f[2], 0), size={1: 0, 2: 1, 4: 3}[int(f[3], 0) if len(f) > 3 else 4],
                      pattern=bytes.fromhex(hexpat), at=int(at or '0', 0))
    threads = set()                      # live threads: a watchpoint is a debug register of each

    def set_watch(t):
        """Debug register 0 on thread t: break after any write to the watched bytes."""
        ctx = get_context(t, WOW64_CONTEXT_DEBUG_REGISTERS)
        if ctx:
            ctx.Dr[0] = watch[0]
            ctx.Dr[5] = 0x1 | (0x1 << 16) | (watch[1] << 18)     # Dr7: L0, break on write, length
            set_context(t, ctx)

    def arm():
        for a, p in points.items():
            p.saved = (read(pi.hProcess, a, 1) or b'\0')[0]
            if write_byte(pi.hProcess, a, 0xcc):
                armed.append(p.spec)

    def rewind(tid, a, step):
        """Put the original byte back at a, run the thread from a again (one instruction when step)."""
        p = points[a]
        write_byte(pi.hProcess, a, p.saved)
        ctx = get_context(tid)
        if ctx:
            if ctx.Eip == a + 1:
                ctx.Eip = a
            if step:
                ctx.EFlags |= 0x100
            set_context(tid, ctx)

    ev = DEBUG_EVENT()
    shots, shots_due = [], sorted(args.shot)
    try:
        while time.time() - t0 < args.seconds:
            if shots_due and time.time() - t0 >= shots_due[0]:
                when = shots_due.pop(0)
                shots.append(screenshot(os.path.join('C:/fnv-toolchain/link/shots', '%s_%03ds.png' % (
                    time.strftime('%Y%m%d-%H%M%S'), when)), hwnd=game_window(pi.dwProcessId) if windowed else None))
            if not k32.WaitForDebugEvent(ctypes.byref(ev), 500):
                continue
            status = DBG_CONTINUE
            code = ev.dwDebugEventCode
            tid = ev.dwThreadId
            if code == CREATE_PROCESS_DEBUG_EVENT:
                if ev.u.CreateProcessInfo.hFile:
                    k32.CloseHandle(ev.u.CreateProcessInfo.hFile)
                if (ev.u.CreateProcessInfo.lpBaseOfImage or img.base) != img.base:
                    raise SystemExit('the image did not load at its base')
                arm()
                threads.add(tid)
                if watch:
                    set_watch(tid)
            elif code == CREATE_THREAD_DEBUG_EVENT:
                threads.add(tid)
                if watch:
                    set_watch(tid)
            elif code == EXIT_THREAD_DEBUG_EVENT:
                threads.discard(tid)
            elif code == LOAD_DLL_DEBUG_EVENT:
                info = ev.u.LoadDll
                ptr = read(pi.hProcess, info.lpImageName, 8)
                name = ''
                if ptr:
                    p = int.from_bytes(ptr, 'little')
                    raw = read(pi.hProcess, p, 520)
                    name = raw.decode('utf-16-le' if info.fUnicode else 'latin-1', 'replace').split('\0')[0]
                dlls.append(dict(base='0x%08x' % (info.lpBaseOfDll or 0), name=os.path.basename(name)))
                if info.hFile:
                    k32.CloseHandle(info.hFile)
            elif code == OUTPUT_DEBUG_STRING_EVENT and len(strings) < 200:
                info = ev.u.DebugString
                raw = read(pi.hProcess, info.lpDebugStringData, min(info.nDebugStringLength * (2 if info.fUnicode else 1), 1024))
                strings.append(raw.decode('utf-16-le' if info.fUnicode else 'latin-1', 'replace').rstrip('\0\r\n'))
            elif code == EXCEPTION_DEBUG_EVENT:
                rec = ev.u.Exception.ExceptionRecord
                first = bool(ev.u.Exception.dwFirstChance)
                exc = rec.ExceptionCode
                addr = rec.ExceptionAddress or 0
                t = round(time.time() - t0, 2)
                if exc in BREAKPOINTS and addr in points and points[addr].saved is not None:
                    p = points[addr]
                    ctx = get_context(tid)
                    if p.kind == 'stop':
                        outcome = dict(kind='breakpoint', function=p.spec, t=t, address='0x%08x' % addr, thread=tid,
                                       thread_state=snapshot(pi.hProcess, ctx, syms, text, dumps, chain=24))
                        break
                    if p.kind == 'return':
                        records.append(dict(t=t, point=p.spec, thread=tid, returned='0x%08x' % ctx.Eax,
                                            pointed=describe(pi.hProcess, ctx.Eax)))
                        print('%6.2f %s -> 0x%08x %s' % (t, p.spec, ctx.Eax, records[-1]['pointed'] or ''))
                        rewind(tid, addr, False)
                        del points[addr]
                    else:
                        p.hits += 1
                        r = dict(t=t, point=p.spec, hit=p.hits, thread=tid,
                                 **snapshot(pi.hProcess, ctx, syms, text, dumps, chain=6))
                        records.append(r)
                        if arming and p.spec == arming['point'] and arming['dump'] in r.get('dumps', {}):
                            dm = r['dumps'][arming['dump']]
                            raw = bytes.fromhex(dm['bytes'])
                            if raw[arming['at']:arming['at'] + len(arming['pattern'])] == arming['pattern']:
                                watch = [int(dm['address'], 16) + arming['off'], arming['size'], [0]]
                                for th in threads:
                                    set_watch(th)
                                events.append(dict(t=t, code='-', name='watchpoint armed at 0x%08x' % watch[0],
                                                   address=dm['address']))
                                print('%6.2f watchpoint armed at 0x%08x' % (t, watch[0]))
                                arming = None
                        print('%6.2f %s #%d thread %d from %s: %s' % (
                            t, p.spec, p.hits, tid, r['caller'],
                            '; '.join('%s %s' % kv for kv in r['pointed'].items())[:300]))
                        ret = int(r['stack'][0], 16)
                        if p.kind == 'trace-ret' and ret not in points:
                            q = Point(p.spec + ' returns', 'return', 1)
                            q.saved = (read(pi.hProcess, ret, 1) or b'\0')[0]
                            if write_byte(pi.hProcess, ret, 0xcc):
                                points[ret] = q
                        again = p.hits < p.limit
                        rewind(tid, addr, again)
                        if again:
                            pending[tid] = addr
                        else:
                            p.saved = None
                elif exc in SINGLE_STEPS and tid in pending:
                    a = pending.pop(tid)
                    if a in points and points[a].saved is not None:
                        write_byte(pi.hProcess, a, 0xcc)
                elif exc in SINGLE_STEPS and watch and (get_context(tid, WOW64_CONTEXT_DEBUG_REGISTERS) or
                                                         WOW64_CONTEXT()).Dr[4] & 1:
                    ctx = get_context(tid)
                    watch[2][0] += 1
                    if watch[2][0] <= args.hits:
                        r = dict(t=t, point='watch 0x%08x' % watch[0], hit=watch[2][0], thread=tid,
                                 value=read(pi.hProcess, watch[0], 4).hex(),
                                 **snapshot(pi.hProcess, ctx, syms, text, dumps, chain=8))
                        records.append(r)
                        print('%6.2f watch #%d thread %d: %s now %s, written by %s' % (
                            t, watch[2][0], tid, '0x%08x' % watch[0], r['value'], r['eip']))
                    dr = get_context(tid, WOW64_CONTEXT_DEBUG_REGISTERS)
                    if dr:
                        dr.Dr[4] = 0
                        set_context(tid, dr)
                elif exc in loader_breaks:        # the loader's breakpoints (64-bit, then WOW64's for 32-bit code)
                    loader_breaks.discard(exc)
                    events.append(dict(t=t, code='0x%08x' % exc, name='loader breakpoint', address='0x%08x' % addr))
                    if watch and exc == 0x4000001F:     # the 32-bit context exists now: set it (again) there
                        set_watch(tid)
                else:
                    e = dict(t=t, code='0x%08x' % exc, name=NAMES.get(exc, ''),
                             address='0x%08x' % addr, first_chance=first, thread=tid,
                             where=syms.name(addr) if addr < 0x80000000 else None,
                             info=['0x%x' % rec.ExceptionInformation[i] for i in range(min(rec.NumberParameters, 4))])
                    if exc == 0xE06D7363 and rec.NumberParameters >= 3:   # a C++ throw: what it throws
                        e['thrown'] = thrown_types(pi.hProcess, rec.ExceptionInformation[2])
                        e['object'] = describe(pi.hProcess, rec.ExceptionInformation[1])
                        throws += 1
                    if exc != 0x406D1388 and len(events) < 20 and (exc != 0xE06D7363 or throws <= 8):
                        ctx = get_context(tid)
                        if ctx:
                            e['thread_state'] = snapshot(pi.hProcess, ctx, syms, text, dumps, chain=24)
                    if len(events) < 400:
                        events.append(e)
                    if not first:
                        outcome = dict(kind='unhandled exception', **e)
                        break
                    status = DBG_EXCEPTION_NOT_HANDLED
            elif code == EXIT_PROCESS_DEBUG_EVENT:
                outcome = dict(kind='process exited', exit_code='0x%08x' % ev.u.ExitProcess.dwExitCode,
                               t=round(time.time() - t0, 2))
                k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE)
                break
            k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status)
        else:
            outcome = dict(kind='still running at the time limit', t=round(time.time() - t0, 2))
    finally:
        k32.TerminateProcess(pi.hProcess, 1)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
    time.sleep(3)                       # a program the game asked Steam or the shell to start appears a moment later
    started = {pid: n for pid, n in processes(game_exes).items() if pid not in running_before}
    for pid in started:
        h = k32.OpenProcess(0x0001, False, pid)      # PROCESS_TERMINATE
        if h:
            k32.TerminateProcess(h, 1)
            k32.CloseHandle(h)
    if windowed:                        # your settings as they were before the run
        shutil.copy2(os.path.join(backup, 'FalloutPrefs.ini'), windowed)
    after = prefs_digest(prefs)
    changed = sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))
    report = dict(note='tools/launch_probe.py: one run of the relinked executable under a minimal debugger. Addresses, '
                       'names and strings only; gitignored.', exe=exe, game=args.game, outcome=outcome,
                  prefs_backup=backup, prefs_changed=changed, started_and_closed=sorted(started.values()),
                  points_armed=armed, points_not_placed=unresolved, records=records[:20000], screenshots=shots,
                  exceptions=events[:200],
                  dlls=dlls, debug_strings=strings[:200])
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1)
    o = dict(outcome or {})
    ts = o.pop('thread_state', None)
    print(json.dumps(o))
    if ts:
        print('at %s; caller %s' % (ts['eip'], ts['caller']))
        for k, v in ts['pointed'].items():
            print('  %s -> %s' % (k, v[:200]))
        for k, v in ts.get('dumps', {}).items():
            print('  dump %s @%s: %s %s' % (k, v['address'], v['bytes'][:64], v['strings']))
        for c in ts.get('chain', [])[:12]:
            print('  %s %s' % (c['stack'], c['symbol']))
    for sh in shots:
        print('screenshot %s' % sh)
    print('%d exceptions, %d records, %d DLLs, %d debug strings; wrote %s' % (
        len(report['exceptions']), len(records), len(dlls), len(strings), args.out))
    print('settings changed: %s (backup in %s); game programs the run started, closed: %s' % (
        ', '.join(changed) or 'none', backup, ', '.join(sorted(started.values())) or 'none'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
