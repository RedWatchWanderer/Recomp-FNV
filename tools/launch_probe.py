#!/usr/bin/env python3
"""Plan A2.1/A3: start the relinked executable once under a minimal debugger and record how far it gets.

It runs C:/fnv-toolchain/link/FalloutNV_relink.exe from where it is, with your game folder as the working directory
(the game finds Data\\ and its DLLs there; nothing is copied anywhere), SteamAppId set so steam_api initialises
without a steam_appid.txt, and Windows' crash dialogs off. Every exception is recorded with its address and the
symbol of the link map that holds it (a name the decomp gives, an island _fnv_code_<original address>, a runtime
function); the first unhandled one (second chance) ends the run, as does process exit or the time limit. The
process is always terminated at the end. Results go to tools/out/launch.json (addresses and names only).

Some exits raise no exception: the runtime's invalid-parameter handler (_invoke_watson, exit code 0xC0000417) and
fatal runtime errors (_amsg_exit) end the process directly. So an INT3 is written at each --break function of the map
(by default those and ___crtExitProcess, which every runtime exit goes through); reaching one ends the run with the
registers and the call chain at that point.

The game writes your settings (Documents\\My Games\\FalloutNV\\*.ini) and can start other programs (its launcher). A
relink with a bug could write wrong settings, so every .ini there is copied to --backup-dir/<time>/ (by default under
C:/fnv-toolchain/link/prefs_backup) before the run and the report names any that changed; a game program (an .exe of
the game folder) that the run started is closed at the end and named in the report.

usage: python tools/launch_probe.py [--exe C:/fnv-toolchain/link/FalloutNV_relink.exe]
           [--game "E:/SteamLibrary/steamapps/common/Fallout New Vegas"] [--seconds 90] [--break NAME ...]
"""
import argparse
import bisect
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
k32 = ctypes.WinDLL('kernel32', use_last_error=True)

DEBUG_ONLY_THIS_PROCESS = 0x2
CREATE_UNICODE_ENVIRONMENT = 0x400
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_DEBUG_EVENT, CREATE_PROCESS_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT = 1, 3, 5
LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT = 6, 8
BREAKPOINTS = (0x80000003, 0x4000001F)           # int3, and WOW64's int3 of a 32-bit process
NAMES = {0xC0000005: 'access violation', 0x80000003: 'breakpoint', 0x4000001F: 'breakpoint (WOW64)',
         0xE06D7363: 'C++ exception', 0xC000001D: 'illegal instruction', 0xC0000094: 'integer divide by zero',
         0xC00000FD: 'stack overflow', 0xC0000409: 'stack buffer overrun (/GS)', 0x406D1388: 'thread name',
         0xC0000135: 'DLL not found', 0xC0000139: 'entry point not found', 0x80000004: 'single step'}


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
    """The register state of a 32-bit thread (Wow64GetThreadContext)."""
    _fields_ = [('ContextFlags', wt.DWORD), ('Dr', wt.DWORD * 6), ('FloatSave', ctypes.c_byte * 112),
                ('SegGs', wt.DWORD), ('SegFs', wt.DWORD), ('SegEs', wt.DWORD), ('SegDs', wt.DWORD),
                ('Edi', wt.DWORD), ('Esi', wt.DWORD), ('Ebx', wt.DWORD), ('Edx', wt.DWORD), ('Ecx', wt.DWORD),
                ('Eax', wt.DWORD), ('Ebp', wt.DWORD), ('Eip', wt.DWORD), ('SegCs', wt.DWORD), ('EFlags', wt.DWORD),
                ('Esp', wt.DWORD), ('SegSs', wt.DWORD), ('ExtendedRegisters', ctypes.c_byte * 512)]


WOW64_CONTEXT_CONTROL_INTEGER = 0x00010003
THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION = 0x0008, 0x0040
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.Wow64GetThreadContext.argtypes = [wt.HANDLE, ctypes.POINTER(WOW64_CONTEXT)]


def thread_state(hproc, tid, syms, text):
    """Registers of a stopped thread and the code addresses on its stack (return addresses, mostly): a call chain."""
    h = k32.OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, False, tid)
    if not h:
        return None
    try:
        ctx = WOW64_CONTEXT()
        ctx.ContextFlags = WOW64_CONTEXT_CONTROL_INTEGER
        if not k32.Wow64GetThreadContext(h, ctypes.byref(ctx)):
            return None
    finally:
        k32.CloseHandle(h)
    regs = {r: '0x%08x' % getattr(ctx, r) for r in ('Eip', 'Esp', 'Ebp', 'Eax', 'Ebx', 'Ecx', 'Edx', 'Esi', 'Edi')}
    raw = read(hproc, ctx.Esp, 4 * 256)
    chain = []
    for i in range(0, len(raw) - 3, 4):
        v = int.from_bytes(raw[i:i + 4], 'little')
        if text[0] <= v < text[1]:
            w = syms.at(v)
            chain.append(dict(stack='esp+0x%x' % i, address='0x%08x' % v,
                              symbol=('%s+0x%x' % (w['symbol'], w['offset'])) if w else None,
                              object=w['object'] if w else None))
            if len(chain) >= 24:
                break
    words = ['0x%08x' % int.from_bytes(raw[i:i + 4], 'little') for i in range(0, min(len(raw), 4 * 64) - 3, 4)]
    return dict(registers=regs, eip_symbol=syms.at(ctx.Eip), stack_code_addresses=chain, stack=words)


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


def write_int3(hproc, addr):
    """An INT3 at addr in the debuggee's code (made writable for the write); True when it is there."""
    old = wt.DWORD()
    if not k32.VirtualProtectEx(hproc, ctypes.c_void_p(addr), 1, 0x40, ctypes.byref(old)):   # PAGE_EXECUTE_READWRITE
        return False
    done = ctypes.c_size_t()
    int3 = ctypes.c_char_p(bytes([0xcc]))
    ok = k32.WriteProcessMemory(hproc, ctypes.c_void_p(addr), int3, 1, ctypes.byref(done))
    k32.VirtualProtectEx(hproc, ctypes.c_void_p(addr), 1, old.value, ctypes.byref(old))
    k32.FlushInstructionCache(hproc, ctypes.c_void_p(addr), 1)
    return bool(ok) and done.value == 1


def read(hproc, addr, n):
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t()
    if not addr or not k32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        return b''
    return buf.raw[:got.value]


class MapSymbols:
    """Public and static symbols of the link map, by address."""
    LINE = re.compile(r'^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:f\s+)?(?:i\s+)?(\S+)\s*$', re.I)

    def __init__(self, path):
        rows = []
        if os.path.exists(path):
            with open(path, encoding='latin-1') as f:
                for line in f:
                    m = self.LINE.match(line)
                    if m and int(m.group(2), 16):
                        rows.append((int(m.group(2), 16), m.group(1), m.group(3)))
        rows.sort()
        self.rows = rows
        self.starts = [r[0] for r in rows]

    def at(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        if i < 0:
            return None
        addr, name, obj = self.rows[i]
        return dict(symbol=name, offset=a - addr, object=obj)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--exe', default='C:/fnv-toolchain/link/FalloutNV_relink.exe')
    ap.add_argument('--game', default='E:/SteamLibrary/steamapps/common/Fallout New Vegas')
    ap.add_argument('--seconds', type=float, default=90)
    ap.add_argument('--out', default=os.path.join(ROOT, 'tools', 'out', 'launch.json'))
    ap.add_argument('--backup-dir', default='C:/fnv-toolchain/link/prefs_backup',
                    help='where the settings are copied before the run (outside the repository)')
    ap.add_argument('--break', dest='breaks', action='append', metavar='NAME',
                    help='stop at this function of the map (repeatable; default: %s)' % ', '.join(BREAK_DEFAULT))
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)
    syms = MapSymbols(os.path.splitext(exe)[0] + '.map')
    text = (min((a for a, n, o in syms.rows), default=0), max((a for a, n, o in syms.rows), default=0))
    sys.path.insert(0, HERE)
    from pe_info import Image
    img = Image(exe)
    sec = next((s for s in img.sections if s['name'] == '.text'), None)
    if sec:
        text = (img.base + sec['rva'], img.base + sec['rva'] + sec['vsize'])
    prefs = prefs_folder()
    before = prefs_digest(prefs)
    backup = None
    if before:
        backup = os.path.join(args.backup_dir, time.strftime('%Y%m%d-%H%M%S'))
        os.makedirs(backup, exist_ok=True)
        for name in before:
            shutil.copy2(os.path.join(prefs, name), backup)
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
    events, dlls, strings = [], [], []
    outcome = None
    loader_breaks = set(BREAKPOINTS)
    by_name = {}
    for a, n, o in syms.rows:
        by_name.setdefault(n, a)
    wanted = {n: by_name[n] for n in (args.breaks or BREAK_DEFAULT) if n in by_name}
    breaks = {}                         # address in the process -> name
    ev = DEBUG_EVENT()
    try:
        while time.time() - t0 < args.seconds:
            if not k32.WaitForDebugEvent(ctypes.byref(ev), 500):
                continue
            status = DBG_CONTINUE
            code = ev.dwDebugEventCode
            if code == CREATE_PROCESS_DEBUG_EVENT:
                if ev.u.CreateProcessInfo.hFile:
                    k32.CloseHandle(ev.u.CreateProcessInfo.hFile)
                delta = (ev.u.CreateProcessInfo.lpBaseOfImage or img.base) - img.base
                for n, a in wanted.items():
                    if write_int3(pi.hProcess, a + delta):
                        breaks[a + delta] = n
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
                if exc in BREAKPOINTS and addr in breaks:     # one of ours: where the run was to be stopped
                    outcome = dict(kind='breakpoint', function=breaks[addr], t=round(time.time() - t0, 2),
                                   address='0x%08x' % addr, thread=ev.dwThreadId,
                                   thread_state=thread_state(pi.hProcess, ev.dwThreadId, syms, text))
                    break
                if exc in loader_breaks:        # the loader's breakpoints (64-bit, then WOW64's for 32-bit code)
                    loader_breaks.discard(exc)
                    events.append(dict(t=round(time.time() - t0, 2), code='0x%08x' % exc, name='loader breakpoint',
                                       address='0x%08x' % addr))
                else:
                    e = dict(t=round(time.time() - t0, 2), code='0x%08x' % exc, name=NAMES.get(exc, ''),
                             address='0x%08x' % addr, first_chance=first, thread=ev.dwThreadId,
                             where=syms.at(addr) if addr < 0x80000000 else None,
                             info=['0x%x' % rec.ExceptionInformation[i] for i in range(min(rec.NumberParameters, 4))])
                    if exc not in (0xE06D7363, 0x406D1388) and len(events) < 20:   # not C++ throws, thread names
                        e['thread_state'] = thread_state(pi.hProcess, ev.dwThreadId, syms, text)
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
    after = prefs_digest(prefs)
    changed = sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))
    report = dict(note='tools/launch_probe.py: one run of the relinked executable under a minimal debugger. Addresses '
                       'and names only; gitignored.', exe=exe, game=args.game, outcome=outcome,
                  prefs_backup=backup, prefs_changed=changed, started_and_closed=sorted(started.values()),
                  exceptions=[e for e in events if e.get('name') != 'loader breakpoint'][:200],
                  breakpoints=sorted(breaks.values()), dlls=dlls, debug_strings=strings[:200])
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1)
    print(json.dumps(outcome, indent=1))
    print('%d exceptions, %d DLLs, %d debug strings; wrote %s' % (len(report['exceptions']), len(dlls), len(strings),
                                                                   args.out))
    print('settings changed: %s (backup in %s); game programs the run started, closed: %s' % (
        ', '.join(changed) or 'none', backup, ', '.join(sorted(started.values())) or 'none'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
