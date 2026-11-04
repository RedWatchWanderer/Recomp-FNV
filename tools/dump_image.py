#!/usr/bin/env python3
"""Capture the plain code of your own Fallout: New Vegas from the running game.

Why this exists: the Steam build of FalloutNV.exe 1.4.0.525 keeps its code section (.text) encrypted on disk. A
stub in the extra `.bind` section decrypts it in memory on every launch, after checking in with Steam, and only
then jumps to the real entry point. Every other section (.rdata, .data, .rsrc, ...) is plain on disk, which you
can see from their entropy. So fnv_decomp's fingerprint check fails on the installed file (0 of 16 probes), and the
smallest faithful fix is: your file, with the .text bytes replaced by what the live process holds once the stub
has finished.

What it does (reads only; nothing in the game folder or the process is modified):
  1. parses the installed exe with fnv_decomp's own PE reader (tools/compare.py), so section mapping is the
     matcher's;
  2. waits until a FalloutNV.exe whose image path is that file is running (launch it through Steam; the main
     menu is far enough);
  3. reads fnv_decomp's 16 fingerprint probes from the process until at least 12 match, which proves the stub
     has decrypted .text - before that point it would copy ciphertext;
  4. reads the whole .text section (SizeOfRawData bytes at its virtual address), splices it into a copy of the
     file, writes that copy OUTSIDE the project tree, and re-runs the fingerprint check on the written file.

The output is a copy of your own game executable: keep it out of every repository and never share it. This tool
refuses to write inside the fnv-spellcraft tree, and the project's .gitignore excludes *.exe anyway.

usage: python tools/dump_image.py [--game "E:/SteamLibrary/steamapps/common/Fallout New Vegas/FalloutNV.exe"]
                                  [--out C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe]
                                  [--wait SECONDS] [--decrypt-wait SECONDS]
Exit codes: 0 written and the fingerprint check passes; 2 could not (no process in time, relocated image,
unreadable memory, or the written file still fails the check); 1 argument/environment error.
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
DECOMP = PROJECT / 'fnv_decomp'
sys.path.insert(0, str(DECOMP / 'tools'))
from compare import Pe  # noqa: E402  (the matcher's PE reader: same section mapping as build_and_match.py)

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')

NEED = 12  # of 16 probes, as in build_and_match.py

# --- Win32 ---------------------------------------------------------------------------------------------------------
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPMODULE = 0x8
TH32CS_SNAPMODULE32 = 0x10
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_BAD_LENGTH, ERROR_PARTIAL_COPY = 24, 299


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD),
                ('th32DefaultHeapID', ctypes.c_size_t), ('th32ModuleID', wt.DWORD), ('cntThreads', wt.DWORD),
                ('th32ParentProcessID', wt.DWORD), ('pcPriClassBase', ctypes.c_long), ('dwFlags', wt.DWORD),
                ('szExeFile', wt.WCHAR * 260)]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('th32ModuleID', wt.DWORD), ('th32ProcessID', wt.DWORD),
                ('GlblcntUsage', wt.DWORD), ('ProccntUsage', wt.DWORD), ('modBaseAddr', ctypes.c_void_p),
                ('modBaseSize', wt.DWORD), ('hModule', ctypes.c_void_p), ('szModule', wt.WCHAR * 256),
                ('szExePath', wt.WCHAR * 260)]


k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
for name, entry in (('Process32FirstW', PROCESSENTRY32W), ('Process32NextW', PROCESSENTRY32W),
                    ('Module32FirstW', MODULEENTRY32W), ('Module32NextW', MODULEENTRY32W)):
    getattr(k32, name).argtypes = [ctypes.c_void_p, ctypes.POINTER(entry)]
    getattr(k32, name).restype = wt.BOOL
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype = ctypes.c_void_p
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
k32.QueryFullProcessImageNameW.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wt.BOOL


def same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def image_path(pid):
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wt.DWORD(len(buf))
        return buf.value if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else None
    finally:
        k32.CloseHandle(h)


def find_game(exe):
    """PID of a running process whose image is exactly `exe`, else None."""
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        raise OSError(ctypes.get_last_error(), 'CreateToolhelp32Snapshot(processes)')
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            if e.szExeFile.lower() == exe.name.lower():
                path = image_path(e.th32ProcessID)
                if path and same_file(path, exe):
                    return e.th32ProcessID
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return None


def main_module(pid, exe, tries=40):
    """(base address, size) of the game's main module. The module list is briefly unavailable while a process
    is still starting (ERROR_PARTIAL_COPY / ERROR_BAD_LENGTH), so retry."""
    for _ in range(tries):
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        if snap == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            if err in (ERROR_BAD_LENGTH, ERROR_PARTIAL_COPY):
                time.sleep(0.25)
                continue
            raise OSError(err, 'CreateToolhelp32Snapshot(modules)')
        try:
            m = MODULEENTRY32W()
            m.dwSize = ctypes.sizeof(m)
            ok = k32.Module32FirstW(snap, ctypes.byref(m))
            while ok:
                if same_file(m.szExePath, exe):
                    return m.modBaseAddr, m.modBaseSize
                ok = k32.Module32NextW(snap, ctypes.byref(m))
        finally:
            k32.CloseHandle(snap)
        time.sleep(0.25)
    raise RuntimeError('main module of pid %d not found' % pid)


def read_memory(h, address, size):
    """Read `size` bytes at `address`. Falls back to page-sized reads so one unreadable page does not sink the
    whole section; returns (bytes, number of bytes that could not be read and were zero-filled)."""
    out = bytearray(size)
    got = ctypes.c_size_t()
    buf = (ctypes.c_char * size).from_buffer(out)
    if k32.ReadProcessMemory(h, address, buf, size, ctypes.byref(got)) and got.value == size:
        return bytes(out), 0
    missing = 0
    page = 0x1000
    for off in range(0, size, page):
        n = min(page, size - off)
        chunk = (ctypes.c_char * n).from_buffer(out, off)
        if not (k32.ReadProcessMemory(h, address + off, chunk, n, ctypes.byref(got)) and got.value == n):
            ctypes.memset(chunk, 0, n)
            missing += n
    return bytes(out), missing


def probes():
    spec = json.loads((DECOMP / 'build/image_check.json').read_text())
    return spec['release'], [(int(a, 16), s, d) for a, s, d in spec['probes']]


def count_matches(reader, checks):
    ok = 0
    for address, size, digest in checks:
        try:
            ok += hashlib.sha256(reader(address, size)).hexdigest() == digest
        except (ValueError, OSError):
            pass
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--game', default=r'E:\SteamLibrary\steamapps\common\Fallout New Vegas\FalloutNV.exe')
    ap.add_argument('--out', default=TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe')
    ap.add_argument('--wait', type=float, default=1800, help='seconds to wait for the game to be running')
    ap.add_argument('--decrypt-wait', type=float, default=180, help='seconds to wait for .text to be decrypted')
    ap.add_argument('--sections', default='.text', help='comma-separated sections to take from memory')
    args = ap.parse_args()
    if os.name != 'nt':
        sys.exit('dump_image.py: Windows only (reads the live process)')

    exe = Path(args.game).resolve()
    out = Path(args.out).resolve()
    if not exe.is_file():
        sys.exit('dump_image.py: %s not found' % exe)
    if PROJECT in out.parents or out == PROJECT:
        sys.exit('dump_image.py: refusing to write %s inside the project tree (never commit the game)' % out)

    release, checks = probes()
    pe = Pe(exe)
    disk = count_matches(pe.read, checks)
    print('%s: %d of %d fingerprint probes match on disk' % (exe, disk, len(checks)))
    if disk >= NEED:
        print('the installed file is already plain code; copy it yourself if you want it elsewhere - nothing to do')
        return 0
    wanted = [s.strip() for s in args.sections.split(',') if s.strip()]
    targets = [(name, rva, raw_size, raw) for (rva, _, raw_size, raw), name in zip(pe.sections, pe.names) if name in wanted]
    if len(targets) != len(wanted):
        sys.exit('dump_image.py: sections %s not all present (file has %s)' % (wanted, pe.names))

    # 2. wait for the game
    print('waiting up to %.0f s for %s to be running - launch the game through Steam and reach the main menu'
          % (args.wait, exe.name), flush=True)
    deadline = time.time() + args.wait
    pid = find_game(exe)
    while pid is None and time.time() < deadline:
        time.sleep(1.0)
        pid = find_game(exe)
    if pid is None:
        print('no running %s within the wait; nothing written' % exe.name)
        return 2
    print('found pid %d' % pid, flush=True)

    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        sys.exit('dump_image.py: OpenProcess failed (error %d)' % ctypes.get_last_error())
    try:
        base, size = main_module(pid, exe)
        print('main module at 0x%08x (%d bytes mapped)' % (base, size))
        if base != pe.base:
            print('the image is loaded at 0x%08x, not its preferred base 0x%08x: a dump would carry relocated '
                  'pointers. Nothing written.' % (base, pe.base))
            return 2

        def live(address, n):
            data, missing = read_memory(h, address, n)
            if missing:
                raise OSError('unreadable')
            return data

        # 3. wait for the stub to decrypt .text
        print('waiting up to %.0f s for the code to be decrypted in memory' % args.decrypt_wait, flush=True)
        deadline = time.time() + args.decrypt_wait
        ok = count_matches(live, checks)
        while ok < NEED and time.time() < deadline:
            time.sleep(0.5)
            if find_game(exe) != pid:
                print('the game exited before its code was decrypted; nothing written')
                return 2
            ok = count_matches(live, checks)
        print('%d of %d probes match in memory' % (ok, len(checks)))
        if ok < NEED:
            print('the code in memory is not %s; nothing written' % release)
            return 2

        # 4. take the wanted sections from memory, splice into a copy of the file
        data = bytearray(pe.data)
        for name, rva, raw_size, raw in targets:
            mem, missing = read_memory(h, base + rva, raw_size)
            print('%-8s 0x%08x %9d bytes read from memory%s' % (name, base + rva, raw_size,
                                                                ', %d unreadable (zero-filled)' % missing if missing else ''))
            if missing:
                print('an incomplete section is useless for matching; nothing written')
                return 2
            data[raw:raw + raw_size] = mem
    finally:
        k32.CloseHandle(h)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(data))
    written = Pe(out)
    final = count_matches(written.read, checks)
    print('wrote %s (%d bytes, SHA-256 %s)' % (out, len(data), hashlib.sha256(data).hexdigest()))
    print('IMAGE CHECK on the written file: %d of %d probes match -> %s'
          % (final, len(checks), 'OK, usable with build_and_match.py --image' if final >= NEED else 'FAILED'))
    return 0 if final >= NEED else 2


if __name__ == '__main__':
    sys.exit(main())
