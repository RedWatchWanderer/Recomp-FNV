#!/usr/bin/env python3
"""Static check W6 "runtime" (docs/image_diff/spec.md): the two programs' writable data compared at the same moments.

The other seven checks compare what the two files hold. This one runs both programs to the same moments and compares
what they did with it: the original's .data section (initialised data and bss), item by item, against the relink's
storage for each item, field by field, and the saves both write. A static of the right size that is written wrongly,
a flag that is never set, a table filled in another order show up as different values long before they crash.

  python tools/image_diff/runtime.py run --image original --mode p1 --label o1     # stop at InitStartMenu, dump
  python tools/image_diff/runtime.py run --image relink --mode play --label r1      # coc, the boxes, a save
  python tools/image_diff/runtime.py run --image relink --mode owner --label r1 --owner-save NAME.fos
  python tools/image_diff/runtime.py mask --point p1 o1 o2            # the noise mask of two runs of one program
  python tools/image_diff/runtime.py compare                          # original against relink, every point

Moments ("points"), each the same in both programs because it is named by an original address:
  p1  InitStartMenu (0x007cb7d0) entered: start-up done, the main menu about to be built (a stop: the run ends there)
  p2  the first frame (MainLoop's per-frame function 0x0086e650 entered) after the loading menu's destructor
      (0x007887a0) ran: a cell or a save has loaded and the loading screen is gone
  p3  the return of SaveManager's save (0x008503b0, the console's `save NAME`): the file written and closed

Every run goes through tools/launch_probe.py, unchanged, in this process: its main() with a command line, so the backup
of your INIs and saves, the redirected save folder, the digest check and the closing of programs the game started are
the probe's own. Two of its functions are wrapped from here: `run` (to keep its table of trace points, so that a hit
can arm the next point of a chain) and `snapshot` (called at every trace record and stop; at a point of ours it also
reads the image's data sections, the process's memory map and its modules). The probe gains nothing and loses nothing.

Dumps hold bytes of the game: they go to C:/fnv-toolchain/image_diff/runtime/<label>_<image>/ (outside the
repository) and nowhere else. tools/out/image_diff_runtime.json (gitignored) holds addresses, names, offsets and
kinds only, as the spec asks.
"""
import argparse
import bisect
import collections
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import launch_probe as probe            # noqa: E402  (tools/launch_probe.py, used as it is)
from pe_info import Image, imports     # noqa: E402

# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
SNAP = TOOLCHAIN + '/image_diff/snapshot'
RELINK = SNAP + '/FalloutNV_relink.exe'
# The relink runs from the link folder, where the same bytes sit (checked against SNAPSHOT.txt before each run):
# Windows keeps a compatibility layer (HIGHDPIAWARE, HKCU AppCompatFlags\Layers) for that path and for the original's
# _oep.exe, not for the snapshot's. Run from the snapshot's path the relink got DPI virtualisation (another window
# size) and two user32 imports bound through apphelp.dll's shims: the environment, not the link. --image relinkS runs
# the snapshot's own path, for that A/B.
RELINK_RUN = TOOLCHAIN + '/link/FalloutNV_relink.exe'
ORIGINAL = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'
ORIGINAL_RUN = TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain_oep.exe'         # the real entry point (findings 14)
GLOBALS_MAP = SNAP + '/tools_out/link_globals_map.json'
DUMPS = TOOLCHAIN + '/image_diff/runtime'
OUT = os.path.join(ROOT, 'tools', 'out', 'image_diff_runtime.json')
UNITS = os.path.join(ROOT, 'fnv_decomp', 'build', 'units.json')
OWNER_SAVES = probe.OWNER_SAVES_COPY

INIT_START_MENU, FRAME, INIT_LOADING_MENU, LOADING_MENU_DTOR, SAVE, CENTER_ON_CELL = (
    '0x007cb7d0', '0x0086e650', '0x007890e0', '0x007887a0', '0x008503b0', '0x0093db60')
NOTIFY_FORM_CHANGED = '0x0084a690'      # BGSSaveLoadGame::NotifyFormIDChanged(TESForm*, FormChangeMask, bool)
# p2 is a chain: the loading menu built (InitLoadingMenu), then its destructor, then the next frame. The destructor
# alone is no marker: the same function runs when `coc` tears down the main menu, 2 s before the load ends (measured)
LOADED = ('arm', LOADING_MENU_DTOR, ('arm', FRAME, ('dump', 'p2')))
SAVE_NAME = 'fnvw6save'

# The C++ runtime keeps some state at addresses the original's game code also names. The relink's runtime (the stock
# libcpmt) has its own storage for it, so the comparison goes there, not to globals.obj's copy at the original's
# address (which no relink instruction names). Found by pairing the relocated references of the same library code in
# both images (std::_Init_locks's constructor: the original's 0x0126fb30 and 0x0126fb90 are the relink's 0x011541e8 and
# 0x01154248) and by the library's own names in the map (locale0.obj's statics, cout.obj's facet cache).
LIBRARY_BLOCKS = [
    # libcmt (the references of __mtinitlocks/__mtinitlocknum in both images; a reference to _locktable + 0x120 is
    # the loop's end, one past the table, not the variable that follows it)
    (0x011c28a8, 0x011c29c8, 0x011074f8, 'libcmt mlock.obj: _locktable (36 lock pointers and kinds)'),
    (0x012705bc, 0x012705c0, 0x0115398c, 'libcmt: __crtheap (the C runtime\'s heap handle)'),
    (0x012705c0, 0x01270710, 0x01153ce0, 'libcmt mlock.obj: lclcritsects (the preallocated lock CRITICAL_SECTIONs)'),
    (0x0126fb30, 0x0126fb94, 0x011541e8, 'libcpmt xlock.obj: std::_Init_locks lock array and count'),
    (0x0126fb9c, 0x0126fbc0, 0x01154020, 'libcpmt locale0.obj: _Locimp::_Clocptr, locale::id::_Id_cnt, facet ids'),
    (0x011f6d90, 0x011f6d94, 0x011540a8, 'libcpmt cout.obj: _Facetptr<ctype<char> >::_Psave'),
]
LIBRARY_OWNED = [(0x0126fb94, 0x0126fb9c, 'libcpmt statics before _Clocptr: no relink storage identified')]

# The singletons whose heap objects are followed one level (the manager's stretch goal): each heap pointer of the
# item is read 256 bytes deep at the dump (the normal heap gives no allocation size from outside)
POINTEE_ITEMS = [(0x011f8270, 0x878, 's_TaskletManager'), (0x01204410, 0x3390, 'the memory system buffer'),
                 (0x011f6ef0, 0x188, 'the audio manager (sInstance)')]
POINTEE_BYTES = 256

# nvapi.lib's table of lazily bound entry points ({pointer, interface id} pairs), which its loader (the code island at
# 0x009fea2a, called from FUN_004da670) walks from the start until a zero pair
NVAPI_TABLE = (0x011a6228, 0x011a63a0)

# The play of points p2 and p3: a new game in Goodsprings from the main menu (coc), the boxes of the packs and DLCs,
# a pause for the box that comes later, a save, the end. No walking: the two programs should stand where they start.
PLAY = """# W6 runtime (tools/image_diff/runtime.py): coc Goodsprings, the boxes, a save, no walking
window 120
at 64
shot menu
key grave
wait 1
type coc Goodsprings
key enter
wait 26
shot loaded
""" + 'key down enter\nwait 1.5\n' * 12 + """shot boxes_done
wait 12
key down enter
wait 1.5
key down enter
wait 1.5
shot before_save
key grave
wait 1
type save %(save)s
key enter
waitsave %(save)s 90
wait 3
shot saved
stop
"""

# One of your saves, a copy placed in the run's folder: the Load menu, the save loaded, saved again at once.
OWNER_PLAY = """# W6 runtime (tools/image_diff/runtime.py): a copy of one of your saves loaded, then saved at once
window 120
at 64
shot menu
key down down down
wait 0.5
key enter
wait 3
shot load_menu
key down
wait 0.5
key enter
wait 2
shot load_prompt
key enter
wait 40
shot loaded
key down enter
wait 1.5
key down enter
wait 1.5
shot before_save
key grave
wait 1
type save %(save)s
key enter
waitsave %(save)s 120
wait 3
shot saved
stop
"""

MODES = {
    # p1: a stop at InitStartMenu under the debugger from the start, the normal heap
    'p1': dict(args=['--break', INIT_START_MENU, '--no-debug-heap', '--seconds', '150'],
               actions={INIT_START_MENU: ('dump', 'p1')}),
    # p2 and p3 with a double-click's start-up and heap: the debugger attaches at 60 s, before the coc at 64 s
    'play': dict(args=['--attach', '60', '--trace', INIT_LOADING_MENU, '--trace', SAVE, '--trace', CENTER_ON_CELL,
                       '--hits', '4', '--seconds', '330'], script=PLAY,
                 actions={INIT_LOADING_MENU: LOADED, SAVE: ('ret', SAVE_NAME, ('dump', 'p3'))}),
    'owner': dict(args=['--attach', '60', '--trace', INIT_LOADING_MENU, '--trace', SAVE, '--hits', '4',
                        '--seconds', '400'], script=OWNER_PLAY,
                  actions={INIT_LOADING_MENU: LOADED, SAVE: ('ret', SAVE_NAME, ('dump', 'p3'))}),
}


# ---- reading the debuggee ----------------------------------------------------------------------------------------

class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wt.DWORD),
                ('PartitionId', wt.WORD), ('RegionSize', ctypes.c_size_t), ('State', wt.DWORD), ('Protect', wt.DWORD),
                ('Type', wt.DWORD)]


k32 = probe.k32
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.K32GetMappedFileNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]
MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE = 0x1000, 0x1000000, 0x40000, 0x20000


def read_pages(hproc, lo, hi):
    """The bytes of [lo, hi), read page by page (a page that cannot be read is zeros, and listed)."""
    out, bad = bytearray(hi - lo), []
    buf, got = ctypes.create_string_buffer(0x1000), ctypes.c_size_t()
    a = lo
    while a < hi:
        n = min(0x1000 - (a & 0xfff), hi - a)
        if k32.ReadProcessMemory(hproc, ctypes.c_void_p(a), buf, n, ctypes.byref(got)) and got.value == n:
            out[a - lo:a - lo + n] = buf.raw[:n]
        else:
            bad.append('0x%08x' % a)
        a += n
    return bytes(out), bad


def memory_map(hproc):
    """(committed regions [base, size, type, protect], modules [name, base, size]) of a 32-bit process."""
    regions, images = [], collections.OrderedDict()
    a, mbi = 0x10000, MBI()
    while a < 0x80000000:
        if not k32.VirtualQueryEx(hproc, ctypes.c_void_p(a), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base, size = mbi.BaseAddress or 0, mbi.RegionSize
        if mbi.State == MEM_COMMIT:
            regions.append([base, size, mbi.Type, mbi.Protect])
            if mbi.Type == MEM_IMAGE:
                ab = mbi.AllocationBase or base
                lo, hi = images.get(ab, (ab, ab))
                images[ab] = (lo, max(hi, base + size))
        a = base + size
    modules = []
    name = ctypes.create_unicode_buffer(520)
    for ab, (lo, hi) in images.items():
        n = k32.K32GetMappedFileNameW(hproc, ctypes.c_void_p(ab), name, 520)
        modules.append([os.path.basename(name.value[:n]) if n else '?', lo, hi - lo])
    return regions, modules


def ranges_of(img, names=('.rdata', '.data', '.tls', 'CONST')):
    """[(section, start, end)] of the image's data sections (what a dump reads)."""
    return [(s['name'], img.base + s['rva'], img.base + s['rva'] + s['vsize']) for s in img.sections
            if s['name'] in names]


class LDT_ENTRY(ctypes.Structure):
    _fields_ = [('LimitLow', wt.WORD), ('BaseLow', wt.WORD), ('BaseMid', ctypes.c_ubyte), ('Flags1', ctypes.c_ubyte),
                ('Flags2', ctypes.c_ubyte), ('BaseHi', ctypes.c_ubyte)]


k32.Wow64GetThreadSelectorEntry.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(LDT_ENTRY)]
WOW64_CONTEXT_SEGMENTS = 0x00010004

# The thread-local save-load flag word (bit 0: changes disallowed on this thread). The original's six users all read
# and write TLS offset 0x294; in the relink each unit has its own copy of the decomp's TLS block, so the setter
# (SetThreadAllowChanges, 0x004623f0) writes +0xc07c and the getter (GetThreadAllowChanges, 0x00462480, which
# ShouldSaveForm asks) reads +0x12074. __tls_index is at 0x0126fd98 in the original and 0x0115346c in the relink.
TLS_INDEX = {'original': 0x0126fd98, 'relink': 0x0115346c}
TLS_FLAG_WORDS = {'original': [('tls+0x294', 0x294)],
                  'relink': [('setter tls+0xc07c', 0xc07c), ('getter tls+0x12074', 0x12074)]}


def tls_block(hproc, pid, ctx, relink):
    """The TLS block of the thread stopped at ctx (found by its stack pointer), through its 32-bit TEB."""
    for tid in probe.threads_of(pid):
        c = probe.get_context(tid, probe.WOW64_CONTEXT_CONTROL_INTEGER | WOW64_CONTEXT_SEGMENTS)
        if not c or c.Esp != ctx.Esp or c.Eip != ctx.Eip:
            continue
        h = k32.OpenThread(0x0008 | 0x0040, False, tid)
        if not h:
            return None
        try:
            e = LDT_ENTRY()
            if not k32.Wow64GetThreadSelectorEntry(h, c.SegFs, ctypes.byref(e)):
                return None
            teb = e.BaseLow | e.BaseMid << 16 | e.BaseHi << 24
        finally:
            k32.CloseHandle(h)
        array = probe.dword(hproc, teb + 0x2c)
        index = probe.dword(hproc, TLS_INDEX['relink' if relink else 'original'])
        return probe.dword(hproc, array + 4 * index) if array and index is not None else None
    return None


# ---- a run: the probe, with our points ---------------------------------------------------------------------------

class Run:
    """One run of tools/launch_probe.py with dumps at our points. actions: {original address: action}, where an action
    is ('dump', label), ('arm', spec, action) (arm spec for one hit, with that action) or ('ret', text, action) (when
    the call's first argument is a string containing text, arm its return address)."""

    def __init__(self, folder, image, actions):
        self.folder, self.image, self.spec_actions = folder, image, actions
        self.at, self.dumps, self.log, self.form_log = {}, [], [], []
        self.form_ids = collections.Counter()           # every NotifyFormIDChanged's form ID: the read is checked

    def install(self):
        self._run, self._snapshot = probe.run, probe.snapshot
        probe.run, probe.snapshot = self.run, self.snapshot

    def uninstall(self):
        probe.run, probe.snapshot = self._run, self._snapshot

    def note(self, text):
        t = round(time.time() - self.t0, 2)
        self.log.append(dict(t=t, what=text))
        print('%6.2f w6 %s' % (t, text))

    def run(self, *a):
        args, exe, img, syms, text, points, unresolved, dumps, pi, t0 = a[:10]
        self.img, self.syms, self.points, self.pi, self.t0, self.run_saves = img, syms, points, pi, t0, a[11]
        self.ranges = ranges_of(img)
        for spec, action in self.spec_actions.items():
            addr, how = syms.resolve(spec)
            if addr is None:
                raise SystemExit('w6: %s is not in %s (%s)' % (spec, exe, how))
            self.at[addr] = dict(spec=spec, action=action, fired=False)
        return self._run(*a)

    def snapshot(self, hproc, ctx, syms, text, dumps, chain=8):
        point = self.at.get(ctx.Eip - 1)
        if point and point['action'][0] == 'formcall':   # a filtered trace: most calls are other forms
            return self.formcall(hproc, ctx, syms, text, dumps, point)
        out = self._snapshot(hproc, ctx, syms, text, dumps, chain)
        for a in (ctx.Eip - 1, ctx.Eip):               # after an INT3 the thread's Eip is one past it
            point = self.at.get(a)
            if point and not point['fired']:
                point['fired'] = True
                try:
                    self.perform(hproc, ctx, a, point, out)
                except Exception as e:                  # a failed dump must not take the probe's run down
                    self.note('at %s: %s: %s' % (point['spec'], type(e).__name__, e))
                break
        return out

    def formcall(self, hproc, ctx, syms, text, dumps, point):
        """BGSSaveLoadGame::NotifyFormIDChanged(form, flags, force) entered: for the one form followed, the call
        chain and the calling thread's save-load flag word read where each side's code keeps it (TLS_FLAG_WORDS);
        other calls return a bare record at once."""
        self.formcalls = getattr(self, 'formcalls', 0) + 1
        form = probe.dword(hproc, ctx.Esp + 4) or 0
        fid = probe.dword(hproc, form + 0xc) if form else None
        bare = dict(eip=None, registers={}, stack=[], pointed={}, caller=None, at_ecx=[], deref={})
        self.form_ids[fid] += 1
        if fid != point['action'][1]:
            return bare
        out = self._snapshot(hproc, ctx, syms, text, dumps, 12)
        flags = probe.dword(hproc, ctx.Esp + 8)
        force = (probe.read(hproc, ctx.Esp + 12, 1) or b'\0')[0]
        words = {}
        block = tls_block(hproc, self.pi.dwProcessId, ctx, self.syms.relink)
        for name, off in TLS_FLAG_WORDS['relink' if self.syms.relink else 'original']:
            words[name] = probe.dword(hproc, block + off) if block else None
        self.note('NotifyFormIDChanged(form %08x, flags 0x%x, force %d) [call %d]: thread flag word %s; from %s' % (
            fid, flags or 0, force, self.formcalls,
            ', '.join('%s 0x%x' % (k, v) if v is not None else '%s ?' % k for k, v in words.items()),
            ' < '.join((c['symbol'] or c['address'])[:60] for c in out.get('chain', [])[:6])))
        self.form_log.append(dict(t=round(time.time() - self.t0, 2), form='0x%08x' % fid, flags=flags, force=force,
                                  words=words, chain=[c['symbol'] or c['address'] for c in out.get('chain', [])[:12]]))
        # ShouldSaveForm's answer: al where NotifyFormIDChanged resumes after the call (+0x18, movzx edx, al); the
        # same code in both images, so the address is this image's entry + 0x18
        self.arm(hproc, '0x%08x' % (ctx.Eip - 1 + 0x18), ('answer', fid, len(self.form_log) - 1),
                 'ShouldSaveForm\'s answer for %08x' % fid, here=True)
        return out

    def perform(self, hproc, ctx, a, point, record):
        kind = point['action'][0]
        if kind == 'dump':
            if point.get('needs_save'):                 # a save's return: only a save that wrote its file counts
                path = os.path.join(self.run_saves, point['needs_save'] + '.fos')
                if not os.path.exists(path) or not os.path.getsize(path):
                    self.note('%s returned without writing %s (CanSave said no: a box still up?); waiting for the '
                              'next save' % (point['spec'], os.path.basename(path)))
                    self.at[point['entry']]['fired'] = False
                    return
            self.dump(hproc, ctx, point['action'][1], record)
        elif kind == 'arm':
            self.arm(hproc, point['action'][1], point['action'][2], 'after %s' % point['spec'])
        elif kind == 'ret':
            arg = probe.dword(hproc, ctx.Esp + 4) or 0
            name = probe.peek_string(hproc, arg, 260) or ''
            if point['action'][1].lower() not in name.lower():
                point['fired'] = False                  # another save (an autosave): wait for ours
                self.note('%s called for %r: not ours' % (point['spec'], name))
                return
            ret = probe.dword(hproc, ctx.Esp)
            self.arm(hproc, '0x%08x' % ret, point['action'][2], 'return of %s(%r)' % (point['spec'], name), here=True,
                     needs_save=point['action'][1], entry=a)
        elif kind == 'answer':                          # back in NotifyFormIDChanged: whose call, and the answer
            form = probe.dword(hproc, ctx.Ebp + 8) or 0
            fid = probe.dword(hproc, form + 0xc) if form else None
            entry = self.form_log[point['action'][2]]
            entry.update(should_save=ctx.Eax & 0xff, answer_form='0x%08x' % fid if fid is not None else None)
            self.note('ShouldSaveForm(%s) answered %d (the frame\'s form: %s)' % (
                entry['form'], ctx.Eax & 0xff, entry['answer_form']))
            point['fired'] = False                      # one-shot in the probe; the table entry may be armed again
            del self.at[a]

    def arm(self, hproc, spec, action, why, here=False, **extra):
        """A one-hit trace point at spec (an original address; here=True: an address of this image)."""
        addr = int(spec, 16) if here else self.syms.resolve(spec)[0]
        if addr is None:
            self.note('cannot arm %s (%s): not in this image' % (spec, why))
            return
        p = probe.Point('w6 %s %s' % (spec, why), 'trace', 1)
        old = self.points.get(addr)
        if old is not None and old.saved is not None:   # a point of the probe's is armed there: its byte is the code's
            p.saved = old.saved
        else:
            p.saved = (probe.read(hproc, addr, 1) or b'\0')[0]
        self.points[addr] = p                            # in the table first: the loop must know the INT3 is ours
        self.at[addr] = dict(spec=p.spec, action=action, fired=False, **extra)
        if not probe.write_byte(hproc, addr, 0xcc):
            del self.points[addr]
            self.note('could not write a breakpoint at 0x%08x (%s)' % (addr, why))
            return
        self.note('armed 0x%08x (%s, %s)' % (addr, spec, why))

    def dump(self, hproc, ctx, label, record):
        """The image's data sections, the memory map and the modules, at this moment (every thread is stopped)."""
        t = round(time.time() - self.t0, 2)
        meta = dict(label=label, image=self.image, exe=os.path.basename(self.img.path) if hasattr(self.img, 'path')
                    else None, t=t, eip=self.syms.name(ctx.Eip - 1), chain=record.get('chain'),
                    stack=record.get('stack'), pointed=record.get('pointed'), sections=[])
        with open(os.path.join(self.folder, label + '.bin'), 'wb') as f:
            for name, lo, hi in self.ranges:
                raw, bad = read_pages(hproc, lo, hi)
                meta['sections'].append(dict(name=name, lo=lo, hi=hi, offset=f.tell(), bad_pages=bad))
                f.write(raw)
        meta['regions'], meta['modules'] = memory_map(hproc)
        # one level deeper for a few singletons: every heap pointer of theirs, POINTEE_BYTES at its target
        heap = [(r[0], r[0] + r[1]) for r in meta['regions'] if r[2] in (MEM_PRIVATE, MEM_MAPPED)]
        meta['pointees'] = {}
        for orig, size, _ in POINTEE_ITEMS:
            at = self.syms.here(orig) if self.syms.relink else orig
            if at is None:
                continue
            raw, _ = read_pages(hproc, at, at + size)
            got = {}
            for k in range(0, size - 3, 4):
                v = int.from_bytes(raw[k:k + 4], 'little')
                if v and any(lo <= v < hi for lo, hi in heap):
                    data, bad = read_pages(hproc, v, v + POINTEE_BYTES)
                    got['0x%x' % k] = [v, data.hex(), len(bad)]
            meta['pointees']['0x%08x' % orig] = got
        saves = self.run_saves
        meta['saves'] = sorted([n, os.path.getsize(os.path.join(saves, n))] for n in os.listdir(saves)
                               if os.path.isfile(os.path.join(saves, n)))
        with open(os.path.join(self.folder, label + '.json'), 'w', encoding='utf-8') as f:
            json.dump(meta, f)
        self.dumps.append(label)
        self.note('dump %s: %s; %d regions, %d modules; saves %s' % (
            label, ', '.join('%s %d bytes%s' % (s['name'], s['hi'] - s['lo'], ' (%d bad pages)' % len(s['bad_pages'])
                                                if s['bad_pages'] else '') for s in meta['sections']),
            len(meta['regions']), len(meta['modules']), meta['saves'] or 'none'))


def sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def cmd_run(a):
    exe = {'relink': RELINK_RUN, 'relinkS': RELINK, 'original': ORIGINAL_RUN}[a.image]
    if a.image == 'relink':                             # the snapshot's bytes, or no run
        for mine, theirs in ((exe, RELINK), (os.path.splitext(exe)[0] + '.map', os.path.splitext(RELINK)[0] + '.map')):
            if sha256(mine) != sha256(theirs):
                raise SystemExit('w6: %s is not the snapshot\'s %s; refusing to run it' % (mine, theirs))
    mode = MODES[a.mode]
    folder = os.path.join(DUMPS, '%s_%s_%s' % (a.label, a.image, a.mode))
    if os.path.exists(folder):
        raise SystemExit('w6: %s exists; choose another label' % folder)
    os.makedirs(folder)
    argv = ['launch_probe.py', '--exe', exe, '--windowed', '--out', os.path.join(folder, 'launch.json')] + mode['args']
    if 'script' in mode:
        path = os.path.join(folder, 'play.txt')
        with open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(mode['script'] % dict(save=SAVE_NAME))
        argv += ['--play', path]
    if a.owner_save:
        src = os.path.join(OWNER_SAVES, a.owner_save)
        if not os.path.isfile(src):
            raise SystemExit('w6: no %s in %s' % (a.owner_save, OWNER_SAVES))
        argv += ['--place-save', src]                   # the probe copies it into the run's own folder
    for x in a.probe_arg:                               # extra probe options for this run (--trace 0x009fea2a)
        argv += x.split(' ', 1)
    actions = dict(mode['actions'])
    if a.follow_form:                                   # every NotifyFormIDChanged, filtered to this form
        actions[NOTIFY_FORM_CHANGED] = ('formcall', int(a.follow_form, 16))
        argv += ['--trace', NOTIFY_FORM_CHANGED, '--hits', '5000000']
    probe.GLOBALS_MAP = GLOBALS_MAP                     # the snapshot's globals map (no tools/out in a worktree)
    r = Run(folder, a.image, actions)
    r.install()
    old = sys.argv
    sys.argv = argv
    print('w6: %s' % ' '.join(argv[1:]))
    try:
        probe.main()
    finally:
        sys.argv = old
        r.uninstall()
    with open(os.path.join(folder, 'launch.json'), encoding='utf-8') as f:
        report = json.load(f)
    files = report.get('your_files') or {}
    bad = [n for n, v in files.items() if not v.get('equal')]
    summary = dict(label=a.label, image=a.image, mode=a.mode, exe=exe, owner_save=a.owner_save, dumps=r.dumps,
                   log=r.log, form_calls=getattr(r, 'formcalls', 0), form_log=r.form_log,
                   form_ids_seen=len(r.form_ids), form_ids_top=['0x%08x %d' % (k or 0, n) for k, n in
                                                                r.form_ids.most_common(8)],
                   outcome=report.get('outcome', {}).get('kind'), your_files_equal=not bad and bool(files),
                   saves_folder=report.get('saves_folder'), saves=report.get('saves'), play_failed=next(
                       (s.get('failed') for s in report.get('play') or [] if s.get('failed')), None))
    with open(os.path.join(folder, 'run.json'), 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=1)
    print('w6: dumps %s; your files %s; %s' % (', '.join(r.dumps) or 'none',
                                               'as they were' if summary['your_files_equal'] else 'NOT AS THEY WERE: %s'
                                               % (bad or 'no report'), folder))
    if not summary['your_files_equal']:
        print('w6: HARD STOP: a digest of your files changed; tell the advisor before any other run')
        return 2
    return 0


# ---- the original's writable data, item by item, and where the relink has each item ----------------------------

def reloc_sites(img):
    """The addresses of the image's HIGHLOW base relocations: the dwords that hold an address of the image."""
    rva, size = img.dir('BASERELOC')
    out, end = [], rva + size
    while rva < end:
        page, block = img.u32(rva), img.u32(rva + 4)
        if block < 8:
            break
        for i in range(8, block, 2):
            e = img.u16(rva + i)
            if e >> 12 == 3:
                out.append(img.base + page + (e & 0xfff))
        rva += block
    return out


class Original:
    """Every item of the original's .data section (initialised data and bss): starts are the addresses the units'
    symbol maps name, globals.obj's names, and the targets of the original's own relocations; an item ends at the next
    start (the spec's universe and extents). Also the start list of the whole image, for the extent of any address."""

    def __init__(self):
        img = Image(ORIGINAL)
        self.img, self.base = img, img.base
        self.size = int(img.optional_header['size_of_image'], 16)
        sec = next(s for s in img.sections if s['name'] == '.data')
        self.lo, self.hi = img.base + sec['rva'], img.base + sec['rva'] + sec['vsize']
        self.bss = img.base + sec['rva'] + sec['rawsize']             # from here on the loader gives zeros
        self.sections = [(s['name'], img.base + s['rva'], img.base + s['rva'] + s['vsize']) for s in img.sections]
        sites = reloc_sites(img)
        self.pointer_fields = set()                                   # .data dwords the original relocates
        self.code_targets = set()                                     # what the original's instructions name
        text = next((img.base + s['rva'], img.base + s['rva'] + s['vsize']) for s in img.sections
                    if s['name'] == '.text')
        starts, self.names, self.units = set(), collections.defaultdict(set), collections.defaultdict(set)
        self.sites_of = collections.defaultdict(list)                 # .data target -> the sites that point at it
        for s in sites:
            v = img.u32(s - img.base)
            if self.base <= v < self.base + self.size:
                starts.add(v)
                if text[0] <= s < text[1]:
                    self.code_targets.add(v)
                if self.lo <= v < self.hi:
                    self.sites_of[v].append(s)
            if self.lo <= s < self.hi:
                self.pointer_fields.add(s)
                if s % 4:
                    UNALIGNED.add(s)
        self.reloc_targets = set(v for v in starts if self.lo <= v < self.hi)
        with open(UNITS, encoding='utf-8') as f:
            units = json.load(f)['units']
        self.functions = []
        for u in units:
            for fn in u.get('functions', []):
                a = int(fn['address'], 16)
                starts.add(a)
                self.functions.append((a, fn.get('size') or 1))
            for n, a in u.get('symbols', {}).items():
                a = int(a, 16)
                starts.add(a)
                if self.lo <= a < self.hi:
                    self.names[a].add(n)
                    self.units[a].add(u['source'])
        with open(GLOBALS_MAP, encoding='utf-8') as f:
            g = json.load(f)
        self.island_starts = []
        sized = []
        for n, v in g['symbols'].items():
            a = int(v['address'], 16)
            starts.add(a)
            if self.lo <= a < self.hi:
                self.names[a].add(n)
                if (v.get('size') or 0) > 4:
                    sized.append((a, v['size'], n))
        self.sized = sorted(sized)                                  # globals.obj's names with their sizes
        self.sized_starts = [x[0] for x in self.sized]
        for i in g['islands']:
            starts.add(int(i['start'], 16))
        for name, lo, hi in self.sections:
            starts.add(lo)
            starts.add(hi)
        # a type descriptor ends after its name: what follows it in the original is another item, whatever the
        # units name (the bytes after a descriptor are often a variable only code reaches)
        for a, names in self.names.items():
            if a < self.bss and any(x.startswith('??_R0') for x in names):
                raw = img.data[img.off(a - img.base + 8):img.off(a - img.base + 8) + 512]
                end = raw.find(b'\0')
                if end > 0:
                    starts.add(a + 8 + ((end + 1 + 3) & ~3))
        self.all_starts = sorted(a for a in starts if self.base <= a <= self.base + self.size)
        data = [a for a in self.all_starts if self.lo <= a < self.hi]
        if not data or data[0] != self.lo:
            data.insert(0, self.lo)
        self.items = [(a, (data[i + 1] if i + 1 < len(data) else self.hi) - a) for i, a in enumerate(data)]
        self.item_starts = [a for a, n in self.items]

    def named_in(self, a, b):
        """Whether something (a name, a relocation target) starts in [a, b): then the gap is another item's."""
        i = bisect.bisect_left(self.all_starts, a)
        return i < len(self.all_starts) and self.all_starts[i] < b

    def known_start(self, a):
        """Whether a is the start of something known: a listed function, a named address, a relocation target."""
        i = bisect.bisect_left(self.all_starts, a)
        return i < len(self.all_starts) and self.all_starts[i] == a

    def extent(self, a):
        """Bytes from a to the next known start of the whole image."""
        i = bisect.bisect_right(self.all_starts, a)
        return (self.all_starts[i] if i < len(self.all_starts) else self.base + self.size) - a

    def item_of(self, a):
        """(start, size) of the .data item that holds a."""
        i = bisect.bisect_right(self.item_starts, a) - 1
        return self.items[i] if i >= 0 else None

    def owner_of(self, a):
        """(name, start) of what holds a: its own name, else a globals.obj name whose size covers it, else None."""
        if self.names.get(a):
            return best_name(self.names[a]), a
        i = bisect.bisect_right(self.sized_starts, a) - 1
        while i >= 0 and self.sized_starts[i] > a - 0x10000:
            s, size, n = self.sized[i]
            if s <= a < s + size:
                return n, s
            i -= 1
        return None, None

    def name_of(self, a):
        """The name of the .data item at a, or of the named item that holds it, '+0x..' when inside."""
        n, s = self.owner_of(a)
        return n + ('+0x%x' % (a - s) if a != s else '') if n else None

    def kind_of(self, a, n):
        names = self.names.get(a, ())
        if any(x.startswith('??_R0') for x in names):
            return 'descriptor'
        if any(STATIC.search(x) for x in names):
            return 'static'
        if sum(1 for k in range(0, n - 3, 4) if a + k in self.pointer_fields) >= 2:
            return 'table'
        return 'data'


STATIC = re.compile(r'^\?\w+@\?\d|@@2|\?\$S\d+@|^\?\?_B')        # a function-local static, a class static, a guard


def best_name(names):
    """The most telling of several names for one address: a real name over DAT_/g_/_fnv_data_ ones."""
    return sorted(names, key=lambda n: (bool(re.search(r'(DAT|_fnv_data|fnv_data|g)_[0-9a-f]{8}', n)), len(n), n))[0]


class Relink:
    """Where the relink has an original address, and what original address a relink address stands for, from the
    snapshot's link map and globals map (tools/launch_probe.py's Symbols), extended over an item's extent: a name
    placed by an object covers min(the original item's extent, the room to the next name of the map)."""

    def __init__(self, orig):
        probe.GLOBALS_MAP = GLOBALS_MAP
        self.orig = orig
        self.syms = probe.Symbols(RELINK, True)
        img = Image(RELINK)
        self.base, self.size = img.base, int(img.optional_header['size_of_image'], 16)
        self.sections = [(s['name'], img.base + s['rva'], img.base + s['rva'] + s['vsize']) for s in img.sections]
        self.pieces = self.syms.pieces()
        self.porig = [p[0] for p in self.pieces]
        self.rows, self.rstarts = self.syms.rows, self.syms.starts
        # globals.obj's islands: the original's bytes and layout from end to end, one relink address each
        self.isl = sorted((p[0], p[0] + p[1], p[2]) for p in self.pieces if p[3] == 'island')
        self.isl_starts = [i[0] for i in self.isl]
        self._by_here = sorted((p[2], p[0], p[1], p[3]) for p in self.pieces)
        self._here_starts = [p[0] for p in self._by_here]
        self.isl_r = sorted((r, r + (e - s), s) for s, e, r in self.isl)
        self.isl_r_starts = [i[0] for i in self.isl_r]
        # what the relink's code points at: storage no instruction names is storage its code never reads or writes
        # (pointers in data, copied from the original into globals.obj with the rest, do not count)
        text = next((lo, hi) for name, lo, hi in self.sections if name == '.text')
        targets = set()
        for s in reloc_sites(img):
            if text[0] <= s < text[1]:
                v = img.u32(s - img.base)
                if self.base <= v < self.base + self.size:
                    targets.add(v)
        self.targets = sorted(targets)

    def referenced(self, r, n):
        """Whether some instruction of the relink names an address in [r, r + n)."""
        i = bisect.bisect_left(self.targets, r)
        return i < len(self.targets) and self.targets[i] < r + n

    def island_of(self, o):
        i = bisect.bisect_right(self.isl_starts, o) - 1
        if i >= 0 and self.isl[i][0] <= o < self.isl[i][1]:
            return self.isl[i]
        return None

    def gap(self, r):
        """Bytes from r to the next name of the relink's map."""
        i = bisect.bisect_right(self.rstarts, r)
        return (self.rstarts[i] if i < len(self.rstarts) else self.base + self.size) - r

    def locate(self, o):
        """(relink address, bytes available from there, how) for original address o, or (None, 0, None)."""
        for lo, hi, r, why in LIBRARY_BLOCKS:            # the runtime library's own storage, not globals.obj's copy
            if lo <= o < hi:
                return r + o - lo, hi - o, 'library'
        for lo, hi, why in LIBRARY_OWNED:
            if lo <= o < hi:
                return None, 0, 'library-owned'
        isl = self.island_of(o)
        if isl:
            # past the island's end, an unnamed gap and the next island at the original's distance continue it
            # (the relink's padding sits where the original's bytes are: code walking a table reads it there)
            room, j, how = isl[1] - o, bisect.bisect_right(self.isl_starts, o), 'island'
            while j < len(self.isl) and self.isl[j][0] - self.isl[j - 1][1] <= 64 and \
                    self.isl[j][2] - isl[2] == self.isl[j][0] - isl[0] and not self.orig.named_in(self.isl[j - 1][1],
                                                                                              self.isl[j][0]):
                room, j, how = self.isl[j][1] - o, j + 1, 'island+gap'
            return isl[2] + o - isl[0], room, how
        i = bisect.bisect_right(self.porig, o) - 1
        best = None
        for j in range(i, max(i - 64, -1), -1):
            po, size, r, n = self.pieces[j]
            if po <= o < po + max(size, 1):
                if n == 'island':
                    return r + o - po, po + size - o, 'island'
                if best is None or po == o:
                    best = (po, size, r, n)
        if best is None and i >= 0:                     # the nearest name below o, if o is inside its item
            po, size, r, n = self.pieces[i]
            if n != 'island':
                best = self.pieces[i]
        if best is not None:
            po, size, r, n = best
            room = min(self.orig.extent(po), self.gap(r))
            if size > 1:
                room = max(room, size)
            if o - po < room:
                return r + o - po, room - (o - po), 'name' if po == o else 'inside'
        # an unnamed stretch between two islands (a table's unnamed pairs, an array's tail): globals.obj copies only
        # what something names, so the relink has padding there; where the two islands keep the original's distance,
        # code that walks the original's layout reads that padding at the same offset
        j = bisect.bisect_right(self.isl_starts, o)
        if 0 < j < len(self.isl):
            s1, e1, r1 = self.isl[j - 1]
            s2, e2, r2 = self.isl[j]
            if e1 <= o < s2 and s2 - e1 <= 64 and r2 - r1 == s2 - s1:
                return r1 + o - s1, s2 - o, 'gap'
        return None, 0, None

    def here(self, o):
        return self.locate(o)[0]

    def original(self, r):
        """The original address relink address r stands for, or None."""
        i = bisect.bisect_right(self.isl_r_starts, r) - 1
        if i >= 0 and self.isl_r[i][0] <= r < self.isl_r[i][1]:
            return self.isl_r[i][2] + r - self.isl_r[i][0]
        i = bisect.bisect_right(self._here_starts, r) - 1
        best = None
        for j in range(i, max(i - 64, -1), -1):
            pr, po, size, n = self._by_here[j]
            if pr <= r < pr + max(size, 1):
                if n == 'island':
                    return po + r - pr
                if best is None or size > best[0]:
                    best = (size, po + r - pr)
        if best:
            return best[1]
        k = bisect.bisect_right(self.rstarts, r) - 1    # the nearest name of the map below r
        while k >= 0 and k > bisect.bisect_right(self.rstarts, r) - 9:
            ra, name, obj = self.rows[k]
            o = self.syms.original_of_name(name)
            if o:
                room = min(self.orig.extent(o[0]), self.gap(ra))
                return o[0] + r - ra if r - ra < room else None
            if k and self.rows[k - 1][0] != ra:
                break
            k -= 1
        return None


# ---- one dump, read back -----------------------------------------------------------------------------------------

class Dump:
    """A dump of one run at one point: its sections' bytes, committed regions and modules."""

    def __init__(self, folder, label):
        with open(os.path.join(folder, label + '.json'), encoding='utf-8') as f:
            self.meta = json.load(f)
        with open(os.path.join(folder, label + '.bin'), 'rb') as f:
            self.raw = f.read()
        self.folder, self.label = folder, label
        self.secs = [(s['lo'], s['hi'], s['offset']) for s in self.meta['sections']]
        self.regions = sorted((r[0], r[0] + r[1], r[2]) for r in self.meta['regions'])
        self.rlo = [r[0] for r in self.regions]
        self.modules = sorted((m[1], m[1] + m[2], m[0].lower()) for m in self.meta['modules'])
        self.mlo = [m[0] for m in self.modules]

    def has(self, a, n=4):
        return any(lo <= a and a + n <= hi for lo, hi, off in self.secs)

    def bytes(self, a, n):
        for lo, hi, off in self.secs:
            if lo <= a and a + n <= hi:
                return self.raw[off + a - lo:off + a - lo + n]
        return None

    def u32(self, a):
        b = self.bytes(a, 4)
        return int.from_bytes(b, 'little') if b is not None else None

    def module(self, v):
        i = bisect.bisect_right(self.mlo, v) - 1
        if i >= 0 and self.modules[i][0] <= v < self.modules[i][1]:
            return self.modules[i]
        return None

    def region_type(self, v):
        i = bisect.bisect_right(self.rlo, v) - 1
        if i >= 0 and self.regions[i][0] <= v < self.regions[i][1]:
            return self.regions[i][2]
        return None


def classify(v, dump, base, size):
    """What a dword holds: ('null',), ('img', v) inside the program's own image, ('dll', module, offset), ('heap',)
    inside other committed memory (heap, stacks, mappings), or ('num', v)."""
    if v == 0:
        return ('null',)
    if base <= v < base + size:
        return ('img', v)
    m = dump.module(v)
    if m:
        return ('dll', m[2], v - m[0])
    t = dump.region_type(v)
    if t in (MEM_PRIVATE, MEM_MAPPED):
        return ('heap',)
    return ('num', v)


KIND_NAMES = {'null': 'null', 'img': 'image address', 'dll': 'DLL address', 'heap': 'heap or stack pointer',
              'num': 'number'}


# ---- the noise mask: two runs of one program --------------------------------------------------------------------

def load_runs(labels, image, point):
    """The dumps of point in the runs labelled labels (folders <label>_<image>_<mode>)."""
    out = []
    for label in labels:
        hits = [d for d in os.listdir(DUMPS) if d.startswith(label + '_' + image + '_')
                and os.path.exists(os.path.join(DUMPS, d, point + '.json'))]
        if not hits:
            raise SystemExit('w6: no dump %s of %s run %s in %s' % (point, image, label, DUMPS))
        out.append(Dump(os.path.join(DUMPS, hits[0]), point))
    return out


UNALIGNED = set()          # the original's relocation sites in .data that are not 4-aligned (Original fills it)


def fields(a, n):
    """The (offset, length) fields of an item of n bytes at a: the dwords at 4-aligned addresses (where the compiler
    puts every pointer and int), the bytes before and after them, and a dword wherever the original relocates an
    unaligned one (a packed structure)."""
    out, p, end = [], a, a + n
    while p < end:
        if p in UNALIGNED and p + 4 <= end:
            out.append((p - a, 4))
            p += 4
        elif p % 4 == 0 and p + 4 <= end and not any(q in UNALIGNED for q in (p + 1, p + 2, p + 3)):
            out.append((p - a, 4))
            p += 4
        else:
            out.append((p - a, 1))
            p += 1
    return out


def norm_same(v, d, base, size):
    """A field's value for comparing two runs of the same image: image and DLL addresses as they are, heap pointers as
    'some heap pointer', numbers as they are."""
    return classify(v, d, base, size)


def cmd_mask(a):
    orig = Original()
    image = a.image
    d1, d2 = load_runs(a.runs, image, a.point)
    if image == 'original':
        base, size, items = orig.base, orig.size, [(s, n, s) for s, n in orig.items]
    else:
        rel = Relink(orig)
        base, size = rel.base, rel.size
        items = []
        for s, n in orig.items:
            r, room, how = rel.locate(s)
            if r is not None:
                items.append((s, min(n, room), r))
    stats = mask_of(items, d1, d2, base, size)
    print(json.dumps(stats['summary'], indent=1))
    return 0


def mask_of(items, d1, d2, base, size):
    """Fields whose value differs between two runs of one program: {(original item, offset)} and counts by kind."""
    masked, by_kind, raw_by_kind = set(), collections.Counter(), collections.Counter()
    n_items = n_fields = items_masked = 0
    for s, n, r in items:
        if not d1.has(r, n) or not d2.has(r, n):
            continue
        n_items += 1
        b1, b2 = d1.bytes(r, n), d2.bytes(r, n)
        if b1 == b2:
            n_fields += len(fields(s, n))
            continue
        hit = False
        for k, w in fields(s, n):
            n_fields += 1
            v1, v2 = int.from_bytes(b1[k:k + w], 'little'), int.from_bytes(b2[k:k + w], 'little')
            if v1 == v2:
                continue
            c1, c2 = (classify(v1, d1, base, size), classify(v2, d2, base, size)) if w == 4 else (('num', v1), ('num', v2))
            kinds = c1[0] if c1[0] == c2[0] else '%s/%s' % tuple(sorted((c1[0], c2[0])))
            raw_by_kind[kinds] += 1
            if c1 != c2:
                masked.add((s, k))
                by_kind[kinds] += 1
                hit = True
        items_masked += hit
    return dict(masked=masked, summary=dict(items_compared=n_items, fields_compared=n_fields,
                                            items_with_masked_fields=items_masked, fields_masked=len(masked),
                                            fields_masked_by_kind=dict(by_kind.most_common()),
                                            fields_differing_raw_by_kind=dict(raw_by_kind.most_common())))


# ---- original against relink -------------------------------------------------------------------------------------

class Pair:
    """The comparison of one field's value in the original (vo, class co) and the relink (wr, class cr): None when
    they agree through the translation, else the reason they do not."""

    def __init__(self, rel, orig):
        self.rel, self.orig = rel, orig
        self.here, self.back = {}, {}

    def t(self, v):
        if v not in self.here:
            self.here[v] = self.rel.here(v)
        return self.here[v]

    def o(self, w):
        if w not in self.back:
            self.back[w] = self.rel.original(w)
        return self.back[w]

    def initial(self, a):
        """The dword the original's file holds at a (zero in bss), or None."""
        o = self.orig
        if a >= o.bss:
            return 0
        return o.img.u32(a - o.base)

    def same_target(self, vo, do, wr, dr):
        """Whether two image addresses reach the same contents: the same C string, or the same 16 bytes."""
        so, sr = c_string(do, vo), c_string(dr, wr)
        if so is not None or sr is not None:
            return so == sr
        bo, br = do.bytes(vo, 16), dr.bytes(wr, 16)
        return bo is not None and bo == br

    def differ(self, vo, co, wr, cr, addr=None, do=None, dr=None):
        if co[0] == 'img' or cr[0] == 'img':
            if co[0] == 'img' and cr[0] == 'img':
                if self.t(vo) == wr or self.o(wr) == vo:
                    return None
                if vo == wr:
                    # equal as numbers. An address only if the original relocates the field; a field that still
                    # holds the file's bytes and is not relocated is a constant (a type name's last bytes, say).
                    # Both images load at 0x00400000, so a module handle is the same number in both
                    # a multiple of 64 KB is a size more likely than an address (0x004f0000 in a memory pool)
                    if vo == self.orig.base or addr is not None and addr not in self.orig.pointer_fields and \
                            (self.initial(addr) == vo or not self.orig.known_start(vo) or not vo & 0xffff):
                        return None
                    return 'same value'          # the relink holds the original's address, not its own
                if do is not None and self.same_target(vo, do, wr, dr):
                    return None                  # another storage with the same string or bytes
                if self.t(vo) is None and self.o(wr) is None:
                    return 'untranslatable'
                return 'other target'
            if vo == wr:
                return None
            return 'kind'                        # an address on one side, a number, null or heap on the other
        if vo == wr:
            return None                          # the same number (the two memory maps may class it differently)
        if co[0] != cr[0]:
            return 'kind'
        if co[0] == 'dll':
            return None if co[1:] == cr[1:] else 'other dll target'
        if co[0] in ('null', 'heap'):
            return None
        return None if vo == wr else 'number'


def c_string(dump, a, n=256):
    """The C string at a in the dump when it looks like one (2+ printable characters and its terminator), else None."""
    raw = None
    for k in (n, 64, 16):
        raw = dump.bytes(a, k)
        if raw is not None:
            break
    if raw is None:
        return None
    end = raw.find(b'\0')
    if end < 2 or not all(32 <= c < 127 or c in (9, 10, 13) for c in raw[:end]):
        return None
    return raw[:end]


def decl_of(unit, name):
    """The first line of the unit's source that names the item's identifier (its declaration, as the unit has it)."""
    if not unit or not name:
        return None
    ident = re.match(r'^[?_]*([A-Za-z_][A-Za-z0-9_]*)', name)
    if not ident:
        return None
    ident = ident.group(1)
    path = os.path.join(ROOT, 'fnv_decomp', unit)
    if not os.path.exists(path):
        return None
    pat = re.compile(r'\b%s\b' % re.escape(ident))
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            s = line.strip()
            if pat.search(s) and not s.startswith('//') and (s.endswith(';') or '=' in s or s.endswith('{')):
                return s[:200]
    return None


def item_kind_label(c):
    return KIND_NAMES.get(c[0], c[0])


def compare_point(orig, rel, pair, o_dumps, r_dumps, point):
    """Every .data item of the original at one point: {item start: result}. Fields whose (classed) value differs
    between the original's runs are noise and skipped; so are fields that differ between the relink's runs (counted
    apart: the relink varies where the original does not)."""
    results, stats = {}, collections.Counter()
    for s, n in orig.items:
        r, room, how = rel.locate(s)
        if how == 'library-owned':
            stats['items library-owned, no relink storage'] += 1
            results[s] = dict(size=n, relink=None, room=0, how=how, compared=0, diffs=[], noise=0, rnoise=0, live=True)
            continue
        if r is None:
            stats['items not placed'] += 1
            continue
        m = min(n, room)
        if not all(d.has(s, n) for d in o_dumps) or not all(d.has(r, m) for d in r_dumps):
            stats['items outside the dumps'] += 1
            continue
        stats['items compared'] += 1
        ob = [d.bytes(s, n) for d in o_dumps]
        rb = [d.bytes(r, m) for d in r_dumps]
        diffs, noise, rnoise, nf, later = [], 0, 0, 0, 0
        for k, w in fields(s, m):
            nf += 1
            vs = [int.from_bytes(b[k:k + w], 'little') for b in ob]
            ws = [int.from_bytes(b[k:k + w], 'little') for b in rb]
            if w == 4:
                cs = [classify(v, d, orig.base, orig.size) for v, d in zip(vs, o_dumps)]
                cw = [classify(v, d, rel.base, rel.size) for v, d in zip(ws, r_dumps)]
            else:
                cs, cw = [('num', v) for v in vs], [('num', v) for v in ws]
            # a value that is the same in two runs is stable, whatever the memory map around it; one that differs is
            # noise only if it differs as classed (a heap pointer that moved still compares as a heap pointer)
            if len(set(vs)) > 1 and any(c != cs[0] for c in cs[1:]):
                noise += 1
                if len(set(vs[:2])) == 1 or cs[1] == cs[0]:
                    later += 1                   # the first two runs agree: only a third or fourth run caught it
                continue
            reason = pair.differ(vs[0], cs[0], ws[0], cw[0], s + k, o_dumps[0], r_dumps[0])
            if len(set(ws)) > 1 and any(c != cw[0] for c in cw[1:]):
                if reason or any(pair.differ(vs[0], cs[0], x, c, s + k, o_dumps[0], d)
                                 for x, c, d in zip(ws[1:], cw[1:], r_dumps[1:])):
                    rnoise += 1
                continue
            if reason == 'other target' and s <= vs[0] < s + n and r <= ws[0] < r + m:
                reason = 'other order'           # both point inside the item itself: a list kept in another order
            if reason:
                diffs.append((k, w, reason, cs[0], cw[0], vs[0], ws[0]))
        stats['fields compared'] += nf
        stats['fields masked (original varies)'] += noise
        stats['of them caught only by a third or fourth original run'] += later
        stats['fields varying in the relink only'] += rnoise
        stats['fields differing'] += len(diffs)
        # dead in the relink: the original's code names the item itself, the relink's names nothing in its copy
        live = how == 'library' or s not in orig.code_targets or rel.referenced(r, m)
        short = room < n and how in ('name', 'inside')
        if short:
            stats['items whose relink storage is shorter (class A)'] += 1
        results[s] = dict(size=n, relink=r, room=room, how=how, compared=nf, diffs=diffs, noise=noise, rnoise=rnoise,
                          live=live, short=short)
        if diffs:
            stats['items differing'] += 1
            if not live:
                stats['items differing, relink storage referenced by no relocation'] += 1
    return results, stats


CATEGORIES = {
    'unnamed gap': 'bytes no name covers between two globals.obj islands: the relink has padding (zeros) where the '
                   'original has data, at the offset code walking the original\'s layout reads',
    'dead copy': 'state the original\'s code names at this address and the relink keeps elsewhere: no instruction '
                 'of the relink names its copy',
    'DLL pointer left at its stub': 'a pointer the original fills from a DLL at start-up, still the initial stub '
                                    'in the relink',
    'runtime library': 'C and C++ runtime state (locale, streams, locks) the relink\'s runtime keeps in its own '
                       'variables, while a copy at the original\'s address is also used',
    'library': 'compared at the runtime library\'s own storage (LIBRARY_BLOCKS): differs there',
    'start-up state': 'differs from p1 on, the moment start-up is done',
    'play state': 'equal at p1, differs once the game runs (p2, p3)',
}


def float_like(v):
    """Whether a dword reads as a float of everyday size (1e-10 to 1e10, either sign), not as a small integer."""
    return v >= 0x10000 and 0x60 <= (v >> 23) & 0xff <= 0xa0


def gap_reads(orig, rel, s, points, image):
    """For an unnamed gap: (references into the differing fields, of them reaching the relink's padding, an example of
    where the others go). A reference is a relocation of the original that points at the field; its relink counterpart
    is read from the relink's file at the translated site. An item wholly in a gap counts references to its base too
    (code reads fields through a pointer to it); an item that starts in an island only those to its gap fields."""
    pad, room, how = rel.locate(s)
    isl = rel.island_of(s)
    fields_ = {d[0] for v in points.values() for d in v}
    if how == 'gap':
        fields_.add(0)
    elif isl:
        fields_ = {k for k in fields_ if s + k >= isl[1]}
    n = to_pad = 0
    elsewhere = None
    for k in sorted(fields_):
        for site in orig.sites_of.get(s + k, ()):
            t = rel.here(site)
            if t is None:
                continue
            n += 1
            v = image.u32(t - image.base)
            if pad is not None and v == pad + k:
                to_pad += 1
            elif elsewhere is None:
                elsewhere = v
    return n, to_pad, elsewhere


def judge(cat, name, unit, points, gap=None, s=0):
    """(severity, reason) for a differing item at s, by the manager's rule: a count, a state flag or a handle the code
    reads is a stop; anything else a note unless there is an argument (given in the reason). gap: gap_reads()."""
    ds = [d for v in points.values() for d in v]
    n, unit = name or '', unit or ''
    if cat == 'unnamed gap':
        refs, to_pad, elsewhere = gap or (0, 0, None)
        if NVAPI_TABLE[0] <= s < NVAPI_TABLE[1]:
            return 'stop', ('the NVAPI loader walks this table from 0x011a6228 pair by pair and stops at this zero pair '
                            '(traces and watchpoints in both programs), so the entries after it keep their stub')
        if to_pad:
            return 'stop', ('%d of the original\'s references into these bytes reach the relink\'s padding there: it '
                            'reads 0 where the original has data' % to_pad)
        if refs:
            return 'note', ('the relink\'s references go to other storage by pointer (e.g. 0x%08x), not to the '
                            'padding at the original\'s distance' % (elsewhere or 0))
        return 'note', ('nothing in the original points at these bytes (the tail after a type descriptor, an unnamed '
                        'slot): the relink\'s padding there is read only by code walking past the preceding item')
    if cat == 'DLL pointer left at its stub':
        return 'stop', 'the game calls the stub, which returns a status, instead of the NVAPI function'
    if cat == 'dead copy':
        return 'note', 'no relink instruction reads this copy; the relink keeps the state in other storage'
    if cat == 'runtime library':
        return 'note', ('a second std::wcout the copied initialiser builds at the original\'s address, next to the '
                        'library\'s own; the game writes no wide stream')
    if 'StackBuffer' in n or 'MemorySystemBuffer' in n:
        return 'note', 'scratch memory: what the last stream left there, not read as state'
    if ds and all(d[2] == 'other order' for d in ds if d[3][0] == 'img' or d[4][0] == 'img') and \
            any(d[2] == 'other order' for d in ds):
        return 'note', 'the same nodes linked in another order (a pool\'s free list)'
    if 'DAT_011c54f' in n:
        return 'note', 'a one-entry lookup cache (the record type looked up last); a miss computes the same answer'
    if cat == 'library' and re.search(r'_Id_cnt|id@', n):
        return 'note', ('the library\'s facet ids: the relink\'s libcpmt has handed out two (ctype<char>, '
                        'ctype<wchar_t>) where the original\'s handed out one; building the second std::wcout uses the '
                        'wide ctype facet')
    if cat == 'library':
        return 'stop', 'the runtime library\'s own state differs'
    if 'DAT_011ff658' in n:
        return 'note', ('a colour component the water shader reads (the last light\'s w), left 0 by the split array '
                        'g_aQuadB: a visual difference')
    if 'bsshader' in unit and not re.search(r'DAT_011aa070|Count', n):
        return 'note', ('a shader constant or per-draw flag (decoded from the technique table for the pass being set '
                        'up), rewritten before each draw: the last draw differs')
    if set(points) <= {'p2', 'owner_p2'} and all({d[3][0], d[4][0]} & {'null'} for d in ds):
        return 'note', 'set later in the relink than in the original (equal at p3): the order of first use'
    nums = [d for d in ds if d[2] == 'number' and d[1] == 4]
    if nums and all(d[5] < 0x10000 and d[6] < 0x10000 for d in nums):
        return 'stop', 'a count or flag the code reads: the two programs did the same work a different number of times'
    if nums and all(float_like(d[5]) or float_like(d[6]) for d in nums):
        return 'note', 'floats (positions, colours, timers of the last frame)'
    return 'note', 'values of the moment that differ in kind or number; no count, flag or handle identified'


def category_of(s, name, live, points, how=None, gap_from=None):
    """One of CATEGORIES for a differing item (gap_from: where the item's first island ends, for 'island+gap')."""
    diffs = [d for ds in points.values() for d in ds]
    if how == 'library':
        return 'library'
    if how == 'gap' or how == 'island+gap' and gap_from is not None and any(s + d[0] >= gap_from for d in diffs):
        return 'unnamed gap'
    if not live:
        return 'dead copy'
    if any(d[2] == 'kind' and d[3][0] == 'dll' and d[4][0] == 'img' for d in diffs):
        return 'DLL pointer left at its stub'
    if s >= 0x0126f000 or 'std@@' in (name or '') or 'GlobalObjectO2_00ec' in (name or ''):
        return 'runtime library'
    if not any(p in points for p in ('p1',)):
        return 'play state'
    return 'start-up state'


def describe_diff(orig, rel, pair, d):
    """One differing field in words: offset, what each side holds (kinds and, for addresses, names; no values)."""
    k, w, reason, co, cr, vo, wr = d
    if reason == 'other order':
        return '+0x%x a pointer into the item itself, to another of its places (a list in another order)' % k
    if reason in ('other target', 'same value', 'untranslatable'):
        a = orig.name_of(vo) if orig.lo <= vo < orig.hi else probe_name(rel, vo, original=True)
        b = rel.syms.name(wr)
        return '+0x%x an address: of %s in the original, of %s in the relink%s' % (
            k, a or 'an unnamed place', b or 'an unnamed place',
            ' (the relink holds the original\'s address itself)' if reason == 'same value' else '')
    if reason == 'kind':
        return '+0x%x %s in the original, %s in the relink' % (k, item_kind_label(co), item_kind_label(cr))
    if reason == 'other dll target':
        return '+0x%x a DLL address: %s in the original, %s in the relink' % (k, co[1], cr[1])
    return '+0x%x a %s that differs' % (k, 'number' if w == 4 else 'byte')


def probe_name(rel, v, original=False):
    """The recipe's name for an original address (a listed function or a named address), or None."""
    i = bisect.bisect_right(rel.syms.recipe_rows, (v, 1 << 40)) - 1
    if i >= 0:
        a, size, sym, unit = rel.syms.recipe_rows[i]
        if a <= v < a + size:
            return sym + ('+0x%x' % (v - a) if v != a else '')
    return None


POINTS = [('p1', 'p1', 'p1'), ('play', 'p2', 'p2'), ('play', 'p3', 'p3'), ('owner', 'p2', 'owner_p2'),
          ('owner', 'p3', 'owner_p3')]


def runs_of(image, mode, point):
    """The folders of image's runs in mode that have a dump of point, oldest first."""
    out = []
    for d in sorted(os.listdir(DUMPS)):
        p = os.path.join(DUMPS, d)
        if d.endswith('_%s_%s' % (image, mode)) and os.path.exists(os.path.join(p, point + '.json')):
            out.append(Dump(p, point))
    return out


def cmd_compare(a):
    orig = Original()
    t0 = time.time()
    rel = Relink(orig)
    print('w6: translation table ready (%.0f s)' % (time.time() - t0))
    pair = Pair(rel, orig)
    relink_image = Image(RELINK)
    per_point, all_stats, items = {}, {}, {}
    for mode, point, key in POINTS:
        od, rd = runs_of('original', mode, point), runs_of(a.relink_image, mode, point)
        if not od or not rd:
            print('w6: %s: %d original and %d relink dumps; skipped' % (key, len(od), len(rd)))
            continue
        res, st = compare_point(orig, rel, pair, od, rd, point)
        st['original runs'], st['relink runs'] = len(od), len(rd)
        per_point[key], all_stats[key] = res, dict(st)
        print('w6: %s: %s' % (key, json.dumps(dict(st))))
    out_items, counts, details = [], collections.Counter(), {}
    for s, n in orig.items:
        got = {key: res[s] for key, res in per_point.items() if s in res}
        if not got:
            continue
        first = next(iter(got.values()))
        name = best_name(orig.names[s]) if orig.names.get(s) else orig.name_of(s)
        units = sorted(orig.units.get(s, ()))
        if not units:
            holder = orig.owner_of(s)[1]
            units = sorted(orig.units.get(holder, ())) if holder is not None else []
        if first['how'] == 'library-owned':
            counts['OK'] += 1
            why = next(w for lo, hi, w in LIBRARY_OWNED if lo <= s < hi)
            out_items.append(dict(orig='0x%08x' % s, name=name, kind=orig.kind_of(s, n), unit=units[0] if units else None,
                                  orig_size=n, relink_addr=None, relink_size=0, **{'class': 'OK'},
                                  detail='library-owned, no storage: %s' % why, severity='note'))
            continue
        diffs = {key: r['diffs'] for key, r in got.items() if r['diffs']}
        short = first['short']
        cls = 'A' if short else 'E' if diffs else 'OK'
        counts[cls] += 1
        item = dict(orig='0x%08x' % s, name=name, kind=orig.kind_of(s, n), unit=units[0] if units else None,
                    orig_size=n, relink_addr='0x%08x' % first['relink'], relink_size=min(n, first['room']),
                    **{'class': cls})
        parts = []
        if short:                                    # the relink's storage ends inside the original's item
            nxt = rel.syms.at(first['relink'] + first['room'])
            parts.append('relink storage %d bytes, original item %d; reading past the end reaches %s' % (
                first['room'], n, nxt['symbol'] if nxt else 'the next item'))
        if first['how'] == 'library':
            parts.append('compared at the runtime library\'s own storage (%s)' % next(
                w for lo, hi, r, w in LIBRARY_BLOCKS if lo <= s < hi))
        if diffs:
            for key, ds in diffs.items():
                words = [describe_diff(orig, rel, pair, d) for d in ds[:3]]
                parts.append('%s: %d of %d fields differ (%s%s)' % (key, len(ds), got[key]['compared'], '; '.join(words),
                                                                    '; ...' if len(ds) > 3 else ''))
            if not first['live']:
                parts.append('no relocation of the relink reaches its copy (the original\'s code names the item; the '
                             'relink\'s code keeps that state elsewhere)')
            isl = rel.island_of(s)
            cat = category_of(s, name, first['live'], diffs, first['how'], isl[1] if isl else None)
            if cat == 'unnamed gap':
                parts.append('the relink has padding where the original has these bytes: no name covers them, so '
                             'globals.obj did not copy them')
            gap = gap_reads(orig, rel, s, diffs, relink_image) if cat == 'unnamed gap' else None
            severity, reason = judge(cat, name, units[0] if units else None, diffs, gap, s)
            parts.append('%s: %s' % (severity, reason))
            item['detail'] = '; '.join(parts)
            item['severity'] = severity
            details['0x%08x' % s] = dict(declaration=decl_of(item['unit'], name), units=units, how=first['how'],
                                         live=first['live'], category=cat, severity_reason=reason,
                                         points={key: [dict(offset='0x%x' % d[0], width=d[1], reason=d[2],
                                                            original=d[3][0], relink=d[4][0]) for d in ds]
                                                 for key, ds in diffs.items()})
        else:
            parts.append('equal at %s' % ', '.join(got))
            item['detail'] = '; '.join(parts)
            item['severity'] = 'note'
        out_items.append(item)
    snap = {}
    with open(os.path.join(SNAP, 'SNAPSHOT.txt'), encoding='utf-8') as f:
        for line in f:
            m = re.match(r'^main checkout: |^tools/link.py last changed in commit: (\w+)', line)
            if m and m.group(1):
                snap['commit'] = m.group(1)
            m = re.match(r'^sha256 relink: (\w+)', line)
            if m:
                snap['relink_sha256'] = m.group(1)
            m = re.match(r'^sha256 original \S+: (\w+)', line)
            if m:
                snap['image_sha256'] = m.group(1)
    iat_extra = []
    od, rd = runs_of('original', 'p1', 'p1'), runs_of(a.relink_image, 'p1', 'p1')
    if od and rd:
        rows, iat_extra = compare_iat(od[0], rd[0])
        for slot, rslot, key, cls, detail in rows:
            counts[cls] += 1
            if cls == 'D':                               # the slot measured absent; W8 reads its callers as dead
                detail = 'slot absent; W8: callers dead in both (%s)' % detail
            out_items.append(dict(orig='0x%08x' % slot, name=key, kind='iat', unit=None, orig_size=4,
                                  relink_addr='0x%08x' % rslot if rslot else None, relink_size=4 if rslot else 0,
                                  **{'class': cls}, detail='p1: ' + detail,
                                  severity='debt' if cls == 'D' else 'stop' if cls == 'C' else 'note'))
        print('w6: imports at p1: %s; the relink imports in addition: %s' % (
            dict(collections.Counter(r[3] for r in rows)), ', '.join(iat_extra) or 'nothing'))
    saves = compare_saves(a.relink_image)
    for mode, res in saves.items():
        for d in res['differing']:
            counts['E'] += 1
            out_items.append(dict(orig='fos:%s:%s' % (mode, d['element']), name=d['element'], kind='data', unit=None,
                                  orig_size=0, relink_addr=None, relink_size=0, **{'class': 'E'},
                                  detail='save of the %s run: %s, equal in the original\'s saves, differs in the '
                                         'relink\'s' % ('owner-save' if mode == 'owner' else 'coc', d['element']),
                                  severity='note'))
    hits = {key: {image: [d.meta.get('t') for d in runs_of(image, mode, point)]
                  for image in ('original', a.relink_image)} for mode, point, key in POINTS}
    pointees = compare_pointees(orig, rel, pair, a.relink_image)
    if pointees:
        for key, res in pointees.items():
            print('w6: heap objects of %s: %d pointers followed, %d fields, %d masked, %d varying in the relink only, '
                  '%d differing' % (res['label'], res['pointers'], res['fields'], res['masked'], res['relink_only'],
                                    len(res['differing'])))
    report = dict(method='runtime', snapshot=snap,
                  counts={c: counts.get(c, 0) for c in ('A', 'B', 'C', 'D', 'E', 'F', 'OK')},
                  items=out_items, w6=dict(points=all_stats, details=details, saves=saves, imports_added=iat_extra,
                                           hit_times=hits, pointees=pointees))
    table = collections.Counter()
    for o, det in details.items():
        for key in det['points']:
            table[(det['category'], key)] += 1
    for cat in CATEGORIES:
        print('w6: %-30s %s' % (cat, ', '.join('%s %d' % (key, table[(cat, key)]) for m, p, key in POINTS
                                               if table[(cat, key)])))
    report['w6']['categories'] = {cat: dict(meaning=CATEGORIES[cat], items=sum(1 for d in details.values()
                                                                               if d['category'] == cat))
                                  for cat in CATEGORIES}
    out = a.out or OUT
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', encoding='utf-8', newline='') as f:
        json.dump(report, f, indent=0)
    print('w6: %s: %s' % (out, json.dumps(report['counts'])))
    return 0


# ---- one level deeper: the heap objects of a few singletons -----------------------------------------------------

def compare_pointees(orig, rel, pair, relink_image='relink'):
    """{singleton: result} for POINTEE_ITEMS at p1: each heap pointer the singleton holds in every run of both
    programs, its target's POINTEE_BYTES compared field by field the same way as the static data (masks over each
    program's runs, image addresses through the translation, heap pointers as non-null). None without such dumps."""
    od = [d for d in runs_of('original', 'p1', 'p1') if d.meta.get('pointees')]
    rd = [d for d in runs_of(relink_image, 'p1', 'p1') if d.meta.get('pointees')]
    if not od or not rd:
        return None
    out = {}
    for item, size, label in POINTEE_ITEMS:
        key = '0x%08x' % item
        offs = set.intersection(*[set(d.meta['pointees'].get(key, {})) for d in od + rd])
        res = dict(label=label, pointers=len(offs), fields=0, masked=0, relink_only=0, differing=[],
                   original_runs=len(od), relink_runs=len(rd))
        for k in sorted(offs, key=lambda x: int(x, 16)):
            pv = [bytes.fromhex(d.meta['pointees'][key][k][1]) for d in od]
            pr = [bytes.fromhex(d.meta['pointees'][key][k][1]) for d in rd]
            for j in range(0, POINTEE_BYTES, 4):
                vs = [int.from_bytes(b[j:j + 4], 'little') for b in pv]
                ws = [int.from_bytes(b[j:j + 4], 'little') for b in pr]
                cs = [classify(v, d, orig.base, orig.size) for v, d in zip(vs, od)]
                cw = [classify(v, d, rel.base, rel.size) for v, d in zip(ws, rd)]
                res['fields'] += 1
                if len(set(vs)) > 1 and any(c != cs[0] for c in cs[1:]):
                    res['masked'] += 1
                    continue
                if len(set(ws)) > 1 and any(c != cw[0] for c in cw[1:]):
                    res['relink_only'] += 1
                    continue
                reason = pair.differ(vs[0], cs[0], ws[0], cw[0], None, od[0], rd[0])
                if reason:
                    res['differing'].append(dict(pointer=k, offset='0x%x' % j, reason=reason, original=cs[0][0],
                                                 relink=cw[0][0]))
        out[key] = res
    return out


# ---- the import slots, as the loader filled them -----------------------------------------------------------------

def compare_iat(od, rd):
    """[(original slot, 'dll!function', class, detail)] for every import of the original at p1: the value the loader
    wrote into each slot, as a module and an offset in it, against the relink's slot for the same import."""
    def table(path, dump):
        out = {}
        for d in imports(Image(path)):
            for fn in d['functions']:
                key = '%s!%s' % (d['dll'].lower(), fn.get('name') or '#%d' % fn['ordinal'])
                slot = int(fn['iat'], 16)
                v = dump.u32(slot)
                m = dump.module(v) if v else None
                out[key] = (slot, (m[2], v - m[0]) if m else ('?', v))
        return out
    o, r = table(ORIGINAL, od), table(RELINK, rd)
    rows = []
    for key in sorted(o):
        slot, bound = o[key]
        if key not in r:
            rows.append((slot, None, key, 'D', 'the relink imports no %s: its slot does not exist' % key))
        elif r[key][1] != bound:
            rows.append((slot, r[key][0], key, 'C', 'bound to %s+0x%x in the original, %s+0x%x in the relink' % (
                bound[0], bound[1], r[key][1][0], r[key][1][1])))
        else:
            rows.append((slot, r[key][0], key, 'OK', 'bound to the same function in both (%s)' % bound[0]))
    extra = sorted(set(r) - set(o))
    return rows, extra


# ---- the saves ---------------------------------------------------------------------------------------------------

def save_keys(s):
    """A parsed save (fos_diff.parse) as {structural element: value}: what two saves of the same moment should share."""
    out = {}
    for k in ('version', 'width', 'height', 'save_number', 'status', 'level', 'location', 'play_time'):
        out['header %s' % k] = s['header'][k]
    out['form version'] = s['form_version']
    out['plugins'] = ' '.join(s['plugins'])
    for g in ('global1', 'global2'):
        for ty, size in s[g].items():
            out['%s type %s bytes' % ('global data 1' if g == 'global1' else 'global data 2', ty)] = size
    out['change forms'] = s['changes']['count']
    out['change forms created'] = s['changes']['created']
    for ty, n in s['changes']['by_type'].items():
        out['change forms %s' % ty] = n
        out['change forms %s bytes' % ty] = s['changes']['bytes_by_type'][ty]
        for bit, m in s['changes']['flags_by_type'].get(ty, {}).items():
            out['change forms %s flag %s' % (ty, bit)] = m
    out['form ID array'] = s['form_id_arrays'][0] if s['form_id_arrays'] else None
    out['second form ID array'] = s['form_id_arrays'][1] if len(s['form_id_arrays']) > 1 else None
    out['history bytes'] = s['history']
    out['file bytes'] = s['size']
    out['structure'] = '; '.join(s['problems']) or 'parsed to the last byte'
    return out


def saves_of(image, mode):
    """[(run folder, save path)] of image's runs in mode, oldest first: the save our script wrote."""
    out = []
    for d in sorted(os.listdir(DUMPS)):
        p = os.path.join(DUMPS, d)
        if not d.endswith('_%s_%s' % (image, mode)) or not os.path.exists(os.path.join(p, 'run.json')):
            continue
        with open(os.path.join(p, 'run.json'), encoding='utf-8') as f:
            run = json.load(f)
        path = os.path.join(run.get('saves_folder') or '', SAVE_NAME + '.fos')
        if os.path.exists(path):
            out.append((d, path))
    return out


def compare_saves(relink_image='relink'):
    """{mode: result}: for each mode with saves of both programs, the elements equal in the original's saves (all of
    them, when there are two or more) and different in a relink's save: class E, keyed by the save's section."""
    sys.path.insert(0, HERE)
    import fos_diff
    out = {}
    for mode in ('play', 'owner'):
        os_, rs = saves_of('original', mode), saves_of(relink_image, mode)
        if not os_ or not rs:
            continue
        ok = [save_keys(fos_diff.parse(p)) for d, p in os_]
        rk = [save_keys(fos_diff.parse(p)) for d, p in rs]
        keys = sorted(set().union(*ok, *rk))
        noisy, diffs = [], []
        for k in keys:
            vo = [o.get(k) for o in ok]
            vr = [r.get(k) for r in rk]
            if all(isinstance(v, int) for v in vo + vr):
                # a count or a size: the original's runs give a range (two walks never touch exactly the same
                # references); the relink's value is a finding outside that range widened by its own spread
                lo, hi = min(vo), max(vo)
                if hi > lo:
                    noisy.append(k)
                if any(v < lo - (hi - lo) or v > hi + (hi - lo) for v in vr):
                    diffs.append(dict(element=k, original=vo if hi > lo else lo, relink=vr if len(vr) > 1 else vr[0]))
                continue
            if len(set(repr(v) for v in vo)) > 1:
                noisy.append(k)
                continue
            if any(v != vo[0] for v in vr):
                diffs.append(dict(element=k, original=vo[0], relink=vr if len(vr) > 1 else vr[0]))
        out[mode] = dict(original_saves=[d for d, p in os_], relink_saves=[d for d, p in rs], elements=len(keys),
                         noisy_in_the_original=len(noisy), noisy=noisy, differing=diffs,
                         sizes=dict(original=[o['file bytes'] for o in ok], relink=[r['file bytes'] for r in rk]))
    return out


def cmd_ab(a):
    """The same relink bytes from two paths: items stable over the link-folder runs whose classed value differs in a
    snapshot-folder run. Whatever shows here comes from Windows (the compatibility layer), not from the link."""
    orig = Original()
    rel = Relink(orig)
    ld, sd = runs_of('relink', a.mode, a.point), runs_of('relinkS', a.mode, a.point)
    if not ld or not sd:
        raise SystemExit('w6: need relink and relinkS dumps of %s' % a.point)
    stats, names = collections.Counter(), []
    for s, n in orig.items:
        r, room, how = rel.locate(s)
        if r is None:
            continue
        m = min(n, room)
        if not all(d.has(r, m) for d in ld + sd):
            continue
        stats['items compared'] += 1
        lb, sb = [d.bytes(r, m) for d in ld], [d.bytes(r, m) for d in sd]
        hit = 0
        for k, w in fields(s, m):
            ls = [int.from_bytes(b[k:k + w], 'little') for b in lb]
            ss = [int.from_bytes(b[k:k + w], 'little') for b in sb]
            cl = [classify(v, d, rel.base, rel.size) if w == 4 else ('num', v) for v, d in zip(ls, ld)]
            cs = [classify(v, d, rel.base, rel.size) if w == 4 else ('num', v) for v, d in zip(ss, sd)]
            if len(set(ls)) > 1 and any(c != cl[0] for c in cl[1:]):
                continue                                # the link-folder runs vary there: noise
            if any(v != ls[0] and c != cl[0] for v, c in zip(ss, cs)):
                hit += 1
        if hit:
            stats['items differing'] += 1
            stats['fields differing'] += hit
            names.append('0x%08x %s (%d)' % (s, orig.name_of(s) or '-', hit))
    print(json.dumps(dict(stats)))
    for line in names:
        print('  ' + line)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd')
    r = sub.add_parser('run', help='one run through the probe, with dumps at our points')
    r.add_argument('--image', choices=('original', 'relink', 'relinkS'), required=True,
                   help='relinkS: the relink from the snapshot folder itself (no compatibility layer there)')
    r.add_argument('--mode', choices=sorted(MODES), required=True)
    r.add_argument('--label', required=True)
    r.add_argument('--owner-save', help='for --mode owner: the file name of one of your saves in %s' % OWNER_SAVES)
    r.add_argument('--probe-arg', action='append', default=[], metavar='"OPTION VALUE"',
                   help='an extra option for the probe, e.g. "--trace 0x009fea2a" (repeatable)')
    r.add_argument('--follow-form', metavar='FORMID',
                   help='record every NotifyFormIDChanged call for this form (hex), with its chain, the thread\'s '
                        'save-load flag word as each program\'s code reads and writes it, and ShouldSaveForm\'s answer')
    m = sub.add_parser('mask', help='the noise mask of two runs of one program at one point')
    m.add_argument('--point', default='p1')
    m.add_argument('--image', choices=('original', 'relink'), default='original')
    m.add_argument('runs', nargs=2)
    c = sub.add_parser('compare', help='original against relink at every point with dumps; writes %s' % OUT)
    c.add_argument('--relink-image', default='relink', choices=('relink', 'relinkS'),
                   help='relinkS: the runs from the snapshot folder (no compatibility layer), for the A/B')
    c.add_argument('--out', help='another output file (an A/B goes to a scratch file, not %s)' % OUT)
    b = sub.add_parser('ab', help='the relink run from the link folder against the same bytes run from the snapshot '
                       'folder: what the compatibility layer alone changes, item by item')
    b.add_argument('--point', default='p1')
    b.add_argument('--mode', default='p1')
    sub.add_parser('saves', help='the saves of the plays and of the owner-save runs, by structure')
    a = ap.parse_args()
    if a.cmd == 'saves':
        print(json.dumps(compare_saves(), indent=1))
        return 0
    if a.cmd == 'ab':
        return cmd_ab(a)
    if a.cmd == 'run':
        return cmd_run(a)
    if a.cmd == 'mask':
        return cmd_mask(a)
    if a.cmd == 'compare':
        return cmd_compare(a)
    ap.print_help()
    return 1


if __name__ == '__main__':
    sys.exit(main())
