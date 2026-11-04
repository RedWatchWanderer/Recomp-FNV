#!/usr/bin/env python3
"""Keyboard and mouse input to the game's window, for `tools/launch_probe.py --play` (plan A2, milestone 2 part 2).

The game reads the keyboard and the mouse through DirectInput in the foreground: it sees only input that Windows
routes to its window while that window is the foreground window, and it reads scan codes, not characters. So every key
goes in as a scan code through SendInput (the path a physical key takes, under DirectInput and the window messages
alike), and before every key or mouse event the game's window is made the foreground window and checked. If Windows
refuses, the step fails and nothing is sent: a run never types into another program.

A play script is a text file, one step per line ('#' starts a comment, except on a 'type' line):
  at T                 wait until T seconds after the start of the run
  wait S               wait S seconds
  window [S]           wait until the game has a window (at most S seconds, default 120)
  key NAME ...         press and release each key in turn (names below; 'grave' is the console key, '~')
  type TEXT            the rest of the line, key by key (letters, digits, space and - _ . , \\ / : ; ' " = + ( ))
  hold NAME[+NAME] S   hold keys down together for S seconds (walk: hold w 5)
  mouse DX DY [N]      move the mouse by DX, DY counts, in N steps (look around)
  click [left|right]   press and release a mouse button
  shot LABEL [SCALE]   a picture of the game's window (every SCALE-th pixel, default 6)
  waitsave NAME [S]    wait until the save NAME.fos is in the run's save folder and has stopped growing (default 60 s)
  stop                 end the run here (the probe then closes the game)
"""
import ctypes
import ctypes.wintypes as wt
import os
import threading
import time

u32 = ctypes.WinDLL('user32', use_last_error=True)
k32 = ctypes.WinDLL('kernel32', use_last_error=True)

# set-1 scan codes; the arrow and editing keys are extended (an E0 prefix: KEYEVENTF_EXTENDEDKEY)
KEYS = dict(esc=0x01, minus=0x0c, equals=0x0d, backspace=0x0e, tab=0x0f, lbracket=0x1a, rbracket=0x1b, enter=0x1c,
            ctrl=0x1d, semicolon=0x27, quote=0x28, grave=0x29, shift=0x2a, backslash=0x2b, comma=0x33, period=0x34,
            slash=0x35, rshift=0x36, alt=0x38, space=0x39, capslock=0x3a, f11=0x57, f12=0x58)
KEYS.update({c: 0x02 + i for i, c in enumerate('1234567890')})
KEYS.update({c: 0x10 + i for i, c in enumerate('qwertyuiop')})
KEYS.update({c: 0x1e + i for i, c in enumerate('asdfghjkl')})
KEYS.update({c: 0x2c + i for i, c in enumerate('zxcvbnm')})
KEYS.update({'f%d' % (i + 1): 0x3b + i for i in range(10)})
EXTENDED = dict(up=0x48, down=0x50, left=0x4b, right=0x4d, home=0x47, end=0x4f, pgup=0x49, pgdn=0x51, insert=0x52,
                delete=0x53)
CHARS = {' ': ('space', False), '-': ('minus', False), '_': ('minus', True), '.': ('period', False),
         ',': ('comma', False), '\\': ('backslash', False), '/': ('slash', False), ':': ('semicolon', True),
         ';': ('semicolon', False), "'": ('quote', False), '"': ('quote', True), '=': ('equals', False),
         '+': ('equals', True), '(': ('9', True), ')': ('0', True)}
KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE = 0x1, 0x2, 0x8
MOUSE = dict(move=0x1, left=(0x2, 0x4), right=(0x8, 0x10))
HOLD, GAP = 0.08, 0.06              # a key stays down over a few frames: the game polls DirectInput once per frame


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [('wVk', wt.WORD), ('wScan', wt.WORD), ('dwFlags', wt.DWORD), ('time', wt.DWORD),
                ('dwExtraInfo', ctypes.c_size_t)]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [('dx', wt.LONG), ('dy', wt.LONG), ('mouseData', wt.DWORD), ('dwFlags', wt.DWORD), ('time', wt.DWORD),
                ('dwExtraInfo', ctypes.c_size_t)]


class _INPUT_U(ctypes.Union):
    _fields_ = [('ki', KEYBDINPUT), ('mi', MOUSEINPUT), ('pad', ctypes.c_byte * 32)]


class INPUT(ctypes.Structure):
    _anonymous_ = ('u',)
    _fields_ = [('type', wt.DWORD), ('u', _INPUT_U)]


u32.SendInput.argtypes = [wt.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
u32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
u32.AttachThreadInput.argtypes = [wt.DWORD, wt.DWORD, wt.BOOL]
u32.SetForegroundWindow.argtypes = [wt.HWND]
u32.BringWindowToTop.argtypes = [wt.HWND]
u32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
u32.IsIconic.argtypes = [wt.HWND]
u32.GetForegroundWindow.restype = wt.HWND


def scan_of(name):
    """(scan code, extended) of a key name."""
    n = name.lower()
    if n in EXTENDED:
        return EXTENDED[n], True
    if n in KEYS:
        return KEYS[n], False
    raise ValueError('unknown key %r' % name)


def foreground(hwnd):
    """Make hwnd the foreground window; True when it is. Windows lets the foreground thread hand the focus on, so the
    request is made while attached to that thread's input."""
    if u32.GetForegroundWindow() == hwnd:
        return True
    me = k32.GetCurrentThreadId()
    front = u32.GetForegroundWindow()
    other = u32.GetWindowThreadProcessId(front, None) if front else 0
    attached = bool(other and other != me and u32.AttachThreadInput(me, other, True))
    try:
        if u32.IsIconic(hwnd):
            u32.ShowWindow(hwnd, 9)                     # SW_RESTORE
        u32.BringWindowToTop(hwnd)
        u32.SetForegroundWindow(hwnd)
    finally:
        if attached:
            u32.AttachThreadInput(me, other, False)
    for _ in range(20):
        if u32.GetForegroundWindow() == hwnd:
            return True
        time.sleep(0.05)
    return False


def send(inputs):
    arr = (INPUT * len(inputs))(*inputs)
    return u32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT)) == len(inputs)


def key_event(name, up):
    scan, ext = scan_of(name)
    i = INPUT(type=1)
    i.ki = KEYBDINPUT(0, scan, KEYEVENTF_SCANCODE | (KEYEVENTF_KEYUP if up else 0) | (KEYEVENTF_EXTENDEDKEY if ext else 0),
                      0, 0)
    return i


def mouse_event(flags, dx=0, dy=0):
    i = INPUT(type=0)
    i.mi = MOUSEINPUT(dx, dy, 0, flags, 0, 0)
    return i


def keys_of_text(text):
    """[(key name, shift)] that type text on a US layout."""
    out = []
    for c in text:
        if c.isalpha() and c.isascii():
            out.append((c.lower(), c.isupper()))
        elif c.isdigit():
            out.append((c, False))
        elif c in CHARS:
            out.append(CHARS[c])
        else:
            raise ValueError('no key for %r' % c)
    return out


class Player(threading.Thread):
    """Runs a play script against the game's window. window_of(pid) finds the window, shoot(label, scale, hwnd) takes a
    picture and returns its path, saves is the run's save folder. log holds one record per step; failed names the
    step that stopped the script (nothing was sent for it); end_run is set by 'stop' or a failure."""

    def __init__(self, path, pid, t0, window_of, shoot, saves):
        super().__init__(daemon=True)
        self.steps = []
        with open(path, encoding='utf-8') as f:
            for n, line in enumerate(f, 1):
                text = line.split('#', 1)[0].strip() if not line.lstrip().lower().startswith('type ') else line.strip()
                if text:
                    self.steps.append((n, text))
        self.pid, self.t0, self.window_of, self.shoot, self.saves = pid, t0, window_of, shoot, saves
        self.log, self.failed, self.shots = [], None, []
        self.end_run, self.done = threading.Event(), threading.Event()
        self.cancel = threading.Event()             # set by the probe when the run ends first

    def now(self):
        return round(time.time() - self.t0, 2)

    def wait(self, seconds):
        return not self.cancel.wait(max(0.0, seconds))

    def front(self):
        hwnd = self.window_of(self.pid)
        if not hwnd:
            raise RuntimeError('the game has no window')
        if not foreground(hwnd):
            raise RuntimeError('Windows refused to bring the game to the front; nothing sent')
        return hwnd

    def press(self, names):
        """Keys down together, held, released in reverse; the window checked first."""
        self.front()
        if not send([key_event(n, False) for n in names]):
            raise RuntimeError('SendInput refused a key (error %d)' % ctypes.get_last_error())
        self.wait(HOLD)
        send([key_event(n, True) for n in reversed(names)])
        self.wait(GAP)

    def step(self, text):
        word, _, rest = text.partition(' ')
        word, args = word.lower(), rest.split()
        if word == 'at':
            self.wait(float(args[0]) - (time.time() - self.t0))
        elif word == 'wait':
            self.wait(float(args[0]))
        elif word == 'window':
            limit = time.time() + float(args[0] if args else 120)
            while not self.window_of(self.pid):
                if time.time() > limit or not self.wait(0.5):
                    raise RuntimeError('no window')
            return 'window'
        elif word == 'key':
            for n in args:
                self.press([n])
        elif word == 'type':
            for name, shift in keys_of_text(rest):
                self.press(['shift', name] if shift else [name])
        elif word == 'hold':
            names = args[0].split('+')
            self.front()
            send([key_event(n, False) for n in names])
            end = time.time() + float(args[1])
            while time.time() < end and not self.cancel.is_set():
                if u32.GetForegroundWindow() != self.window_of(self.pid):
                    send([key_event(n, True) for n in reversed(names)])
                    raise RuntimeError('the game lost the front while a key was held; released')
                self.wait(0.1)
            send([key_event(n, True) for n in reversed(names)])
            self.wait(GAP)
        elif word == 'mouse':
            dx, dy = int(args[0]), int(args[1])
            n = int(args[2]) if len(args) > 2 else max(1, max(abs(dx), abs(dy)) // 20)
            self.front()
            done_x = done_y = 0
            for i in range(1, n + 1):
                x, y = dx * i // n - done_x, dy * i // n - done_y
                done_x, done_y = done_x + x, done_y + y
                if u32.GetForegroundWindow() != self.window_of(self.pid):
                    raise RuntimeError('the game lost the front while the mouse moved')
                send([mouse_event(MOUSE['move'], x, y)])
                self.wait(0.015)
        elif word == 'click':
            down, up = MOUSE[args[0] if args else 'left']
            self.front()
            send([mouse_event(down)])
            self.wait(HOLD)
            send([mouse_event(up)])
            self.wait(GAP)
        elif word == 'shot':
            hwnd = self.window_of(self.pid)
            if not hwnd:
                return 'no window: no picture'
            path = self.shoot(args[0] if args else 'shot', int(args[1]) if len(args) > 1 else 6, hwnd)
            self.shots.append(path)
            return path
        elif word == 'waitsave':
            path = os.path.join(self.saves, args[0] + '.fos')
            limit, last = time.time() + float(args[1] if len(args) > 1 else 60), -1
            while time.time() < limit:
                size = os.path.getsize(path) if os.path.exists(path) else -1
                if size > 0 and size == last:
                    return '%s: %d bytes' % (os.path.basename(path), size)
                last = size
                if not self.wait(1.5):
                    break
            raise RuntimeError('no finished save %s' % path)
        elif word == 'stop':
            self.end_run.set()
            return 'stop'
        else:
            raise ValueError('unknown step %r' % word)
        return 'ok'

    def run(self):
        try:
            for n, text in self.steps:
                if self.cancel.is_set():
                    break
                try:
                    result = self.step(text)
                except Exception as e:        # the step failed: record it, send nothing more
                    self.failed = 'line %d (%s): %s' % (n, text, e)
                    self.log.append(dict(t=self.now(), line=n, step=text, failed=str(e)))
                    print('%6.2f play line %d %s: FAILED %s' % (self.now(), n, text, e))
                    self.end_run.set()
                    break
                self.log.append(dict(t=self.now(), line=n, step=text, result=result))
                if text.split()[0].lower() in ('shot', 'waitsave', 'window', 'stop'):
                    print('%6.2f play %s: %s' % (self.now(), text, result))
                if self.end_run.is_set():
                    break
        finally:
            self.done.set()
