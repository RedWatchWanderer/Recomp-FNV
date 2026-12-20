"""Re-apply patch 0001 (the 12 imports the decomp calls under another API's name) to an upstream fnv_decomp tree.

The matcher compares an import call by its IAT slot's address, never by the name, so a unit can call kernel32's
InterlockedDecrement under the name TryEnterCriticalSection and still match byte for byte. A relink against the real
import libraries then imports the named function instead. This rewrites each such call to the API the original's slot
imports, and renames the key in that unit's own `symbols` map (same address).

Upstream main 091be58e (2026-12-10) still had all 15 bindings wrong; the code around them had changed, so the old
patch no longer applied. Every edit below names the exact text and how often it must occur: the script changes
nothing unless every count holds.

usage: python tools/port_import_names.py [--decomp fnv_decomp] [--check]
"""
import argparse
import json
import os
import sys

# (source file, [(old text, new text, expected occurrences)])
SOURCE_EDITS = [
    ('src/bsaudio/bsgamesound.cpp', [
        ('extern "C" __declspec(dllimport) void* __stdcall GetModuleHandleA(const char*);',
         'extern "C" __declspec(dllimport) long __stdcall CoInitialize(void*);', 1),
        ('        GetModuleHandleA(0);', '        CoInitialize(0);', 1),
    ]),
    ('src/bssystem/archive.cpp', [
        # windows.h declares TryEnterCriticalSection; the unit declares InterlockedDecrement itself at file scope.
        ('if (!TryEnterCriticalSection((CRITICAL_SECTION*)&p->field))',
         'if (!InterlockedDecrement((volatile long*)&p->field))', 1),
        ('if (TryEnterCriticalSection((CRITICAL_SECTION*)&sub->unk08) == 0)',
         'if (InterlockedDecrement((volatile long*)&sub->unk08) == 0)', 1),
    ]),
    ('src/fallout/interface/menus/startmenu.cpp', [
        ('extern "C" __declspec(dllimport) HWND__* __stdcall GetForegroundWindow();',
         'extern "C" __declspec(dllimport) HWND__* __stdcall GetActiveWindow();', 1),
        ('SetCooperativeLevel(GetForegroundWindow(), ', 'SetCooperativeLevel(GetActiveWindow(), ', 2),
    ]),
    ('src/fallout/misc/main.cpp', [
        ('extern "C" __declspec(dllimport) HWND__* __stdcall GetForegroundWindow();',
         'extern "C" __declspec(dllimport) HWND__* __stdcall GetActiveWindow();', 1),
        ('extern "C" __declspec(dllimport) void* __stdcall GetForegroundWindow();',
         'extern "C" __declspec(dllimport) void* __stdcall GetActiveWindow();', 1),
        ('GetForegroundWindow()', 'GetActiveWindow()', 3),
    ]),
    ('src/fallout_shared/tesdatahandler.cpp', [
        ('// This unit imports lstrcpy through its original IAT entry.\n#undef lstrcpy\n'
         'extern "C" __declspec(dllimport) char* __stdcall lstrcpy(char*, const char*);',
         '// This unit imports lstrcpyA through its original IAT entry.\n#undef lstrcpyA\n'
         'extern "C" __declspec(dllimport) char* __stdcall lstrcpyA(char*, const char*);', 1),
        ('            lstrcpy(szFilename, m_Path);', '            lstrcpyA(szFilename, m_Path);', 1),
    ]),
    ('src/fallout_shared/tessaveloadgame.cpp', [
        ('extern "C" __declspec(dllimport) void __stdcall GetSystemTime(TimeHeader*);\n'
         'extern "C" __declspec(dllimport) int __stdcall CoCreateGuid(void*);',
         'extern "C" __declspec(dllimport) void __stdcall GetLocalTime(TimeHeader*);\n'
         'extern "C" __declspec(dllimport) void __stdcall GetSystemTime(void*);', 1),
        ('    GetSystemTime(&_n);', '    GetLocalTime(&_n);', 1),
        ('        CoCreateGuid(&unk98);', '        GetSystemTime(&unk98);', 1),
    ]),
    ('src/gamebryo2.2/corelibs/nimain/niavobject.cpp', [
        # The unit's own InterlockedDecrement declarations come later in the file, so this one takes the old one's
        # place (the later C++ declarations then share its C linkage; the matcher binds both by the slot address).
        ('extern "C" __declspec(dllimport) int __stdcall IsBadCodePtr(void* p);',
         'extern "C" __declspec(dllimport) long __stdcall InterlockedDecrement(long volatile* p);', 1),
        ('if (!IsBadCodePtr(&p->m_04))', 'if (!InterlockedDecrement((volatile long*)&p->m_04))', 1),
    ]),
    ('src/staging/blk_004a0000_od.cpp', [
        ('extern "C" __declspec(dllimport) int __stdcall GetComputerNameA(char* lpBuffer, unsigned long* nSize);',
         'extern "C" __declspec(dllimport) int __stdcall GetUserNameA(char* lpBuffer, unsigned long* pcbBuffer);', 1),
        ('if (GetComputerNameA(g_acB4A30ComputerName, &ulSize))',
         'if (GetUserNameA(g_acB4A30ComputerName, &ulSize))', 1),
    ]),
    ('src/staging/blk_00a20000_od.cpp', [
        ('extern "C" __declspec(dllimport) char* __stdcall lstrcpyA(char* dst, const char* src);',
         '// kernel32!CompareFileTime (the original\'s IAT slot), declared with the parameter types the earlier lstrcpyA\n'
         '// guess had: the string literal numbering of this unit ($SG...) depends on them.\n'
         'extern "C" __declspec(dllimport) char* __stdcall CompareFileTime(char* dst, const char* src);', 1),
        ('    return lstrcpyA(dst + 4, src + 4);', '    return CompareFileTime(dst + 4, src + 4);', 1),
    ]),
    ('src/staging/blk_00b00000_od.cpp', [
        ('extern "C" __declspec(dllimport) void __stdcall DestroyWindow(void*);',
         'extern "C" __declspec(dllimport) void __stdcall DeleteCriticalSection(void*);', 1),
        ('    DestroyWindow((void*)((char*)this + 0x54));', '    DeleteCriticalSection((void*)((char*)this + 0x54));', 1),
    ]),
    ('src/staging/blk_00ba0000_o2.cpp', [
        ('if (pLock != 0 && !TryEnterCriticalSection(&pLock->cs))',
         'if (pLock != 0 && !InterlockedDecrement((long volatile*)&pLock->cs))', 1),
    ]),
    ('src/staging/blk_00c40000_od.cpp', [
        # BSTaskThread's destructor closes its thread handles (windows.h declares both names).
        ('    DeleteObject(*(void**)((char*)thisPtr + ', '    CloseHandle(*(void**)((char*)thisPtr + ', 3),
    ]),
    ('src/staging/blk_00ec0000_od.cpp', [
        ('extern "C" __declspec(dllimport) int __stdcall SetThreadPriorityBoost(void* hThread, int fDisable);',
         'extern "C" __declspec(dllimport) int __stdcall BinkPause(void* bink, int pause);', 1),
        ('    SetThreadPriorityBoost(reinterpret_cast<void*>(reinterpret_cast<int*>(this)[0]), 1);',
         '    BinkPause(reinterpret_cast<void*>(reinterpret_cast<int*>(this)[0]), 1);', 1),
    ]),
    ('src/unmapped/r500assembler.cpp', [
        ('extern "C" __declspec(dllimport) char* __stdcall lstrcpy(char*, const char*);',
         'extern "C" __declspec(dllimport) char* __stdcall lstrcpyA(char*, const char*);', 1),
        ('                    lstrcpy(path, ', '                    lstrcpyA(path, ', 1),
    ]),
]

# (unit source, {old symbols-map key: new key}, the slot's address). Renames within one unit apply at once, so a swap
# (tessaveloadgame's two) is safe. When the new key is already in the map at the same address, the old key is dropped.
RECIPE_EDITS = [
    ('src/bsaudio/bsgamesound.cpp', {'__imp__GetModuleHandleA@4': '__imp__CoInitialize@4'}),
    ('src/bssystem/archive.cpp', {'__imp__TryEnterCriticalSection@4': '__imp__InterlockedDecrement@4'}),
    ('src/fallout/interface/menus/startmenu.cpp', {'__imp__GetForegroundWindow@0': '__imp__GetActiveWindow@0'}),
    ('src/fallout/misc/main.cpp', {'__imp__GetForegroundWindow@0': '__imp__GetActiveWindow@0'}),
    ('src/fallout_shared/tesdatahandler.cpp', {'__imp__lstrcpy@8': '__imp__lstrcpyA@8'}),
    ('src/fallout_shared/tessaveloadgame.cpp', {'__imp__CoCreateGuid@4': '__imp__GetSystemTime@4',
                                                '__imp__GetSystemTime@4': '__imp__GetLocalTime@4'}),
    ('src/gamebryo2.2/corelibs/nimain/niavobject.cpp', {'__imp__IsBadCodePtr@4': '__imp__InterlockedDecrement@4'}),
    ('src/staging/blk_004a0000_od.cpp', {'__imp__GetComputerNameA@8': '__imp__GetUserNameA@8'}),
    ('src/staging/blk_00a20000_od.cpp', {'__imp__lstrcpyA@8': '__imp__CompareFileTime@8'}),
    ('src/staging/blk_00b00000_od.cpp', {'__imp__DestroyWindow@4': '__imp__DeleteCriticalSection@4'}),
    ('src/staging/blk_00ba0000_o2.cpp', {'__imp__TryEnterCriticalSection@4': '__imp__InterlockedDecrement@4'}),
    ('src/staging/blk_00c40000_od.cpp', {'__imp__DeleteObject@4': '__imp__CloseHandle@4'}),
    ('src/staging/blk_00ec0000_od.cpp', {'__imp__SetThreadPriorityBoost@8': '__imp__BinkPause@8'}),
    ('src/unmapped/r500assembler.cpp', {'__imp__lstrcpy@8': '__imp__lstrcpyA@8'}),
]


def rename_keys(src, unit, renames):
    """Rename keys of one unit's symbols map in place, keeping their order; return the problems found."""
    problems, syms = [], unit['symbols']
    new_map, taken = {}, {renames[k]: syms[k] for k in renames}
    for k, v in syms.items():
        if k in renames:        # checked first, so a swap of two names works
            k = renames[k]
        elif k in taken:
            if v != taken[k]:
                problems.append('%s: %s already maps to %s, the rename gives %s' % (src, k, v, taken[k]))
            continue            # the renamed entry supplies it
        if k in new_map and new_map[k] != v:
            problems.append('%s: %s would map to %s and %s' % (src, k, new_map[k], v))
        new_map[k] = v
    unit['symbols'] = new_map
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--decomp', default='fnv_decomp')
    ap.add_argument('--check', action='store_true', help='verify every count, change nothing')
    args = ap.parse_args()
    problems, sources = [], {}
    for rel, edits in SOURCE_EDITS:
        path = os.path.join(args.decomp, rel)
        with open(path, 'r', encoding='utf-8', newline='') as f:
            text = f.read()
        crlf = '\r\n' in text
        for old, new, n in edits:
            o, w = (old.replace('\n', '\r\n'), new.replace('\n', '\r\n')) if crlf else (old, new)
            got = text.count(o)
            if got != n:
                problems.append('%s: %r found %d times, expected %d' % (rel, old[:70], got, n))
            text = text.replace(o, w)
        sources[path] = text
    recipe_path = os.path.join(args.decomp, 'build', 'units.json')
    with open(recipe_path, 'r', encoding='utf-8', newline='') as f:
        recipe_text = f.read()
    recipe = json.loads(recipe_text)
    by_source = {}
    for u in recipe['units']:
        by_source.setdefault(u['source'], []).append(u)
    for src, renames in RECIPE_EDITS:
        # A source can be compiled as more than one unit (startmenu.cpp is two); rename in each unit whose map holds
        # the old keys, and require at least one.
        units = [u for u in by_source.get(src, []) if all(k in u['symbols'] for k in renames)]
        if not units:
            problems.append('%s: no unit of that source has all of %s' % (src, sorted(renames)))
            continue
        for unit in units:
            problems.extend(rename_keys(src, unit, renames))
    if problems:
        print('NOTHING CHANGED:\n  ' + '\n  '.join(problems))
        return 1
    if args.check:
        print('check: all %d source edits and %d recipe edits apply' % (
            sum(len(e) for _, e in SOURCE_EDITS), len(RECIPE_EDITS)))
        return 0
    for path, text in sources.items():
        with open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(text)
    nl = '\r\n' if '\r\n' in recipe_text else '\n'
    out = json.dumps(recipe, indent=1, ensure_ascii=False).replace('\n', nl) + (nl if recipe_text.endswith('\n') else '')
    with open(recipe_path, 'w', encoding='utf-8', newline='') as f:
        f.write(out)
    print('applied: %d files, %d units' % (len(sources), len(RECIPE_EDITS)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
