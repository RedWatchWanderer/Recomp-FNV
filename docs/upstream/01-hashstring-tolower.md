# Draft issue: `HashString` calls `_tolower` where the original calls `tolower`

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02) through this project's clone.

## Summary

`FUN_00ec1d50_class::HashString` (`src/staging/blk_00ec0000_od.cpp`) declares and calls the C runtime's `_tolower`.
The original calls `tolower`, a different runtime function. The unit still matches byte for byte, because the call's
target is checked by address and the unit's symbols map binds the `_tolower` name to the original's `tolower`
address. A program linked from the objects calls the other function, and the hash stops being case-insensitive.

## Where

- `src/staging/blk_00ec0000_od.cpp:2373`: `extern "C" int __cdecl _tolower(int c);`
- `src/staging/blk_00ec0000_od.cpp:2385` to `2398`: `FUN_00ec1d50_class::HashString` (`@fnv 0x00ec1d50`), the call at
  line 2396: `h = (h << 5) + h + (cLower = (char)_tolower(*apString++));`
- `build/units.json`, this unit's `symbols`: `"__tolower": "0x00ec67aa"` (`__tolower` is the decorated name of the C
  function `_tolower`).

## What the original does

The call at `0x00ec1d50` goes to `0x00ec67aa`, which lies in the image's copy of the VC9 runtime's `tolower.obj`
(`libcmt.lib(tolower.obj)`, `.text 0x00ec6695..0x00ec67d6`, from the library inventory in this project's
`docs/out_of_scope.md`). The project's W5 check (`docs/image_diff/bytes.md`) identifies `0x00ec67aa` as `tolower`.

## Why byte matching cannot see it

The call is `call rel32`. Its target field is relocated, so the matcher does not compare its bytes; it compares the
target through the unit's map. The map says `__tolower` stands for `0x00ec67aa`, which is the original's target, so
the check passes. The name, though, is another function's. A linker binds by name, and `__tolower` is the runtime's
`_tolower`.

## The behavioural effect

The two functions differ:

- `tolower(c)` changes only `A`..`Z` and returns every other character unchanged.
- `_tolower(c)` is meant only for uppercase letters. It returns `c - 'A' + 'a'` for any input, so `a` becomes
  `0x81`, a digit or `.` also moves by 32.

So in a linked program `HashString` gives the same value as the original only for strings with no lowercase letter,
digit or punctuation (W5, `bytes.md`, stage 1 table, the `0x00ec67aa` row, severity stop). It is also no longer
case-insensitive: `"Foo"` and `"foo"` now hash differently, where the original hashes them alike. That second
consequence is our reading of the code, not measured. Whether lookups then miss depends on how the table compares
keys. The unit also has case-insensitive comparers (`_NiStricmp` at line 35, `__stricmp` at line 49), but we did not
trace which table uses `HashString`.

## Suggested fix (byte-preserving)

```cpp
extern "C" int __cdecl tolower(int c);          // line 2373
...
h = (h << 5) + h + (cLower = (char)tolower(*apString++));   // line 2396
```

In the unit's `symbols` map, replace `"__tolower": "0x00ec67aa"` with `"_tolower": "0x00ec67aa"` (`_tolower` is the
decorated name of `tolower`). An explicit declaration, as the unit already uses, avoids `<ctype.h>`, where MSVC
defines `_tolower` as a macro. The call stays `call rel32` to the same address. So the unit should match as before:

```
python tools/build_and_match.py --image <your FalloutNV.exe> --only blk_00ec0000_od
```

Not compiled by us: the expected match is a prediction.

## Evidence

- Checked by us at `87eb937`: the declaration (line 2373), the call (line 2396), the map entry, and the
  `tolower.obj` range in `docs/out_of_scope.md`.
- From the project's reports, which differ on severity:
  - `docs/image_diff/bytes.md` (W5) identifies the target as `tolower` and rates the call "C: a call or slot
    reaches other behaviour", stop, because the caller uses the result.
  - `docs/image_diff/linkrecords.md` (W4) counts `__tolower` among its notes: "21 runtime names the recipe binds to
    game code or to another runtime function … by-name references reach the library's function".
