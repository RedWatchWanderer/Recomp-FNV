# Draft issue: `HashString` calls `_tolower` where the original calls `tolower`

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02). Marks: `[unverified: <source>]` = taken from that report and not re-checked for this draft; no mark =
> checked for this draft (read in the source, the recipe, the built object or the image, or compiled).

## Summary

`FUN_00ec1d50_class::HashString` (`src/staging/blk_00ec0000_od.cpp`) declares and calls the C runtime's `_tolower`.
The original calls `tolower`, a different runtime function. The unit still matches byte for byte, because the call's
target is checked by address: the unit's symbols map binds `__tolower`, the decorated name of the C function
`_tolower`, to `0x00ec67aa`, the address of C `tolower`. A program linked from the objects resolves the name and calls
`_tolower`, and the hash stops being case-insensitive.

## Where

- `src/staging/blk_00ec0000_od.cpp:2373`: `extern "C" int __cdecl _tolower(int c);`
- `src/staging/blk_00ec0000_od.cpp:2385` to `2398`: `FUN_00ec1d50_class::HashString` (`@fnv 0x00ec1d50`), the call at
  line 2396: `h = (h << 5) + h + (cLower = (char)_tolower(*apString++));`
- `build/units.json:655400`, this unit's `symbols`: `"__tolower": "0x00ec67aa"`.

## What the original does

The call (the function's only relocation, at `+0x28`) goes to `0x00ec67aa`. Matching the stock VC9 SP1 `libcmt.lib`
against the image places `tolower.obj`'s function `tolower` there: decorated `_tolower`, 44 bytes, both of its
relocations consistent (`tolower.obj` spans `0x00ec6695..0x00ec67d6`; its `_tolower_l` sits just before). The C
function `_tolower`, decorated `__tolower`, is another function of the same member.

Every other unit that calls this address names it as `tolower` does: ten bindings of `"_tolower": "0x00ec67aa"` in
nine sources (`bsmenu/tile.cpp`, compiled twice, `loadingmenu.cpp`, `animation.cpp`, `modelloader.cpp`,
`tesscriptcompiler_ctx_variant.cpp`, `nid3dshaderprogramfactory.cpp`, `blk_00600000_od.cpp`, `blk_00a60000_o2.cpp`,
`blk_00ae0000_od_ob1_variant.cpp`). This unit is the only one that binds `__tolower`.

**The reach.** In the image, `0x00ec1d50` is referenced from exactly one place: slot 1 of the vftable at `0x010f1c20`,
whose complete-object locator names the class `BSTCaseInsensitiveStringMap<char*>`. No call goes to it directly. That
vftable is installed by `BSMoviePlayer`'s constructor and destructor (`0x00ec20c0`, `0x00ec15e0`, by the recipe's
names) and two helpers (`0x00ec1d30`, `0x00ec1ee0`). So `HashString` is the bucket function of a case-insensitive
string map that `BSMoviePlayer` keeps. The hashes are not persisted and not compared with file data
[unverified: `docs/image_diff/compiled.md`, "HashString's `_tolower`: R7, and its reach"; not traced for this draft].

## Why byte matching cannot see it

The call is `call rel32`. Its target field is relocated, so the matcher does not compare its bytes; it compares the
target through the unit's map. The map says `__tolower` stands for `0x00ec67aa`, which is the original's target, so
the check passes. The name, though, is another function's. A linker binds by name, and `__tolower` is the runtime's
`_tolower`. Both declarations compile to the same bytes: a test file of our own with this loop, compiled once with
each declaration (VC++ 2008 SP1, the unit's flags), gives 98 bytes each, identical but for the symbol the call's
relocation names.

## The behavioural effect

The two functions differ [unverified: `bytes.md` read the runtime's `_tolower` in its disassembly; this is also the C
runtime's documented behaviour]:

- `tolower(c)` changes only `A`..`Z` and returns every other character unchanged.
- `_tolower(c)` is meant only for uppercase letters. It returns `c - 'A' + 'a'` for any input, so `a` becomes `0x81`;
  a digit or `.` also moves by 32.

So in a linked program `HashString` gives the original's value only for strings with no lowercase letter, digit or
punctuation, and the hash is no longer case-insensitive: `_tolower` maps a lowercase letter to another character, so
`"Foo"` and `"foo"` hash differently where the original hashes them alike. A key looked up in another letter case than
it was inserted with lands in another bucket, and the case-insensitive lookup the map is built for misses. That is our
reading of the code; no run measured it. An executable this project linked from the objects does call `_tolower` here.

The project's checks rate this differently, and both readings are on record:

- W5 (`docs/image_diff/bytes.md`) rates the call a **stop**, because the caller uses the result ("C: a call or slot
  reaches other behaviour", the `0x00ec67aa` row of the stage 1 table) [unverified: bytes.md].
- W4 (`docs/image_diff/linkrecords.md`) lists the same binding among its **notes**: "21 runtime names the recipe binds
  to game code or to another runtime function", where by-name references reach the library's function [unverified:
  linkrecords.md, "The notes"].

## Suggested fix (byte-preserving)

Declare and call `tolower`, and rename the map key; the address stays:

```diff
-extern "C" int __cdecl _tolower(int c);
+extern "C" int __cdecl tolower(int c);
```

```diff
-        h = (h << 5) + h + (cLower = (char)_tolower(*apString++));
+        h = (h << 5) + h + (cLower = (char)tolower(*apString++));
```

```diff
-    "__tolower": "0x00ec67aa",
+    "_tolower": "0x00ec67aa",
```

An explicit declaration, as the unit already uses, avoids `<ctype.h>`, where MSVC defines `_tolower` as a macro.
**Compiled and matched byte for byte with this change**: `python tools/build_and_match.py --image <your
FalloutNV.exe> --only staging/blk_00ec0000_od.cpp`, at `87eb937`, gives 50 of 50 functions, 6,742 of 6,742 bytes.

## Evidence

- Checked for this draft at `87eb937`: the declaration (line 2373), the call (line 2396), the map entry (line 655400);
  every unit's binding of `0x00ec67aa` in `build/units.json` (15: the ten `_tolower`, this unit's `__tolower`, four
  names of the decomp's own in `bsstring.cpp`, `archive.cpp`, `animation.cpp`, `nid3dshaderprogramfactory.cpp`).
- Checked in this project's files: the library inventory (`tools/out/out_of_scope.json`, item `0x00ec67aa`, provider
  `libcmt.lib(tolower.obj)`, name `_tolower`, 44 bytes, 2 of 2 relocations confirmed; `docs/out_of_scope.md` lists the
  member's range); the built object (`HashString`'s only relocation, REL32 at `+0x28`, names `__tolower`); the
  snapshot relink (its `HashString` calls `__tolower` of `libcmt:tolower.obj`).
- Checked in the plain image: the only reference to `0x00ec1d50` (the vftable slot at `0x010f1c24`), the vftable's
  locator and class name, and the four places that store the vftable; the functions holding them named from
  `build/units.json`.
- Compiled for this draft: the fix above, in a throwaway clone at `87eb937`, with the exact compilers, against the
  plain image (the verdict above); and the 98-byte test file.
- From the project's reports, not re-checked: the runtime `_tolower`'s behaviour (W5, `bytes.md`); the two
  severities (W5 stop, W4 note).
