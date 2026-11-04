# Draft 1: HashString calls `_tolower` where the original calls `tolower`

Status: **draft, owner review pending.** Not filed, not sent. Checked against upstream commit `87eb937`
(2026-11-02); check it against upstream's current `main` before filing.

Everything between the two rules below is the issue text, written for a reader who has only `fnv_decomp`.

---

**Title:** `blk_00ec0000_od.cpp`: `HashString` (0x00ec1d50) declares and calls `_tolower`; the original calls `tolower`

**Body:**

`src/staging/blk_00ec0000_od.cpp` declares, at line 2373,

```cpp
extern "C" int __cdecl _tolower(int c);
```

and `FUN_00ec1d50_class::HashString` (`@fnv 0x00ec1d50`, line 2385) calls it on every character of the string
(line 2396):

```cpp
h = (h << 5) + h + (cLower = (char)_tolower(*apString++));
```

The unit's `symbols` map binds that call as `"__tolower": "0x00ec67aa"` (`build/units.json`, line 655400).

0x00ec67aa is the C runtime's `tolower`, not `_tolower`:

- matched against the stock VC++ 2008 SP1 `libcmt.lib`, member `tolower.obj`: its function `tolower` (decorated
  `_tolower`, 44 bytes, two relocations) sits at 0x00ec67aa; the C function `_tolower` (decorated `__tolower`) is a
  separate function of the same member;
- every other unit that calls this address calls it `tolower`: ten bindings of `"_tolower": "0x00ec67aa"` in nine
  sources (`bsmenu/tile.cpp`, which is compiled twice, `loadingmenu.cpp`, `animation.cpp`, `modelloader.cpp`,
  `tesscriptcompiler_ctx_variant.cpp`, `nid3dshaderprogramfactory.cpp`, `blk_00600000_od.cpp`, `blk_00a60000_o2.cpp`,
  `blk_00ae0000_od_ob1_variant.cpp`). This unit is the only one that binds `__tolower` there.

**Why the match cannot show it.** The call is a `call rel32`. The matcher masks the displacement and checks only that
the unit's map sends the called name to the original's target, which it does. Both declarations compile to the same
bytes: the same loop in a test file, compiled with VC++ 2008 SP1 at this unit's flags (`/MT /Od /Oy- /GS /EHsc
/Gy`) once with each declaration, gives 98 bytes each, identical except for the symbol the call's relocation names
(`__tolower` against `_tolower`).

**What it changes.** Anything that links these objects resolves the name, and then `HashString` calls the runtime's
`_tolower`, which returns `c - 'A' + 'a'` for every character, where `tolower` changes only `A`..`Z`. So the hash of
any string with a lowercase letter, digit or punctuation differs from the original's, and the hash is no longer
case-insensitive (`A` and `a` give different values). A table whose every insert and lookup goes through this
function still finds a key spelled exactly as it was inserted, but not one that differs only in case, and anything
that keeps or orders by these hashes sees other values. We found it in an executable linked from the matched
objects: its `HashString` calls the runtime's `_tolower`.

**Proposed fix (byte-preserving):** declare and call `tolower`, and rename the map key, same address:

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

We have not compiled the unit itself with this change; `python tools/build_and_match.py --image <exe> --only
blk_00ec0000_od` should still report every function of the unit as a match.

---

## For the owner (not part of the issue)

**Provenance.** `docs/image_diff/bytes.md`, "The calls that reach other code" (the last row of the table: the only
call group of severity stop; "Source fix: the unit declares `_tolower` (line 2373) where the original calls
`tolower`"), and `bytes_calls.py`'s disassembly of both sides; `docs/image_diff/linkrecords.md`, "The notes" (lists
`__tolower` among runtime names the recipe binds to another runtime function).

**Checked by this session (2026-11-04):**
- the three source and recipe lines at upstream `87eb937` (`git show 87eb937:<path>`), the same in our clone's branch;
- every unit's binding of 0x00ec67aa in `build/units.json` (15 bindings: the ten `_tolower`, this unit's `__tolower`,
  four decomp-only names in `bsstring.cpp`, `archive.cpp`, `animation.cpp`, `nid3dshaderprogramfactory.cpp`);
- the A1.3 inventory (`tools/out/out_of_scope.json`, names and addresses only) places `libcmt.lib(tolower.obj)`'s
  `_tolower` section at 0x00ec67aa..0x00ec67d6 (44 bytes, 2 of 2 relocations confirmed) and its `__tolower_l` just
  before; `docs/out_of_scope.md` lists the member at 0x00ec6695..0x00ec67d6;
- the built object `blk_00ec0000_od.obj`: `HashString`'s only relocation (offset 0x28, REL32) names `__tolower`;
- the snapshot relink (`C:/fnv-toolchain/image_diff/snapshot`, SHA-256 `b25039b4...`): `HashString`'s call reaches
  `__tolower` (libcmt `tolower.obj`) at relink 0x00e581ab, while libcmt's `_tolower` is at 0x00e582cd;
- the 98-byte test: a test file of this session's own (the loop above in a two-field struct), compiled with
  `fnv_decomp/tools/msvc.py --compiler sp1` at the unit's flags, with and without `/DUSE_TOLOWER`; kept in the
  session's scratchpad, not in the repository.

**Not checked:** the unit compiled with the fix (`build_and_match.py --only blk_00ec0000_od`): run it on a branch of
the clone before filing. What the runtime's `_tolower` computes (`c - 'A' + 'a'` for every character) is bytes.md's
reading of its disassembly (and the C runtime's documented behaviour), not re-read here. Who calls `HashString` is unknown: no other unit's map names 0x00ec1d50, so whether a
running game uses this table, and what it holds, was not measured. The size of the C function `_tolower` was not
measured; the issue text does not state it.
