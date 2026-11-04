# Draft issue: `PathBounds69B` reads −FLT_MAX from a dynamically initialised static (0.0 in a linked program)

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02). Marks: `[unverified: <source>]` = taken from that report and not re-checked for this draft; no mark =
> checked for this draft (read in the source, the recipe, the built object or the image, or compiled).

## Summary

`src/staging/blk_00680000_od.cpp` defines its own −FLT_MAX as `static const float NEG_INFINITY_69B =
-NI_INFINITY_69B;`. The original reads one shared read-only constant at `0x01015f5c`. The unit matches, because the
three loads are checked by address. But the compiler makes `NEG_INFINITY_69B` a zero `.bss` variable with a dynamic
initialiser of its own in `.CRT$XCU`, code the original does not have. A link that runs the original's table of
start-up initialisers never runs it, and there the variable holds 0.0 for the whole run. The fix is the literal. In
this project's naming (`bytes.md`) this is "the kNegMax zero copy": `kNegMax` is another unit's name for the same
address.

## Where

- `src/staging/blk_00680000_od.cpp:3131` and `3132`:

  ```cpp
  static const float NI_INFINITY_69B = 3.402823466e+38f;
  static const float NEG_INFINITY_69B = -NI_INFINITY_69B;
  ```

- Lines 3167 to 3174: `PathBounds69B::FUN_0069be00` (`@fnv 0x0069be00`), which sets the max corner to
  `(NEG_INFINITY_69B, NEG_INFINITY_69B, NEG_INFINITY_69B)` and the min corner to `NI_INFINITY_69B`.
- `build/units.json:566922` and `566924`, this unit's `symbols`: `"_NEG_INFINITY_69B": "0x01015f5c"`,
  `"_NI_INFINITY_69B": "0x01016970"`.
- The unit is compiled `/MT /Od /Oy- /GS /EHsc /Gy` (its `flags` in `build/units.json`).

## What the original has

In the image `0x01015f5c` lies in `.rdata` and holds −FLT_MAX; `0x01016970` lies in `.rdata` and holds +FLT_MAX. The
decomp treats `0x01015f5c` as one shared constant almost everywhere: 54 source files declare it `extern float
DAT_01015f5c` or `extern const float DAT_01015f5c` (67 mention the name), and the units' maps bind the address 87 times
under 36 names, `kNegMax` in `nipathinterpolator.cpp` and `bsstrippsysdata.cpp` among them. `FUN_0069be00` loads its
three −FLT_MAX values from it and its three +FLT_MAX values from `0x01016970`, each with `fld dword`
[unverified: the instructions were read in the image by the first version of this draft; this draft checked the
object's six relocations, three to each variable].

## What VC++ 2008 makes of line 3132

Under C++03's rules `-NI_INFINITY_69B` is not a constant expression (a `const float` may not appear in one), and the
compiler does not fold it. The object built from this unit (VC++ 2008 SP1, the unit's flags) holds:

- `_NI_INFINITY_69B` in `.rdata`, 3.4028235e+38: a constant, as in the original;
- `_NEG_INFINITY_69B` in `.bss`: 4 writable bytes, zero;
- `??__ENEG_INFINITY_69B@@YAXXZ`, 19 bytes in `.text$yc`, which negates `NI_INFINITY_69B` into it, and its pointer
  `_NEG_INFINITY_69B$initializer$` in `.CRT$XCU`, so that the C runtime calls it at start-up.

A test file of our own, compiled with the same compiler and flags, shows the rule in isolation: a `static const float`
initialised as `-<another const float>` goes to `.bss` with a dynamic initialiser, one initialised as
`-3.402823466e+38f` goes to `.rdata` with none.

## Why byte matching cannot see it

Each `fld` operand is a relocated field, compared through the unit's map, and the map binds `_NEG_INFINITY_69B` to
`0x01015f5c`. Two things are never compared:

- the variable's own storage and value;
- the initialiser, which no unit lists.

## The behavioural effect

In a link that keeps every object's `.CRT$XCU` entries, the initialiser runs before `WinMain` and the value is right by
the time anything calls `FUN_0069be00` (unless another initialiser reaches it first; not checked). Even then the
objects carry code and a writable variable the original does not have.

A link that reproduces the original's C++ initialiser table, as a byte-faithful relink has to, never runs it. This
project's link is one: its table holds the original's 17,725 game initialisers and the runtime libraries' entries
[unverified: `docs/link.md`, "The debt" and "Checks of the executable"]. In its snapshot, the linked `FUN_0069be00`
(relink `0x00ca1ea0`) loads its three −FLT_MAX values from a `.data` address past the file's initialised data, so zero
at load, and its +FLT_MAX values from `.rdata`. The runtime check's dumps read that storage as 0 at the main menu,
after a load and after a save, in every dump of the linked program, and `0x01015f5c` as −FLT_MAX in every dump of the
original [unverified: read by the first version of this draft from the dumps of `docs/image_diff/runtime.md`].

So the function starts the bounds' max corner at `(0, 0, 0)` instead of `(−FLT_MAX, …)`. Bounds grown from it over
points with a negative coordinate keep that axis' maximum at 0.

## Suggested fix (byte-preserving)

Write the literal, as `nipathinterpolator.cpp:1127` already does for the same constant (`static const float kNegMax =
-3.402823466e+38f;`):

```diff
 static const float NI_INFINITY_69B = 3.402823466e+38f;
-static const float NEG_INFINITY_69B = -NI_INFINITY_69B;
+static const float NEG_INFINITY_69B = -3.402823466e+38f;
```

The variable becomes read-only data with its value and loses its initialiser; the `fld` instructions keep their bytes
and still name `_NEG_INFINITY_69B`, so the map needs no change. **Compiled and matched byte for byte with this
change**: `python tools/build_and_match.py --image <your FalloutNV.exe> --only staging/blk_00680000_od.cpp`, at
`87eb937`, gives 154 of 154 functions, 16,873 of 16,873 bytes, and 12 of 12 exception-handling tails.

An alternative, not compiled for this draft: use the shared constant, as the 54 other files do (`extern const float
DAT_01015f5c;`, with the map binding `?DAT_01015f5c@@3MB`).

## Evidence

- Checked for this draft at `87eb937`: the two declarations, the function and the two map entries; the unit's flags;
  the 54 files declaring `DAT_01015f5c` and every binding of `0x01015f5c` (87, 36 names); `nipathinterpolator.cpp:1127`.
- Checked in the built objects (sections, symbols and relocations; no code bytes printed): `blk_00680000_od.obj` as
  listed above; `nipathinterpolator.obj` (`/O2`), whose `_kNegMax` is in `.rdata`.
- Checked in the plain image: `0x01015f5c` (−FLT_MAX) and `0x01016970` (+FLT_MAX), both in `.rdata`.
- Checked in the snapshot relink: where `FUN_0069be00`'s six loads go (above).
- Compiled for this draft: the fix above, in a throwaway clone at `87eb937`, with the exact compilers, against the
  plain image (the verdict above); and the side-by-side test file.
- From the project's documents, not re-checked: `docs/link.md` (the initialiser table); the dump values (above);
  `docs/image_diff/bytes.md` (W5), "PathBounds's -FLT_MAX read as 0.0", stop; `docs/image_diff/reloc.md` (W1), rule 6;
  `docs/image_diff/linkrecords.md` (W4), pattern P1, item `0x01015f5c`.
