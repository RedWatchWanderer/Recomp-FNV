# Draft issue: `PathBounds69B` reads −FLT_MAX from a dynamically initialised static (0.0 in a linked program)

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02) through this project's clone.

## Summary

`src/staging/blk_00680000_od.cpp` defines its own −FLT_MAX as `static const float NEG_INFINITY_69B =
-NI_INFINITY_69B;`. The original reads one shared read-only constant at `0x01015f5c`; 59 source files of the decomp
declare that constant as `DAT_01015f5c`. The unit matches, because the three loads are checked by address. But the
source's variable is not the original's constant: it is initialised from another variable. In our linked program it
holds 0.0 for the whole run. In this project's naming (`bytes.md`) this is "the kNegMax zero copy".

## Where

- `src/staging/blk_00680000_od.cpp:3131` and `3132`:

  ```cpp
  static const float NI_INFINITY_69B = 3.402823466e+38f;
  static const float NEG_INFINITY_69B = -NI_INFINITY_69B;
  ```

- Lines 3167 to 3174: `PathBounds69B::FUN_0069be00` (`@fnv 0x0069be00`), which sets the max corner to
  `(NEG_INFINITY_69B, NEG_INFINITY_69B, NEG_INFINITY_69B)` and the min corner to `NI_INFINITY_69B`.
- `build/units.json`, this unit's `symbols`: `"_NEG_INFINITY_69B": "0x01015f5c"`, `"_NI_INFINITY_69B": "0x01016970"`.
- The unit is compiled `/Od` (its `flags` in `build/units.json`).

## What the original has

`FUN_0069be00` loads its three −FLT_MAX values with `fld dword` from `0x01015f5c`, in `.rdata`, and its three
+FLT_MAX values from `0x01016970`, also in `.rdata`. We read these instructions and sections in the image. Elsewhere
the decomp declares `0x01015f5c` as `extern float DAT_01015f5c` or `extern const float DAT_01015f5c`, in 59 source
files: one constant, many readers.

## Why byte matching cannot see it

Each `fld` operand is a relocated field, compared through the unit's map, and the map binds `_NEG_INFINITY_69B` to
`0x01015f5c`. Two things are never compared:

- the variable's own storage;
- how the variable gets its value.

Neither is part of a listed function.

## The behavioural effect

In C++03, a `const float` initialised from another `const float` is not a constant expression. So the compiler may
give `NEG_INFINITY_69B` writable storage, zero until a start-up initialiser stores −FLT_MAX into it. That is what
our link shows:

- the storage the linked `FUN_0069be00` loads from is in `.bss`, zero at load;
- this project's runtime dumps read it as `0x00000000` at the main menu, after a load and after a save, in every dump
  of the 14 runs of the linked program that have dumps (11 from the link folder, 3 of the same bytes from another
  folder);
- the original's `0x01015f5c` reads `0xff7fffff` (−FLT_MAX) in every dump.

The `+FLT_MAX` load is right in both, because its initialiser is a literal.

Our link runs the original's table of start-up initialisers, not the unit's own. Its table holds the original's
17,725 game initialisers and the runtime libraries' entries (this project's `docs/link.md`, "The debt" and the
initialiser-table check). So the unit's initialiser never runs. The function then starts the bounds' max corner at `(0, 0, 0)` instead of `(−FLT_MAX, …)`. Bounds grown from
it over points with a negative coordinate keep that axis' maximum at 0.

A link that runs the unit's own initialisers would hold the right value after start-up. Even then, the source
describes a writable per-unit copy where the original has one shared constant.

## Suggested fix (byte-preserving)

One of:

1. Use the shared constant, as the other 59 files do: `extern const float DAT_01015f5c;` (and `DAT_01016970` for
   +FLT_MAX), with the map binding those names. The decorated name depends on the declaration: `?DAT_01015f5c@@3MB`
   for `extern const float`, `?DAT_01015f5c@@3MA` for `extern float`.
2. Keep the unit's names but make the initialiser a literal: `static const float NEG_INFINITY_69B =
   -3.402823466e+38f;`, a constant expression, so the variable is read-only data with its value. If the compiler then
   loads from a pooled literal (`__real@ff7fffff`) instead of the variable, bind that name to `0x01015f5c` in the map.

Either way the `fld` instructions keep their bytes. So the unit should match as before:

```
python tools/build_and_match.py --image <your FalloutNV.exe> --only blk_00680000_od
```

Not compiled by us: the expected match and the compiler's choice in option 2 are predictions.

## Evidence

- Checked by us at `87eb937`:
  - the two declarations, the function and the map entries;
  - the unit's `/Od` flag;
  - the 59 files declaring `DAT_01015f5c`.
- Measured by us on this project's relink and the original:
  - the six `fld` loads and their sections in both images;
  - the value at the linked storage and at `0x01015f5c` in the runtime dumps of W6 (`docs/image_diff/runtime.md`
    describes the dumps; these values were read for this draft).
- From the project's documents:
  - `docs/link.md`, "The debt" (the initialiser table comes from the original) and "Checks of the executable" (the
    table's entries); not re-checked for this draft;
  - `docs/image_diff/bytes.md` (W5), "PathBounds's -FLT_MAX read as 0.0", stop;
  - `docs/image_diff/reloc.md` (W1), rule 6, "a static keeps the original's read-only bytes";
  - `docs/image_diff/linkrecords.md` (W4), pattern P1, item `0x01015f5c`.
- The C++03 rule is from the standard ([expr.const], [basic.start.init]). That VC9 at `/Od` emits a dynamic
  initialiser here is inferred from the link (the static is in `.bss` and holds 0.0); we did not inspect the object.
