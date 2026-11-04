# Draft 3: `NEG_INFINITY_69B` is set at run time, where the original's -FLT_MAX is a read-only constant

Status: **draft, owner review pending.** Not filed, not sent. Checked against upstream commit `87eb937`
(2026-11-02); check it against upstream's current `main` before filing. The static-check reports call this item
`kNegMax`, the name two other units give the same address; in this unit it is `NEG_INFINITY_69B`.

Everything between the two rules below is the issue text, written for a reader who has only `fnv_decomp`.

---

**Title:** `blk_00680000_od.cpp`: `NEG_INFINITY_69B = -NI_INFINITY_69B` compiles to a zero variable with its own
initialiser; the original's 0x01015f5c is a read-only constant

**Body:**

`src/staging/blk_00680000_od.cpp`, lines 3131-3132:

```cpp
static const float NI_INFINITY_69B = 3.402823466e+38f;
static const float NEG_INFINITY_69B = -NI_INFINITY_69B;
```

`PathBounds69B::FUN_0069be00` (`@fnv 0x0069be00`, line 3168) reads `NEG_INFINITY_69B` three times (line 3170), and the
unit's map binds it as `"_NEG_INFINITY_69B": "0x01015f5c"` (`build/units.json`, line 566922). 0x01015f5c is in the
original's `.rdata`: a read-only -FLT_MAX that 86 other bindings name (87 in all, under 36 names, among them `kNegMax`
in `nipathinterpolator.cpp` and `bsstrippsysdata.cpp`, `kNegInfinity`, `NEG_FLT_MAX` and `INVALID_FLOAT`).

**What VC++ 2008 makes of line 3132.** Under C++03's rules `-NI_INFINITY_69B` is not a constant expression (a `const
float` may not appear in one), and the compiler does not fold it. The object built from this unit (VC++ 2008 SP1,
the unit's flags `/MT /Od /Oy- /GS /EHsc /Gy`) holds:

- `_NI_INFINITY_69B` in `.rdata`, 3.4028235e+38: a constant, as in the original;
- `_NEG_INFINITY_69B` in `.bss`: 4 writable bytes, zero;
- `??__ENEG_INFINITY_69B@@YAXXZ`, 19 bytes in `.text$yc`, which negates `NI_INFINITY_69B` into it, and its pointer in
  `.CRT$XCU`, so that the C runtime runs it at start-up.

The original has no such initialiser and no writable copy: its value sits in read-only data from the start.

**Why the match cannot show it.** The three reads are relocated fields: the matcher masks them and checks them
through the map, which sends `_NEG_INFINITY_69B` to 0x01015f5c. The initialiser is a function no unit lists, so
nothing compares it, and the matcher never compares a variable's value.

**What it changes.** In a link that keeps every object's `.CRT$XCU` entries, the initialiser runs before `WinMain`
and the value is right by the time anything calls `FUN_0069be00` (unless another initialiser reaches it first; not
checked). But the objects carry code and a writable variable the original does not have, and a link that reproduces
the original's C++ initialiser table, as a byte-faithful relink has to, never runs this initialiser: there
`FUN_0069be00` sets the bounds' maximum to 0.0 instead of -FLT_MAX. We found it that way, in an executable linked
from the matched objects.

**Proposed fix (byte-preserving):** write the literal, as `nipathinterpolator.cpp` already does for the same constant
(line 1127, `static const float kNegMax = -3.402823466e+38f;`):

```diff
 static const float NI_INFINITY_69B = 3.402823466e+38f;
-static const float NEG_INFINITY_69B = -NI_INFINITY_69B;
+static const float NEG_INFINITY_69B = -3.402823466e+38f;
```

The reads in `FUN_0069be00` keep their bytes: at `/Od` the compiler reads the variable through a relocated field
whether it is constant or not, as it already does for `NI_INFINITY_69B` in the same function. The symbol keeps its
name, so the map needs no change; the initialiser and its `.CRT$XCU` entry disappear. A test file of our own,
compiled with VC++ 2008 SP1 at this unit's flags, shows both behaviours side by side: a `static const float`
initialised as `-<another const float>` goes to `.bss` with a dynamic initialiser, one initialised as
`-3.402823466e+38f` goes to `.rdata` with none. We have not compiled the unit itself with this change; `python
tools/build_and_match.py --image <exe> --only blk_00680000_od` should still report every function as a match.

---

## For the owner (not part of the issue)

**Provenance.** `docs/image_diff/bytes.md`, stage 2 ("PathBounds's -FLT_MAX read as 0.0": "`kNegMax` (0x01015f5c) has
19 storages in the relink and this is the one with other bytes (B, stop)"); `docs/image_diff/reloc.md`, rule 6
(`_NEG_INFINITY_69B`, "a static of blk_00680000_od.obj ... 0.0, where the original reads the constant -FLT_MAX",
3 fields); `docs/image_diff/linkrecords.md`, P1 (0x01015f5c holds -FLT_MAX; three fields of `PathBounds69B` reach a zero
item, 147 other fields the island copy).

**Checked by this session (2026-11-04):**
- lines 3131-3132, 3167-3171 of `blk_00680000_od.cpp`, line 566922 of `build/units.json` and line 1127 of
  `nipathinterpolator.cpp` at upstream `87eb937`;
- every unit's binding of 0x01015f5c (87 bindings, 36 distinct names);
- the built object `blk_00680000_od.obj` (sections, symbols and relocations; no code bytes printed): the `.bss`
  variable, the 19-byte initialiser in `.text$yc`, its `.CRT$XCU` entry, `_NI_INFINITY_69B` in `.rdata`, and three
  relocations of `FUN_0069be00` to each of the two variables; `nipathinterpolator.obj` (`/O2`): `_kNegMax` in `.rdata`,
  -3.4028235e+38;
- the side-by-side test: a test file of this session's own, compiled with `fnv_decomp/tools/msvc.py --compiler sp1` at
  this unit's flags (kept in the session's scratchpad, not in the repository);
- the plain image: 0x01015f5c lies in its `.rdata` and holds -3.4028235e+38 (-FLT_MAX).

**Not checked:** the unit compiled with the fix: run `build_and_match.py --only blk_00680000_od` on a branch of the
clone before filing. Whether any
initialiser reaches `FUN_0069be00` before this one runs, in a normal link, was not checked. The effect on play (path
bounds starting at 0.0) is derived, not observed in a run.
