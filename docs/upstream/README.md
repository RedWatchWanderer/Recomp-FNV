# Drafts of reports to the upstream decomp (momusdigital/fnv_decomp)

Nothing in this folder has been filed, sent or posted. Each draft holds an issue text the owner can paste (between two
horizontal rules) and, below it, a section for the owner only: where each claim comes from, what this repository
checked itself and what it did not.

| # | draft | kind | where (upstream `87eb937`) | in one line | status |
|---|---|---|---|---|---|
| 1 | [01-hashstring-tolower.md](01-hashstring-tolower.md) | bug, with a fix | `src/staging/blk_00ec0000_od.cpp:2373`, `:2396`; `build/units.json:655400` | `HashString` declares and calls `_tolower`; the original calls `tolower`, so a linked build hashes every string with a lowercase letter, digit or punctuation differently | draft, owner review pending |
| 2 | [02-testopicinfo-descriptor-map.md](02-testopicinfo-descriptor-map.md) | bug, with a fix | `src/fallout_shared/testopicinfo.cpp:472`, `:477`; `build/units.json:277452-277453` | `InitItem` casts to `ActorValueInfo` before `BGSPerk` where the original does the opposite, and the unit's map swaps the two type descriptors to match; the fix swaps both | draft, owner review pending |
| 3 | [03-neg-infinity-dynamic-init.md](03-neg-infinity-dynamic-init.md) | bug, with a fix | `src/staging/blk_00680000_od.cpp:3132` | `NEG_INFINITY_69B = -NI_INFINITY_69B` compiles to a zero `.bss` variable with its own initialiser, where the original has a read-only -FLT_MAX (the reports' `kNegMax`) | draft, owner review pending |
| 4 | [04-speedtree-std-exception.md](04-speedtree-std-exception.md) | question | `src/speedtree/speedtreert_ob1_variant.cpp` | 29 handlers catch private copies of `std::exception` (or invented classes) where the original catches the real one; is there a byte-preserving declaration? | draft, owner review pending |

## What they have in common

The decomp is checked by matching: every listed function must compile to the original's bytes, with each relocated
field (a call target, a pointer to data, a type descriptor) masked and checked only through the unit's own `symbols`
map, which says which original address each name stands for. So a source can name the wrong thing at a relocated
field and still match, as long as the map sends that name to the right address. A linker does the opposite: it
resolves names. These four were found by linking the matched objects into an executable and comparing it with the
original (`docs/image_diff/`, eight independent static checks; `docs/link.md` for the link itself). Upstream accepts
only byte-preserving changes, so drafts 1-3 each propose a fix that changes names and declarations but no matched byte;
draft 4 asks whether one exists.

## Before filing (the owner)

1. Check each cited line against upstream's current `main`: the drafts were checked at `87eb937` (2026-11-02), the
   commit this project's clone is based on.
2. Apply each fix on a branch of the clone and run `python tools/build_and_match.py --image <your plain image> --only
   <unit>` (`blk_00ec0000_od`, `testopicinfo`, `blk_00680000_od`). Every function should still match. This repository
   has not done that: the fixes are expected to be byte-preserving (each diff was checked to apply to the source, and a
   test file of our own shows the compiler behaviour drafts 1 and 3 rely on), but the units were not compiled with them.
3. Decide issue or pull request. A pull request would carry the diffs as they are; patches of ours for these units do
   not exist yet (`patches/` holds only 0001).
4. The section "For the owner" of each draft is not part of the issue: it names local reports and paths.

## Related, not drafted here

- `patches/0001-*` (12 imports called under another API's name, 14 units) is the same blind spot, fixed locally and
  byte-preserving by its own test (its commit message: every touched unit still matches). Whether it goes upstream is
  the owner's decision.
- `docs/link.md`, "RTTI hierarchies", check 2: 521 code references differ from the original's descriptor only by
  `struct` against `class`, a mechanical byte-preserving readability change touching far more than 20 units; and
  `tools/out/rtti_worklist.json` (2,154 class declarations the decomp gets wrong), a longer list of the same kind.
- Draft 2's last paragraph: three more type-descriptor names bound where the image's descriptor carries another class.
