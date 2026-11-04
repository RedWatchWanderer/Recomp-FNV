# Drafts for the upstream decomp (momusdigital/fnv_decomp)

**Status: draft, owner review pending. Nothing here has been filed, sent or posted.**

Each file is a self-contained issue text for the owner to read, correct, and paste if they agree. Each describes a
place where a unit matches the original byte for byte, yet the source means something else.

- The matcher compares relocated fields by address, through the unit's symbols map.
- A program linked from the objects binds by name.

This project's link and its eight static checks (`docs/image_diff/`) are where these showed up; the compile step's
matrix added drafts 05 and 06. Upstream accepts only byte-preserving changes, so every suggested fix keeps the unit's
bytes. **The fixes of drafts 01, 02, 03, 05 and 06 were compiled and matched byte for byte**: each was applied in a
throwaway clone of the decomp at `87eb937` and checked with `tools/build_and_match.py --only <unit>`, with the exact
compilers, against the owner's plain image; each draft states its counts. Draft 04 is a question and proposes no
change.

| file | unit and line (upstream `87eb937`) | in one line | kind |
|---|---|---|---|
| [01-hashstring-tolower.md](01-hashstring-tolower.md) | `src/staging/blk_00ec0000_od.cpp:2373` | `HashString` calls `_tolower` where the original calls `tolower`, and the map binds `__tolower` to C `tolower`'s address; the hash stops being case-insensitive | issue, source + map fix, compiled |
| [02-testopicinfo-descriptor-swap.md](02-testopicinfo-descriptor-swap.md) | `src/fallout_shared/testopicinfo.cpp:472` | two `dynamic_cast`s in the other order, two descriptor names swapped in the map to compensate: order-insensitive when linked by name, a misfire when one site is bound by address (this project's relink never tests `BGSPerk`); the fix swaps both | issue, source + map fix, compiled |
| [03-pathbounds-neg-infinity.md](03-pathbounds-neg-infinity.md) | `src/staging/blk_00680000_od.cpp:3132` | −FLT_MAX declared as a `.bss` static with its own dynamic initialiser, which a relink running the original's initialiser table never runs (0.0); the fix is the literal | issue, source fix, compiled |
| [04-speedtree-std-exception-question.md](04-speedtree-std-exception-question.md) | `src/speedtree/speedtreert_ob1_variant.cpp:1352` | private `std::exception` copies caught where the original catches the runtime's | question |
| [05-tesfaction-for-tesnpc.md](05-tesfaction-for-tesnpc.md) | `src/fallout_shared/bipedanim.cpp:558`, `src/fallout/ai/lowprocess.cpp:1021` | lone casts to `TESFaction` where the original casts to `TESNPC`: NULL for every NPC | issue, source + map fix, compiled |
| [06-tesobjectanio-for-tesidleform.md](06-tesobjectanio-for-tesidleform.md) | `highprocess.cpp:338`, `bgsidlecollection.cpp:26`, `packageeventaction.cpp:16`, `tesidleform.cpp:132`, `tesobjectanio.cpp:15` | lone casts to `TESObjectANIO` where the original casts to `TESIdleForm`: NULL for every idle | issue, source + map fix, compiled |

How they were checked: each file:line was read at upstream `87eb937` (`git show 87eb937:<path>`). Each draft marks
what it takes from a report without re-checking it (`[unverified: <source>]`), and lists in its "Evidence" what was
checked for it: in the decomp's source and recipe, in the objects built from it, in the owner's plain image (names,
addresses and offsets only), in this project's snapshot relink, and by compiling. The diffs apply at `87eb937`; drafts
05 and 06 say where the full compiled patch is.

The texts hold addresses, names and source lines only, no bytes of the game.

## Before filing (the owner)

1. Check each cited line and map entry against upstream's current `main`: the drafts were checked at `87eb937`
   (2026-11-02), the commit this project's clone is based on, and lines may have moved since.
2. Apply each fix on a branch of your own clone and run `python tools/build_and_match.py --image <your plain image>
   --only <unit>` yourself (each draft's verdict names the units). The verdicts in the drafts come from a throwaway
   clone at `87eb937`; a run on the current upstream is still yours to make before anything goes out.
3. Decide issue or pull request for each. Every draft carries the short diffs that show the change at each site; the
   full compiled patches of 05 and 06 apply forward at `87eb937` (`git format-patch` regenerates them).
4. Replace the project-internal references (`docs/image_diff/...`, "W1"…"W8", the marks, "this project's relink") with
   a short description, or link a public copy of those reports if you decide to publish them. The "For the owner" lines
   in the "Evidence" sections are not for the issue.

Related, not drafted: `patches/0001-*` (12 imports called under another API's name, in 14 units) is the same blind spot,
fixed locally and byte-preserving by its own message; and `docs/link.md`, "RTTI hierarchies", check 2: 521 code
references differ from the original's type descriptor only by `struct` against `class`, a mechanical byte-preserving
change touching far more units. Whether either goes upstream is the owner's decision.
