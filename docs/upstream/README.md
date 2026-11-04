# Drafts for the upstream decomp (momusdigital/fnv_decomp)

**Status: draft, owner review pending. Nothing here has been filed, sent or posted.**

Each file is a self-contained issue text for the owner to read, correct, and paste if they agree. Each describes a
place where a unit matches the original byte for byte, yet the source means something else.

- The matcher compares relocated fields by address, through the unit's symbols map.
- A program linked from the objects binds by name.

This project's link and its eight static checks (`docs/image_diff/`) are where these showed up. Upstream accepts
only byte-preserving changes, so every suggested fix keeps the unit's bytes. None of the fixes has been compiled
here: each draft says what `build_and_match.py` should show.

| file | unit and line (upstream `87eb937`) | in one line | kind |
|---|---|---|---|
| [01-hashstring-tolower.md](01-hashstring-tolower.md) | `src/staging/blk_00ec0000_od.cpp:2373` | `HashString` calls `_tolower` where the original calls `tolower`; the hash stops being case-insensitive | issue, source + map fix |
| [02-testopicinfo-descriptor-swap.md](02-testopicinfo-descriptor-swap.md) | `src/fallout_shared/testopicinfo.cpp:472` | two `dynamic_cast`s in the other order, two descriptor names swapped in the map to compensate; same result, false names | issue, source + map fix |
| [03-pathbounds-neg-infinity.md](03-pathbounds-neg-infinity.md) | `src/staging/blk_00680000_od.cpp:3132` | −FLT_MAX declared as a dynamically initialised static; 0.0 in this project's linked program | issue, source fix |
| [04-speedtree-std-exception-question.md](04-speedtree-std-exception-question.md) | `src/speedtree/speedtreert_ob1_variant.cpp:1352` | private `std::exception` copies caught where the original catches the runtime's | question |

How they were checked: each file:line was read in this project's clone at upstream `87eb937`, where none of these
lines differ from upstream. Each claim names the report it comes from (W1 `reloc.md`, W4 `linkrecords.md`, W5
`bytes.md`, W7 `pe.md`, W8 `reach.md`) or says that we measured it.

The texts hold addresses, names and source lines only, no bytes of the game. Before pasting, replace the
project-internal references (`docs/image_diff/...`, "W1"…"W8") with a short description, or link a public copy of
those reports if the owner decides to publish them.
