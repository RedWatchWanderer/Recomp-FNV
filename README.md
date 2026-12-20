# fnv-spellcraft

Rebuild **Fallout: New Vegas** (PC 1.4.0.525) from the byte-matching decompilation
[momusdigital/fnv_decomp](https://github.com/momusdigital/fnv_decomp), link it into a working executable, and then
change the engine: the long-term goal is spellcasting and spellcrafting, built on top of the plain rebuild.

The decomp produces object files that match the original byte for byte, one function at a time. It does not produce
a program. This repository adds the missing step: **a linker recipe (`tools/link.py`) that turns those objects, plus
your own copy of the game, into an executable that is byte-identical to the original** (apart from link time stamps
and Steam's wrapper), boots, and plays.

**No game files are included.** You need your own legal copy of the game, and everything built from it stays on your
machine. See [What is and isn't here](#what-is-and-isnt-here).

## Status

| Milestone | Date | Result |
|---|---|---|
| Links | 2026-11-03 | 0 unresolved externals, 0 duplicate definitions |
| Boots and plays | 2026-11-03 | main menu, new game in Goodsprings, walking, saving, loading that save after a relaunch, exit code 0 |
| Byte-identical | 2026-11-05 | the relink equals your plain executable but for the link's own stamps, Steam's wrapper and `.reloc`'s size estimate |
| Kit trial | 2026-11-04, 2026-11-05 | the whole procedure repeated twice from a fresh clone, by following [docs/rebuild.md](docs/rebuild.md) |
| First modified build | 2026-11-06 | a message added to the radiation-stage callback, relinked, booted, and seen firing on the HUD ([docs/a3_modified_build.md](docs/a3_modified_build.md)) |
| Rebased onto upstream `091be58e` | 2026-12-20 | byte-identical again on upstream's current tree ([docs/rebase_091be58e.md](docs/rebase_091be58e.md)) |

Not done yet on the rebased tree: a launch, a kit trial from a fresh clone, and porting the modified-build patches
(`patches/a3/`, still against the old base `87eb937`). Spellcasting (Track B in [docs/plan.md](docs/plan.md)) has not
started.

## How the link works

The decomp's recipe (`build/units.json`) says which function belongs at which address of the original. A linker only
knows names. `tools/link.py` bridges the two:

- **Every function at its original address.** Each kept code and data section is renamed by its original address
  (`.text$00431a70`). link.exe sorts sections by that suffix, so the image comes out in the original's order with the
  original's gaps.
- **References bound by the original's pointers.** Where the decomp names a function or variable differently from
  what the original points at (wrong names, swapped twins, a literal standing in for a vftable), the reference is
  bound to whatever owns the original's target address. The decomp's own check can't catch these: it compares each
  function with its relocated fields masked.
- **The debt, from your copy.** What the decomp does not provide yet (some data tables, unlisted functions, runtime
  initialisers, the import table, resources) is taken from your plain executable at link time and written into
  generated objects (`globals.obj`, `code.obj`, `imports.obj`, `rsrc.obj`) outside the repository. Each row of the
  debt is a place where source should one day replace those bytes. The full table is in
  [docs/rebuild.md](docs/rebuild.md#1-what-you-get-and-what-you-do-not-get).
- **A checkpoint, not trust.** `tools/layout_diff.py --checkpoint` hashes the relink and your image with the known
  differences zeroed. Equal hashes mean byte-identical, and a hash contains none of your bytes. The project's value
  is `8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490`.

The design and every rule it needed are documented in [docs/link.md](docs/link.md),
[docs/milestone3_plan.md](docs/milestone3_plan.md) and [docs/rebase_091be58e.md](docs/rebase_091be58e.md).

## Building it yourself

The full procedure, with timings, expected output and checkpoints for every step, is
**[docs/rebuild.md](docs/rebuild.md)**. In short:

**You need:** Windows (tested on Windows 11); Fallout: New Vegas PC 1.4.0.525 (tested with the Steam copy); Python 3.10 or newer;
git; 7-Zip; and three Microsoft compilers, which `tools/get_compilers.ps1` downloads from Microsoft and checks:
Visual C++ 2008 Express SP1 and RTM, and Visual C++ 2005 SP1. Ghidra 12.1.4 is optional (`tools/get_ghidra.ps1`):
without it the inventory and the relink come out differently and the checkpoints do not hold (the kit trial's relink
without Ghidra still booted and played).

| Step | What | Command |
|---|---|---|
| 1 | Get the decomp at the pinned commit | `powershell -ExecutionPolicy Bypass -File setup.ps1`, then `git -C fnv_decomp checkout -b fnv-spellcraft/rebase-091be58e 091be58e` |
| 2 | Get the compilers | `powershell -ExecutionPolicy Bypass -File tools\get_compilers.ps1`, then `. tools\toolchain_env.ps1` |
| 3 | Capture your plain executable from the running game | `python tools/dump_image.py --game "<game folder>/FalloutNV.exe"` |
| 4 | Apply this project's source patch (git needs an identity for `am`: see the step) | `git -C fnv_decomp am ../patches/0001-Call-the-API-each-IAT-slot-imports-12-imports-were-c.patch` |
| 5 | Build and match every unit (Python 3.10+) | `python fnv_decomp/tools/build_and_match.py --image <your plain exe> --out <results.json>` |
| 6 | Build the objects and the inventories | `python tools/build_objs.py`, the Ghidra analysis, `out_of_scope.py`, `eh_check.py`, `undefined_symbols.py` |
| 7 | Link and check | `python tools/link.py --game "<game folder>"`, then the checkpoint |
| 8, 9 | First run and a play test, with your settings and saves protected | `python tools/launch_probe.py ...` |

Everything the build writes goes under a toolchain root outside the repository (`C:\fnv-toolchain` by default, or
`FNV_TOOLCHAIN`). **Never share anything from there**: the objects, the generated objects and the executable all
contain the game.

## For native and exe-free builds

Projects working toward a build that needs no retail executable at all, or one built with a modern compiler (such as
[NoahBPeterson/fnv_recomp](https://github.com/NoahBPeterson/fnv_recomp) or the Win32 integration work in
[wowjinxy/fnv_decomp](https://github.com/wowjinxy/fnv_decomp)), have a different goal: this linker fills the gaps
from your copy of the game, and theirs must not. Some of this work may still help:

- **The traps.** Each link rule records something in the decomp that compiles to matching bytes but links wrong:
  imports called under another API's name, byte-identical functions with swapped names, weak-external destructors,
  `dllexport inline` statics, decomp-only copies that drifted from the original. The tables in
  [docs/rebase_091be58e.md](docs/rebase_091be58e.md) and [docs/link.md](docs/link.md) list them, with addresses.
- **The inventory.** `tools/undefined_symbols.py` and `tools/out_of_scope.py` measure exactly what the objects
  leave undefined and what the original holds besides the decomp's functions, by address and by kind (C runtime,
  import thunks, initialisers, exception handling, data). That is the list a native build has to write as source.
- **Findings for upstream.** [docs/upstream/](docs/upstream/) holds reports of decomp errors found while linking, and
  [patches/](patches/) holds the source fixes this build needs. All of them leave the matched bytes unchanged.

## What is and isn't here

**Here:** this project's own tools (`tools/`, `setup.ps1`), source patches against the decomp (`patches/`), test
scripts that drive the game (`tools/play/`), and documentation (`docs/`).

**Not here, ever:** the game's executable or any part of it, object files built from the decomp, game data, or
anything generated from your copy. `.gitignore` excludes them, `tools/link.py` refuses an output folder inside the
repository, and `tools/dump_image.py` refuses to write into it. The decomp itself is cloned into `fnv_decomp/` by
`setup.ps1` and is not part of this repository.

## Layout

```
README.md         this file
LICENSE           CC0 1.0, for this project's own work only
CLAUDE.md         working notes for the AI assistant this project is developed with
setup.ps1         clones fnv_decomp and checks the prerequisites
docs/             rebuild.md (the kit), link.md (the linker), plan.md (the work list), findings.md (engine notes)
patches/          source patches against fnv_decomp (git format-patch); patches/a3: the first modified build
tools/            link.py and its generators, the inventories, the image capture, the launch probe, checks
tools/play/       scripted play tests
tools/ghidra/     the headless Ghidra analysis used by the inventories
tools/image_diff/ the static checks that compared the relink with the original
```

## Related projects

- [momusdigital/fnv_decomp](https://github.com/momusdigital/fnv_decomp): the decompilation this builds on.
- [momusdigital/fnv_decomp_exe](https://github.com/momusdigital/fnv_decomp_exe): upstream's own builder of a playable
  executable from the source and your own copy of the game.
- [NoahBPeterson/fnv_recomp](https://github.com/NoahBPeterson/fnv_recomp): toward readable source that a modern
  compiler builds.

## Legal

**This project's own work is dedicated to the public domain under [CC0 1.0](LICENSE):** the tools, the patches, the
play scripts and the documentation. Use, copy, change and redistribute them for any purpose, without asking and
without credit.

CC0 covers only that work. It grants nothing in Fallout: New Vegas, its code or its data: the game is the copyrighted
work of its owners, and its names are their trademarks. This project is not affiliated with or endorsed by them.
You need your own legally obtained copy of the game, and you are responsible for following its licence terms.
Nothing you build with these tools from your copy (the objects, the generated objects, the executable) may be
shared. Upstream fnv_decomp licenses its contributors' own work under CC0 1.0 as well, which likewise covers none of
the game.
