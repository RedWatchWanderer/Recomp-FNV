# fnv-spellcraft — project context for Claude Code

Goal: bring **spellcasting and spellcrafting** back to Fallout: New Vegas (PC 1.4.0.525), using the
byte-matching decompilation at https://github.com/momusdigital/fnv_decomp as the engine reference, and
in parallel **relink** that decomp into a bootable executable (the "Tier 3" route; the decomp repo itself only
produces matching `.obj` files). Our relink booted on 2026-11-03 and was byte-identical on 2026-11-05 (`docs/plan.md`,
milestones 2-3). Upstream got there on its own on 2026-11-06: `momusdigital/fnv_decomp_exe` builds a custom exe from
the source and your own copy, and its authors report it played.

**Priority (set by the owner, 2026-11-03): Track A first.** The first deliverable is a plain, unmodified
rebuild of the game from the decomp that boots and plays like the original, plus the kit that lets anyone with
their own legal copy repeat it (`tools/` scripts + `docs/`; they clone `fnv_decomp` and supply their own game
themselves — we ship no game bytes and no executables). Track B (spellcasting) starts only after that, in a
separate chat, as patches on top of the plain rebuild.

Read `docs/findings.md` (what we learned from the code, with `@fnv` addresses) and `docs/plan.md`
(phased work list) before doing anything. Then carry on from the first unchecked item in the plan.

## Layout

```
fnv-spellcraft/
  CLAUDE.md            this file
  setup.ps1            clones fnv_decomp into ./fnv_decomp and checks prerequisites
  docs/findings.md     engine findings: magic system, script engine, perks, saves, casino, Caravan
  docs/plan.md         Track A (relink) and Track B (spellcasting) with checklists
  fnv_decomp/          the upstream clone (NOT ours; never commit changes here, make patches)
  patches/             our source patches against fnv_decomp (git format-patch)
  tools/               our own scripts (link recipe, inspectors)
  plugin/              NVSE plugin source for Track B phases 2-3
  data/                GECK plugin (.esp) and XML menus for Track B
```

## Hard rules

- **Never** copy `FalloutNV.exe`, any bytes of it, object files built from the decomp, or game data into
  this repo. The decomp's fingerprint check reads the user's own copy at build time; keep it that way.
  `.gitignore` already excludes `*.exe *.obj *.pdb *.esm *.bsa`.
- **Never** modify files inside `fnv_decomp/` directly for our features. Work on a branch in that
  clone, export with `git format-patch`, store the patches in `patches/`. Upstream accepts only
  byte-preserving readability PRs; our engine changes will never match bytes, so they stay patches.
- The decomp's `LICENSE` grants no rights. Anything we distribute is: our own code (plugin, tools,
  data) + patches + a build script that needs the user's own game. We never ship a rebuilt executable.
- The machine-generated names/comments in the decomp are often wrong (`CompareCalendarDays` is a qsort
  comparator for Caravan priorities). Trust the code and the `@fnv 0x...` address; verify in Ghidra
  (`~/ghidra_12.1.4_PUBLIC`) when it matters.
- Compile only with the exact compilers: VC++ 2008 Express **SP1** (15.00.30729.01) for most units,
  VC++ 2008 Express **RTM** (15.00.21022.08) for `rtm` units, VC++ 2005 SP1 for the one `vc8` unit.
  `fnv_decomp/build/units.json` says which; `fnv_decomp/tools/msvc.py` wraps them.
- Verification is `python fnv_decomp/tools/build_and_match.py --image <FalloutNV.exe> --only <unit>`.
  Byte-identical before our changes; after our changes, our own tests.

## Key engine entry points (details in docs/findings.md)

| What | Where (`fnv_decomp/src/...`) | Address |
|---|---|---|
| Cast on self (casts only an ability: verified 2026-11-06, `docs/findings.md` section 15) | `fallout/magic/magiccaster.cpp` `MagicCaster::CastSpellOnCaster(SpellItem*, bool)` | 0x815600 |
| Cast at target (casts only a disease spell, with a target; not the general cast) | `MagicCaster::CastSpellAtTarget(SpellItem*, MagicTarget*, bool)` | 0x8157a0 |
| Generic cast (the general cast for spells, vtable slot 3) | `MagicCaster::CastMagicItem(MagicItem*, bool, MagicTarget*, float, bool)` | 0x815740 |
| Spell cost formula (Oblivion spellmaking) | `fallout_shared/magic/magicformulas.cpp` `CalcEffectCost` | 0x6490b0 |
| Stage-spell cast pattern (the radiation stages: the recipe's `Actor::HandleRadiationValueChange`; the Hardcore needs are its siblings 0x8c5610, 0x8c5890, 0x8c5b10) | `fallout/ai/actor_magic.cpp` `OnActorValueStageChange` | 0x8c5350 |
| Effect archetypes | `fallout/magic/*effect.cpp` (40+ classes, many dormant) | — |
| Spell projectiles | `fallout/magic/magic{ball,bolt,fog}projectile.cpp` | — |
| Perk entry-point dispatcher | `fallout_shared/bgsentrypoint.cpp` `ExecuteEntryPoint` | 0x5e58f0 |
| Script interpreter | `fallout_shared/scriptrunner.cpp` `ScriptRunner::ParseBlock` | 0x5e1550 |
| Condition item eval | `fallout_shared/tescondition.cpp` | 0x681600 / 0x681050 |
| Save writer | `fallout/misc/saveload/bgssaveloadgame.cpp` `BGSSaveLoadGame::SaveGame` | 0x847850 |
| Menu base to copy for SpellmakingMenu | `fallout/interface/menus/statsmenu.cpp`, `caravanmenu.cpp` | — |
| Script opcode reserved for spellmaking (no impl) | `SCRIPT_OUTPUT_FUNCTION_SHOW_SPELLMAKING_MENU = 4330` | — |

## Working in a git worktree (parallel worker sessions)

The project is a git repository since 2026-11-03 so worker sessions can each get a worktree and a branch. A
worktree holds only tracked files: it has no `fnv_decomp/` and no `tools/out/`. First step in any worktree:

    New-Item -ItemType Junction -Path fnv_decomp -Target C:\Users\gamem\Downloads\fnv-spellcraft\fnv-spellcraft\fnv_decomp

A junction needs no admin rights, and `fnv_decomp/` is gitignored, so it is never committed. Regenerate
`tools/out/*` when needed (`python tools/linkorder.py`; `python tools/pe_info.py --image <plain image>`). The
plain image, the compilers and Ghidra live outside the tree (`C:\fnv-toolchain`, `%USERPROFILE%`) and are shared
by every worktree. Two sessions must never edit the same file in the same checkout; commit on your branch and
let the manager merge. Do not leave build outputs (`*.obj`, scratch files) in the tree root.

## Billing for this project

Run this project on **Anthropic API credits first**, then fall back to the claude.ai plan once the
credits are spent. Claude Code can't switch this itself: authenticate with `ANTHROPIC_API_KEY` (or the
API-key option at `/login`) to bill credits; sign in with the claude.ai account to bill the plan.
`/cost` shows the current session's spend. Long unattended runs (full-tree builds, link diffing) are
the expensive part — prefer them on credits.

## Working style

Explain design decisions as you go — the owner is learning engine internals and security engineering
from this project. Prefer small verifiable steps: one unit, one patch, one byte-diff.
