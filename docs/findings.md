# Engine findings from the fnv_decomp source (Nov 2026)

All paths are under `fnv_decomp/src/`. Names and comments in the decomp are machine-generated; the
`@fnv 0x...` addresses are authoritative. "Confidence" notes where a claim came from reading the code
versus a reasonable inference.

## 1. The magic system (Oblivion's, repurposed)

- Fully present: `fallout/magic/magiccaster.cpp`, `magictarget.cpp`, `activeeffect.cpp`,
  `nonactormagiccaster.cpp`, `nonactormagictarget.cpp`. Every chem, food, perk ability, radiation and
  Hardcore need is a SPEL cast through this pipeline.
- Casting API: `MagicCaster::CastSpellOnCaster(SpellItem*, bool immediate)`,
  `CastSpellAtTarget(SpellItem*, MagicTarget*, bool)`, `CastMagicItem(MagicItem*, bool, MagicTarget*,
  float strength, bool)`. Target delivery dispatches the projectile via `FUN_0081e040`; an area-target
  collector gathers actors within the scaled radius (magiccaster.cpp ~line 3548).
- Spell projectile classes exist: `MagicBallProjectile`, `MagicBoltProjectile`, `MagicFogProjectile`.
- Casting-type enum is Oblivion's enchantment enum: `CAST_ONCE, WHEN_USED, WHEN_STRIKES,
  CONSTANT_EFFECT` (`tesobjectarmo_decls.h`, `tesenchantableform.h`).
- Oblivion's spellmaking cost formula survives: `CalcEffectCost(base, area, duration, magnitude,
  isRangeTarget)` @0x6490b0 in `fallout_shared/magic/magicformulas.cpp`:
  `max(fArea*area,1) * (base * fDur * dur) * magnitude^fMagExp * (range ? fRangeMult : 1)`. The game
  settings it reads still exist.
- Hardcore pattern to copy: `OnActorValueStageChange` @0x8c5350 (`fallout/ai/actor_magic.cpp`):
  when an AV crosses a stage, `actor->FUN_00824400(oldStageSpell)` (remove) then
  `actor->Cast(newStageSpell, false)`.
- Effect archetype classes compiled in (`fallout/magic/`): absorb, bounditem, calm, chameleon,
  commandcreature, commandhumanoid, command, concussion, cure, darkness, demoralize, detectlife,
  disintegratearmor, disintegrateweapon, dispel, frenzy, invisibility, light, limbcondition, lock,
  nighteye, open, paralysis, reanimate, scripteffect, shield, summoncreature, sundamage, telekinesis
  (+ `bhktelekinesislistener`), turnundead, valueandconditions, valuemodifier, vampirism.
  Which of the dormant ones still *work* at runtime is untested — Track B Phase 1 answers this.
- Missing: a Magicka actor value (2 vestigial string mentions), player casting input, casting
  animations, and any `SpellmakingMenu` class (opcode 4330 exists in the enum, no implementation found
  in `bsmenu/` or `fallout/interface/`).
- Other remnants: condition function `GetVampire` string exists; `IsRidingHorse` + `Marker_Horse.nif`
  strings exist but the mount system is gone (2 files mention horses).
- Crime system (`Crime`, `CrimeList`, `AlarmCrimeList`) present, used only for theft alarms.
- `IngredientItem` (INGR) with four-effect lists and `ResistanceIngredientView` present.

## 2. Script engine (Obscript)

- `fallout_shared/tesscript.cpp` (3955 lines), `tesscriptcompiler.cpp` (2361), `scriptrunner.cpp`,
  `tesscriptrunmanager.cpp`, `tesscriptfunctions.cpp` (56k lines — the command dispatch table).
- Bytecode line format: `[opcode:2][refID:2 optional][lineSize:2][payload]`.
- `ScriptRunner::ParseBlock` @0x5e1550: `BEGIN` blocks carry `[blockID:2][skipSize:4]`; a per-block
  `m_pfnExecute` decides if the trigger holds, else `blockSize += skipSize` skips the block.
  `SET` on `ref.var` does `dynamic_cast<TESObjectREFR*>` then `dynamic_cast<TESQuest*>` to find the
  locals table — two RTTI casts per remote assignment. Expression errors zero the script header's
  `dataSize`, disabling the script for the session.
- Conditions reuse the same `g_scriptCommands` table via the `eval` slot
  (`bool(*)(TESObjectREFR*, TESObjectREFR*, void*, double&)`); result truncated to float then
  `CompareFloatsByCondition` @0x681050 (ops 0-5: == != > >= < <=). Items AND by default; OR flag groups
  consecutive items and short-circuits; **empty condition list = false**; no caching.
- `debugtextscriptprofiler.cpp` exists — a shipped, disabled script profiler.

## 3. Perks / entry points

- Dispatcher `EntryPointFunctionDispatcher::ExecuteEntryPoint` @0x5e58f0
  (`fallout_shared/bgsentrypoint.cpp`); 74-entry enum in `include/EntryPointFunctionDispatcher.h`.
- Only `PlayerCharacter` has real per-entry-point lists (`m_kEntryPointPerks[74]` at +0x884, companion
  array at +0xADC). NPC virtuals are stubs → NPC perks never dispatch.
- Functions applied sequentially in place on one `float*`: SET=1, ADD=2, MULTIPLY=3, ADD_RANGE=4,
  ADD_AV_MULT=5, ABS=6, NEG_ABS=7, ADD_LEVELED_LIST=8, ADD_ACTIVATE_CHOICE=9. No additive/multiplicative
  phase; order = designer priority (higher first, lower rank first).
- Ranks replace: on rank-up old-rank entries are removed, new-rank applied (`BGSPerk::ApplyPerkEntries`
  @0x5eb980, rank change @0x5eb6a0).
- Companion path registers entry-point entries once per teammate on the player; filter[0] is the
  companion → `GetIsID Player` filters fail for companions.
- Latent bugs: `CheckConditionFilters` @0x5ea060 wraps base-object filters in a fake stack
  `TESObjectREFR`; its "Bad Filter form" path dereferences NULL. Perk-level sex check @0x5eba00 returns
  the last match instead of AND-ing. Null filter/arg → whole call silently no-ops.

## 4. Save format (.fos)

- Writer `BGSSaveLoadGame::SaveGame` @0x847850 (`fallout/misc/saveload/bgssaveloadgame.cpp`), header
  @0x84d4b0, form version 27, header version 48.
- Layout: magic → header (fields each followed by a `|` 0x7C spacer byte, written by 0x865ce0) → raw
  RGB screenshot (no size prefix) → plugin list → 110-byte offset table (zeroed, backpatched) → global
  data tables → change forms → formID array → history. Strings `u16 len + bytes`.
- Change-form record: `[3B refID][u32 changeFlags][u8 type: 6-bit form type + 2-bit size class]
  [u8 version][1/2/4B length][payload]`. RefID: 3 bytes BE; bit 23 set → created object
  (`0xFF000000|low23`), else index into a per-save formID table assigned by first use.
- **No compression, no checksum.** Loader checks the `|` spacer and continues on mismatch. zlib is only
  used for compressed plugin records (`tesfile.cpp:3494`), SpeedTree, Havok.
- Bloat mechanics: unloaded-cell refs frozen into `BGSUnloadedFormBuffer` and re-emitted verbatim every
  save forever (`bgssaveloadglobaldata.cpp:611`); `GetOrAddInventoryChanges` *creates* inventory data at
  save time; script locals write every non-zero var forever (0x5a9db0); created refs retained while any
  change entry exists.
- Fix sketch: GC pass at cell-reset time dropping MOVE/HAVOK_MOVE/INVENTORY/OPEN_STATE-only records on
  non-persistent refs; make save-time serialization read-only; validate script var indices on load;
  optionally deflate the change-forms section with a header version bump.

## 5. Combat formulas

- `GetHitChance` @0x646f70 (`fallout_shared/combatformulas.cpp`): VATS chance = target area / spread-cone
  area at distance, `coneRadius = tan(spread*fGunSpreadScale)*dist`, `targetArea = bound^2/3`, scaled
  down when cone < bound; `chance = fVATSBase * conditionMult * min(ratio, cap) * ammoChance`.
  Destructible/grenade targets: 0 < chance < 1% is bumped to 1.0. Melee flat if in range.
- `CalculateWeaponDamage` @0x645380: automatic weapons divide per-shot crit chance by the fire-rate
  multiplier. Comment in file: "Nested scopes preserve the original MSVC9 stack-local allocation order".
- `CheckChanceSuccess` @0x644810: `chance = base + luck + skill + baseMod + (1-difficulty)*scaledMod`,
  `rand()%100 <= chance`, base==0 → false.

## 6. Casino

- Luck read once at menu open via `GetActorValueAsInteger(11)`. RNG `GetRandomNumberInRange(min,max)`
  @0x944460 = MT `% (max-min) + min` → **max exclusive**.
- Slots (`fallout/interface/menus/slotmachinemenu.cpp`): `InitReels` @0x7c16b0 builds 28-entry table
  from stop counts; roll @0x7c56e0 uses `rand(0, count*2-1)` so weights don't apply (uniform).
  `AdjustReels` @0x7c58f0: `P(intervene) = (|Luck-5|*10 - 1)%`; Luck>5 re-rolls losses / nudges
  near-misses; Luck<5 sabotages wins.
- Roulette (`roulettemenu.cpp`): `rand(0,0x26)` → 0..37 uniform. **Luck has no effect**; dead
  `m_iForceWin`.
- Blackjack (`blackjackmenu*.cpp`): `BJDeck::DrawCard` @0x739090 — Luck≥6 player picks best of
  `Luck-5` sampled cards; Luck≤4 dealer gets best of `5-Luck`; first card fair. Dealer @0x734db0 hits
  <17 or soft 17 unless `standSoft17`; "soft" bug: any Ace counts even if already valued 1.
- Ban/comps: per-casino `{formID, earnings, compTier}`; entry refused at `earnings >= maxWin`; tiers at
  25/50/75/100% enable the casino's quest via `TESQuest::SetEnabled(1)` @0x60c9c0.

## 7. Caravan

- Legality `PlacementMenu::CanPlaceCard` @0x74f6c0; result `CaravanResultMenu::CheckCaravanResult`
  @0x752e20; AI `CaravanOwner::FUN_0074fdc0` @0x74fdc0 (also in `src/staging/blk_00740000_od.cpp`).
- AI is deterministic (no RNG), greedy "closest to 26", priority-sorted candidates; difficulty = 2nd
  arg of `ShowCaravanMenu`; no Luck/skills; does not read the player's hand.
- Bugs: Queen branch is dead code (row must be empty inside a loop requiring non-empty); "sold but
  losing" Jack branch records `lane = own track` and self-Jacks (medium confidence); King gain
  overestimated as 2×row; discard priority = hand index.

## 8. Repo facts

- 2,988 units, 68,657 functions + 1,954 EH tails = 70,611; 11.46 MB + 0.14 MB bytes. Compilers:
  2713 sp1, 274 rtm, 1 vc8. Tooling: 5 Python files, no network, no exec/eval; fingerprint = 16
  SHA-256 probes, 12 must pass (`build/image_check.json`). CI downloads compilers from Microsoft with
  pinned SHA-256 (`.github/ci/compilers.sh`). LICENSE grants nothing. 45 named contributors.

## 9. Original `.text` layout vs. the decomp's units (Track A1, from `build/units.json` alone)

Measured by `tools/linkorder.py` (writes `tools/out/linkorder.json`; nothing from the executable is needed).

- Recipe functions cover 11,458,254 of the 12,440,961-byte span `0x401000..0xfde581` (92.1%). The rest is
  65,792 gaps: 65,399 of them under 16 bytes (function alignment padding), 393 of 16+ bytes totalling 539,683
  bytes — the out-of-scope code (CRT, compiler helpers, thunks) plus the EH tails.
- The 1,954 EH tails (`.text$x` funclets + `__ehhandler$` stubs, 138,526 bytes) all sit in `0xeea770..0xf3085b`,
  inside the single largest gap (304,960 bytes from `0xeea770`, just before `crt_callback_float_scale.cpp` at
  `0xf34eb0`). The linker grouped every `.text$x` section after all `.text` — expected MSVC9 behaviour, and it
  means a relink reproduces this region only if every unit's EH sections are emitted and ordered identically.
- Other big unlisted regions: 101,003 bytes at `0xece2fb` (between `staging/blk_00ec0000` and `xnetapi.cpp`:
  almost certainly the CRT proper), 40,723 at `0xec2fed`, 28,730 at `0xf79706` and 9,809 at `0xfd9fff` (both
  inside the dynamic-initialiser area of `generated/global_object_initializers.cpp`).
- **Units are not contiguous.** Walking functions in address order, the owning unit changes 17,997 times for
  2,988 units. Per category (runs = maximal contiguous stretches of one unit's functions):

  | category | units | functions | bytes | runs | one-run units | bytes in largest run |
  |---|---|---|---|---|---|---|
  | regular `.cpp` | 1,736 | 30,481 | 7,378,233 | 6,508 | 670 | 54.8% |
  | `staging/blk_*` | 276 | 13,299 | 2,125,535 | 4,344 | 100 | 28.4% |
  | `*_variant.cpp` | 807 | 2,284 | 1,354,911 | 1,428 | 622 | 68.6% |
  | `generated/*` | 14 | 21,936 | 530,464 | 5,246 | 1 | 4.2% |
  | `*_h_unit.cpp` | 155 | 667 | 69,111 | 471 | 88 | 51.5% |

  Worst offenders: `generated/global_object_initializers.cpp` (1,023 runs), `generated/crt_callback_float_scale.cpp`
  (983), `fallout/ai/actor.cpp` (169), `fallout_shared/tesobjectrefr.cpp` (111), `modelloader.cpp` (93).
- Reading: the recipe's "unit" is *the set of functions one compile reproduces*, not an original translation unit.
  With `/Gy` every function is a COMDAT; COMDATs defined in several objects (inline members, templates, the
  `??__E` dynamic initialisers) survive from whichever object the linker saw first, so one original TU's code is
  spread wherever its headers were first instantiated. The decomp folds those into `_h_unit`/`_variant`/`generated`
  containers and into the big engine units. 670 regular units (39%) are single-run and are plausible real TUs.
- Consequence for A2 (first link): "sort units by lowest address and link" cannot reproduce the layout. Options,
  in order of cheapness: (1) link with a generated `/ORDER:@file` listing every function symbol in original
  address order — `/ORDER` works on COMDAT names, and `/Gy` makes every function a COMDAT, so this is exactly the
  knob; (2) split container units into per-run objects; (3) accept a non-identical layout and compare per
  function instead of per image (the matcher already does that). Start with (1); its failure cases are the 393
  unlisted gaps, which `/ORDER` can't place because nothing in the source defines them.
- `symbols` in the recipe (262,617 entries, 219,404 distinct) is each unit's import map: name → original address
  for everything it references, mostly defined elsewhere (sample: 86% external). It is the complete
  cross-reference table the relink needs for resolving `extern` data (`DAT_...`) and for building the `/ORDER` file.
- `DAT_` globals (A1 item 4 survey, 5,503 source files): 13,107 distinct `DAT_xxxxxxxx` names are used; 11,886
  are declared `extern` somewhere, 6,693 have a definition, **5,648 are extern-only** (no storage anywhere in
  the tree) and 455 are defined without any extern declaration. Definitions cluster in the shader units
  (`bsshader/shadowlightshader.cpp` alone defines 1,392) and in `staging/blk_*`. Their original addresses are
  not lost: the name carries it, and the recipe's `symbols` maps list 89,733 entries at `>= 0xfde600` (the
  `.rdata`/`.data` range) including 20,795 that name a `DAT_` — enough to generate storage at the right
  addresses for a relink, with initial values to be read from the user's own image at build time (plan A1 option b).

## 10. The original PE, as a relink must reproduce it (Track A1, from the plain image)

From `tools/pe_info.py` → `tools/out/linkinfo.json` (gitignored; it is derived from the owner's executable).
The plain image is the owner's Steam file with only `.text` replaced from memory (`tools/dump_image.py`), so
everything below except `.text` is exactly what Steam ships.

- Linked **2011-07-01 04:45:33 UTC** with linker **9.0** (`link.exe` 9.00.x = Visual Studio 2008, consistent
  with the compilers). CodeView debug record: PDB `D:\_Fallout3\Platforms\Common\build\win32\FalloutNV.pdb`,
  GUID `91089691-ee62-294d-bf48-e8d767b32db9`, age 1 — the project tree was still named `_Fallout3`.
- `/SUBSYSTEM:WINDOWS`, image base `0x400000`, section alignment `0x1000`, file alignment `0x200`, stack
  1 MB reserve / 4 KB commit, heap 1 MB / 4 KB, OS/subsystem version 5.0 defaults, checksum `0x00fcb4fe`.
  DLL characteristics: only `TERMINAL_SERVER_AWARE` — **no** `DYNAMIC_BASE`, **no** `NX_COMPAT`, and the file
  header lacks `LARGE_ADDRESS_AWARE` (the community "4 GB patch" sets that bit). Yet a 734,888-byte `.reloc`
  section exists (353,648 entries in 3,449 blocks: 351,931 HIGHLOW, 1,717 padding; by section `.text` 201,766,
  `.rdata` 135,996, `.data` 14,169), so the link used `/FIXED:NO` without `/DYNAMICBASE`.
- Sections (VA, virtual size, raw size): `.text` 0x401000 12,440,971/12,441,088; `.rdata` 0xfdf000
  1,716,300/1,716,736; `.data` 0x1183000 977,564/**262,656** (715 KB of zero-initialised tail = .bss merged in);
  `.tls` 0x1272000 709/1,024; `CONST` 0x1273000 31/512 (NVAPI's `nvapi.dll` and `nvapi_QueryInterface` strings, placed there by
  `nvapi.lib`; §11); `.rsrc` 0x1274000 834,184; `.reloc` 0x1340000; then Steam's `.bind` 0x1409000 (not part of the original).
- Imports: 17 DLLs, 280 functions, IAT at the very start of `.rdata` (0xfdf000, 1,188 bytes): KERNEL32 138,
  USER32 37, d3dx9_38 25, WSOCK32 21, steam_api 11, binkw32 9, WINMM 8, ole32 7, ADVAPI32 6, libvorbisfile 6,
  COMCTL32 3, SHELL32 3, XINPUT1_3 2, d3d9 1, GDI32 1, DINPUT8 1, DSOUND 1. No exports.
- TLS: directory in `.rdata` at 0x110147c, template 0x1272000..0x12722c4, index variable 0x126fd98 (`.data`),
  no callbacks. (The matcher already special-cases SECREL fixups into `.tls`.)
- **No LOAD_CONFIG directory** → no SafeSEH handler table and no registered `/GS` cookie pointer in the
  headers (the cookie itself still exists in `.data`; units are compiled `/GS`). Either the link used
  `/SAFESEH:NO`, or the Steam wrapper dropped the directory — check against the GOG build if one is ever seen.
- Resources: one each of RCDATA, BITMAP, GROUP_ICON (12 ICON images), VERSION, MANIFEST → a single `.res`.
- The header entry point (0x14092ee) is Steam's stub in `.bind`. The real entry point is libcmt's
  `_WinMainCRTStartup` at 0x00ecc4db → `__tmainCRTStartup` 0x00ecc35d → `WinMain` 0x0086a850
  (`src/fallout/misc/main.cpp`, listed by the recipe under a C++ name, so a relink must also provide the
  `_WinMain@16` symbol `wincrt0.obj` imports). Resolved two ways in §11: by library matching and by reading
  the stub's own header (SteamStub 2.x, XOR-chained with a key from its code; payload dword +0x254).
- SECURITY directory points at file offset 0x13c7200 + 5,448 — past the end of this 16,549,704-byte file: the
  Authenticode signature of the pre-wrap build was stripped but its directory entry left behind.

## 11. What `.text` holds beyond the recipe, and what provides it (Track A1.3)

From `tools/out_of_scope.py` (library matching, EH/initialiser walks, Ghidra boundaries) and `tools/eh_check.py`
(compiles the units that own unlisted EH code). Full tables, one row per range and per library member, are in
`docs/out_of_scope.md`; per-item detail is in `tools/out/out_of_scope.json` (gitignored).

- Recipe functions cover 11,458,056 bytes of `.text`. The 1,954 listed EH tails cover 128,322 distinct bytes;
  their sizes sum to 138,526 because neighbouring tails overlap. That leaves **854,593 unlisted bytes** in 67,644
  ranges: 488,224 bytes of INT3 fill and 366,369 bytes of items, every one attributed.
- **Runtime, 146,453 bytes**: 702 sections of 323 members (`libcmt.lib` 307, `libcpmt.lib` 16), each
  byte-identical to the stock SP1 library with every relocation consistent. They sit at 0x00ec3093..0x00ee6d86,
  libcpmt first. That span holds nothing else apart from 11 WSOCK32 import thunks and two recipe functions that
  are libcmt code (`__c_exit` and an exception destructor). A relink can use the toolchain's libraries unchanged.
- **EH, 141,400 bytes.** 8,138 pieces belong to recipe functions. Their units already compile 7,394 of them byte
  for byte (122,691 bytes) and 744 differently (11,447). The upstream matcher only checks units that list
  `eh_tails`, and 404 of these 470 list none. The other 476 pieces (7,262 bytes) belong to unlisted
  initialisers, destructors and functions.
- **Initialisers**: 534 dynamic initialisers (51,682 bytes) and 286 atexit destructors (14,709 bytes) are not
  listed. 73 of the destructors are registered by listed initialisers whose units compile them, but differently.
  The C++ initialiser table `__xc_a..__xc_z` (0x00fdf4a4..0x010113c0) holds 17,728 entries among 51,143 slots;
  the zeros come in runs of about 90, an A1.4 question.
- **Third-party static code outside the toolchain**:
  - NVAPI (`nvapi.lib`): 358 lazily bound `jmp [slot]` stubs and their loader, 2,302 bytes. The loader goes
    through `nvapi_QueryInterface`. The 31-byte `CONST` section from §10 is NVAPI's `nvapi.dll` and
    `nvapi_QueryInterface` strings.
  - DirectInput's predefined data formats (`dinput8.lib`): `c_dfDIMouse2`, `c_dfDIKeyboard` and
    `c_dfDIJoystick`, 4,976 bytes of data that the library puts in `.text`.
- **Unlisted game code, 125 functions (4,781 bytes)**: 83 are called from recipe code, 29 are virtual functions
  reached through vftables, and 4 are referenced only from `.data`. The recipe also lists 47 import thunks and 5
  NVAPI stubs as ordinary 6-byte functions.
- **Entry point (resolves §10)**: libcmt's `_WinMainCRTStartup` (`wincrt0.obj`) is at **0x00ecc4db**. It calls
  `__tmainCRTStartup` (0x00ecc35d), which calls `WinMain` at 0x0086a850 (`?FUN_0086a850@@YGHIIII@Z` in
  `src/fallout/misc/main.cpp`). The Steam wrapper is SteamStub 2.x for x86. Its 868-byte header at 0x0140b214 is
  XOR-chained with key 0x8a6d543e, a constant in the stub's code. The header points at a 4 KB payload at 0x01479578
  whose dword at +0x254 is that entry point. This agrees with the library match.
- **Recipe names are hints, not identities.** The matcher compares relocations through the recipe's names, so a
  wrong name still matches byte for byte. Seven library names are bound to other code:
  - `_memmove` is bound to libcmt's `memcpy`, `__fclose_nolock` to `fclose`, `__alloca_probe` to
    `__alloca_probe_16`.
  - `_floor`, `_memcpy_s`, `__mbsicmp` and `__snprintf` are bound to game functions.

  Twenty more name game functions that the recipe lists as `FUN_`. Among them, `operator new`/`delete`/`new[]`/
  `delete[]` are the game's allocator at 0x00401000/0x00401030. A relink would send all of these to libcmt
  instead. `wincrt0.obj` also needs `_WinMain@16`, which no unit defines.
