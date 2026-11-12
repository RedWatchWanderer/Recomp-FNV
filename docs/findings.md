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
  float strength, bool)`. Verified 2026-11-06 against the decomp's bodies and the plugins' names (section 15):
  `CastSpellOnCaster` (0x815600, vtable slot 0) casts only an ability, `CastSpellAtTarget` (0x8157a0, slot 4) only
  a disease spell with a target, and `CastMagicItem` (0x815740, slot 3) is the general cast. Target delivery
  dispatches the projectile via `FUN_0081e040`; an area-target
  collector gathers actors within the scaled radius (magiccaster.cpp ~line 3548).
- Spell projectile classes exist: `MagicBallProjectile`, `MagicBoltProjectile`, `MagicFogProjectile`.
- Casting-type enum is Oblivion's enchantment enum: `CAST_ONCE, WHEN_USED, WHEN_STRIKES,
  CONSTANT_EFFECT` (`tesobjectarmo_decls.h`, `tesenchantableform.h`).
- Oblivion's spellmaking cost formula survives: `CalcEffectCost(base, area, duration, magnitude,
  isRangeTarget)` @0x6490b0 in `fallout_shared/magic/magicformulas.cpp`:
  `max(fArea*area,1) * (base * fDur * dur) * magnitude^fMagExp * (range ? fRangeMult : 1)`. The game
  settings it reads still exist.
- Stage pattern to copy: `OnActorValueStageChange` @0x8c5350 (`fallout/ai/actor_magic.cpp`; the recipe's
  `Actor::HandleRadiationValueChange`, the RadiationRads callback; the Hardcore needs are its siblings at 0x8c5610,
  0x8c5890 and 0x8c5b10, verified 2026-11-06):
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
(compiles the units that own unlisted EH code). The first Ghidra analysis (project `fnv`) ran with the compiler
unknown, because the plain image keeps the Steam wrapper's header. So it ran without Ghidra's RTTI,
exception-handling and TEB analyzers: 0 vftables, 2 funclets. `docs/image_diff/ghidra.md` re-analysed both images
with the compiler set to Visual Studio, and since 2026-11-04 the inventory uses that analysis of the original
(project `ghidra_v2`, `tools/out/ghidra_functions.json`): its vftable slots cut three runs of adjustor thunks that the
first analysis took for one function each, and nothing else moves (`docs/ghidra_reanalysis.md`). Full tables, one row
per range and per library member, are in `docs/out_of_scope.md`; per-item detail is in
`tools/out/out_of_scope.json` (gitignored).

- Recipe functions cover 11,458,056 bytes of `.text`. The 1,954 listed EH tails cover 128,322 distinct bytes;
  their sizes sum to 138,526 because neighbouring tails overlap. That leaves **854,593 unlisted bytes** in 67,644
  ranges: 488,264 bytes of INT3 fill and 366,329 bytes of items, every one attributed.
- **Runtime, 146,453 bytes**: 702 sections of 318 members (`libcmt.lib` 303, `libcpmt.lib` 15), each
  byte-identical to the stock SP1 library with every relocation consistent. They sit at 0x00ec3093..0x00ee6d86,
  libcpmt first. That span holds nothing else apart from 11 WSOCK32 import thunks and two recipe functions that
  are libcmt code (`__c_exit` and an exception destructor). A relink can use the toolchain's libraries unchanged.
- **Same bytes, another function** (found booting the relink, §14): many runtime functions compile to the same bytes
  once relocated fields are masked, because each calls its own helpers: `_stricmp` and `_wcscoll`, `_getcwd` and
  `_wgetcwd`, `printf` and `wprintf`. The search kept the first it tried. `Placer.disambiguate` now scores every
  section whose bytes fit a place by its own relocations (the import slot, the code or data each one names is there
  byte for byte, a pointer only where the image relocates one) and by the recipe's names for the place (the game's
  own call), and breaks a tie by contiguity (a member's sections are linked one after another). Nine placements
  changed (`_stricmp`, `_getcwd`, `_printf`, `_vprintf` and its helper, `_wcsicmp`, `__CxxFrameHandler3`, two
  inert ones); each corrected member is now one contiguous run (interleavings 7 to 3). 30 ties between sections
  of other names remain recorded (`ties`): C++ exception members whose code is shared, tiny getters; game code
  calls none of them.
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
- **Unlisted game code, 130 functions (4,741 bytes)**: 83 are called from recipe code, 34 are virtual functions
  reached through vftables (8 of them adjustor thunks of `hkpCharacterProxy`, `hkpWorldMemoryViewer` and
  `hkpCollisionFilterList`: `sub ecx, N; jmp`), and 4 are referenced only from `.data`. The recipe also lists 47
  import thunks and 5 NVAPI stubs as ordinary 6-byte functions.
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

## 12. Linking the objects: the recipe binds addresses, the linker binds names (Track A1.4)

From `tools/build_objs.py`, `tools/undefined_symbols.py`, `tools/gen_globals.py` and `tools/link_check.py`. Tables are
in `docs/undefined_symbols.md`; per-name data in `tools/out/undefined.json` and `globals_map.json` (gitignored).

- **The objects reference 174,378 names that nothing defines**: 52,468 data and 121,910 functions, after the SP1
  runtime and the import libraries. libcmt's `wincrt0.obj` adds `_WinMain@16`. The first trial link reports exactly
  this list (LNK1120: 174,379), so the classifier misses nothing. The 5,648 extern-only `DAT_` names of the §9 survey
  are a small part of it.
- **Why: the recipe is checked by address, the linker resolves by name.** The matcher maps every relocation's name to
  an address through the unit's own `symbols` map. So units reach shared things under names of their own: one global
  is `?DAT_011dea3c@@3PAUPlayerVirtual@@A` in one unit and `?_g_thePlayer@@3PAUFUN_00950c20_self@@A` in another.
  115,306 function names and 15,257 data names have a definition at their address under another name. 196 of those
  function names reach it only through names that stand for other functions elsewhere. Only 36,715 data names
  (30,443 addresses) have no definition at all.
- **Data is solved, plan option (b).** `globals.obj` is a COFF object that `gen_globals.py` writes byte by byte from
  the owner's image each time it runs:
  - 4,377 islands keep the original layout: 522 KB of `.rdata`, 142 KB of `.data`, 597 KB of zero fill, 8 bytes of TLS.
  - 39,848 DIR32 relocations come from the image's base relocations, so pointers stay right under any layout. 5,103 of
    them name a variable an object defines, 22,391 a recipe function, 12,337 another island. 17 point at code nothing
    defines and stay unresolved for A2 as `_fnv_code_<address>` or the recipe's name for it.
  - 15,534 `/ALTERNATENAME` directives make the other names aliases: one variable stays one variable.
  - 33 absolute constants and 140 zero placeholders cover the rest.

  Laid out at the original addresses, the object reproduces the image byte for byte; the tool checks this on every run.
  To know where the compiler's own vftables and RTTI records were, the classifier follows the original's pointers from
  each vftable the recipe binds. That places 24,443 records the recipe never names.
- **Trial link**: 2,978 objects (one per source), SP1 runtime, import libraries, `/FIXED:NO /SUBSYSTEM:WINDOWS
  /ENTRY:WinMainCRTStartup`.

  | link | unresolved | data | imports | functions |
  |---|---:|---:|---:|---:|
  | objects alone | 174,379 | 52,307 | 161 | 121,911 |
  | + `globals.obj` + import libraries generated for the 7 DLLs the toolchain lacks | 121,916 | 0 | 0 | 121,916 |
  | + function names bound by address (A2 preview) | 5,982 | 0 | 0 | 5,982 |

  The import libraries come from `lib /DEF`. Each short import record's name type is then set so it imports the
  image's exact name or ordinal: `lib /DEF` can only strip a leading underscore, and binkw32 exports decorated names.
  XINPUT1_3 is one of the 7: the SDK's `Xinput.lib` imports XINPUT9_1_0.dll.
- **Left for A2: functions only.** `--alias-functions` binds names by address with an object of COFF weak externals.
  That resolves 115,110 renamed names, 823 runtime functions the decomp calls by names of its own and 11 import thunks.
  (116,000 `/ALTERNATENAME` options on the command line kept link.exe busy for more than five minutes; the weak
  externals link in 11 s.) The 5,982 names that remain:
  - 5,095 names referenced only from code the recipe does not place: compiler vftable slots past the original's end,
    unwind funclets, functions the units compile but do not list.
  - 335 names bound to two or more addresses.
  - 196 names defined at their address only under names that also mean other functions.
  - 245 names at 53 addresses of unlisted game code.
  - 83 inside recipe functions or runtime sections.
  - 15 generated pointers to code nothing defines, 7 compiler-generated, 4 NVAPI, 1 absolute, and `_WinMain@16`.

  The link also reports 5,128 names defined twice (LNK2005). 4,253 of them are global objects that both
  `generated/global_object_initializers*.cpp` and their `_variant` twins define.
- **Hazards a relink inherits silently.** The matcher compares addresses, so it cannot see any of these. Each needs a
  source patch or a per-object rename:
  - 12 imports are called under the wrong API name, which the real import library resolves: `ole32!CoInitialize` is
    called as `GetModuleHandleA`, `binkw32!BinkPause` as kernel32's `SetThreadPriorityBoost`, and `CloseHandle` as
    `DeleteObject`.
  - 365 undefined names are bound to two or more addresses, and 26 defined names are bound elsewhere to other addresses.
  - 33 constants are written as addresses of fake symbols, so the matcher sees a relocation (`?DAT_00ffdead@@3HA`
    is the number 0x00ffdead).
  - 109 names lie inside another object's variable and 554 sit at a unit's static. They are generated as copies.
  - One class of the original is several classes in the objects. 1,096 of 1,970 placed type descriptors carry two or
    more names, one has 153, and 1,214 of 2,328 vftables do the same. A relink gives each name its own vftable and RTTI,
    and RTTI compares classes by name. So a `dynamic_cast` or `catch` fails across units that named a class differently.

## 13. Linking by address (Track A2.1, milestone 1)

From `tools/link.py` (details, the table per step and the debt in `docs/link.md`).

- **The link succeeds**: 2,988 objects, the SP1 runtime and the import libraries give `FalloutNV_relink.exe` with 0
  unresolved externals and 0 LNK2005 (from 5,993 and 5,199). The method is to bind every relocation by the original
  address it stands for and rewrite copies of the objects so that link.exe's by-name resolution lands there.
- **`/OPT:REF` does not shorten the list**: link.exe reports unresolved names even from COMDATs it later discards
  (5,982 with and without). A relink has to work out what is reachable itself.
- **What the matcher cannot see, and a link must**:
  - 1,839 of 2,328 placed vftables are shorter in every object than the original's (34,726 slots): the decomp
    declares fewer virtual functions than the class has. `PlayerCharacter`'s constructor stores a vftable of 1 slot
    where the original's has 315. The matched constructor stores the right address, so it matches; the link uses the
    original's vftable. Before that, 13,000 listed functions (3.5 MB) reachable only through those slots were dropped.
  - 86,000 references reach one original variable under several names that different objects define (several
    storages). The link makes them one.
  - 17,725 C++ initialisers run at startup in the original; the objects register only the 6,266 their units list
    (`generated/crt_callback_status.cpp` and friends are plain functions), and a `_variant` twin registers 4,253 a
    second time. The original's table is reproduced from the image.
  - 12 imports are called under the name of another API (`patches/0001-*`); image binding finds 3 more in code the
    matcher does not compare (a decomp `FreeLibrary` where the original's funclet calls `CloseHandle`).
  - 19 runtime names the original took from game code (operator new/delete: the game's allocator; 15 basic_string
    and locale members), 2 listed functions that are libcmt's own code, 33 names two units list at different
    addresses.
  - Compiler-made pieces that compile differently from the original (EH tables and funclets, atexit destructors,
    throw infos whose type omits its base classes) are taken from the image.
  - **Literals that stand for something else**: the matcher masks relocated fields, so a unit can point at any
    literal and still match. `GameSettingCollection`'s vftable is the string `"\x40\x4b\x40"` (the address of its
    first slot, nitmapbase.cpp maps `$SG2541` to 0x0101212c); other 3-character strings stand for vftables and
    function pointers; `1.1` stands where the original reads `0.01`, `200.0` for `256.0`, and message strings differ
    in text. 126 references are bound to the original's data; the vftable string was the crash of the first four
    launches. (This describes our base `87eb937`. Upstream corrected these values on 2026-11-07 in `fnv_decomp` #35,
    and its open #36 makes the check compare a literal's bytes, not only its address.)
  - **Fields the decomp relocates differently**: 88 fields in 59 listed functions hold an address of the original as
    a plain number (`BSFile::SetEndianSwap` stores function pointers as integers, the original relocates them), and
    57 fields relocate what the original holds as a number (`DAT_00ffffff` for the mask 0x00ffffff, a string literal
    for a constructor's colour argument 0x7e7e7e). Both match byte for byte; linked, the first keeps a stale address
    and the second turns a number into an address. (48 of the 57 names were already absolute symbols from A1.4.)
  - **Global objects are stubs**: 4,666 of the decomp's global objects are declared smaller than the original's
    (4 bytes for a 12- to 28-byte `Setting`), and some are const where the original writes them. The matched
    constructors write the whole object, so laid out by the declarations each overwrote its neighbours. The link
    gives every writable variable an object defines at a known address (6,390) the original's layout.
  - **Extents**: the compiler pads string literals to 4 bytes where the original packs them, and placed items
    whose bytes differ (a longer vftable, another class name) do not end where the original's do; read as item
    ends, they truncated copies of the original's strings (setting names lost their `:section`).
- **The relink runs** (launch 11): all 17,725 initialisers, Steam and Direct3D initialisation, `WinMain` up to its
  hardware check, which sends it to `FalloutNVLauncher.exe` (the original, run the same way, passes it). Eleven
  launches each found one of the hazards above; `docs/link.md` has the table. *Erratum (milestone 2): the original
  run that way never got past its Steam stub, so it passed nothing; the hardware check itself was right (§14).*
- **Debt**: 87,921 bytes of code (1,996 items: initialisers, destructors, EH, 92 small functions; 87,977, 1,993 and
  89 before the inventory's switch to the redone Ghidra analysis, `docs/ghidra_reanalysis.md`) come from your image
  through `code.obj`, and 6,102 more data names through `globals.obj`; `tools/out/code_islands.json` lists them.
- **Reached**: 65,794 of the 68,657 listed addresses (10.80 of 11.46 MB) are placed in the image by their own symbol
  (link.py counts 65,795 of 68,655). The rest are not reachable from WinMain, the initialiser table or the runtime in
  the relink, and 2,799 of the 2,860 link.py misses the original cannot reach either (`docs/image_diff/compiled.md`).

## 14. Booting the relink (Track A2, milestone 2)

From `tools/launch_probe.py` runs of the relink and of your plain image side by side; the launch log is the
"Launches" table of `docs/link.md` (12 on).

- **Every stop so far was a binding the matcher cannot see.** The matcher compares code with relocated fields
  masked and checks each field through the unit's own name for it, so what a field reaches is unverified in four
  ways, each found by one stop and each fixed for every place at once:
  - *which runtime function an address is*: A1.3 identified library code by its bytes, and runtime functions often
    share their bytes with a sibling (narrow and wide pairs, `_stricmp` and `_wcscoll`). The link binds the game's
    calls by address, so one wrong identification redirects every call: all of the game's `_stricmp` ran
    `_wcscoll`, and the hardware check failed on two equal adapter names. Nine such identifications;
  - *what a decomp variable at a read-only address holds*: a unit that defines `int DAT_010173f0;` (zero) where the
    original has the constant `basic_string::npos` (0xffffffff) matches byte for byte; linked, every `npos` read 0.
    Twenty-one such constants;
  - *where an item ends*: the decomp's items are its own declarations, and a type descriptor with another class name
    is longer than the original's, so the `hkClass` after it became an offset into it. 139 addresses (148 in the
    current link);
  - *what a placed RTTI record is*: placing compiler records by following the original's pointers from a vftable
    trusts the unit's name for that vftable; one unit's `AED0Model` is `TESObject`, and `dynamic_cast` walked
    `AED0Model`'s one-entry base class array as `TESObject`'s three. 1,467 records;
  - *how big a static is*: the layout rule for writable variables covered external names only, and a function-local
    static (with its guard flag) is a static of its object. The audio manager is `static FUN_00ad90e0_shell
    sInstance`, an empty shell of 1 byte where the original's object takes 0x188. 486 statics.
- **Running your original next to the relink** needs the real entry point: started outside Steam, the Steam stub
  never hands over (no Direct3D, nothing of the game, in 45 s), so the earlier "the original passes the hardware
  check" had not run the game. A copy of the plain image with the real entry point (0x00ecc4db) in its header runs
  under the debugger; it is made next to the image, outside the repository.
- **Both images run the same path, in the same order**: early in start-up, under the same probe settings, even
  the heap and stack addresses agree (a string's buffer at 0x0e00d0e0 in both). That does not hold in general: the
  heap layout shifts with the probe's own timing (each trace point slows a thread), so later objects move from run
  to run and a heap address from one run must not be used in another. Line records up by order instead, or arm a
  watchpoint inside the run (`--watch-arm`). The first difference between two traces of the same call site is the
  bug, and these techniques found every one: compare a function's call targets and data references between the
  images (translated through the link map), trace its call sites with a dump of the local that goes wrong, and
  watch the byte that differs to name its writer.
- **The decomp's class hierarchies are not the original's** (launches 33-34): of the 2,328 vftables the link
  places, 92 led to a hierarchy equal to the original's (1,144 another number of bases, 936 other descriptors or
  offsets, 146 without RTTI in the original). A cross-cast such as `dynamic_cast<TESScriptableForm*>(form)` needs
  the form's real bases; on the decomp's `TESQuest` (`QuestBase` where the original has `TESForm`) it returned NULL,
  so reloading an overridden quest never reset its script component. Every placed class now gets the original's
  hierarchy from your image (option A); the per-class list of what the decomp declares differently
  (`tools/out/rtti_worklist.json`: 2,154 classes, most of them `struct` where the original has `class` or bases of
  their own) is a work list of class declarations to fix in source, each a candidate byte-preserving upstream change
  (a class declaration does not change matched function bytes).
- **An alias can outlive its owner** (launch 35): A1.4 aliased names no object defines to the definition at their
  address. When the link gives an address another owner (here the original's descriptor of `Sun`, whose address is
  also the base the code indexes a table of skill settings from), the aliases there must follow, or they keep
  reaching the old owner and whatever follows it.
- **Where it stands** (launches 40-41): the relink boots to the main menu on your installed data: the intro, the
  loading screen, then the title screen with Continue, New, Load, Settings, Credits, Downloadable Content and Quit,
  rendered in a window (screenshots stay outside the repository). By code: `InitStartMenu` returns true at 4.31 s,
  the main loop runs from 4.37 s, and the start menu's per-frame `Update` from 4.58 s, every frame. Loading a save is
  the next step.

### Playing (milestone 2, part 2)

From launches 42-73 (`docs/link.md`, "Launches"): the relink, with no debugger attached, starts a new game in
Goodsprings, plays, saves, quits, and loads that save through the Load menu after a relaunch.

- **A debugger changes little here.** Both images ask `IsDebuggerPresent` from the same three places, all on fatal
  paths: the game's "exit the process" warning response and the runtime's `_invoke_watson` and `__report_gsfailure`.
  What a debugger does change is the heap Windows gives a process it creates (the NT debug heap, unless
  `_NO_DEBUG_HEAP=1`), the timing (every thread and DLL event stops the process), and invalid handles raising
  exceptions. The relink went through the menu, a game, a save and its load without a debugger as it did under
  one; one crash was seen only without a debugger, once (launch 62), and not again in 12 debugger-free walks after
  the link rules of the static checks (`docs/link.md`, Hazards).
- **A player's saves are shared data.** On this machine Documents is in OneDrive, Steam Auto-Cloud syncs the
  Saves folder (its `steam_autocloud.vdf` says so), and `Fallout.ini` is kept read-only, all common. A test run must
  not write there. The game builds every save path as the My Games folder + `sLocalSavePath` + the name (plain
  concatenation), so a relative path with `..\` steps sends the saves of a run to a folder of its own, and the Load
  menu lists only that folder. A digest of every file before and after (size, time, attributes, SHA-256) proves it.
  The shareable kit (milestone 4) needs the same mechanism.
- **Driving the game.** It reads DirectInput in the foreground, so keys go in as scan codes through `SendInput`
  while its window is the foreground window (the console is `~`, scan code 0x29, and takes typed text). A menu or
  message box takes Enter only after an arrow key has highlighted an item (three Downs from the untouched main menu
  reach Load). `coc <cell>` from the main menu starts a game in that cell; with the DLCs installed eight modal boxes
  follow (items added, level cap raised) and one more a little later, and the game puts a save off until they are
  gone. `qqq` quits.
- **The stops of a game were the boot's kind**: decomp items shorter than, or different from, the original's, which
  only a link shows.
  - *RTTI identity is the address.* A descriptor spelled `struct` where the original has `class` is another
    descriptor, so `dynamic_cast` against the original's hierarchy failed and `coc` found no world. Every
    reference that names a descriptor now reaches the one descriptor at its original address (191 owners, 1,779
    copies). Four names that units bind at two addresses still left 8 casts and 29 catch clauses testing another
    class (`docs/image_diff/compiled.md`, R2), until every descriptor site was bound by the original's own pointer
    (link rule 3).
  - *The static of an inline function is one storage shared by every unit that inlines it*, an external COMDAT
    variable, and it needs the original's layout like any global. No layout rule took it: 0x44 bytes for an object
    of 0x878, so its neighbours overwrote the job semaphore, and a cell load waited forever for tasks no job thread
    woke for.
  - *A vftable the decomp declares as an array is a vftable*: 4 slots of 14, and a call through slot 4 went to
    address 0. (The rule worked on names: the unit's own destructor still stored its static, 73 times in one
    play, until link rule 2 gave every vftable of the original one owner with the original's extent.)
  - *A slot the original's code points at does not start a new item*: a vftable copy cut there lost its last slots,
    and the decomp's reference to the same slot, written as vftable + offset, landed in the next item.

  Each became one rule for every place (14,651 descriptor references, 37 variables, 5 vftables, whole vftable
  runs). A static check of every item against the original's extent would find the rest without launches. It was
  done by eight independent methods (`docs/image_diff/`), compiled with the rules they lead to in
  `docs/image_diff/compiled.md`, and the rules followed (below, "The static checks and the link rules").
- **A hang is found by sampling.** A frozen window stops answering `PrintWindow`. Stopping every thread for a moment
  and reading its stack (no debugger needed) put the main thread in a wait loop, and a watchpoint in the original
  named the job threads that should have ended it. A waiter and a signaller that disagree about one object (two
  copies of it, or a copy too small for its neighbours) look like this.
- **The save format is the original's.** The relink's save has the original's header (version 48, form version
  27) and plugin list, and the original loads it to the same view the relink shows.

### The static checks and the link rules

From the eight static checks (`docs/image_diff/`, compiled in `compiled.md`) and the seven link rules that followed
(`docs/link.md`, "What link.py does"; launches 74-93).

- **An identity is an address and an extent, never a name.** The matcher masks relocated fields and checks each one
  through the unit's own name for it, so what a field reaches is unverified wherever a name stands for another item
  or for part of one. Each rule binds such fields by the original's address: thread-local variables (a SECREL
  offset is a plain number in the code), vftables (a unit's own 4-slot static for a vftable of 14, a copy without
  its locator at slot -1), type descriptors (one name for two classes), name + offset (COFF adds the offset to
  wherever the name lands, so `name + 16` may leave a 12-byte storage), calls (a name trusted to resolve elsewhere),
  statics the decomp declares const at an address the original writes, and literals that only start alike.
- **Per-thread data has an identity too: its offset in the template.** The units declared the original's 708-byte
  TLS block one struct per function, and link.exe gave each name its own storage, 106,560 bytes in all, so a setter
  and its getter in two units used two copies. Nothing crashed: the saves recorded placed references as changed
  that the original refuses (390 on a round trip of one save). After the rule the round trip equals the original's
  record for record. A save compared record by record with the original's is a test of hidden state.
- **A static check finds a kind of bug at once; a launch finds one instance.** Milestone 2's launches found these
  kinds one stop at a time; eight independent methods over the whole image found every place of each kind in one
  pass (W1 alone: 1,088 stops), and each rule was measured by their counts before and after (W1 1,088 -> 4, W5
  307 -> 6, W8 32 -> 0) before any play. What the checks still report is explained item by item (`docs/link.md`),
  so a false positive (a loop's end bound one past an item, a tool's assumption that every island starts on 16
  bytes) is recorded once and not chased again.
- **Measure an extent; never guess it.** A first version of the island rule took a name's extent to run to the next
  name of the image: 2,248 references moved, islands began inside items, and 1,101 listed functions fell out of
  the image. Only exact extents decide (an object's definition, the original's records, a table to its terminator).
- **The link can mask a source error; it should say so.** HashString calls `_tolower` where the original calls
  `tolower` (which changes only A..Z): the bytes match but for the relocated call, so every hash of a string with a
  lowercase letter, a digit or punctuation differed. Binding the site to the original's target fixes the relink;
  the source fix is an upstream item. Two SpeedTree catch clauses that add a `const` the original lacks are the
  same kind, left as a residual.
- **A dropped initialiser registration leaves zeros.** The link runs the original's initialiser table, so an
  object's own `.CRT$XCU` entry never runs: `static const float NEG_INFINITY_69B = -NI_INFINITY_69B;`, which the
  compiler initialises at run time, stayed 0.0 where the original has the constant -FLT_MAX. A decomp item at a
  read-only address keeps its bytes only when they are the original's.
- **Where it stands**: launch 62's crash, the one stop milestone 2 left open, was not seen in 12 debugger-free walks
  and 2 loads after the rules (against 1 in 5 walks before); its two suspects were both fixed by then, so the runs
  do not say which it was.

## 15. What the NVSE ecosystem depends on (verified 2026-11-06)

Verified by the survey-verification worker (2026-11-06) from the plugins' sources, read and never run; the
scouting answer it checked is `docs/scout/nvse_layout_survey_answer_2026-11-06.md`, the verdicts row by row
`docs/scout/nvse_layout_survey_verified_2026-11-06.md`.

The plugins were read, never run. The full tables, the sources and their commits are in
`docs/scout/nvse_layout_survey_verified_2026-11-06.md`.

- **Identification** (xNVSE@0ccd23a `nvse/loader_common/IdentifyEXE.cpp:45-72, :93-249, :384-406`) reads three things:
  the version resource (1.4.0.525 = 0x000100040000020D), the section names (`.bind` = Steam, `UPX0` refused) and the
  RSDS path (`FalloutNVng.pdb` refused). It checks no size, time stamp, checksum or hash. The relink passes as a
  "normal exe": its `.rsrc` is the original's, and it has no `.bind`.
- **Loading** (`nvse_loader/main.cpp:51-191`; `steam_loader/main.cpp:48-281`). The loader starts the game suspended
  and injects `nvse_steam_loader.dll`, for any executable. That DLL patches the IAT entries `GetSystemTimeAsFileTime`
  and `GetStartupInfoA` (0x00FDF184, 0x00FDF190); at their first call it rewrites the `call WinMain` at 0x00ECC46B
  (CRT code outside the recipe, with no opcode check) so that `nvse_1_4.dll` loads first. The game never loads NVSE
  itself (`README.md:22` points to an external patcher for a direct start).
- **`-altexe <path>`** takes any path that passes identification. Everything else comes from the current folder,
  except that `nvse_1_4.dll` takes its plugin folder and `nvse_config.ini` from the executable's folder
  (`nvse/nvse/Utilities.cpp:108-152`; `PluginManager.cpp:544-548`). The logs go to the current folder. Steam's
  environment variables are set only for a `.bind` executable (`main.cpp:125-146`).
- **What a plugin is told** (`PluginManager.cpp:98-121`): compile-time constants only (`runtimeVersion` 0x040020D0,
  `nvseVersion`, `isEditor` 0, `isNogore` 0). JG, ShowOff, kNVSE, SUP and AnhNVSE require `runtimeVersion >=
  0x040020D0`, UIO requires `== 0x040020D0`, and JIP LN checks only `nvseVersion` (JIP@5a30ac4 `jip_nvse.cpp:83-104`).
- **Class layouts.** Every plugin declares its own engine classes, and the eight core sizes agree in all of them,
  mostly asserted: TESForm 0x18, TESObjectREFR 0x68, Actor 0x1B4, Character 0x1C8, PlayerCharacter 0xE50, Creature
  0x1C0, TESObjectCELL 0xE0, TESWorldSpace 0xEC. They disagree inside: on the third-person byte (0x64A or 0x64C), on
  `TESRegionList` (0x0C or 0x10), and on kNVSE's CELL navmesh array (0x60, where the others say 0x64). A field added
  to `TESObjectREFR` breaks every such assert and every derived offset.
- **Offsets in assembly.** JIP LN keeps its flags in Actor's padding at +0x105..+0x107 and tests them in inline
  assembly (`internal/hooks.h:1086` and four more lines). JIP and ShowOff also reuse TESForm's +0x05..+0x07, and JG
  does under a build flag.
- **Addresses** (distinct literals in the image's range, own code; the `.text` share in brackets): xNVSE 786 (652),
  JIP LN 7,506 (865), JohnnyGuitar 9,797 (4,774: 3,129 function entries, 1,584 inside functions), ShowOff 452 (383),
  kNVSE 2,136 (280), NVTF 102 (86). Most of the rest is tables: game settings in JIP LN and JG (4,550 `.data`
  addresses shared by the two) and vtables in JIP LN and kNVSE (1,842 and 1,829 `kVtbl_*`, 1,670 shared). Only six
  code addresses appear in all five main plugins (0x40FF60, 0x410140, 0x88C650, 0x88C790, 0xA012D0, 0xA01350).
- **Patches inside functions** land on instruction boundaries: five sites in 0x5E1550 (JIP LN), xNVSE's save hook at
  0x847C45 inside 0x847850, and JG's 16 operand writes in 0x8C5350 and its siblings. They depend on a function's code,
  not only on its address.
- **Vtables.** Every call to a virtual depends on slot order. Some plugins overwrite slots: xNVSE at 0x108AE28, and JG
  at +0x130 and +0x134 of 142 TESForm vtables, guarded by a check that the slot still holds the default stub
  (JG@4df6567 `JG/internal/JG/EditorIDRestoration.cpp:481-487`).
- **The interface** (`nvse/nvse/PluginAPI.h`). Serialization, logging, player controls and the lifecycle and
  save-path messages are address-free for plugins. Command arguments, events, scripts, arrays (`TESForm*`) and ten
  messages (:230-302) pass engine pointers, and the Data interface hands out NVSE's internals. NVSE itself relocates
  the engine's command table by rewriting 19 instruction operands (`nvse/nvse/CommandTable.cpp:70-124, :416-418`), so
  keeping the interface on a changed engine means porting `nvse_1_4.dll`.
- **The A3 function, 0x8C5350**, is `Actor::HandleRadiationValueChange`, the RadiationRads callback
  (`fnv_decomp/src/fallout_shared/actorvalue.cpp:110-111`). The Hardcore needs are its siblings, 0x8C5610, 0x8C5890
  and 0x8C5B10. No plugin names it or hooks its entry. JohnnyGuitar, with JIP LN 57.30 and default settings,
  overwrites the operand of the four 6-byte `fld dword ptr [0x010162C0]` (2.0) duration loads of its
  `QueueUIMessage` calls, at +0x195, +0x1D5, +0x231 and +0x271 (the form read from the plain image;
  `JG/internal/JIP/JIPFixes.cpp:476-680`). JIP LN alone changes the duration inside `QueueUIMessage` (0x7052F0) for
  callers returning at or below 0x96A262 (`internal/patches_game.h:3952-3965, :5151`).
- **Names that differ from the decomp's.** 0x7052F0 is `QueueUIMessage` to every plugin; the recipe calls it
  `DispatchMessageToSink` (`bgssaveloadmanager.cpp`). MagicCaster slot 4, the decomp's `CastSpellAtTarget`
  (0x8157A0), casts only a disease, and only with a target (JG `TransferDisease`). Slot 3, `CastMagicItem` (0x815740),
  is the general cast (JG `CastSpellImmediate`), and slot 0, `CastSpellOnCaster`, casts only an ability. 0x5E1550 is
  `ScriptRunner::ParseBlock` in the recipe and "RunLine" in xNVSE. 0x5E58F0 is `ApplyPerkModifiers` both in the
  plugins and in the recipe's unit.
