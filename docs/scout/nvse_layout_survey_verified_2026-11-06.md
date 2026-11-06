# The NVSE layout survey, verified against the sources (2026-11-06)

`docs/scout/nvse_layout_survey_answer_2026-11-06.md` is a web-grounded model's answer, kept as data. This file checks
the rows the project needs against the plugins' own sources, and checks addresses against the decomp and the project's
inventories. Worker session `a4-survey-verify` (branch `claude/a4-survey-verify-c9a61d`), for the Track A manager. It
was reading only: no game run, no build, no link, and nothing from the cloned repositories was run, built or opened as
a project.

**Verdicts.**
- **verified**: the cited source says it. Lines move between commits, so the line given is the one at the commit below.
- **partly**: one part holds; the note says which.
- **refuted**: the source says otherwise.
- **not found**: searched for and absent.
- **not checked**: the note says why.
- **verified (addition)**: a fact the brief asked for that the answer does not state.

Excerpts are a line at most. The byte strings that plugins write into the game's code are never quoted: they are the
game's own bytes.

**Sources.** Clones under `C:\fnv-scout-sources\<owner>_<repo>\` (outside every repository of ours), read with
`grep` and the scripts named below (in the session's scratchpad, run with `python -I`):

| tag | repository | commit | branch, date |
|---|---|---|---|
| xNVSE | xNVSE/NVSE | 0ccd23ad885ddae533c1790a3fc56cd073e38de3 | master, 2026-09-27 |
| JIP | jazzisparis/JIP-LN-NVSE | 5a30ac4356ea0e93b9ff357b5031b1e420240a4d | main, 2024-05-25 (`version.h`: 57.30) |
| JG | carxt/JohnnyGuitarNVSE | 4df6567001d3a8a6b9294d2b7956046b6c787875 | dev, 2026-11-04 |
| SO | Demorome/ShowOff-NVSE | f45d069d5357968f01246d87bbdcdee4b030dc90 | main, 2026-10-28 |
| kNVSE | korri123/kNVSE | 2ce72254aecdd20e4b80d83ab15a21c1b0b810c1 | master, 2026-05-17 |
| NVTF | carxt/New-Vegas-Tick-Fix | f442e43d5b82cd229d5ea84ff181142e8a233ec6 | master, 2025-12-02 |
| UIO | jazzisparis/UIO-User-Interface-Organizer | 426d96391f9e763c318ed0c3f8437ee700526a42 | main, 2021-09-04 |
| SUP | TommInfinite/SUP-NVSE-PLUGIN | bd66533170df7235b913bbd6a421d6835578d34a | New2, 2021-07-29 |
| Anh | anhatthezoo/AnhNVSE | b9d79b2942b5c2d99349936915725cd43d34acc4 | main, 2022-12-21 |

Other sources:
- **Function boundaries and names.** `tools/out/ghidra_functions.json` (the plain image's functions and section
  blocks) and `fnv_decomp/build/units.json` (the recipe's unit and symbol for each address). Both were read in the
  main checkout and hold names and addresses only.
- **The import table.** `tools/out/linkinfo.json`.
- **The decomp source.** The shared clone at 269ce012af87 (`fnv-spellcraft/a2.1-import-names`), read in place and
  never written.

The six questions of the answer map to the brief's rows as follows: row 1 = question 1, row 2 = question 2 (eight
classes), row 3 = the A3 function, row 4 = questions 3 and 4 (the counts), row 5 = question 5, row 6 = question 6.

## Row 1: executable identification, `-altexe`, the Steam path, the plugin contract

| row | verdict | evidence | excerpt or note |
|---|---|---|---|
| 1.1 `IdentifyEXE` compares the version resource with 0x000100040000020D (1.4.0.525); GECK 0x0001000400000206 | verified | xNVSE `nvse/loader_common/IdentifyEXE.cpp:45-72, :364-369, :384-406` | `const UInt64 kCurVersion = 0x000100040000020D; // 1.4.0.525`. A lower version is refused as a pirated copy (:387-390), a higher one as too new (:425-428). |
| 1.2 it rejects `UPX0` and checks `.bind` | verified | `IdentifyEXE.cpp:93-102, :331-342, :378-381` | `.bind` only selects the Steam type, which is accepted. `UPX0` means packed, which is refused. |
| 1.3 it rejects an RSDS record that names `FalloutNVng.pdb` | verified | `IdentifyEXE.cpp:104-249, :315-319` | It reads the debug directory first, then scans `.rdata` in 4-byte steps. The plain image's path ends in `FalloutNV.pdb` (`tools/out/linkinfo.json`). |
| 1.4 it ignores file size, time stamp, checksum and instruction bytes | verified | `IdentifyEXE.cpp:294-433` | Nothing else about the game is read. The Epic branch (:408-424) reads address 0x290 of the loader's own process: a bug, and not our path. |
| 1.5 `hookCallAddr = 0x00ECC46B`, `loadLibAddr = 0x00FDF0B0` (LoadLibraryA's IAT slot), suffix `1_4` | verified | `IdentifyEXE.cpp:400-406`; `nvse_loader/Inject.cpp:109`; `tools/out/linkinfo.json` | 0x00FDF0B0 is LoadLibraryA's slot in the plain image. Only the editor path uses it (`main.cpp:176-181`). The game path injects through `CreateRemoteThread` with the loader's own `LoadLibraryA` (`main.cpp:293-361`). |
| 1.6 `-altexe <path>` overrides `FalloutNV.exe` | verified | `nvse_loader/Options.cpp:101-113`; `main.cpp:51-76, :89-93, :153-162` | The argument replaces the whole path verbatim, absolute or relative to the current folder. The file must exist and pass `IdentifyEXE`. It starts with `CreateProcess(path, no arguments, CREATE_SUSPENDED)`, and inherits the loader's environment and current folder. |
| 1.7 where the other files must sit | verified (addition) | `main.cpp:54-57, :109, :115-123, :183-187`; `steam_loader/main.cpp:144`; `steam_loader/PluginPreload.h:10-13`; `nvse/nvse/Utilities.cpp:108-152`; `nvse/nvse/PluginManager.cpp:544-548` | **The loader's current folder:** `nvse_1_4.dll` must exist there, and `nvse_steam_loader.dll` is injected from there. **The steam loader:** loads `nvse_1_4.dll` and the preload plugins from the current folder. **`nvse_1_4.dll`:** takes the regular plugin folder and `nvse_config.ini` from the executable's folder (`GetModuleFileName(NULL)`). Nothing has to sit next to the executable for NVSE to load. |
| 1.8 where the logs go | verified (addition) | `common/IDebugLog.cpp:34-53`; `nvse_loader/main.cpp:11`; `steam_loader/main.cpp:12`; `nvse/nvse/nvse.cpp:23` | `nvse_loader.log`, `nvse_steam_loader.log` and `nvse.log` are opened by relative path: the current folder. |
| 1.9 `-altdll` overrides `nvse_1_4.dll` only with `-editor`; the runtime always injects `nvse_steam_loader.dll`, which hard-codes `nvse_1_4.dll` | verified | `main.cpp:78-84, :103-123, :172-191`; `steam_loader/main.cpp:144` | For the game, `-altdll` changes only the existence check. The steam loader builds `GetCWD() + "\\nvse_" + dllSuffix + ".dll"`. |
| 1.10 the executable must import `GetSystemTimeAsFileTime` or `GetStartupInfoA` from kernel32 and call it before `WinMain`, and must have a 5-byte `call WinMain` at 0x00ECC46B | verified, with a nuance | `steam_loader/main.cpp:48-67, :118-165, :191-281`; `tools/out/linkinfo.json` | The IAT entries are found by name through `OriginalFirstThunk`; the plain image has them at slots 0x00FDF184 and 0x00FDF190. The rel32 at 0x00ECC46B+1 is read and rewritten with **no check of the opcode**. `OnHook` loads `nvse_1_4.dll`, then calls the original `WinMain`. 0x00ECC46B is CRT code outside the recipe. |
| 1.11 the Steam environment | verified (addition) | `main.cpp:125-146` | The loader sets `SteamGameId=22380` (and `SteamAppID`, unless `-noskiplauncher` is given) only for a `.bind` executable. The relink has no `.bind` (`docs/link.md:979-980, :1008`), so the loader sets neither. |
| 1.12 a Steam start without `nvse_loader.exe` (asked by the brief, not stated by the answer) | not found | xNVSE `README.md:22`; grep of `fnv_decomp` (0 hits for `steam_loader` or `_loader.dll`) | xNVSE has no mechanism of its own. Its README names the external "FNV 4GB Patcher" (not checked). The game does not load NVSE itself. |
| 1.13 `IsNVSEPlugin`: at most 50 named exports and an `NVSEPlugin_Query` (`NVSEPlugin_Preload` for the preload) | verified | `loader_common/PluginChecker.cpp:6-61`; `PluginManager.cpp:623-636` | Loading also requires `NVSEPlugin_Load`. |
| 1.14 the interface passes compile-time constants: `nvseVersion` 0x06040090, `runtimeVersion` 0x040020D0, `isEditor` 0, `isNogore` 0 | verified | `PluginManager.cpp:98-121`; `nvse/nvse/nvse_version.h:6-8, :13, :25, :32`; `nvse/nvse/nvse.vcxproj:204`; `PluginAPI.h:62-94` | Version 6.4.9 at this commit. Nothing passed to a plugin describes the running executable. |
| 1.15 every plugin is queried, `kMessage_PostQueryPlugins` is sent, then every plugin is loaded | verified | `PluginManager.cpp:595-670` | Plugins are sorted by name (:679-699). |
| 1.16 JG, ShowOff, kNVSE, SUP and AnhNVSE check `!isEditor`, `!isNogore`, `runtimeVersion >= 0x040020D0` and `nvseVersion >= PACKED_NVSE_VERSION` | verified | JG `JG/JohnnyGuitarNVSE.cpp:102-145`; SO `SHOWOFF-NVSE/ShowOffNVSE.cpp:297-344`; kNVSE `nvse_plugin_example/main.cpp:767-813`; SUP `nvse_plugin_example/main.cpp:1091-1115`; Anh `AnhNVSE/main.cpp:111-127` | The minimum comes from each plugin's own header: JG 6.4.9, ShowOff 6.3.0, kNVSE 6.2.7, SUP 0x6010020. kNVSE skips the NVSE check in the editor. |
| 1.17 JIP LN checks `isEditor` or `nvseVersion >= 0x6030040`, and not `runtimeVersion` | verified | JIP `jip_nvse.cpp:83-104` | In the editor it returns true without checks. |
| 1.18 NVTF exports `NVSEPlugin_Preload`, checks `nvseVersion >= MIN_NVSE_VERSION` and returns `!isEditor` | verified | NVTF `nvtf/main.cpp:11, :85-123` | Its minimum is its header's 6.3.7. |
| 1.19 UIO and CrashLogger require `runtimeVersion == 0x040020D0` | partly | UIO `ui_organizer.h:2413` | UIO verified (any other value fails). CrashLogger not checked: the answer cites no repository for it. |

## Row 2: the eight classes' sizes and the disagreements the answer lists

| row | verdict | evidence | excerpt or note |
|---|---|---|---|
| 2.1 TESForm is 0x18 in every plugin | verified | xNVSE `nvse/nvse/GameForms.h:333-341`; JIP `nvse/GameForms.h:266-280, :327`; JG `JG/internal/Game/Bethesda/TESForm.hpp:225-237, :366-371`; SO `nvse/GameForms.h:572-590, :639`; kNVSE `nvse/nvse/GameForms.h:323-331`; SUP `nvse/nvse/GameForms.h:381` | typeID +0x04, flags +0x08, refID +0x0C, mods +0x10 in all. xNVSE and kNVSE state the size by comment only. |
| 2.2 the padding at 0x05..0x07 is reused: JIP `jipFormFlags5` (UInt8) + `jipFormFlags6` (UInt16), ShowOff `jipFormFlags1..3` | verified | JIP `GameForms.h:267-268`; SO `GameForms.h:573-575`; JG `TESForm.hpp:226-229` | JG does the same under `USE_JIP_CHANGES`. |
| 2.3 the editor's TESForm: xNVSE comment `// 028`, JG `ASSERT_SIZE` 0x2C | verified | xNVSE `GameForms.h:337-341`; JG `TESForm.hpp:233-237, :370` | |
| 2.4 TESObjectREFR is 0x68 in every plugin, asserted | verified | xNVSE `nvse/nvse/GameObjects.h:179-181`; JIP `nvse/GameObjects.h:178`; JG `TESObjectREFR.hpp:379-381` (editor 0x84); SO `nvse/GameObjects.h:194`; kNVSE `nvse/nvse/GameObjects.h:186-188` | xNVSE also asserts `baseForm` at 0x20 and `extraDataList` at 0x44. |
| 2.5 `RenderState` (pointer at +0x64): xNVSE/kNVSE stop at +0x14; JIP has `bhkPhantom*` at +0x18; JG `LoadedRefData` is 0x1C; ShowOff types +0x18 as `NiNode*` | verified | xNVSE `GameObjects.h:115-124`; kNVSE `GameObjects.h:124-133`; JIP `GameObjects.h:90-99`; JG `TESObjectREFR.hpp:384-407`; SO `GameObjects.h:104-113` | The plugins disagree on the type at +0x18, not on the size. |
| 2.6 Actor is 0x1B4 | verified | xNVSE `GameObjects.h:509-513, :537`; JIP `GameObjects.h:722-729`; JG `Actor.hpp:419-421, :425-429`; SO `GameObjects.h:692-695`; kNVSE `GameObjects.h:693-697, :742` | Only JG asserts the size, with two offsets (`pRagdollController` 0xAC, `pActorMover` 0x190); its editor Actor is 0x88. xNVSE, kNVSE, SUP and AnhNVSE assert only `offsetof(Actor, magicCaster) == 0x88`. |
| 2.7 xNVSE's Actor has comment typos: `// 10B` twice, `// 184` on `unk194` | partly | xNVSE `GameObjects.h:495, :509` | `// 184` on `unk194` holds. `// 10B` appears once, not twice. |
| 2.8 Character is 0x1C8 | verified | kNVSE `GameObjects.h:761`; JG `Character.hpp:32`; xNVSE `GameObjects.h:539-555`; JIP `GameObjects.h:800-821`; SO `GameObjects.h:785-801` | Only kNVSE and JG assert it. The others end with a float at 0x1C4. |
| 2.9 PlayerCharacter is 0xE50, asserted in every plugin | verified | xNVSE `GameObjects.h:661`; JIP `:1113`; SO `:1075`; kNVSE `:947, :955`; JG `PlayerCharacter.hpp:388` | |
| 2.10 the third-person byte: `IsThirdPerson()` reads 0x64C in xNVSE, kNVSE and ShowOff, and 0x64A in JIP | verified | xNVSE `GameObjects.h:599-601, :642, :659`; kNVSE `:827-829, :930, :953`; SO `:894-896, :1062`; JIP `:960-962, :1099` | They disagree on what the byte means, not on the layout. |
| 2.11 `TESRegionList` (at +0x764) is 0x0C in xNVSE and kNVSE, 0x10 in JIP, ShowOff and JG | verified | xNVSE `GameObjects.h:617-618`, `GameForms.h:3510-3515`; kNVSE `GameObjects.h:867-868`; JIP `GameForms.h:3509-3514`, `GameObjects.h:1015-1016`; SO `GameObjects.h:963-964`; JG `TESRegionList.hpp:15` | |
| 2.12 JG's PlayerCharacter has `ASSERT_SIZE` plus 16 `ASSERT_OFFSET`s and puts `b3rdPerson` at 0x64A, `bActually3rdPerson` at 0x64B, `bWant3rdPerson` at 0x64C | refuted | JG `PlayerCharacter.hpp:188-194, :388`; grep of JG (0 `ASSERT_OFFSET(PlayerCharacter`) | There is one `ASSERT_SIZE`, and the file states no offsets. The three names follow `bSave3rdPerson` and `b3rdPersonSaved` in order, which fits 0x648..0x64C, but nothing asserts it. |
| 2.13 Creature: no definition in xNVSE or kNVSE; `// 1C0` in JIP and ShowOff; JG asserts 0x1C0 with typed fields | verified | JIP `GameObjects.h:786-797`; SO `GameObjects.h:772-782`; JG `Creature.hpp:7-27` | |
| 2.14 TESObjectCELL is 0xE0, asserted in every plugin | verified | xNVSE `GameForms.h:3589-3591`; JIP `:3643`; SO `:4103`; kNVSE `:3521-3523`; JG `TESObjectCELL.hpp:432-436` (editor 0x100) | |
| 2.15 the CELL disagreements: xNVSE's comment says 0x60 but its assert says 0x64; kNVSE has no `autoWaterLoaded` and asserts the navmesh array at 0x60; ShowOff folds JIP's 0xA0 field into `unk84[8]` | verified | xNVSE `GameForms.h:3552-3554, :3589`; kNVSE `GameForms.h:3499-3502, :3521`; SO `GameForms.h:4067-4071`; JIP `GameForms.h:3599-3606` | kNVSE's navmesh array sits 4 bytes away from the other plugins'. |
| 2.16 TESWorldSpace is 0xEC; offset 0x68 is a `tList` in xNVSE, JIP, ShowOff and kNVSE, and two pointers in JG | verified | xNVSE `GameForms.h:3677, :3705`; kNVSE `:3609, :3637`; JIP `:3837, :3860`; SO `:4258, :4280`; JG `TESWorldSpace.hpp:124-126, :299-301` | |
| 2.17 summary line 5: "Actor 0x1B1..0x1B3 as jipActorFlags1..3" | refuted | JIP `GameObjects.h:658-661`, `internal/hooks.h:1086, :1108, :1243, :1301, :1340`; SO `GameObjects.h:629-631`; Anh `GameObjects.h:728-730` | The flags are at Actor+0x105..+0x107. JIP's inline assembly tests `byte ptr [eax+0x105]`. |
| 2.18 field counts per class, and the answer's other classes (processes, magic, script, weapon, menus) | not checked | | These lie outside the brief's eight classes. MagicCaster's slot order is checked in row 6. |

## Row 3: the plugin hooks inside the A3 function (0x8C5350, 690 bytes, last byte 0x8C5601)

The decomp names the function `OnActorValueStageChange`. It is `Actor::HandleRadiationValueChange`, the RadiationRads
callback (row 3.9).

| row | verdict | evidence | excerpt or note |
|---|---|---|---|
| 3.1 no plugin names 0x8C5350 itself | verified | `range_scan.py` over the nine clones | No literal 0x8C5350 appears anywhere. |
| 3.2 the patches are "JIP LN's", in `UIMessageDurationFix::uiDefaultTimes[]`, at 0x8C54E3..0x8C5D4D inside this function | partly | JG `JG/internal/JIP/JIPFixes.cpp:476-680` (the list at :621-636) | The list and its lines are right. But the code is JohnnyGuitar's own "JIP LN fixes", the namespace is `NotifyDurationFix`, and only 4 of the 16 addresses are inside the function (3.4). |
| 3.3 what each write does | verified | `JIPFixes.cpp:673-677`; `JIPUtils.hpp:11-13` | `SafeWrite32(uiAddress + 2, uiJIPMessageDurationAddr)`: the 4-byte memory operand two bytes into the instruction is pointed at JIP LN's float at its base + 0x6A1B4 (JIP's `s_msgDisplayTime`). The same function also writes the original 7 bytes back at 0x70535C, undoing JIP's own hook (3.7). |
| 3.4 which addresses lie in the function | verified | `tools/out/ghidra_functions.json` and `fnv_decomp/build/units.json` (main checkout); decomp `src/fallout/ai/actor_magic.cpp:6143-6190` | Inside 0x8C5350..0x8C5601: 0x8C54E3 (+0x193), 0x8C5523 (+0x1D3), 0x8C557F (+0x22F), 0x8C55BF (+0x26F), which are the four `QueueUIMessage(buffer, 0, icon, 0, 2.0f, false)` calls. The other 12 are the same four sites (+0x161, +0x1A1, +0x1FD, +0x23D) in 0x8C5610, 0x8C5890 and 0x8C5B10, 640 bytes each, in the same unit. The instruction form is read from the image in row 3.8. |
| 3.5 when it runs | verified (addition) | `JG/internal/JG/JohnnyMessageHandler.cpp:41-44`; `JG/internal/JG/JohnnyPatches.cpp:44, :169`; `JG/internal/JIP/JIPUtils.cpp:61-100` | At PostPostLoad, if `bJIPFixes` is set (default 1) and JIP LN is the build JG expects: `jip_nvse.dll` is loaded and reports version 5730, and the file `Data\NVSE\Plugins\jip_nvse.dll` has size 502,272 and JG's CRC. Otherwise every JIP fix stays off. |
| 3.6 no other plugin hooks anything between 0x8C5350 and 0x8C5602 | verified | `range_scan.py`, all nine clones, 0x8C5350..0x8C5DFF | Only the 16 JG addresses appear. |
| 3.7 JIP LN's own mechanism | verified (addition) | JIP `internal/patches_game.h:3952-3965, :5151`; `functions_ln/ln_fn_utility.h:403-416` | `WriteRelJump(0x70535C, QueueUIMessageHook)` inside 0x7052F0 (`QueueUIMessage`). The hook substitutes `s_msgDisplayTime` when the caller's return address is at or below 0x96A262 (`cmp dword ptr [ebp+4], 0x96A262`). Scripts set the value with `SetDefaultMessageTime`. |
| 3.8 the instruction form at the sites (asked at G1) | verified (addition) | the owner's plain image, read with `site_form.py`; instruction boundaries from `tools/x86_len.py`, decoding each function from its entry (199 instructions in 0x8C5350, 184 in 0x8C5B10) | Each of the four sites starts a 6-byte `fld dword ptr [0x010162C0]` (the float 2.0 in `.rdata`), followed by `fstp dword ptr [esp]`, which passes the duration to `QueueUIMessage`. The 4-byte operand sits at site+2, where JG writes. The four sites of the sibling 0x8C5B10 have the same form. Only mnemonics and addresses were taken from the image. |
| 3.9 what the function is | verified (addition) | decomp `src/fallout_shared/actorvalue.cpp:110-111, :125-129`; `fnv_decomp/build/units.json` (actorvalue.cpp's symbols map `Actor::HandleRadiationValueChange` to 0x8c5350); `src/fallout_shared/bgsradiation.cpp:27-49` | 0x8C5350 is the change callback of the **RadiationRads** actor value. The Hardcore needs are its siblings: Dehydration 0x8C5610, Hunger 0x8C5890, SleepDeprevation 0x8C5B10. The stage comes from `BGSRadiationStage::GetStageForLevel` (0x592220), which scans the radiation-stage records loaded from the game data, so the thresholds are data, not code. `docs/findings.md` §1 and `CLAUDE.md` call 0x8C5350 the Hardcore-needs pattern. |

### The test matrix for the A3 brief

The function runs for the player only, whenever the player's RadiationRads changes (`actor_magic.cpp:6144-6190`). It
acts only when the value crosses a radiation-stage threshold, in either direction: then it removes the old stage's
spell, casts the new one and queues the four messages. That needs no Hardcore mode. In play, such a change comes from:
- gaining rads (a radiation zone, irradiated food or water) or losing them (RadAway);
- changing the actor value from the console (`RadiationRads` is its registered name; that console line was not tested
  here).

The value has to cross the first threshold. The thresholds are in the game's radiation-stage records, which were not
read here.

1. **Plugin-free** (the relink alone, or with xNVSE and no plugins): the function is untouched. A stage change runs the
   edited code: the `Warning()`, the spell swap and the four messages.
2. **xNVSE + JIP LN 57.30:** still untouched. JIP's hook in `QueueUIMessage` gives the four messages its duration as
   long as the calls return at or below 0x96A262.
3. **xNVSE + JIP LN 57.30 + JohnnyGuitar with `bJIPFixes=1`** (the default). For JG's check to pass, `jip_nvse.dll`
   must sit both in the executable's `Data\NVSE\Plugins\` and in the current folder's (row 3.5, and the baseline
   section's point 2).
   - At PostPostLoad, JG writes four bytes each at 0x8C54E5, 0x8C5525, 0x8C5581 and 0x8C55C1, without checking what is
     there.
   - Once `Warning()` moves the four duration loads, those writes land on shifted bytes of the edited function.
   - Expect the failure at the first radiation-stage change after loading: the code is corrupted at load, but it runs
     only then.
   - The three Hardcore-needs siblings get the same writes at their own sites, which stay correct while those
     functions do not move.

## Row 4: the counts (questions 3 and 4)

Two patterns over the same files, counted by `count_addrs.py`:
- **Pattern A** is the answer's own regex, `(?i)\b0x0*(?:[4-9A-F][0-9A-F]{5}|1[0-2][0-9A-F]{5})\b` with the value in
  [0x00400000, 0x01280000], de-duplicated by value. It is used to compare with the answer's figures.
- **Pattern B** is ours: every literal `0x` + 1 to 8 hex digits that is not inside an identifier, with the value in
  the image's mapped range [0x00401000, 0x0147B000), minus powers of two and 2^n-1 masks (those are flags, not
  addresses).

The plain image's sections, from `tools/out/ghidra_functions.json` "blocks":

| section | range |
|---|---|
| `.text` | 0x00401000..0x00FDE5FF |
| `.rdata` | 0x00FDF000..0x011821FF |
| `.data` | 0x01183000..0x01271A9B |
| `.tls`, `CONST` | 0x01272000.., 0x01273000.. |

| row | verdict | evidence | excerpt or note |
|---|---|---|---|
| 4.1 xNVSE: 790 distinct (891 matches) in 224 files; split 648 / 62 / 79 / 1 | partly | xNVSE `nvse/` (220 files) | Pattern A gives 795 distinct (895 matches), split 652 / 62 / 80 / 1 by the answer's bounds: within 1%. |
| 4.2 JIP LN: 7,510 (7,801 with `nvse/`); split 864 / 1,898 / 4,747 / 1 | verified | JIP (91 / 124 files) | 7,510 exactly, with the split exactly. With `nvse/`: 7,802 (1,073 / 1,904 / 4,824 / 1). |
| 4.3 JohnnyGuitar: 9,792 (9,961); split 4,687 / 278 / 4,826 / 1 | verified | JG (1,178 / 1,204 files) | 9,800 (4,695 / 278 / 4,826 / 1); with `nvse/`: 9,970. Within 0.1%. |
| 4.4 ShowOff: 453 (814), 73 files | partly | SO | `SHOWOFF-NVSE/` holds 1,198 files including third-party code, which the answer excluded without naming it. 456 distinct (382 / 14 / 59 / 1); with `nvse/`: 816. |
| 4.5 kNVSE: 2,140 (2,604); split 278 / 1,837 / 24 / 1 | verified | kNVSE (57 / 274 files) | 2,140 exactly, with the split exactly. With `nvse/` and `common/`: 2,610. |
| 4.6 NVTF: 96 (100); split 79 / 6 / 11 | partly | NVTF (47 / 49 files) | 103 (86 / 6 / 11); with `nvse/`: 107. Seven more code addresses; cause not found. |
| 4.7 the section bounds the answer split by | refuted | the image's sections above | The answer puts the end of `.text` at 0xED0000 and the start of `.data` at 0x1180000. Few plugin addresses fall between the two sets of bounds, so its splits barely move. |
| 4.8 the kVtbl constants: JIP 1,843, kNVSE 1,830 | partly | JIP `internal/class_vtbls.h` (1,850 lines); kNVSE `nvse_plugin_example/class_vtbls.h` | There are 1,842 and 1,829 `kVtbl_X = 0x...` constants. The answer's figures equal the count of distinct hex literals in each file. Also counted: JG with its `nvse/` 213, ShowOff with its `nvse/` 216, xNVSE 19. |
| 4.9 named vtables: PlayerCharacter 0x108AA3C, Character 0x1086A6C, Creature 0x10870AC, TESObjectREFR 0x102F55C, MagicCaster 0x107AC5C | verified | JIP `class_vtbls.h:349, :655, :728-729, :737` | |
| 4.10 JG overwrites slots +0x130 and +0x134 of all 142 TESForm vtables (0x101144C..0x10939EC) | verified, guarded | JG `JG/internal/JG/EditorIDRestoration.cpp:25, :481-487` | There are 142 distinct vtable addresses. A slot is replaced only if it still holds the default stub (0x00401280 or 0x00401290). |
| 4.11 xNVSE detours the PlayerCharacter vtable slot at 0x108AE28 | verified | xNVSE `nvse/nvse/Hooks_Gameplay.cpp:787` | |
| 4.12 addresses shared between plugins | verified (addition) | `count_addrs.py`, `pairs.py` (pattern B, own code) | 13,695 distinct values over the six plugins. Of these, 4,550 `.data` values are shared by JIP LN and JG only (their game-setting tables), and 1,670 `.rdata` values by JIP LN and kNVSE only (their vtable tables). Six code addresses appear in all five of xNVSE, JIP, JG, ShowOff and kNVSE: 0x40FF60 (JIP `ADDR_AddExtraData`), 0x410140, 0x88C650 (`ADDR_EquipItem`), 0x88C790, 0xA012D0 (`ADDR_TileSetFloat`) and 0xA01350. |

Our own split, pattern B:
- **brief:** code below 0xED0000 / data from 0xED0000 up, the split the brief asked for.
- **`.text`:** by the image's real sections. "entry" means a Ghidra function's entry. "inside" means inside a
  function body: mid-function patch sites, return addresses and jump targets. "neither" means outside every function
  (flag values or data inside `.text`).

| plugin, files counted | files | distinct | brief: code / data | `.text`: entry / inside / neither | `.rdata` | `.data` + `.tls` + `CONST` |
|---|---|---|---|---|---|---|
| xNVSE `nvse/` | 220 | 786 | 647 / 139 | 164 / 463 / 25 | 55 | 79 |
| JIP LN own | 91 | 7,506 | 863 / 6,643 | 302 / 532 / 31 | 1,894 | 4,747 |
| JIP LN with `nvse/` | 124 | 7,797 | 1,071 / 6,726 | 466 / 575 / 32 | 1,900 | 4,824 |
| JohnnyGuitar own | 1,178 | 9,797 | 4,694 / 5,103 | 3,129 / 1,584 / 61 | 197 | 4,826 |
| JohnnyGuitar with `nvse/` | 1,204 | 9,966 | 4,747 / 5,219 | 3,163 / 1,603 / 61 | 300 | 4,839 |
| ShowOff `SHOWOFF-NVSE/` | 1,198 | 452 | 380 / 72 | 148 / 230 / 5 | 10 | 59 |
| ShowOff with `nvse/` | 1,242 | 808 | 497 / 311 | 241 / 254 / 5 | 231 | 77 |
| kNVSE own | 57 | 2,136 | 277 / 1,859 | 165 / 115 / 0 | 1,832 | 24 |
| kNVSE with `nvse/`, `common/` | 274 | 2,600 | 661 / 1,939 | 277 / 373 / 17 | 1,847 | 86 |
| NVTF own | 47 | 102 | 86 / 16 | 20 / 66 / 0 | 5 | 11 |
| NVTF with `nvse/` | 49 | 106 | 86 / 20 | 20 / 66 / 0 | 9 | 11 |

## Row 5: the address-free interfaces (question 5)

| row | verdict | evidence | excerpt or note |
|---|---|---|---|
| 5.1 Serialization is address-free | verified | xNVSE `nvse/nvse/PluginAPI.h:962-1008` | It offers callbacks, record buffers, `ResolveRefID` on form IDs and `GetSavePath`. NVSE implements it by hooking the game's save at 0x847C45 inside 0x847850 (`Hooks_SaveLoad.cpp:29-30`). |
| 5.2 Messaging is mostly address-free; only `kMessage_ScriptCompile` passes `ScriptAndScriptBuffer*` | refuted | `PluginAPI.h:200-307` (the messages at :230-302) | Ten messages carry engine pointers: `ScriptPrecompile` (`ScriptAndScriptBuffer*`), `ScriptCompile` (`Script*`), `EventListDestroyed` (`ScriptEventList*`), `OnRefSet3D`, `OnRefUnset3D` and `OnRefAttach` (references), `OnCellStateChange` and `OnCellRefsLoaded` (cells), `OnNonPersistentFormLoad` and `Unload` (forms). The lifecycle and save-path messages carry none. |
| 5.3 StringVar uses IDs; only `Assign(COMMAND_ARGS, ...)` touches script data | partly | `PluginAPI.h:134-158` | `CreateString(const char*, void* owningScript)` also takes the owning script. |
| 5.4 Logging and PlayerControls are address-free | verified | `PluginAPI.h:1541-1544, :1638-1657` | A log path; flags and a mod name. |
| 5.5 ArrayVar is a hybrid: `Element` holds a `TESForm*`, `CreateArray` takes a `Script*` | verified | `PluginAPI.h:381-502` (`form` at :396, `CreateArray` at :476) | The answer's line :404 has moved. |
| 5.6 CommandTable and `RegisterCommand` are hybrid: `COMMAND_ARGS` carries engine pointers, and ShowOff and kNVSE replace vanilla `execute` pointers | partly | `nvse/nvse/CommandTable.h:125`; kNVSE `nvse_plugin_example/hooks.cpp:1364`; JIP `internal/patches_cmd.h:416-427` | `COMMAND_ARGS` is `ParamInfo*, void* scriptData, TESObjectREFR* thisObj, TESObjectREFR* containingObj, Script*, ScriptEventList*, double* result, UInt32* opcodeOffsetPtr`. kNVSE and JIP replace vanilla `execute` and `eval`; in ShowOff my search found none. |
| 5.7 Script, EventManager and ExpressionEvaluatorUtils pass raw engine pointers | verified | `PluginAPI.h:585-622, :1042-1246, :1344-1538` | For example `CallFunction(Script*, TESObjectREFR*, TESObjectREFR*, ...)` and `NativeEventHandler(TESObjectREFR*, void*)`. |
| 5.8 Data hands out raw pointers to NVSE's internals and functions | verified | `PluginAPI.h:628-692`; `PluginManager.cpp:1037-1093` | `GetSingleton` returns the DirectInput hook control, the array map, the string map and the inventory-reference map; `GetFunc` returns 22 function pointers. The claim about Console Paste reading offsets +0xCF, +0x18C, +0x44F was not checked (no source). |
| 5.9 JIP LN never calls `QueryInterface` at runtime and reads NVSE's globals by offsets from `RegisterCommand` | refuted | JIP `jip_nvse.cpp:108-111, :1434-1450` | It calls `QueryInterface` for StringVar, ArrayVar, CommandTable, Script, Serialization, Messaging and Data, and calls `GetSingleton(kNVSEData_DIHookControl)`. `RegisterCommand` is only aliased for `REG_CMD`. |
| 5.10 none of the major plugins would load on a re-laid-out engine | partly | e.g. JIP `jip_nvse.cpp:1500-1509` (at PostLoad: `WriteRelCall(0x86B0F4, ...)`, `InitGamePatches()`); row 4.10 | Every plugin writes hooks at fixed addresses during load (verified). "They would crash" is the answer's inference: some writes are guarded, for example JG's vtable patch checks the old value first. |
| 5.11 NVSE implements the interfaces themselves through fixed addresses | verified (addition) | xNVSE `nvse/nvse/CommandTable.cpp:40-47, :70-124, :237-250, :416-418` | NVSE copies the engine's command table (0x01190910..0x01196D10) and rewrites the 19 engine instruction operands that point at it (13 start, 1 end, 5 max-index sites). Keeping the plugin interface on a changed engine therefore means porting `nvse_1_4.dll`. |

## Row 6: names for the project's addresses (question 6)

| row | verdict | evidence | excerpt or note |
|---|---|---|---|
| 6.1 0x008C5350: no plugin name | verified | row 3.1 | The recipe's unit `fallout/ai/actor_magic.cpp` calls it `OnActorValueStageChange` (690 bytes). `actorvalue.cpp`'s symbols call it `Actor::HandleRadiationValueChange` (row 3.9). |
| 6.2 0x006490B0 is in no repository | verified | grep of the nine clones | The recipe calls it `CalcEffectCost` (`fallout_shared/magic/magicformulas.cpp`, 199 bytes). |
| 6.3 JG's `EffectItem::GetCost` is 0x403F80 | verified | JG `JG/internal/Game/Bethesda/EffectItem.cpp:111-116` | The GECK's is 0x66D460. The recipe calls 0x403F80 `GetModifiedCost` (`fallout_shared/magic/effectitem.cpp`). |
| 6.4 0x005E58F0: `ApplyPerkModifiers` (JIP, ShowOff), `BGSEntryPoint::HandleEntryPoint` (JG), `kAddr_ApplyPerkModifiers` (kNVSE `game_types.cpp:252`) | partly | JIP `internal/base_defs.h:354`, `internal/jip_core.h:100-111`; JG `BGSEntryPoint.inl:5-9`; SO `SHOWOFF-NVSE/internal/jip_nvse.h:22`, `StewieMagic.cpp:5` | JIP, JG and ShowOff verified. kNVSE refuted: no literal 0x5E58F0 in the clone. JIP's `patches_game.h` uses the macro at :1040, :1092 and :4040, not :2364 and :4925. The decomp has two `@fnv 0x005e58f0` definitions: `ApplyPerkModifiers` (`fallout/interface/fovatseffectmanager.cpp:32`, the recipe's) and `EntryPointFunctionDispatcher::ExecuteEntryPoint` (`fallout_shared/bgsentrypoint.cpp:19`, the name `docs/findings.md` uses). |
| 6.5 0x005E1550 is "RunLine" (0x5E1550..0x5E23A4), hooked inside at 0x5E1716 (`EvalEventBlockHook`), 0x5E16C3, 0x5E1A23, 0x5E1F0B and 0x5E2329 | verified | xNVSE `nvse/nvse/Hooks_Logging.cpp:75`; Anh `nvse/nvse/Hooks_Logging.cpp:69`; JIP `internal/hooks.h:2376-2400, :5129`, `internal/patches_game.h:4821-4822, :5126-5127` | "RunLine" is a test on a return address's range, not a declared name. All five sites lie in the function (Ghidra: 3,666 bytes in two ranges up to 0x5E23A6; the recipe calls it `ScriptRunner::ParseBlock`, `fallout_shared/tesscriptrunmanager.cpp`). They are a 5-byte jump (+0x1C6), two 13-byte writes (+0x173, +0xDD9) and two 2-byte writes (+0x4D3, +0x9BB). |
| 6.6 0x00681600 is `Condition::Evaluate` (JIP) and `kAddr_EvaluateCondition` (ShowOff), patched inside at 0x68170B..0x681CDE (xNVSE) | partly | JIP `nvse/GameForms.h:384-387`; SO `SHOWOFF-NVSE/internal/StewieMagic.h:16`; xNVSE `CommandTable.cpp:70-106` | The names hold. Of xNVSE's command-table sites, 0x68170B, 0x681722 and 0x681752 are in 0x681600, while 0x681AEB and 0x681CDE are in 0x6819E0. The recipe's names for those two functions (`TESConditionItem::ContainsTrait`, `::InitItem`) are machine names. |
| 6.7 0x00681050 is in no repository; its neighbours are `ConditionList::Evaluate` 0x680C60 (JIP) and `TESCondition::IsTrue` 0x680C30 (JG) | verified | grep; JIP `nvse/GameForms.h:390-395`; SO `StewieMagic.h:15`; JG `TESCondition.cpp:75-78` | The recipe calls 0x681050 `CompareFloatsByCondition`, and both 0x680C60 and 0x680C30 `PerkEntryConditionSet::ContainsTrait` (machine names). |
| 6.8 0x00847850 is unnamed and hooked at 0x847C45 / 0x847C4A (`SaveGameHook`) | verified | xNVSE `Hooks_SaveLoad.cpp:29-30`; kNVSE, SUP and Anh `Hooks_SaveLoad.cpp:21-22` | The hook is at +0x3F5 in the function. The recipe calls it `W20Save::FUN_00847850` (`fallout/misc/saveload/bgssaveloadgame.cpp`, 1,144 bytes). |
| 6.9 `CastSpellOnCaster` is MagicCaster slot 0 (+0x00): JG `CastAbility`, JIP `AddAbility` | verified | JG `MagicCaster.hpp:19`; JIP `nvse/GameObjects.h:261`; decomp `src/fallout/magic/magiccaster_private_match.h:106` | The decomp's body casts only an ability (`magiccaster.cpp:24-32`). |
| 6.10 `CastSpellAtTarget` is slot 3 (+0x0C), `CastSpellImmediate` / `CastSpell` | refuted | decomp `magiccaster_private_match.h:106-125`; JG `MagicCaster.hpp:19-38`; JIP `GameObjects.h:261-280` | It is slot 4 (+0x10): JG calls it `TransferDisease`, JIP `AddDisease`. The decomp's body casts only a disease spell, and only with a target (`magiccaster.cpp:43-51`). |
| 6.11 `CastMagicItem` is slot 5 (+0x14) or slot 9 (+0x24) | refuted | same | It is slot 3 (+0x0C): JG `CastSpellImmediate`, JIP `CastSpell`. Slot 5 is the decomp's `CastMagicItemOnObject` (JG `CastWornEnchantment`), and slot 9 is `SpellCast`. |
| 6.12 `kVtbl_MagicCaster = 0x0107AC5C`; the vtable of Actor's MagicCaster subobject is at 0x010847A4 | partly | JIP `class_vtbls.h:655` | The first holds. 0x010847A4 appears in no clone. |

## Verdict counts

| verdict | rows |
|---|---|
| verified | 59 (9 of them additions; 1.10 with a nuance, 4.10 guarded) |
| partly | 13 |
| refuted | 7 |
| not found | 1 |
| not checked | 1 |
| total | 81 |

Refuted:
- 2.12 JG's offset asserts.
- 2.17 the location of jipActorFlags.
- 4.7 the section bounds.
- 5.2 "only one message" carries an engine pointer.
- 5.9 JIP LN's offsets into NVSE.
- 6.10 and 6.11 the MagicCaster slots.

6.4's kNVSE citation is refuted too, but it is counted inside a "partly" row.

## What the baseline NVSE run needs

1. **The files, and what is there today.** The owner supplies xNVSE's release files: `nvse_loader.exe`, `nvse_1_4.dll`
   and `nvse_steam_loader.dll`. Nothing of them enters the repository. NVSE is not installed in the game folder today:
   a read-only listing of `E:\SteamLibrary\steamapps\common\Fallout New Vegas` on 2026-11-06 found none of the three
   files and no `Data\NVSE` folder. So there are no plugins, and no versions to report.
2. **The folder split, by design** (rows 1.6 and 1.7):
   - **The executable's folder.** With `-altexe C:\fnv-toolchain\link\FalloutNV_relink.exe`, `nvse_1_4.dll` takes
     `Data\NVSE\Plugins\` and `nvse_config.ini` from the executable's folder. Any plugin under test must therefore be
     copied to `C:\fnv-toolchain\link\Data\NVSE\Plugins\`. JG's and NVTF's own INI files come from there too
     (`JG/internal/JG/JohnnyPatches.cpp:163-169`; `nvtf/internal/INIUtils.cpp:9-22`).
   - **The current folder.** `nvse_1_4.dll`, `nvse_steam_loader.dll` and the three logs belong to the current folder:
     the game folder, where the probe sets the working directory and `SteamAppId=22380` itself.
   - **Two things also follow the current folder.** Preload plugins (those exporting `NVSEPlugin_Preload`, such as
     NVTF) come from `<game folder>\Data\NVSE\Plugins\`. And JohnnyGuitar's JIP LN check opens
     `Data\NVSE\Plugins\jip_nvse.dll` relative to the current folder (`JG/internal/JIP/JIPUtils.cpp:80-84`): if the
     file is missing there, JG logs "Failed to find JIP LN!" and its JIP fixes stay off.
3. **The command.** From the game folder: `nvse_loader.exe -altexe C:\fnv-toolchain\link\FalloutNV_relink.exe`.
   Add `-waitforclose` so that the loader lives until the game exits. Alternatively the probe can do the loader's two
   steps itself (start suspended, `CreateRemoteThread(LoadLibraryA, "<game folder>\nvse_steam_loader.dll")`, resume)
   and stay the game's parent. Which of the two is the manager's call.
4. **The environment.** `SteamAppId=22380` must be in the loader's environment. The loader sets Steam variables only
   for a `.bind` executable, and the game inherits the loader's environment (row 1.11).
5. **No plugins.** With neither plugin folder present (point 2), the run is plugin-free.
6. **New files in the game folder.** `nvse_loader.log`, `nvse_steam_loader.log` and `nvse.log` (row 1.8). The probe's
   guard of the game folder should expect them.
7. **`nvse_loader.log`** should show `version = 000100040000020D`, `normal exe`, `hook call addr = 00ECC46B`,
   `launching alternate exe (...)`, `hook thread complete` and `launching`.
8. **`nvse_steam_loader.log`** should show:
   - `GetSystemTimeAsFileTime IAT = 00FDF184` and `GetStartupInfoA IAT = 00FDF190`, then `InstallHook`;
   - `old winmain = <WinMain's address in the relink's map>`, and `dll = <game folder>\nvse_1_4.dll`;
   - two heap warnings (there is no config, so the vanilla sizes are kept), and `Failed to find any plugins!`;
   - then `OnHook` and `calling winmain`.
9. **`nvse.log`** should show `NVSE runtime: initialize (version = 6.4.9 040020D0 ...)`, `imagebase = 00400000`,
   `plugin directory = C:\fnv-toolchain\link\Data\NVSE\Plugins\`, `max id = ...` and `init complete`. The line
   `config path = C:\fnv-toolchain\link\Data\NVSE\nvse_config.ini` appears in this log, in the steam loader's, or in
   both, since both DLLs read the config.
10. **Then the usual checks** (main menu, new game, save, load). NVSE writes into the relink's code at fixed addresses
    (the command table at row 5.11, the save hook at row 6.8), which is meaningful only because `.text` equals the
    original's. Not covered: any plugin, including JG's writes inside the A3 function (row 3).

## Draft for `docs/findings.md`: What the NVSE ecosystem depends on

*(Verified facts only. The sources, commits and the full tables are in
`docs/scout/nvse_layout_survey_verified_2026-11-06.md`. The section number is the manager's to choose.)*

### What the NVSE ecosystem depends on (verified 2026-11-06)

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
