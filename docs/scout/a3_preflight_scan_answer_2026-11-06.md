# A3 pre-flight scan: the answer (2026-11-06)

The answer to `docs/scout/a3_preflight_scan_prompt.md`, made by a worker session (Opus 5.5) with its own searches over the decomp clone at 269ce01 (`fnv_decomp/`, read-only through a junction; nothing edited, built or run), not by agy. Every row cites `path:line` (relative to `fnv_decomp/`) with the code on that line, read from the file. The long lists, the per-file edit list and the method are in `docs/scout/a3_preflight_scan_hits_2026-11-06.md`.

**The change assumed** (the manager's decision at gate G1): one 4-byte field **appended** at the end of `TESObjectREFR`, at +0x68, so `sizeof(TESObjectREFR)` goes from 0x68 to 0x6C, nothing inside TESObjectREFR moves, and every member of a derived class (and of a stand-in for one) at or past +0x68 moves by 4. "MOVES" below means a number at or past 0x68 that must become number + 4; "STAYS" means below 0x68.

## The sizes the headers give, and the original's

| class | size today | after the change | where |
|---|---:|---:|---|
| TESObjectREFR | 0x68 | 0x6C | `include/TESObjectREFR.h:106` `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` (last field `m_pRenderData` +0x64) |
| MobileObject | 0x88 | 0x8C | `include/MobileObject.h:102`; first own field `m_pBaseProcess` +0x68 |
| Actor | 0x1B4 | 0x1B8 | `include/Actor.h:250`; bases at +0x88 MagicCaster, +0x94 MagicTarget, +0xA4 ActorValueOwner, +0xA8 CachedValuesOwner; own fields from +0xAC |
| Character | 0x1C8 | 0x1CC | `include/Character.h:21` |
| PlayerCharacter | 0xE50 | 0xE54 | `include/PlayerCharacter.h:52` |
| Creature | 0x1C0 | 0x1C4 | no assert; the reference factory's `new` (category 2) |
| Projectile | **0x150** | 0x154 | `processlists_private/processlists_Projectile.h:83`; four other declarations assert 0x170 and are wrong (category 2) |
| Grenade, Beam / Flame, ContinuousBeam / Missile projectiles | 0x154 / 0x158 / 0x160 | +4 | the reference factory (category 2); the headers assert Grenade and Flame at 0x180, wrongly |
| Explosion | 0x104 | 0x108 | `processlists_private/processlists_Explosion.h:53` |
| MagicBall / MagicSpray projectiles | 0xC4 / 0xA8 | +4 | their constructors' stand-ins at `magicprojectile.cpp:1811, 1832` |

## The counts

| category | count | files | of which move |
|---|---:|---:|---|
| 1. TESObjectREFR declarations with data | 26 (+4 partial) | 26 | all 26 grow by 4 |
| 1. layouts placed by number past 0x68 (real-name, views, stand-ins) | 515 (62, 31, 422) | 179 | all; 12 stand-ins to check first |
| 1. layouts that adapt by inheritance | 84 | 63 | through the language |
| 1. size checks / offset checks at or past 0x68 | 67 / 1,624 | 67 | all; compile-time checks that fail until edited (65 / 1,600 are `FNV_STATIC_ASSERT` on the family; the rest `typedef`/`enum` forms and the stand-ins' own checks) |
| 2. `new` of a family object | 45 | 16 | 40 by a number, 5 adapt |
| 3. raw offsets on family-typed pointers | 265 | 49 | 245 |
| 3. raw offsets, untyped base, in the family's units | 437 | 22 | 355 (not attributable) |
| 4. save/load by raw offset | 19 | 4 | 19 |
| 4. raw copies of whole objects | 0 | | |
| 5. constructors and destructors of the family | 33 (+ the factory) | 15 | all placed by number |
| 6. dynamic casts across Actor's secondary bases | 6 certain (+19 probable) | | via the copied RTTI |
| 6. inline asm, alignment, fixed buffers, tool size checks | 0 | | |

## 1. Private layout declarations

**How the list was made complete** (the searches; details in the hits file): (1) every `class|struct|union NAME [: bases] {` definition in the 5,478 files under `src/` and `include/`, comment- and string-aware, multi-line, brace-matched, with its data members and offset comments: 193,206 definitions, and every size and offset check in any form (`FNV_STATIC_ASSERT`, `static_assert`, `C_ASSERT`, `typedef char x[... ? 1 : -1]`, `enum { x = 1 / (...) }`); (2) the 19 placed-reference classes of the original's RTTI by name, wherever declared: 857 definitions; (3) every class derived from them in its file or through a name that only ever derives from them: 935; (4) stand-ins with no family base, kept on a family-like name (case-sensitive), a member named like a field of the shared headers past TESForm's (40 names), or a process pointer at +0x68, excluding the original's other classes, vtable structs and Havok/Gamebryo/shader units: 1,906 with data; (5) each layout's reach from its offset comments, a computed layout (vptr, resolved base size) and member names that encode an offset (`unk6c`, `layoutPadding1C8`); (6) each derived layout's base chain resolved like MSVC (same file, include closure with guards, the includers) to the TESObjectREFR declaration it rests on. `#define` renames of a family name: 3 (PlayerCharacter, already in the scan); `typedef`/`using`: 0. **Limit:** a stand-in with a neutral name and neutral field names cannot be tied to the family by text (6,099 structs have offset-named fields past 0x68 and no family evidence; a sample of 70 were Gamebryo, Havok and menu classes); category 3 is the second net.

The 26 TESObjectREFR declarations that must grow, and the 4 partial ones (the first 40 rows: these 30, then the first 10 real-name layouts placed by number):

| path:line | the code | classification | why |
|---|---|---|---|
| include/TESObjectREFR.h:12 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 106; grows by 4 |
| include/TESObjectREFR_decl_grenadeprojectile.h:13 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 107; grows by 4 |
| include/TESObjectREFR_decl_middlehighprocess.h:13 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 110; grows by 4 |
| src/fallout/ai/actor_magic_refr.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 100; grows by 4 |
| src/fallout/ai/actor_refr.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 99; grows by 4 |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 100; grows by 4 |
| src/fallout/ai/highprocess_actor.h:56 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; no size check; grows by 4 |
| src/fallout/ai/lowprocess_TESObjectREFR.h:14 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 124; grows by 4 |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 101; grows by 4 |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 100; grows by 4 |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:9 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 96; grows by 4 |
| src/fallout/interface/menus/mapmenu_decls.h:305 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; no size check; grows by 4 |
| src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:307 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; no size check; grows by 4 |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 97; grows by 4 |
| src/fallout_shared/bgsperk_worker.h:354 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; asserts 0x68 at line 362; grows by 4 |
| src/fallout_shared/medialocationcontroller_update_decls.h:187 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; asserts 0x68 at line 241; grows by 4 |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:188 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; asserts 0x68 at line 242; grows by 4 |
| src/fallout_shared/packagelocation_reference.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 100; grows by 4 |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 97; grows by 4 |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 97; grows by 4 |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 100; grows by 4 |
| src/fallout_shared/tescontainer.cpp:1056 | `class TESObjectREFR` | REFR-DATA | 25 data members; no size check; grows by 4 |
| src/fallout_shared/tesdatahandler_forms.h:507 | `class TESObjectREFR : public TESForm` | REFR-DATA | 2 data members; no size check; grows by 4 |
| src/fallout_shared/tesnpc_pc_decls.h:180 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; no size check; grows by 4 |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data member; no size check; grows by 4 |
| src/statsmenu_TESObjectREFR.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members; asserts 0x68 at line 98; grows by 4 |
| src/fallout/ai/combat/combatstate.cpp:11130 | `class TESObjectREFR` | REFR-PARTIAL | 1 data member; no size check; ends before 0x60; the layouts resting on it are placed by number |
| src/fallout_shared/pathfinding/pathmanager_decls.h:107 | `class TESObjectREFR` | REFR-PARTIAL | 2 data members; no size check; ends before 0x60; the layouts resting on it are placed by number |
| src/fallout_shared/tesobjectrefr_decls.h:51 | `class TESObjectREFR` | REFR-PARTIAL | 2 data members; no size check; ends before 0x60; the layouts resting on it are placed by number |
| src/staging/blk_00940000_od.cpp:231 | `struct TESObjectREFR` | REFR-PARTIAL | 1 data member; no size check; ends before 0x60; the layouts resting on it are placed by number |
| src/bsaudio/bsaudio_player_decls.h:14 | `class PlayerCharacter` | BY-NUMBER | 6 members at or past 0x68, first at line 169 `bool previousThirdPerson;`; no family base |
| src/fallout/ai/actor.cpp:40935 | `struct Creature` | BY-NUMBER | 1 member at or past 0x68, first at line 40939 `ActorValuesStub actorValues;`; no family base |
| src/fallout/ai/actor.cpp:47385 | `struct Projectile : public TESObjectREFR` | BY-NUMBER | 2 members at or past 0x68, first at line 47389 `unka8;`; base chain ends at a TESObjectREFR without data (src/fallout/ai/actor.cpp:26159) |
| src/fallout/ai/actor.cpp:62812 | `struct Actor` | BY-NUMBER | 45 members at or past 0x68, first at line 63029 `unsigned int unk68;`; no family base |
| src/fallout/ai/actor.cpp:114554 | `class Actor` | BY-NUMBER | 1 member at or past 0x68, first at line 114583 `Controller* m_pkController;`; no family base |
| src/fallout/ai/actor_rtm_variant.cpp:477 | `struct Actor` | BY-NUMBER | 9 members at or past 0x68, first at line 784 `Process* pProcess;`; no family base |
| src/fallout/ai/actorpackage.cpp:198 | `class PlayerCharacter` | BY-NUMBER | 2 members at or past 0x68, first at line 201 `unsigned char m_padding208[0x208];`; no family base |
| src/fallout/ai/character_packet.h:4 | `class Character` | BY-NUMBER | 1 member at or past 0x68, first at line 8 `bool m_bActorGuard;`; no family base |
| src/fallout/ai/combat/beamprojectile.cpp:12 | `struct Projectile` | BY-NUMBER | 1 member at or past 0x68, first at line 14 `NiPointer m_actorCause; // +0x120`; no family base |
| src/fallout/ai/combat/missileprojectile_o2_variant_od_oy_noo2_variant.cpp:1065 | `struct Actor` | BY-NUMBER | 67 members at or past 0x68, first at line 1268 `int unk68;`; no family base |

Layouts placed by number, per file (the 15 with most of the 515): fallout/ai/actor.cpp 78, fallout/ai/playercharacter.cpp 42, fallout/ai/playercharacter_rtti2_variant.cpp 24, fallout_shared/tesobjectrefr.cpp 17, fallout/ai/combat/projectile.cpp 13, fallout_shared/tesscriptfunctions.cpp 12, fallout/ai/actor_magic.cpp 11, fallout/ai/highprocess.cpp 10, fallout/magic/magicballprojectile.cpp 9, fallout/interface/menus/hudmainmenu.cpp 8, fallout/ai/mobileobject.cpp 7, fallout/ai/combat/explosion.cpp 7, fallout/interface/menus/surgerymenu.cpp 7, fallout/ai/middlehighprocess.cpp 6, fallout_shared/tesconditionfunctions.cpp 6.

**The edit list** (the hits file, "Category 1: the edit list by file", one row per edit, with the line and the exact edit; a script can apply it, a reviewer can check it): 2,232 edits in 248 files: A 26 (the field, or a pad +4), B 62, C 31, D 422 ("insert a 4-byte pad before this member", "grow this pad by 4: [0x68] -> [0x68 + 4]", "insert a 4-byte name inside this declarator list", or "in its base X, shared by every declaration deriving from it"), F 67 size checks (0x68 -> 0x6C...), G 1,624 offset checks (+4, grouped by file and line range); 3 marked MANUAL. The 12 stand-ins marked CHECK sit in base-form units (`tesactorbase.cpp`, `bgsprojectile.cpp`, `tescreature.cpp`, `tessaveloadgame.cpp`...) and may overlay that form rather than a reference: read each before editing.

Of the 248 files, 241 are compiled by a unit of `build/units.json`; the 7 that no unit compiles: `fallout/ai/creature.h`, `fallout/ai/actor_rtti_actor.h`, `fallout/ai/combat/projectile_types_FlameProjectile.h`, `fallout/ai/combat/projectile_types_Projectile.h`, `fallout_shared/tesconditionfunctions_o2_variant.cpp`, `staging/blk_00e40000_o2_decl_variant.cpp`, `staging/blk_00e40000_o2_fpfast_variant.cpp` (the first four are headers no unit includes; the last three are variant units `units.json` does not list). Two stand-ins of the G1 list are withdrawn as false positives (`KwHi`, a keyword table matched on its `bRagDoll` field; `LoaderClientFB6`, BGSExplosion's loader).

## 2. Hard-coded sizes

No allocation in the tree passes a family size as a literal: the 8 calls with a literal equal to a family size are Gamebryo and Havok objects (`nibonelodcontroller.cpp:144` `BSFadeNode::operator new(0x68)`, `hkdataobjectdict.cpp:2849` `allocator->Allocate(0x88)`...), and the 8 `memset`/`memcpy` with such a literal clear 260-byte path buffers (0x104); and none of the 81 allocator calls handed `sizeof(X)` explicitly names a family class or stand-in. The sizes are fixed another way: **`new X` takes `sizeof(X)` from the unit's own declaration of X**, and most of those declarations are placed by number. 45 `new` sites allocate a family object; 40 of them by a number, 5 by a declaration that grows when its TESObjectREFR is edited.

**The original's sizes.** The reference factory `FUN_00564480` @0x00564480 (`src/fallout_shared/tesobjectrefr.cpp:48299`, a matched function of its unit, 924 bytes) allocates by form type from private declarations whose fields run `unk40, unk44, ...` from a 0x40-byte TESObjectREFR, so the sizes it pushes are the original's constants: REFR 0x68, MobileObject 0x88, Character 0x1C8, Creature 0x1C0, MissileProjectile 0x160, GrenadeProjectile 0x154, BeamProjectile 0x154, FlameProjectile 0x158, ContinuousBeamProjectile 0x158. **Projectile is therefore 0x150**: `src/fallout/ai/processlists_private/processlists_Projectile.h:83` `FNV_STATIC_ASSERT(sizeof(Projectile) == 0x150);` is the original's, and the four 0x170 declarations (`src/fallout/ai/combat/grenadeprojectile_types.h:259` `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);`, its `_decl_grenadeprojectile` twin, `projectile_types_Projectile.h`, `projectile_types_FlameProjectile.h`) with GrenadeProjectile and FlameProjectile at 0x180 are wrong past +0x90 (`layoutPadding91[15]` puts `NiTransform` at +0xA0; the original's GrenadeProjectile is 0x154, not 0x180). They compile and their units match because no matched function reads those fields or allocates by them; A3 must not carry them forward with "+4" (their 7 size checks and 128 offset checks, 4 files of sets F and G, would then assert a wrong layout).

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/combat/projectile.cpp:5768 | `projectile = new FUN_009b4020(ammo, owner, weapon, position, yaw, pitch);` | BY-NUMBER | sizeof(FUN_009b4020) (not computed) from src/fallout/ai/combat/projectile.cpp:5678, placed by number (none) = the GrenadeProjectile constructor |
| src/fallout/ai/combat/projectile.cpp:5771 | `projectile = new FUN_00979070(ammo, owner, weapon, position, yaw, pitch);` | BY-NUMBER | sizeof(FUN_00979070) (not computed) from src/fallout/ai/combat/projectile.cpp:5683, placed by number (none) = the BeamProjectile constructor |
| src/fallout/ai/combat/projectile.cpp:5774 | `projectile = new FUN_009ab090(ammo, owner, weapon, position, yaw, pitch);` | BY-NUMBER | sizeof(FUN_009ab090) (not computed) from src/fallout/ai/combat/projectile.cpp:5688, placed by number (none) = the ContinuousBeamProjectile constructor |
| src/fallout/ai/playercharacter.cpp:31736 | `m_pMarkerReference = new MarkerRefStub;` | BY-NUMBER | sizeof(MarkerRefStub) 0x68 from src/fallout/ai/playercharacter.cpp:31243, placed by number (none) |
| src/fallout/interface/menus/mapmenu.cpp:513 | `Character* pVoiceNoteNPC = new Character(false);` | ADAPTS | sizeof(Character) 0x1c8 from src/fallout/interface/menus/mapmenu_decls.h:435, which rests on a TESObjectREFR with data (grows when edited) |
| src/fallout/magic/magicprojectile.cpp:1864 | `result = new FUN_0080f810(a, d, timer, currentTime, first, second, b, c);` | BY-NUMBER | sizeof(FUN_0080f810) 0xc4 from src/fallout/magic/magicprojectile.cpp:1811, placed by number (none) = the MagicBallProjectile constructor |
| src/fallout/magic/magicprojectile.cpp:1876 | `result = new FUN_00822920(a, d, timer, currentTime, first, second);` | BY-NUMBER | sizeof(FUN_00822920) 0xa8 from src/fallout/magic/magicprojectile.cpp:1832, placed by number (none) = the MagicSprayProjectile constructor |
| src/fallout/misc/saveload/bgssaveloadinitialdata.cpp:617 | `created = new FUN_009abf30;` | BY-NUMBER | sizeof(FUN_009abf30) 0x104 from src/fallout/misc/saveload/bgssaveloadinitialdata.cpp:483, placed by number (nodata) = the Explosion constructor |
| src/fallout_shared/bgsautowater.cpp:1348 | `new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/bgsautowater.cpp:725, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/bgsdehydration.cpp:2286 | `TESObjectREFR* temporary = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/bgsdehydration.cpp:2052, placed by number (nodata) = the TESObjectREFR constructor |
| src/fallout_shared/inventorychanges.cpp:2162 | `DAT_011c6444 = (DAT_011c6444_type*)new TESObjectREFR;` | ADAPTS | sizeof(TESObjectREFR) 0x68 from include/TESObjectREFR.h:12, which rests on a TESObjectREFR with data (grows when edited) |
| src/fallout_shared/inventorychanges.cpp:17242 | `FUN_0055a2f0* temporaryA = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/inventorychanges.cpp:17107, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/inventorychanges.cpp:17263 | `FUN_0055a2f0* temporaryB = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/inventorychanges.cpp:17107, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/inventorychanges.cpp:17281 | `FUN_0055a2f0* temporaryC = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/inventorychanges.cpp:17107, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/inventorychanges.cpp:17317 | `FUN_0055a2f0* temporaryD = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/inventorychanges.cpp:17107, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/inventorychanges.cpp:17336 | `FUN_0055a2f0* temporaryE = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/inventorychanges.cpp:17107, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/inventorychanges.cpp:17351 | `FUN_0055a2f0* temporaryF = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/inventorychanges.cpp:17107, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/tescontainer.cpp:1269 | `TESObjectREFR* ref = new TESObjectREFR;` | ADAPTS | sizeof(TESObjectREFR) 0x68 from src/fallout_shared/tescontainer.cpp:1056, which rests on a TESObjectREFR with data (grows when edited) |
| src/fallout_shared/tesdatahandler.cpp:126 | `form = new TESObjectREFR;` | ADAPTS | sizeof(TESObjectREFR) 0x68 (by its pads) from src/fallout_shared/tesdatahandler_forms.h:507, which rests on a TESObjectREFR with data (grows when edited) |
| src/fallout_shared/tesdatahandler.cpp:6411 | `b = new FUN_008d1d30;` | BY-NUMBER | sizeof(FUN_008d1d30) (not computed) from src/fallout_shared/tesdatahandler.cpp:6186, placed by number (partial) |
| src/fallout_shared/tesdatahandler.cpp:6414 | `b = new CreatureRef;` | BY-NUMBER | sizeof(CreatureRef) (not computed) from src/fallout_shared/tesdatahandler.cpp:6279, placed by number (partial) |
| src/fallout_shared/tesdatahandler.cpp:6423 | `b = new TESObjectREFR;` | ADAPTS | sizeof(TESObjectREFR) 0x68 (by its pads) from src/fallout_shared/tesdatahandler_forms.h:507, which rests on a TESObjectREFR with data (grows when edited) |
| src/fallout_shared/tesdatahandler.cpp:7611 | `ref = new NPCRef;` | BY-NUMBER | sizeof(NPCRef) 0x1c8 from src/fallout_shared/tesdatahandler.cpp:7199, placed by number (none) |
| src/fallout_shared/tesdatahandler.cpp:7613 | `ref = new CreatureRef;` | BY-NUMBER | sizeof(CreatureRef) 0x1c0 from src/fallout_shared/tesdatahandler.cpp:7316, placed by number (none) |
| src/fallout_shared/tesdatahandler.cpp:7615 | `ref = new PlainRef;` | BY-NUMBER | sizeof(PlainRef) 0x68 from src/fallout_shared/tesdatahandler.cpp:7431, placed by number (none) |
| src/fallout_shared/tesobjectrefr.cpp:17638 | `RefX* newRef = new RefX;` | BY-NUMBER | sizeof(RefX) 0x68 from src/fallout_shared/tesobjectrefr.cpp:17447, placed by number (none) |
| src/fallout_shared/tesobjectrefr.cpp:34005 | `FUN_0055a2f0* reference = new FUN_0055a2f0;` | BY-NUMBER | sizeof(FUN_0055a2f0) 0x68 from src/fallout_shared/tesobjectrefr.cpp:33738, placed by number (none) = the TESObjectREFR constructor |
| src/fallout_shared/tesobjectrefr.cpp:48307 | `pkRef = new FUN_0055a2f0;` | BY-NUMBER (factory) | allocates 0x68, the original's size of TESObjectREFR (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48201 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48310 | `pkRef = new MobileObject;` | BY-NUMBER (factory) | allocates 0x88, the original's size of MobileObject (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48208 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48313 | `pkRef = new Character(bArg);` | BY-NUMBER (factory) | allocates 0x1c8, the original's size of Character (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48216 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48316 | `pkRef = new FUN_008d4500(bArg);` | BY-NUMBER (factory) | allocates 0x1c0, the original's size of Creature (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48229 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48319 | `pkRef = new FUN_009b7a50(bArg);` | BY-NUMBER (factory) | allocates 0x160, the original's size of MissileProjectile (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48242 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48322 | `pkRef = new FUN_009b3fa0(bArg);` | BY-NUMBER (factory) | allocates 0x154, the original's size of GrenadeProjectile (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48253 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48325 | `pkRef = new FUN_00978fd0(bArg);` | BY-NUMBER (factory) | allocates 0x154, the original's size of BeamProjectile (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48264 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48328 | `pkRef = new FUN_009b3160(bArg);` | BY-NUMBER (factory) | allocates 0x158, the original's size of FlameProjectile (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48275 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesobjectrefr.cpp:48331 | `pkRef = new FUN_009aaff0(bArg);` | BY-NUMBER (factory) | allocates 0x158, the original's size of ContinuousBeamProjectile (matched function FUN_00564480 @0x00564480); declaration src/fallout_shared/tesobjectrefr.cpp:48286 rests on a partial TESObjectREFR (0x40) |
| src/fallout_shared/tesscript.cpp:1668 | `TESObjectREFR* reference = new ExpandedTESObjectREFR;` | BY-NUMBER | sizeof(ExpandedTESObjectREFR) 0x68 from src/fallout_shared/tesscript.cpp:1637, placed by number (nodata) |
| src/fallout_shared/tesscript.cpp:1681 | `TESObjectREFR* reference = new ExpandedTESObjectREFR;` | BY-NUMBER | sizeof(ExpandedTESObjectREFR) 0x68 from src/fallout_shared/tesscript.cpp:1637, placed by number (nodata) |
| src/fallout_shared/tesscript.cpp:1694 | `TESObjectREFR* reference = new ExpandedTESObjectREFR;` | BY-NUMBER | sizeof(ExpandedTESObjectREFR) 0x68 from src/fallout_shared/tesscript.cpp:1637, placed by number (nodata) |
| src/fallout_shared/tesscript.cpp:1707 | `TESObjectREFR* reference = new ExpandedTESObjectREFR;` | BY-NUMBER | sizeof(ExpandedTESObjectREFR) 0x68 from src/fallout_shared/tesscript.cpp:1637, placed by number (nodata) |

Also: a `TESObjectREFR` on the stack, `src/fallout_shared/bgsperk.cpp:264` `TESObjectREFR temporary;` (function @0x005ea060), sized by `bgsperk_worker.h:354` (set A: grows when edited; the function's EH is compiled, none copied); and 3 size checks not written as `FNV_STATIC_ASSERT`: `src/fallout_shared/tesdatahandler_forms.h:591` `typedef char check_TESObjectREFR_size[(sizeof(TESObjectREFR) == 0x68) ? 1 : -1];`, `src/fallout/ai/combat/vats_decls.h:40` `typedef char VATSPlayerSizeCheck[sizeof(PlayerCharacter) == 0xE50 ? 1 : -1];`, and the offset check `src/fallout/ai/actor.cpp:144649` `ValueOwnerOffsetCheck = 1 / (offsetof(ActorLayout, values) == 0xa4)` (on `ActorLayout { MobileObject mobile; MagicCaster caster; MagicTarget target; ... }`, which adapts and then fails to compile until 0xa4 becomes 0xa8). Comments that state a family size: 12, all `// base MobileObject at +0x0, size 136` / `size 368` lines in the projectile headers (the 368 ones repeat the wrong Projectile size).

## 3. Hard-coded offsets

Per function body (50,761 bodies), the identifiers typed as a family pointer (parameters and locals of a family class, a constructor-named stand-in or a category 1 name of the same file), `this` in their members, their byte-pointer aliases and `g_thePlayer`; then `(char*)p + N`, `reinterpret_cast<char*>(p) + N`, `((T*)p)[N]` and `alias + N` on them. **265 raw offsets on family-typed pointers in 49 files, 245 at or past 0x68 (they move) in 45 files.** The most frequent: +0x68 (`MobileObject::m_pBaseProcess`, the process pointer, read through a dummy type in each unit), +0xA4 (`Actor`'s ActorValueOwner subobject), +0x94 (its MagicTarget subobject), +0x190 (`Actor::m_pActorMover`). Raw offsets whose base has no family type: 11,828 in 1,146 files; 437 of them in the family's own units (355 at or past 0x68), most on `this` of a `FUN_..._shell` class, listed in the hits file but not attributable without types; the other 11,391 are mostly Gamebryo, Havok and menu code. In the "why" column the field is read from the shared headers; where the pointer's class is a shell, the class is guessed from the unit and says so.

Per file (moving): fallout/ai/actor.cpp 115, fallout/ai/character.cpp 16, fallout/ai/playercharacter.cpp 13, fallout/ai/creature.cpp 9, fallout/interface/menus/mapmenu.cpp 9, fallout/ai/highprocess.cpp 7, fallout/interface/menus/statsmenu.cpp 6, fallout/ai/actor_magic.cpp 5, fallout_shared/tesconditionfunctions.cpp 5, fallout/ai/mobileobject.cpp 4, staging/blk_008c0000_od.cpp 4, fallout/ai/processlists.cpp 3.

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:301 | `return *(int*)((char*)this + 0x108);` | MOVES (+0x108) | `this` is FUN_004f8960_shell; by the header today: Actor::m_eLifeState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:414 | `return *((bool*)((char*)pThis + 0x145));` | MOVES (+0x145) | `pThis` is Actor; by the header today: Actor::ActorBaseConfiguration |
| src/fallout/ai/actor.cpp:437 | `return *((bool*)((char*)this + 0x1b0));` | MOVES (+0x1b0) | `this` is FUN_0087eeb0_shell; by the header today: Actor::m_bFlagAfterSitSleepState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:690 | `if (*reinterpret_cast<void**>(reinterpret_cast<char*>(this) + 0x170) &&` | MOVES (+0x170) | `this` is FUN_0087f750_shell; by the header today: Actor::FormReferenceState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:691 | `_FNV_GetFormType(*reinterpret_cast<void**>(reinterpret_cast<char*>(this) + 0x170))...` | MOVES (+0x170) | `this` is FUN_0087f750_shell; by the header today: Actor::FormReferenceState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:693 | `pCell = *reinterpret_cast<TESObjectCELL**>(reinterpret_cast<char*>(this) + 0x170);` | MOVES (+0x170) | `this` is FUN_0087f750_shell; by the header today: Actor::FormReferenceState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:918 | `*(S12_0087f800*)((char*)apRef + 0x160) = *(S12_0087f800*)reinterpret_cast<TESTopic...` | MOVES (+0x160) | `apRef` is TESObjectREFR; by the header today: Actor::m_kFormPosition (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:919 | `*(float*)((char*)apRef + 0x16c) = reinterpret_cast<Vtbl_0087f800*>(apRef)->v175(0);` | MOVES (+0x16c) | `apRef` is TESObjectREFR; by the header today: Actor::FormPositionData (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:921 | `*(TESObjectCELL**)((char*)apRef + 0x170) = apRef->GetParentCell();` | MOVES (+0x170) | `apRef` is TESObjectREFR; by the header today: Actor::FormReferenceState (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:923 | `*(TESWorldSpace**)((char*)apRef + 0x170) = FUN_00575d70(apRef);` | MOVES (+0x170) | `apRef` is TESObjectREFR; by the header today: Actor::FormReferenceState (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:1279 | `if (*(VTableHelper_0087fa10**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_0087fa10_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1281 | `(*(VTableHelper_0087fa10**)((char*)this + 0x68))->vfn_118(abValue);` | MOVES (+0x68) | `this` is FUN_0087fa10_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1282 | `(*(VTableHelper_0087fa10**)((char*)this + 0x68))->vfn_4a0();` | MOVES (+0x68) | `this` is FUN_0087fa10_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1464 | `if (*(DummyProcess_0087faa0**)((char*)this + 0x68) != 0)` | MOVES (+0x68) | `this` is FUN_0087faa0_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1466 | `(*(DummyProcess_0087faa0**)((char*)this + 0x68))->v294(this);` | MOVES (+0x68) | `this` is FUN_0087faa0_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1491 | `FUN_0087fad0_Node* pNode = reinterpret_cast<FUN_0087fad0_Node*>(reinterpret_cast<c...` | MOVES (+0xfc) | `this` is FUN_0087fad0_Actor; by the header today: Actor::m_kSecondPointerList (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1497 | `reinterpret_cast<FUN_0087fad0_Node*>(reinterpret_cast<char*>(this) + 0xfc)->_ref_0...` | MOVES (+0xfc) | `this` is FUN_0087fad0_Actor; by the header today: Actor::m_kSecondPointerList (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2046 | `if (*(int*)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_00881650_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2048 | `ActorPackageContext* actorPack = (ActorPackageContext*)(*(int*)((char*)this + 0x68...` | MOVES (+0x68) | `this` is FUN_00881650_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2715 | `if (*(DummyProcess0x40c**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_00884560_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2717 | `if ((*(DummyProcess0x40c**)((char*)this + 0x68))->v40c())` | MOVES (+0x68) | `this` is FUN_00884560_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3183 | `return *reinterpret_cast<_Vtbl008846e0**>(reinterpret_cast<char*>(this) + 0x190)` | MOVES (+0x190) | `this` is FUN_008846e0_shell; by the header today: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3184 | `? (*reinterpret_cast<_Vtbl008846e0**>(reinterpret_cast<char*>(this) + 0x190))->vfn...` | MOVES (+0x190) | `this` is FUN_008846e0_shell; by the header today: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3300 | `*((bool*)((char*)pThis + 0x14d)) = true;` | MOVES (+0x14d) | `pThis` is Actor; by the header today: Actor::m_bSecondActorFlag |
| src/fallout/ai/actor.cpp:3304 | `*((bool*)((char*)pThis + 0x14d)) = false;` | MOVES (+0x14d) | `pThis` is Actor; by the header today: Actor::m_bSecondActorFlag |
| src/fallout/ai/actor.cpp:3534 | `if (*reinterpret_cast<_Dummy_00884f80**>(reinterpret_cast<char*>(this) + 0x68))` | MOVES (+0x68) | `this` is FUN_00884f80_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3536 | `(*reinterpret_cast<_Dummy_00884f80**>(reinterpret_cast<char*>(this) + 0x68))->FUN_...` | MOVES (+0x68) | `this` is FUN_00884f80_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3537 | `(*reinterpret_cast<_Dummy_00884f80**>(reinterpret_cast<char*>(this) + 0x68))->FUN_...` | MOVES (+0x68) | `this` is FUN_00884f80_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4462 | `(*(DummyProcess_00888af0**)((char*)this + 0x68))->fn_2f4();` | MOVES (+0x68) | `this` is FUN_00888af0_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4549 | `(*reinterpret_cast<float(__thiscall***)(void*, int)>(reinterpret_cast<char*>(this)...` | MOVES (+0xa4) | `this` is FUN_0088b740_shell; by the header today: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4550 | `reinterpret_cast<char*>(this) + 0xa4, aiWhich) < 0.0f)` | MOVES (+0xa4) | `this` is FUN_0088b740_shell; by the header today: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4702 | `if (!*(void**)((char*)this + 0x68) \|\| (*(TESResponse**)((char*)this + 0x68))->GetN...` | MOVES (+0x68) | `this` is FUN_0088c650_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4702 | `if (!*(void**)((char*)this + 0x68) \|\| (*(TESResponse**)((char*)this + 0x68))->GetN...` | MOVES (+0x68) | `this` is FUN_0088c650_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4709 | `(*(FakeProc**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_0088c650_shell; by the header today: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4843 | `return ((VTable0xa4*)((char*)this + 0xa4))->v3(0x16);` | MOVES (+0xa4) | `this` is FUN_00893500_shell; by the header today: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4863 | `int ibaseFatigue = ((ActorValueOwner_00893530*)((char*)this + 0xa4))->GetBaseActor...` | MOVES (+0xa4) | `this` is FUN_00893530_shell; by the header today: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4864 | `return ibaseFatigue ? ((ActorValueOwner_00893530*)((char*)this + 0xa4))->GetCurren...` | MOVES (+0xa4) | `this` is FUN_00893530_shell; by the header today: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4958 | `return *(Animation**)((char*)this + 0x6a0);` | MOVES (+0x6a0) | `this` is FUN_00897b30_shell; by the header today: no named field in the Actor header near 0x6a0 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5461 | `return *(TESObjectREFR**)((char*)this + 0x638);` | MOVES (+0x638) | `this` is FUN_0089f4e0_shell; by the header today: no named field in the Actor header near 0x638 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5483 | `float fresult = ((DummyAVOwner*)((char*)this + 0xa4))->v3(0xd);` | MOVES (+0xa4) | `this` is FUN_008a0c20_shell; by the header today: Actor::ActorValueOwner subobject (class guessed from the unit) |

`offsetof` compared with a literal: 1,600 asserts at or past 0x68 in 44 files (category 1, set G) and the enum check at `actor.cpp:144649`; no `offsetof` is compared at run time. `unk`-named fields used outside their own class: they are the members of the category 1 stand-ins (set D), whose field names encode their offsets.

## 4. Serialization and raw copies

The save format does not hold object images: change forms are written field by field (`BGSSaveFormBuffer::SaveData(&field, size)`), so the file format is independent of the layout and saves stay loadable. What breaks is how the fields are addressed: 19 save/load calls in the family's units address the field by a raw offset of `this`, all at or past 0x68:

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/mobileobject.cpp:4173 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x84), 1);` | MOVES (+0x84) | MobileObject load by number; by the header: MobileObject::m_cCharacterValue |
| src/fallout/ai/mobileobject.cpp:4174 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x85), 1);` | MOVES (+0x85) | MobileObject load by number; by the header: MobileObject::m_bNinthFlag |
| src/fallout/ai/mobileobject.cpp:4175 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x7c), 1);` | MOVES (+0x7c) | MobileObject load by number; by the header: MobileObject::m_bFirstFlag |
| src/fallout/ai/mobileobject.cpp:4176 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x7f), 1);` | MOVES (+0x7f) | MobileObject load by number; by the header: MobileObject::m_bFourthBooleanValue |
| src/fallout/ai/mobileobject.cpp:4177 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x80), 1);` | MOVES (+0x80) | MobileObject load by number; by the header: MobileObject::m_bFifthFlag |
| src/fallout/ai/mobileobject.cpp:4178 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x7d), 1);` | MOVES (+0x7d) | MobileObject load by number; by the header: MobileObject::m_bSecondBooleanValue |
| src/fallout/ai/mobileobject.cpp:4179 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x7e), 1);` | MOVES (+0x7e) | MobileObject load by number; by the header: MobileObject::m_bThirdFlag |
| src/fallout/ai/mobileobject.cpp:4180 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x86), 1);` | MOVES (+0x86) | MobileObject load by number; by the header: MobileObject::m_bTenthFlag |
| src/fallout/ai/mobileobject.cpp:4181 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x74), 4);` | MOVES (+0x74) | MobileObject load by number; by the header: MobileObject::ProcessReferenceState |
| src/fallout/ai/mobileobject.cpp:4182 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x78), 4);` | MOVES (+0x78) | MobileObject load by number; by the header: MobileObject::ReferenceMobileState |
| src/fallout/ai/mobileobject.cpp:4183 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x81), 1);` | MOVES (+0x81) | MobileObject load by number; by the header: MobileObject::m_bSixthFlag |
| src/fallout/ai/mobileobject.cpp:4185 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x83), 1);` | MOVES (+0x83) | MobileObject load by number; by the header: MobileObject::m_bEighthFlag |
| src/fallout/ai/character.cpp:291 | `apSaveGameBuffer->SaveData((char*)this + 0x1c0, 1, 0);` | MOVES (+0x1c0) | Character save by number; by the header: Character::m_bTrespassing |
| src/fallout/ai/character.cpp:292 | `apSaveGameBuffer->SaveData((char*)this + 0x1c1, 1, 0);` | MOVES (+0x1c1) | Character save by number; by the header: Character::m_bActorGuard |
| src/fallout/ai/combat/flameprojectile.cpp:42 | `apLoadGameBuffer->ReadTypedData((char*)this + 0x150, 4);` | MOVES (+0x150) | FlameProjectile load by number; by the header: FlameProjectile's own field after Projectile's 0x150 bytes |
| src/fallout/ai/combat/flameprojectile.cpp:43 | `apLoadGameBuffer->ReadTypedData((char*)this + 0x154, 4);` | MOVES (+0x154) | FlameProjectile load by number; by the header: FlameProjectile's own field after Projectile's 0x150 bytes |
| src/fallout/ai/combat/flameprojectile.cpp:113 | `apSaveGameBuffer->SaveData((char*)this + 0x150, 4, 0);` | MOVES (+0x150) | FlameProjectile save by number; by the header: FlameProjectile's own field after Projectile's 0x150 bytes |
| src/fallout/ai/combat/flameprojectile.cpp:114 | `apSaveGameBuffer->SaveData((char*)this + 0x154, 4, 0);` | MOVES (+0x154) | FlameProjectile save by number; by the header: FlameProjectile's own field after Projectile's 0x150 bytes |
| src/fallout/ai/combat/missileprojectile.cpp:64 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x150), 4);` | MOVES (+0x150) | MissileProjectile load by number; by the header: MissileProjectile's own field after Projectile's 0x150 bytes |

Raw copies of whole objects: none. The `memset`/`memcmp` calls in the family's units touch `PlacedObjectInfo` only (+0x20..+0x3B, unchanged): `src/fallout_shared/tesobjectrefr.cpp:15315` `memset(reinterpret_cast<void*>(reinterpret_cast<unsigned char*>(thi...` and `:50416` `if (memcmp(&data, pOther->FUN_00891170(), 0x1c))`. No hashing of an object's memory, no network format. (`ExtraDataList` is a member at +0x44, before the insertion, and its copies go through its own methods.)

## 5. Virtual tables and factories

The vtables themselves are untouched by a data field (slot positions do not move). What matters is who builds the objects. The constructors and destructors of every family class (the functions that install a family vftable, from the original's RTTI inventory) are compiled against their own unit's declaration of the class, **and none of those declarations rests on a TESObjectREFR with data: all 33 are placed by number or have no data members at all** (then the body writes its fields by raw offsets, category 3), so each writes the original's offsets until edited. TESObjectREFR's own constructor and destructor (0x0055a2f0, 0x0055a430) have nothing at or past 0x68 to move, but they are the only place the new field can be initialised, and they are compiled against a 0x68-byte stand-in: until they are edited the field stays uninitialised, which is harmless only while nothing reads it.

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout_shared/tesobjectrefr.cpp:9520 | `FUN_0055a2f0::FUN_0055a2f0()` | ctor, BY-NUMBER | TESObjectREFR ctor @0x0055a2f0 (192 bytes); class declared at src/fallout_shared/tesobjectrefr.cpp:9505, 6 members, 0 at or past 0x68 |
| src/fallout_shared/tesobjectrefr.cpp:23262 | `Cls::~FUN_0055a430()` | dtor, BY-NUMBER | TESObjectREFR dtor @0x0055a430 (1963 bytes); class declared at src/fallout_shared/tesobjectrefr.cpp:23219, 12 members, 0 at or past 0x68 |
| src/fallout_shared/tesobjectrefr.cpp:48299 | `TESObjectREFR* FUN_00564480(unsigned char ucType, bool bArg)` | FACTORY | the reference factory @0x00564480: allocates the 9 REFR classes by form type from private sizes (category 2) |
| src/staging/blk_00800000_od.cpp:1523 | `FUN_0080f6e0::FUN_0080f6e0() : m_b4()` | ctor, BY-NUMBER | MagicBallProjectile ctor @0x0080f6e0 (124 bytes); class declared at src/staging/blk_00800000_od.cpp:1512, 3 members, 2 at or past 0x68 |
| src/staging/blk_00800000_od.cpp:1613 | `FUN_0080fb30::~FUN_0080fb30()` | dtor, BY-NUMBER | MagicBallProjectile dtor @0x0080fb30 (344 bytes); class declared at src/staging/blk_00800000_od.cpp:1602, 2 members, 0 at or past 0x68 |
| src/staging/blk_00800000_od.cpp:584 | `FUN_008117d0::FUN_008117d0() : spA8(0), spB4(0), spB...` | ctor, BY-NUMBER | MagicBoltProjectile ctor @0x008117d0 (341 bytes); class declared at src/staging/blk_00800000_od.cpp:568, 10 members, 0 at or past 0x68 |
| src/fallout/magic/magicboltprojectile.cpp:674 | `FUN_00811e10::~FUN_00811e10()` | dtor, BY-NUMBER | MagicBoltProjectile dtor @0x00811e10 (853 bytes); class declared at src/fallout/magic/magicboltprojectile.cpp:657, 9 members, 3 at or past 0x68 |
| src/staging/blk_00800000_od.cpp:921 | `FUN_008192a0::FUN_008192a0()` | ctor, BY-NUMBER | MagicFogProjectile ctor @0x008192a0 (137 bytes); class declared at src/staging/blk_00800000_od.cpp:909, 4 members, 0 at or past 0x68 |
| src/fallout/magic/magicfogprojectile.cpp:1234 | `FUN_008196e0::~FUN_008196e0()` | dtor, BY-NUMBER | MagicFogProjectile dtor @0x008196e0 (331 bytes); class declared at src/fallout/magic/magicfogprojectile.cpp:1219, 7 members, 3 at or past 0x68 |
| src/fallout/magic/magicprojectile.cpp:1371 | `FUN_0081dbb0::FUN_0081dbb0()` | ctor, BY-NUMBER | MagicProjectile ctor @0x0081dbb0 (276 bytes); class declared at src/fallout/magic/magicprojectile.cpp:1360, 2 members, 2 at or past 0x68 |
| src/fallout_shared/extradataobjects.cpp:7206 | `FUN_0081dd00::FUN_0081dd00(OwnerForm* owner, int arg...` | ctor, BY-NUMBER | MagicProjectile ctor @0x0081dd00 (361 bytes); class declared at src/fallout_shared/extradataobjects.cpp:7193, 6 members, 6 at or past 0x68 |
| src/staging/blk_00800000_od.cpp:2956 | `FUN_0081de70_cls::~FUN_0081de70_cls()` | dtor, BY-NUMBER | MagicProjectile dtor @0x0081de70 (235 bytes); class declared at src/staging/blk_00800000_od.cpp:2912, 34 members, 15 at or past 0x68 |
| src/staging/blk_00820000_od.cpp:4061 | `FUN_00822920::FUN_00822920(int iParam1, int iParam2,...` | ctor, NO LAYOUT | MagicSprayProjectile ctor @0x00822920 (167 bytes); class declared at src/staging/blk_00820000_od.cpp:4052, no data members of its own: the fields come from a base stand-in or raw offsets in the body |
| src/fallout/ai/actor.cpp:18985 | `FUN_0087d4a0::FUN_0087d4a0(bool abAddToProcessList)` | ctor, BY-NUMBER | Actor ctor @0x0087d4a0 (314 bytes); class declared at src/fallout/ai/actor.cpp:18969, 8 members, 4 at or past 0x68 |
| src/staging/blk_00860000_od.cpp:7665 | `FUN_0087dcb0::~FUN_0087dcb0()` | dtor, BY-NUMBER | Actor dtor @0x0087dcb0 (938 bytes); class declared at src/staging/blk_00860000_od.cpp:7629, 28 members, 28 at or past 0x68 |
| src/fallout/magic/magicballprojectile.cpp:6570 | `FUN_008cac60::~FUN_008cac60()` | dtor, NO LAYOUT | ArrowProjectile dtor @0x008cac60 (571 bytes); class declared at src/fallout/magic/magicballprojectile.cpp:6564, no data members of its own: the fields come from a base stand-in or raw offsets in the body |
| src/fallout/ai/character.cpp:3744 | `FUN_008d2060::~FUN_008d2060()` | dtor, NO LAYOUT | Character dtor @0x008d2060 (173 bytes); class declared at src/fallout/ai/character.cpp:3738, no data members of its own: the fields come from a base stand-in or raw offsets in the body |
| src/fallout/ai/creature.cpp:76 | `FUN_008d4500::FUN_008d4500(bool abUnk) : FUN_0087d4a...` | ctor, NO LAYOUT | Creature ctor @0x008d4500 (232 bytes); class declared at src/fallout/ai/creature.cpp:71, no data members of its own: the fields come from a base stand-in or raw offsets in the body |
| src/staging/blk_008c0000_od.cpp:5531 | `FUN_008d45f0::~FUN_008d45f0()` | dtor, NO LAYOUT | Creature dtor @0x008d45f0 (173 bytes); class declared at src/staging/blk_008c0000_od.cpp:5523, no data members of its own: the fields come from a base stand-in or raw offsets in the body |
| src/fallout/ai/mobileobject.cpp:7938 | `FUN_0092ec40::~FUN_0092ec40()` | dtor, BY-NUMBER | MobileObject dtor @0x0092ec40 (279 bytes); class declared at src/fallout/ai/mobileobject.cpp:7915, 17 members, 17 at or past 0x68 |
| src/staging/blk_00920000_od.cpp:3810 | `FUN_00938180::FUN_00938180() : f634(0), f694(0), f69...` | ctor, BY-NUMBER | PlayerCharacter ctor @0x00938180 (5366 bytes); class declared at src/staging/blk_00920000_od.cpp:3535, 213 members, 54 at or past 0x68 |
| src/staging/blk_00920000_od.cpp:4803 | `FUN_009398d0::~FUN_009398d0()` | dtor, BY-NUMBER | PlayerCharacter dtor @0x009398d0 (3279 bytes); class declared at src/staging/blk_00920000_od.cpp:4727, 57 members, 38 at or past 0x68 |
| src/staging/blk_00960000_od.cpp:2233 | `FUN_00978fd0::FUN_00978fd0(bool bFlag) : Base978(bFlag)` | ctor, BY-NUMBER | BeamProjectile ctor @0x00978fd0 (150 bytes); class declared at src/staging/blk_00960000_od.cpp:2222, 1 member, 1 at or past 0x68 |
| src/staging/blk_00960000_od.cpp:9066 | `FUN_00979070::FUN_00979070(void* a, void* b, void* c...` | ctor, BY-NUMBER | BeamProjectile ctor @0x00979070 (193 bytes); class declared at src/staging/blk_00960000_od.cpp:9057, 1 member, 1 at or past 0x68 |
| src/staging/blk_009a0000_od.cpp:8317 | `ContinuousBeamProjectile::ContinuousBeamProjectile(b...` | ctor, BY-NUMBER | ContinuousBeamProjectile ctor @0x009aaff0 (150 bytes); class declared at src/staging/blk_009a0000_od.cpp:8306, 1 member, 1 at or past 0x68 |
| src/staging/blk_009a0000_od.cpp:3293 | `FUN_009ab090::FUN_009ab090(int iA, int iB, int iC, N...` | ctor, BY-NUMBER | ContinuousBeamProjectile ctor @0x009ab090 (193 bytes); class declared at src/staging/blk_009a0000_od.cpp:3282, 1 member, 1 at or past 0x68 |
| src/fallout/ai/combat/explosion.cpp:1632 | `FUN_009abf30::FUN_009abf30() : m_a0(0), m_c4(0), m_d...` | ctor, BY-NUMBER | Explosion ctor @0x009abf30 (570 bytes); class declared at src/fallout/ai/combat/explosion.cpp:1570, 55 members, 36 at or past 0x68 |
| src/fallout/ai/combat/explosion.cpp:1842 | `FUN_009ac200::FUN_009ac200(void* form, OwnerC* sourc...` | ctor, BY-NUMBER | Explosion ctor @0x009ac200 (839 bytes); class declared at src/fallout/ai/combat/explosion.cpp:1821, 15 members, 3 at or past 0x68 |
| src/fallout/ai/combat/explosion.cpp:3214 | `FUN_009ac5a0::~FUN_009ac5a0()` | dtor, BY-NUMBER | Explosion dtor @0x009ac5a0 (876 bytes); class declared at src/fallout/ai/combat/explosion.cpp:3196, 11 members, 5 at or past 0x68 |
| src/fallout/ai/combat/grenadeprojectile.cpp:41 | `FUN_009b3fa0::FUN_009b3fa0(bool abFlag) : FUN_009bbc...` | ctor, BY-NUMBER | GrenadeProjectile ctor @0x009b3fa0 (124 bytes); class declared at src/fallout/ai/combat/grenadeprojectile.cpp:32, 1 member, 1 at or past 0x68 |
| src/fallout/ai/combat/grenadeprojectile.cpp:310 | `FUN_009b4020::FUN_009b4020(void* a1, void* a2, void*...` | ctor, BY-NUMBER | GrenadeProjectile ctor @0x009b4020 (167 bytes); class declared at src/fallout/ai/combat/grenadeprojectile.cpp:298, 1 member, 1 at or past 0x68 |
| src/fallout/ai/combat/missileprojectile.cpp:891 | `FUN_009b7bc0_cls::~FUN_009b7bc0_cls()` | dtor, NO LAYOUT | MissileProjectile dtor @0x009b7bc0 (203 bytes); class declared at src/fallout/ai/combat/missileprojectile.cpp:883, no data members of its own: the fields come from a base stand-in or raw offsets in the body |
| src/fallout/ai/combat/projectile.cpp:5231 | `FUN_009bbef0::FUN_009bbef0(void* apBaseForm, PrjRef*...` | ctor, BY-NUMBER | Projectile ctor @0x009bbef0 (1399 bytes); class declared at src/fallout/ai/combat/projectile.cpp:5190, 31 members, 20 at or past 0x68 |
| src/fallout/ai/combat/projectile.cpp:12208 | `FUN_009bc470::~FUN_009bc470()` | dtor, BY-NUMBER | Projectile dtor @0x009bc470 (1009 bytes); class declared at src/fallout/ai/combat/projectile.cpp:12177, 23 members, 16 at or past 0x68 |

Other creation sites (category 2): `src/fallout/ai/combat/projectile.cpp:5768-5774` (Grenade, Beam, ContinuousBeam), `src/fallout/magic/magicprojectile.cpp:1864, 1876` (MagicBall 0xC4, MagicSpray 0xA8), `src/staging/blk_009a0000_od.cpp:5919` (Explosion 0x104), `src/fallout_shared/tesdatahandler.cpp:7611-7615` and `:6411-6423`, `src/fallout/misc/saveload/bgssaveloadinitialdata.cpp:617`. Object pools with fixed slot sizes for the family: none (the RTTI's `BSTStaticFreeList` holds `MobileObjectMessage`, not objects). Form factories keyed by form type: `FUN_00564480` above is the only one for references.

## 6. Everything else

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/magic/magiccaster.cpp:79 | `pTarget = dynamic_cast<MagicTarget*>(this);` | RTTI (link) | a dynamic cast across Actor's secondary bases: the runtime reads the copied locator's subobject offset (0x88/0x94) and base displacements, which stay the original's (debt below) |
| src/fallout/ai/mobileobject.cpp:998 | `bool bcaster = dynamic_cast<MagicCaster*>((MobileObject*)this) \|\| F...` | RTTI (link) | a dynamic cast across Actor's secondary bases: the runtime reads the copied locator's subobject offset (0x88/0x94) and base displacements, which stay the original's (debt below) |
| src/fallout/magic/dispeleffect.cpp:37 | `return dynamic_cast<Character*>(apTarget) != 0;` | RTTI (link) | a dynamic cast across Actor's secondary bases: the runtime reads the copied locator's subobject offset (0x88/0x94) and base displacements, which stay the original's (debt below) |
| src/fallout/magic/bounditemeffect.cpp:26 | `Character* pActor = dynamic_cast<Character*>(apTarget);` | RTTI (link) | a dynamic cast across Actor's secondary bases: the runtime reads the copied locator's subobject offset (0x88/0x94) and base displacements, which stay the original's (debt below) |
| src/fallout/ai/actor.cpp:31381 | `pActor = dynamic_cast<Actor*>(apCaster);` | RTTI (link) | a dynamic cast across Actor's secondary bases: the runtime reads the copied locator's subobject offset (0x88/0x94) and base displacements, which stay the original's (debt below) |
| src/fallout/ai/actor.cpp:141973 | `Actor* alchemy = dynamic_cast<Actor*>(caster);` | RTTI (link) | a dynamic cast across Actor's secondary bases: the runtime reads the copied locator's subobject offset (0x88/0x94) and base displacements, which stay the original's (debt below) |
| src/fallout/misc/main.cpp:508 | `extern TESObjectREFR DAT_011f2250;` | NO EFFECT | a misdeclared global: 0x011f2250 is `GlobalObject_009c6a30` (`bgssaveloadmanager_decls.h:167`); only a method is called |
| src/fallout_shared/globalfunc.cpp:944 | `extern MobileObject g_011d8c4c;` | NO EFFECT | misdeclared: 0x011d8c4c is `GlobalObject_00709f00` (`global_object_initializers.cpp:7558`) |

- **Dynamic casts.** 458 dynamic casts name a family class; downcasts from TESObjectREFR/TESForm (offset 0) are unaffected. Those that cross Actor's secondary bases (MagicCaster at +0x88, MagicTarget +0x94, ActorValueOwner +0xA4, CachedValuesOwner +0xA8, each +4 after the change) are not: 6 rows above are certain (the operand is declared `MagicTarget*` or `MagicCaster*`); 19 more cast an operand named `*Target`/`*Caster`.
- **Alignment.** No family layout has an 8- or 16-byte member (`double`, `__int64`, `hkVector4`...); the shared headers are `#pragma pack(push, 4)` and some private copies have no pack, which is the same layout for 4-byte members. No `__declspec(align)` on a family class. Appending 4 bytes changes no padding.
- **Inline asm.** 286 `__asm` blocks in 83 files; 3 in the family's units (`actor_o2_nood_variant.cpp:3392`, `actor_o2_nood_variant_rtm_variant.cpp:2936`, `mobileobject_o2_variant_rtm_variant.cpp:69`), all `rdtsc` timers; none in the tree addresses a register plus an offset at or past 0x68.
- **Fixed buffers.** None holds a family object (the by-value cases are the stack object of category 2 and the two misdeclared globals above).
- **Tools.** `fnv_decomp/tools/` (build_and_match, compare, compare_builds, function_spans, msvc) checks no class size; it compares bytes, so every unit whose object changes fails it by design. Our `tools/` name no family size.
- **Outside the tree** (the NVSE survey's answer, unverified data): NVSE plugins hard-code TESObjectREFR 0x68, Actor 0x1B4, PlayerCharacter 0xE50; a modified build is run without plugins.

## The debt: copied code that reaches the layout

From `tools/out/code_islands.json` (the 3f inventory, names and addresses) and `docs/link.md` "The debt". A copied function keeps the original's offsets whatever the source says.

| debt row | reaches the family's layout? | why |
|---|---|---|
| the original's RTTI (option A): locators, base descriptors (`globals.obj`) | **yes** | Actor, Character, PlayerCharacter and Creature each have 6 vftables, at +0, +0x18, +0x88, +0x94, +0xA4, +0xA8 (`rtti_classes.json`); the copied locators hold those offsets and the base descriptors the displacements 0x88/0x94/0xA4/0xA8. After the change the last four are 4 bytes later; dynamic casts across them (section 6) and `typeid` on those subobjects read the copies. TESObjectREFR's, MobileObject's and the projectiles' locators (+0, +0x18) are unaffected. A source edit cannot fix this; the link must take the compiled RTTI for these classes |
| 598 EH tails of listed functions | no (as far as the names show) | 45 pieces of 29 functions are in the family's units; all unwind locals of ordinary methods (one constructor, `??0FUN_00c7f060`, a node object); none is a family constructor or destructor, so none destroys a member at a family offset. A copied tail encodes its function's frame: none of the 29 holds a family object by value |
| 88 + 3 unlisted game functions | cannot tell from the inventory | names are `unknown`; by address none lies between two functions of a family unit (neighbours from `units.json`); the 8-byte adjustor-thunk islands (0x0040a130, 0x0060c480, 0x009fdd40, 0x00d68220...) sit next to non-family classes |
| 534 dynamic initialisers, 286 atexit destructors, 476 EH pieces | no | no global object of a family class: the generated initialisers name no family type or constructor, and the two family-typed externs are misdeclared globals (section 6) |
| the original's vftables (`globals.obj`) | slots only | no offset inside; a secondary vftable's slots point at adjustor thunks (`sub ecx, 0x88`...). Whether the relink binds them to compiled thunks or copies cannot be told from the inventory |
| A1.4 data, MapMenu strings, SpeedTree EH, writable constants, holes | no | none is a family object |

## The ten files the change touches first

1. `include/TESObjectREFR.h:21` (after `m_pRenderData`): the field itself, and `:106` the size check; then its two variants `include/TESObjectREFR_decl_grenadeprojectile.h`, `include/TESObjectREFR_decl_middlehighprocess.h`.
2. `src/fallout_shared/tesobjectrefr.cpp`: the reference factory `FUN_00564480` (`:48299`) and its 9 private declarations (`:48201-48296`, a 4-byte name at +0x68 in each `unk40...` list), the TESObjectREFR constructor `FUN_0055a2f0` (`:9505`) and destructor (`:23219`), and 17 more layouts placed by number.
3. `src/fallout_shared/tesobjectrefr_decls.h:51`: the 0x40-byte TESObjectREFR the factory's declarations rest on (stays partial; the 4 bytes go into the derived lists).
4. `src/fallout/ai/mobileobject.cpp`: MobileObject's destructor (`FUN_0092ec40`, `:7915`) and loader by raw offsets (`:4173-4185`).
5. `src/fallout/ai/actor.cpp`: the Actor constructor (`FUN_0087d4a0`, `:18969`, and the `BMobile_S` pad at `:18926`), 78 layouts placed by number, 115 raw offsets at or past 0x68.
6. `src/staging/blk_00920000_od.cpp`: PlayerCharacter's constructor (`FUN_00938180`, `:3535`, 5,366 bytes) and destructor (`:4727`).
7. `src/fallout/ai/character.cpp`: Character's destructor (`:3738`) and saver at +0x1C0 (`:291-292`).
8. `src/fallout/ai/creature.cpp`: Creature's constructor (`FUN_008d4500`, `:71`).
9. `src/fallout/ai/combat/projectile.cpp`: Projectile's constructor and destructor (`:5190`, `:12177`), the creation sites `:5768-5774`, 13 layouts placed by number.
10. `src/fallout/ai/playercharacter.cpp` (and its `_rtti2_variant`): 42 (24) layouts placed by number, most of them PlayerCharacter stand-ins of 0x200 to 0xE50 bytes.

## The three riskiest sites

1. **The factory and the constructors** (`src/fallout_shared/tesobjectrefr.cpp:48299` `FUN_00564480` and the 33 functions of category 5). Every family object is allocated by a number and constructed by code compiled against a by-number layout. Edit only the headers and the allocation stays 0x88/0x1C8/... while code compiled from the grown headers writes the last field 4 bytes past the block: heap corruption at the first reference loaded, far from its cause. Edit the allocation but not a constructor, and the object is initialised at the old offsets. These must change together, in one step.
2. **The process pointer at +0x68** (`src/fallout/ai/actor.cpp:1279` `if (*(VTableHelper_0087fa10**)((char*)this + 0x68))` and about 200 more: the most frequent offset of category 3 and of the stand-ins of category 1). It sits exactly at the insertion point, so every stale read lands on the new field itself: zero or garbage where `m_pBaseProcess` was, dereferenced on the first AI update of any actor. Each site is a dummy type of its own (`DummyProcess_0087faa0`, `VTableHelper_0087fa10`...), so no compiler check sees them.
3. **The copied RTTI** (`globals.obj`, option A) under the dynamic casts across Actor's secondary bases (`src/fallout/magic/magiccaster.cpp:79` `pTarget = dynamic_cast<MagicTarget*>(this);`, `dispeleffect.cpp:37`, `bounditemeffect.cpp:26`, `actor.cpp:31381`, `:141973`, `mobileobject.cpp:998`). The locators and base descriptors keep 0x88/0x94/0xA4/0xA8, so a cast from a MagicCaster or MagicTarget to an Actor or Character returns a pointer 4 bytes off. Nothing in the source shows it and no source edit fixes it: the link must take the compiled RTTI of these classes.

The Projectile disagreement is not among the three: the wrong 0x170 and 0x180 declarations are dormant (no allocation or matched access uses them), so the change does not make them worse. But if A3's "+4" is applied to them, a wrong layout gets new numbers. Correct them to the factory's sizes first, or leave them out.

## What "every unit still compiles" covers

Of the 2,988 units: **256** compile one of the 248 edited files and must be rebuilt (260 at G1, before the two false positives were withdrawn; 160 of the edited files are units themselves). **268** compile any family layout (edited, adapting or placed by number), the 11 shared family headers among them (`include/TESObjectREFR*.h`, `MobileObject*.h`, `Actor*.h`, `Character.h`, `PlayerCharacter.h`), which only 70 units include. **9** more use raw offsets on family pointers without a family layout (category 3). So at most **277** units can change; how many actually do is known only by compiling, and the matcher's list of functions that stop matching gives it. For those units the matcher's pass/fail does not apply: the check is "compiles" plus the A3 boot. The other **2,711** must still match byte for byte. That is the regression check: a unit outside the set that stops matching means an edit leaked.

## What this scan could not settle

- Stand-ins with neutral names and neutral fields, and the 11,828 raw offsets with an untyped base (437 in the family's own units): only types or the boot test can attribute them.
- Whether the relink binds the secondary vftables' slots to compiled adjustor thunks or to copies, and which class the copied 8-byte thunk islands adjust: the inventory holds names and addresses only.
- The 12 CHECK stand-ins and the 3 MANUAL edits need a reader. The scan computes offsets from type sizes it knows; where a member's size was unknown, the offset comments and offset-encoding names decided.
