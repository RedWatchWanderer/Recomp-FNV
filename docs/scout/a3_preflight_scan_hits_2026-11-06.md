# A3 pre-flight scan: the full hit lists (2026-11-06)

The long lists behind `docs/scout/a3_preflight_scan_answer_2026-11-06.md`, the answer to `docs/scout/a3_preflight_scan_prompt.md`, made by a worker session with its own searches (not by agy). Every "the code" cell is the source line at that `path:line` of the decomp clone at 269ce01 (`fnv_decomp/`, paths relative to it), read from the file by the scan. Read-only: nothing in `fnv_decomp/` was changed, nothing built.

The change: one 4-byte field appended at TESObjectREFR's end (+0x68), the manager's decision at gate G1. For a statement split over several lines, the line cited is the one with its `;`.

## Category 1: private layout declarations

### The sizes the headers give

| class | size | where |
|---|---:|---|
| TESObjectREFR | 0x68 | include/TESObjectREFR.h:106 `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` (last field `m_pRenderData` +0x64) |
| MobileObject | 0x88 | include/MobileObject.h:102 (first own field `m_pBaseProcess` +0x68) |
| Actor | 0x1B4 | include/Actor.h:250 (bases MobileObject, MagicCaster, MagicTarget, ActorValueOwner, CachedValuesOwner; first own field +0xAC) |
| Character | 0x1C8 | include/Character.h:21 |
| PlayerCharacter | 0xE50 | include/PlayerCharacter.h:52 |
| Creature | 0x1C0 (implied, no assert) | src/fallout/ai/creature_decls.h:254 (Actor + bRagDoll, pad, two floats) |
| Projectile | 0x150 | the original's, by the reference factory `FUN_00564480` (category 2): `src/fallout/ai/processlists_private/processlists_Projectile.h:83` is right; the four 0x170 declarations (`grenadeprojectile_types.h:259` and three more) are wrong past +0x90 |
| GrenadeProjectile, FlameProjectile | 0x154, 0x158 | the original's (the factory); the headers' 0x180 (`grenadeprojectile_types.h:321`, `projectile_types_FlameProjectile.h:321`) is wrong |
| Explosion | 0x104 | src/fallout/ai/processlists_private/processlists_Explosion.h:53 |
| Missile, Beam, ContinuousBeam projectiles | 0x160, 0x154, 0x158 | the factory; no assert anywhere; Arrow and the MagicProjectile family: their constructors' stand-ins (category 5) |

### The searches (what makes the list complete)

1. **Every definition.** A comment- and string-aware scan of all 5,478 files under `src/` and `include/`
   (`.h .hpp .hh .inl .inc .cpp .c .cc .cxx`) for every `class|struct|union NAME [: bases] {` (multi-line,
   forward declarations excluded), brace-matched to its body, with its data members (depth-1 statements that are
   not functions, typedefs, statics, enums or nested types) and the offset comment on each member's line:
   193,206 definitions. Plus every `(FNV_)STATIC_ASSERT / static_assert / C_ASSERT (sizeof(X) == N)` and
   `(offsetof(X, f) == N)`.
2. **The family by name.** The 19 placed-reference classes of the original's RTTI (`tools/out/rtti_classes.json`):
   TESObjectREFR, MobileObject, Actor, Character, PlayerCharacter, Creature, Projectile, Missile/Grenade/Beam/
   ContinuousBeam/Arrow/Flame projectiles, MagicProjectile and Magic Ball/Bolt/Fog/Spray projectiles, Explosion:
   857 definitions under those names, anywhere (`*_private_*`, `*_layout_support.h`, `*_decls*.h`, `*_types*.h`,
   `*_rebase_*`, in-`.cpp`, staging blocks).
3. **Views.** Any class derived from those, in its own file (transitively) or through a name that only ever
   derives from the family: 935 definitions.
4. **Stand-ins by other names** (no family base): a name that says Actor, Ref/Refr/Reference, Mobile, Character,
   Creature, Player, PC, Projectile or Explosion (case-sensitive, so `ShaderFactory` and `NPC` do not match), or a
   member named like a field of the shared headers past TESForm's (`m_pBaseProcess`, `m_pActorMover`,
   `m_eLifeState`, `pBiped`, `m_kExtraDataCollection`... 40 names), or a process pointer at +0x68 (MobileObject's
   `m_pBaseProcess`); excluding the original's other classes (RTTI names), vtable structs, character
   controllers, ActorMover/path handlers/HighProcess, and Havok/Gamebryo/shader units: 1,906 with data members.
5. **Reach past the insertion point.** For each layout: the offset comments, else a sequential layout with the
   vptr and the resolved base's size (pointers, scalars, arrays with arithmetic sizes, NiPoint3), and member names
   that encode an offset (`unk6c`, `pad68`, `layoutPadding1C8`, `m_ucValueAt680`) as a second signal.
6. **Base resolution.** Each derived layout's base chain is resolved like MSVC: the nearest definition above it in
   its file, else the quoted-include closure (guards honoured, case-insensitive), else what its includers included
   first, down to the TESObjectREFR declaration it rests on. Resting on a TESObjectREFR with data = adapts; on one
   without data (vtable-only, size 4), on a partial one (ends before 0x60), or on no TESObjectREFR at all = placed
   by number.

**Limits.** (a) A stand-in with a neutral name and neutral field names cannot be tied to the family by text:
6,099 structs have offset-named fields past 0x68 and no family evidence; a sample of 70 were Gamebryo, Havok and
menu classes; category 3's casts are the second net. (b) About ten rows of D are likely other classes' overlays
(the `ActorBase*` in `tesactorbase.cpp` are TESActorBase, `ProjectileSave` in `bgsprojectile.cpp` is BGSProjectile,
`Creature77`/`Projectile77` in `tessaveloadgame.cpp` are created forms): each needs a look before it is edited.
(c) Offsets are best effort where a member's type size is unknown; the offset comments and offset-encoding names
then decide.

### The counts

| set | definitions | files | what the change must do |
|---|---:|---:|---|
| A. TESObjectREFR declarations with data (26 full or padded to 0x68, 4 partial) | 30 | 30 | the 26 grow by 4 (the field, or the pad +4); the 4 partial ones end before 0x60 and need nothing themselves |
| B. Real-name derived layouts placed by number | 62 | 46 | one 4-byte insertion at +0x68 each |
| C. Views placed by number | 31 | 14 | the same |
| D. Stand-ins placed by number | 427 | 148 | the same (after the look in limit b) |
| E. Layouts that adapt by inheritance | 84 | 63 | nothing (their asserts are F and G) |
| F. Size asserts of the family | 65 | 62 | the number +4 (TESObjectREFR 19, Actor 16, MobileObject 12, PlayerCharacter 5, Character 4, Projectile 5, Grenade/Flame 3, Explosion 1) |
| G. offsetof asserts at or past 0x68 | 1,600 | 44 | the number +4 (Actor 1,120, MobileObject 204, Projectile 155, PlayerCharacter 68, Explosion 25, Character 24, Grenade/Flame 4) |
| H. No data members (methods or vtable only) | 1,568 | 389 | nothing |
| H. Placed by number but nothing at or past 0x68 | 1,496 | | nothing (if the field is appended) |

B + C + D: 520 layouts in 183 files (by area: fallout 373, fallout_shared 86, staging 59, bsaudio 1, havok 1;
most: actor.cpp 78, playercharacter.cpp 42, playercharacter_rtti2_variant.cpp 24, tesobjectrefr.cpp 17,
projectile.cpp 13, tesscriptfunctions.cpp 12, actor_magic.cpp 11, highprocess.cpp 10). Files the change must touch
(A's 26, B, C, D, and the files holding an F or G assert): **252**, of which **245 are compiled** by a unit of
`build/units.json` (their include closures resolved as above); the 7 others are `src/fallout/ai/creature.h`,
`actor_rtti_actor.h`, `combat/projectile_types_FlameProjectile.h`, `combat/projectile_types_Projectile.h` (no unit
includes them) and three variant units `units.json` does not list (`tesconditionfunctions_o2_variant.cpp`,
`staging/blk_00e40000_o2_decl_variant.cpp`, `staging/blk_00e40000_o2_fpfast_variant.cpp`). **260 of the 2,988 units**
compile at least one touched file.

### Checks

- **The asserts are live.** Every variant of `FNV_STATIC_ASSERT` (54 definitions; `include/layout_support.h:7`
  `typedef char FNV_JOIN(fnv_static_assert_, __LINE__)[(condition) ? 1 : -1]`, one `FNVAssert<(cond) ? 1 : 0>`) is a
  compile-time check: once a class grows, F and G fail to compile at their line. They are a net for the copies
  that carry them (A's 19 asserted copies, E), not for B, C, D, which carry none.
- **No generator in the clone.** The headers say "PC corrections are in generate_headers.py" and "Private
  declaration copy; original: relay_work/queue/..."; `fnv_decomp/tools/` holds only `build_and_match.py`,
  `compare.py`, `compare_builds.py`, `function_spans.py`, `msvc.py`. The 26 copies are edited by hand, one by one.
- **Renames by macro.** `#define` of a family name: 3, all `PlayerCharacter` (`src/fallout/ai/character_decls.h:5`,
  `character_decls_rtti_character.h:5` -> `PlayerCharacter_ActorHeader` around `#include "Actor.h"`;
  `src/fallout/ai/sandboxpackage_idle.h:9` -> `SandboxSharedPlayerCharacter`); the declarations they rename are in
  the scan under their literal name. `typedef` or `using` to a family name: 0.

Final counts after the review (supersede the G1 note where they differ): stand-ins placed by number 422 (two G1 rows withdrawn as false positives: `KwHi`, `LoaderClientFB6`), of which 12 marked CHECK; files to touch 248 (241 compiled); units compiling an edited file 256.

### The lists

counts: REAL ADAPTS 58, REAL BELOW-0x68 7, REAL BY-NUMBER 62, REAL NO-LAYOUT 700, REAL REFR-DATA 26, REAL REFR-PARTIAL 4, STANDIN BELOW-0x68 1479, STANDIN BY-NUMBER 407, STANDIN BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) 12, STANDIN UNRESOLVED 3, VIEW ADAPTS 26, VIEW BELOW-0x68 10, VIEW BY-NUMBER 31, VIEW NO-LAYOUT 868

size asserts of the family: 65 in 62 files; offsetof asserts at or past 0x68: 1600 in 44 files

files the change must touch (a TESObjectREFR with data, a layout placed by number reaching 0x68, or an assert): 248

#### A. TESObjectREFR declarations with data members (30)

| path:line | the code | classification | why |
|---|---|---|---|
| include/TESObjectREFR.h:12 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 106 |
| include/TESObjectREFR_decl_grenadeprojectile.h:13 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 107 |
| include/TESObjectREFR_decl_middlehighprocess.h:13 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 110 |
| src/fallout/ai/actor_magic_refr.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout/ai/actor_refr.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 99 |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout/ai/highprocess_actor.h:56 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; no size assert |
| src/fallout/ai/lowprocess_TESObjectREFR.h:14 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 124 |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 101 |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:9 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 96 |
| src/fallout/interface/menus/mapmenu_decls.h:305 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x70; no size assert |
| src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:307 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x70; no size assert |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 97 |
| src/fallout_shared/bgsperk_worker.h:354 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; asserts 0x68 at line 362 |
| src/fallout_shared/medialocationcontroller_update_decls.h:187 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; asserts 0x68 at line 241 |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:188 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; asserts 0x68 at line 242 |
| src/fallout_shared/packagelocation_reference.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 97 |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 97 |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout_shared/tescontainer.cpp:1056 | `class TESObjectREFR` | REFR-DATA | 25 data members, ends at 0x68; no size assert |
| src/fallout_shared/tesdatahandler_forms.h:507 | `class TESObjectREFR : public TESForm` | REFR-DATA | 2 data members, ends at None; no size assert |
| src/fallout_shared/tesnpc_pc_decls.h:180 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x64; no size assert |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x64; no size assert |
| src/statsmenu_TESObjectREFR.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 98 |
| src/fallout/ai/combat/combatstate.cpp:11130 | `class TESObjectREFR` | REFR-PARTIAL | 1 data members, ends at 0x4; no size assert |
| src/fallout_shared/pathfinding/pathmanager_decls.h:107 | `class TESObjectREFR` | REFR-PARTIAL | 2 data members, ends at 0x8; no size assert |
| src/fallout_shared/tesobjectrefr_decls.h:51 | `class TESObjectREFR` | REFR-PARTIAL | 2 data members, ends at 0x40; no size assert |
| src/staging/blk_00940000_od.cpp:231 | `struct TESObjectREFR` | REFR-PARTIAL | 1 data members, ends at 0x4; no size assert |

#### B. Real-name derived declarations placed by number (62)

| path:line | the code | classification | why |
|---|---|---|---|
| src/bsaudio/bsaudio_player_decls.h:14 | `class PlayerCharacter` | BY-NUMBER | 6 members at or past 0x68, first +0x64a at line 169 `bool previousThirdPerson;`; none |
| src/fallout/ai/actor.cpp:40935 | `struct Creature` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 40939 `ActorValuesStub actorValues;`; none |
| src/fallout/ai/actor.cpp:47385 | `struct Projectile : public TESObjectREFR` | BY-NUMBER | 2 members at or past 0x68, first +0xa8 at line 47389 `unka8;`; base chain ends at a TESObjectREFR without data (src/fallout/ai/actor.cpp:26159) |
| src/fallout/ai/actor.cpp:62812 | `struct Actor` | BY-NUMBER | 45 members at or past 0x68, first +0x68 at line 63029 `unsigned int unk68;`; none |
| src/fallout/ai/actor.cpp:114554 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 114583 `Controller* m_pkController;`; none |
| src/fallout/ai/actor_rtm_variant.cpp:477 | `struct Actor` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 784 `Process* pProcess;`; none |
| src/fallout/ai/actorpackage.cpp:198 | `class PlayerCharacter` | BY-NUMBER | 2 members at or past 0x68, first +0x208 at line 201 `unsigned char m_padding208[0x208];`; none |
| src/fallout/ai/character_packet.h:4 | `class Character` | BY-NUMBER | 1 members at or past 0x68, first +0x1c1 at line 8 `bool m_bActorGuard;`; none |
| src/fallout/ai/combat/beamprojectile.cpp:12 | `struct Projectile` | BY-NUMBER | 1 members at or past 0x68, first +0x120 at line 14 `NiPointer m_actorCause; // +0x120`; none |
| src/fallout/ai/combat/missileprojectile_o2_variant_od_oy_noo2_variant.cpp:1065 | `struct Actor` | BY-NUMBER | 67 members at or past 0x68, first +0x68 at line 1268 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:1285 | `struct Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1288 `ActorSubObj m_a4;`; none |
| src/fallout/ai/combat/projectile.cpp:11759 | `struct Actor : Virtuals` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 11786 `int unk68;`; none |
| src/fallout/ai/combat/projectile_decls.h:43 | `class MobileObject : public TESForm, public TESChildCell` | BY-NUMBER | 2 members at or past 0x68, first +0x68 at line 49 `unsigned int word68;`; none |
| src/fallout/ai/combat/projectile_decls.h:91 | `class Projectile : public MobileObject` | BY-NUMBER | 16 members at or past 0x68, first +0x88 at line 99 `BSSimpleList<InventoryStackRecord*> list;`; none |
| src/fallout/ai/combat/vats_decls.h:29 | `class PlayerCharacter` | BY-NUMBER | 2 members at or past 0x68, first +0xe18 at line 33 `float fVATSTimer;`; none |
| src/fallout/ai/creature.h:21 | `class Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 26 `void* pAnimData;`; none |
| src/fallout/ai/creature_decls.h:240 | `class Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 246 `CreatureProcessAccess* pAnimData;`; none |
| src/fallout/ai/creature_decls.h:254 | `class Creature : public Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x1b5 at line 261 `char _pdbpad_1b5[3];`; none |
| src/fallout/ai/falloutcharacterprogression.cpp:52 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 56 `ActorValueOwner avOwner;`; none |
| src/fallout/ai/highprocess_rtti_variant.cpp:171 | `struct Actor` | BY-NUMBER | 74 members at or past 0x68, first +0x68 at line 459 `unsigned int unk68;`; none |
| src/fallout/ai/middlehighprocess_iso_variant.cpp:1942 | `struct Actor` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 2232 `int unk68;`; none |
| src/fallout/ai/playercharacter_o2_variant_od_oy_noo2_variant.cpp:1449 | `struct Projectile` | BY-NUMBER | 52 members at or past 0x68, first +0x7c at line 1454 `int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;`; none |
| src/fallout/audio/falloutaudio_decls.h:179 | `class PlayerCharacter` | BY-NUMBER | 4 members at or past 0x68, first +0x5f9 at line 309 `bool regionSoundsEnabled;`; none |
| src/fallout/interface/fopipboymanager_decls.h:177 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 181 `ActorValueOwner actorValues;`; none |
| src/fallout/interface/fopipboymanager_decls_decl_fopipboymanager.h:178 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 182 `ActorValueOwner actorValues;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:2611 | `struct Actor : Reference` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 2638 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:1773 | `struct Actor : Reference` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 1800 `int unk68;`; none |
| src/fallout/interface/menus/dialogmenu_runtime.h:195 | `class MobileObject` | BY-NUMBER | 1 members at or past 0x68, first +0x7c at line 495 `bool bDialogueSelected;`; none |
| src/fallout/interface/menus/dialogmenu_runtime.h:914 | `class PlayerCharacter : public MobileObject` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 917 `unsigned char layoutPadding80[0x24];`; none |
| src/fallout/interface/menus/inventorymenu_decls.h:212 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 216 `ActorValueOwner actorValueOwner;`; none |
| src/fallout/interface/menus/inventorymenu_decls_decl_inventorymenu.h:216 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 220 `ActorValueOwner actorValueOwner;`; none |
| src/fallout/interface/menus/inventorymenu_decls_rtti_variant.h:214 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 218 `ActorValueOwner actorValueOwner;`; none |
| src/fallout/magic/concussioneffect_decls.h:39 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 262 `ActorSecondSubobject second;`; none |
| src/fallout/magic/magicballprojectile.cpp:1125 | `class TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0xb0 at line 1255 `float fScale;`; no family base |
| src/fallout/magic/magicballprojectile.cpp:2147 | `struct Projectile` | BY-NUMBER | 19 members at or past 0x68, first +0x68 at line 2370 `int unk68;`; none |
| src/fallout/magic/magicballprojectile.cpp:4804 | `struct ContinuousBeamProjectile` | BY-NUMBER | 20 members at or past 0x68, first +0x68 at line 5028 `int unkp_068;`; none |
| src/fallout/magic/magicballprojectile.cpp:8233 | `class MobileObject` | BY-NUMBER | 19 members at or past 0x68, first +0x68 at line 8265 `unsigned int unk68;`; none |
| src/fallout/magic/magicboltprojectile.cpp:1668 | `class MagicProjectile : public TESObjectREFR` | BY-NUMBER | 21 members at or past 0x68, first +0x68 at line 1696 `int unk68;`; base chain ends at a TESObjectREFR without data (src/fallout/magic/magicboltprojectile.cpp:1502) |
| src/fallout/magic/magicfogprojectile.cpp:96 | `struct MagicFogProjectile` | BY-NUMBER | 1 members at or past 0x68, first +0xc8 at line 103 `}* pActiveTargetList;`; none |
| src/fallout/magic/magicfogprojectile.cpp:346 | `struct Projectile` | BY-NUMBER | 26 members at or past 0x68, first +0x68 at line 487 `int unk68;`; none |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:3314 | `struct Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 3538 `Scene* scene;`; none |
| src/fallout/magic/magictarget_decls.h:202 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 206 `ActorValueOwner actorValues;`; none |
| src/fallout/magic/summoncreatureeffect.cpp:216 | `struct Actor` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 244 `int unk68;`; none |
| src/fallout/magic/valuemodifiereffect_decls.h:23 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 265 `ActorValueOwner avOwner;`; none |
| src/fallout/magic/valuemodifiereffect_decls.h:332 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0x94 at line 336 `MagicTarget target;`; none |
| src/fallout/misc/taskqueueinterface_decls.h:285 | `class Actor : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0xc0 at line 383 `Actor* pKillerEntry;`; base chain ends at a TESObjectREFR without data (src/fallout/misc/taskqueueinterface_decls.h:171) |
| src/fallout/misc/taskqueueinterface_decls.h:774 | `class Creature` | BY-NUMBER | 4 members at or past 0x68, first +0x1b3 at line 780 `bool bRagDoll;`; none |
| src/fallout_shared/bgsterminal_decls.h:296 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0x5e4 at line 300 `BSSimpleList<BGSNote*> notes;`; none |
| src/fallout_shared/tesactorbasedata.cpp:716 | `struct Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 719 `ActorSub sub;`; none |
| src/fallout_shared/tesobjectbook.cpp:715 | `class Actor` | BY-NUMBER | 445 members at or past 0x68, first +0x68 at line 744 `unsigned int unk068;`; none |
| src/fallout_shared/tesobjectdoor_decls.h:733 | `class PlayerCharacter : public Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x1ec at line 737 `unsigned int activationState;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesobjectdoor_decls.h:249) |
| src/fallout_shared/tesobjectdoor_decls_decl_tesobjectdoor.h:733 | `class PlayerCharacter : public Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x1ec at line 737 `unsigned int activationState;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesobjectdoor_decls_decl_tesobjectdoor.h:249) |
| src/fallout_shared/tesobjectrefr.cpp:48208 | `class MobileObject : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x84 at line 48212 `unk78, unk7C, unk80, unk84;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48216 | `class Character : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48225 `unk1A0, unk1A4, unk1A8, unk1AC, unk1B0, unk1B4, unk1B8, unk1BC, unk1C0, unk1C4;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesscriptfunctions.cpp:47528 | `struct Projectile {` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 47604 `unsigned int unk68;`; none |
| src/havok/physics/dynamics/world/util/hkpworldoperationutil.cpp:4030 | `struct Actor` | BY-NUMBER | 33 members at or past 0x68, first +0x68 at line 4058 `int unk68;`; none |
| src/staging/blk_00860000_od.cpp:6369 | `struct Actor` | BY-NUMBER | 110 members at or past 0x68, first +0x68 at line 6705 `Process* process;`; none |
| src/staging/blk_008c0000_od.cpp:4421 | `struct ArrowProjectile` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 4565 `int unk68;`; none |
| src/staging/blk_008c0000_od.cpp:5478 | `class MobileObject : public CreatureRefr` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 5481 `unsigned int unk68;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:3363 | `struct ArrowProjectile` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 3507 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:8290 | `class Projectile : public FUN_004f15a0::TESForm, public hk9AAF::TESChildCell` | BY-NUMBER | 6 members at or past 0x68, first +0x78 at line 8296 `int unk4C, unk50, unk54, unk58, unk5C, unk60, unk64, unk68, unk6C, unk70, unk74, unk78;`; none |
| src/staging/blk_009a0000_od.cpp:8306 | `class ContinuousBeamProjectile : public FUN_009bbc70::Projectile` | BY-NUMBER | 1 members at or past 0x68, first +0x150 at line 8312 `NiPointer<AnimIdle> m_spUnk150;`; none |

#### C. Views (classes derived from the family in their file) placed by number (31)

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:65564 | `struct ActorStub` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 65858 `MiddleObj* unk68;`; none |
| src/fallout/ai/actor.cpp:66174 | `struct ResetActor` | BY-NUMBER | 70 members at or past 0x68, first +0x68 at line 66437 `ResetProcess* process;`; none |
| src/fallout/ai/actor.cpp:69178 | `struct ActorStub` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 69328 `ProcStub* unk68;`; none |
| src/fallout/ai/actor.cpp:69409 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 69679 `int unk68;`; none |
| src/fallout/ai/actor.cpp:76781 | `struct MatchActor` | BY-NUMBER | 105 members at or past 0x68, first +0x68 at line 77060 `MatchProc* process;`; none |
| src/fallout/ai/actor.cpp:99174 | `struct UpdateActor` | BY-NUMBER | 71 members at or past 0x68, first +0x68 at line 99413 `unsigned int unk68;`; none |
| src/fallout/ai/actor.cpp:105349 | `class ActorStandIn` | BY-NUMBER | 4 members at or past 0x68, first +0x6c at line 105626 `int unk60, unk64, unk68, unk6C;`; none |
| src/fallout/ai/actor.cpp:109158 | `class MatchActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 109379 `MatchProcess* process;`; none |
| src/fallout/ai/actor.cpp:117373 | `class TargetActor : public MobileObject, public MagicCaster` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 117400 `bool m_bHasUpdated;`; none |
| src/fallout/ai/combat/explosion.cpp:2076 | `struct OwnerW7 : MobileObject` | BY-NUMBER | 24 members at or past 0x68, first +0x68 at line 2103 `int f68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:1493 | `struct OwnerW7 : MobileObject` | BY-NUMBER | 24 members at or past 0x68, first +0x68 at line 1520 `int f68;`; none |
| src/fallout/ai/combat/projectile.cpp:12177 | `class FUN_009bc470 : public MobileObject` | BY-NUMBER | 16 members at or past 0x68, first +0x88 at line 12181 `BSSimpleListEx<InventoryStackRecord*> list;`; none |
| src/fallout/ai/playercharacter.cpp:12188 | `struct PlayerCharacterStandin` | BY-NUMBER | 881 members at or past 0x68, first +0x68 at line 12216 `int unk0068;`; none |
| src/fallout/magic/chameleoneffect.cpp:555 | `struct FUN_0080b0c0_arg : Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 582 `int unk68;`; none |
| src/fallout/magic/invisibilityeffect.cpp:1049 | `struct ActorData : Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1076 `int unk68;`; none |
| src/fallout/magic/magicprojectile.cpp:1360 | `struct FUN_0081dbb0 : MobileObject` | BY-NUMBER | 2 members at or past 0x68, first +0x90 at line 1362 `float unk88, unk8c, unk90;`; none |
| src/fallout/misc/saveload/bgssaveloadinitialdata.cpp:483 | `struct FUN_009abf30 : TESObjectREFR` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 511 `unsigned int unk68;`; base chain ends at a TESObjectREFR without data (src/fallout/misc/saveload/bgssaveloadinitialdata_packet.h:216) |
| src/fallout_shared/animation.cpp:6487 | `struct BlendActor` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 6579 `int unk68;`; none |
| src/fallout_shared/tesdatahandler.cpp:6186 | `class FUN_008d1d30 : public TESObjectREFR` | BY-NUMBER | 88 members at or past 0x68, first +0x68 at line 6190 `int unk068;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesdatahandler_forms.h:507) |
| src/fallout_shared/tesdatahandler.cpp:6279 | `class CreatureRef : public TESObjectREFR` | BY-NUMBER | 86 members at or past 0x68, first +0x68 at line 6283 `int unk068;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesdatahandler_forms.h:507) |
| src/fallout_shared/tesdatahandler.cpp:7316 | `struct CreatureRef : RefView` | BY-NUMBER | 86 members at or past 0x68, first +0x68 at line 7344 `int unk068;`; none |
| src/fallout_shared/tesobjectrefr.cpp:48229 | `class FUN_008d4500 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48238 `unk1A0, unk1A4, unk1A8, unk1AC, unk1B0, unk1B4, unk1B8, unk1BC;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48242 | `class FUN_009b7a50 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48249 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154, unk158, unk15C;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48253 | `class FUN_009b3fa0 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48260 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48264 | `class FUN_00978fd0 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48271 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48275 | `class FUN_009b3160 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48282 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48286 | `class FUN_009aaff0 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48293 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesscriptfunctions.cpp:27265 | `struct ReferenceView : TESObjectREFR {` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 27310 `unsigned int field_68;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesscriptfunctions.cpp:77) |
| src/fallout_shared/tesscriptfunctions.cpp:31849 | `struct CommandActorBody : Actor {` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 31875 `unsigned int unk68;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesscriptfunctions.cpp:77) |
| src/fallout_shared/tesscriptfunctions.cpp:45104 | `struct ActorView : public Actor {` | BY-NUMBER | 3 members at or past 0x68, first +0x80 at line 45108 `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;`; none |
| src/staging/blk_00960000_od.cpp:3566 | `class EffectOwner : public TESObjectREFR` | BY-NUMBER | 356 members at or past 0x68, first +0x68 at line 3594 `int unk068;`; base chain ends at a TESObjectREFR without data (src/staging/blk_00960000_od.cpp:3434) |

#### D. Stand-ins (no family base; name, field-name or process-pointer evidence) placed by number (422)

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:4245 | `struct Target_00888ac0` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4248 `DummyProcess_00888ac0* pProcess;`; none |
| src/fallout/ai/actor.cpp:4873 | `struct _ActorAVO` | BY-NUMBER | 1 members at or past 0x68, first +0xa8 at line 4882 `} actorValues;`; none |
| src/fallout/ai/actor.cpp:14541 | `struct Actor_008be180` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 14544 `Process_008be180* pProcess;`; none |
| src/fallout/ai/actor.cpp:18969 | `struct FUN_0087d4a0 : public BMobile_S, public BCaster_S, public FUN_00822a40, public BAVOwner_S, public FU...` | BY-NUMBER | 4 members at or past 0x68, first +0xac at line 18971 `char padAC[0x24];`; none |
| src/fallout/ai/actor.cpp:28452 | `struct ActorP_S` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 28455 `Process_S* m_pBaseProcess;`; none |
| src/fallout/ai/actor.cpp:49931 | `struct RefrStand` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 50261 `int unk68;`; none |
| src/fallout/ai/actor.cpp:50557 | `struct ActorBase1130` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 50887 `Proc1130* process;`; none |
| src/fallout/ai/actor.cpp:51505 | `struct MoveActor : ActorMoveV` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 51532 `ProcessMove* process;`; none |
| src/fallout/ai/actor.cpp:52192 | `struct AgentActor` | BY-NUMBER | 83 members at or past 0x68, first +0x68 at line 52406 `Proc* process;`; none |
| src/fallout/ai/actor.cpp:53515 | `struct TransitionActor` | BY-NUMBER | 84 members at or past 0x68, first +0x68 at line 53817 `TransitionProcess* process;`; none |
| src/fallout/ai/actor.cpp:54372 | `struct ActS : RefS` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 54400 `ProcS* process;`; none |
| src/fallout/ai/actor.cpp:55525 | `struct ActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 55767 `ProcVT* process;`; none |
| src/fallout/ai/actor.cpp:56138 | `struct Actor88` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 56352 `int unk068;`; none |
| src/fallout/ai/actor.cpp:56763 | `class B88B5A0Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 56792 `int unk68;`; none |
| src/fallout/ai/actor.cpp:58865 | `struct SActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 59159 `SProcess* process;`; none |
| src/fallout/ai/actor.cpp:60230 | `struct Pawn` | BY-NUMBER | 43 members at or past 0x68, first +0x68 at line 60379 `Process* process;`; none |
| src/fallout/ai/actor.cpp:60648 | `struct Actor8` | BY-NUMBER | 35 members at or past 0x68, first +0x68 at line 60976 `Proc8* unk68;`; none |
| src/fallout/ai/actor.cpp:61148 | `struct FUN_00894d90_cls` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 61477 `void* m_pBaseProcess;`; none |
| src/fallout/ai/actor.cpp:61895 | `struct ActorReader` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 62223 `void* process;`; none |
| src/fallout/ai/actor.cpp:68004 | `struct AHActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 68033 `AHMiddle* pMiddle;`; none |
| src/fallout/ai/actor.cpp:68292 | `struct SelectingActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 68320 `TargetProcess* process;`; none |
| src/fallout/ai/actor.cpp:68801 | `struct CheckActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 68962 `CheckProcess* process;`; none |
| src/fallout/ai/actor.cpp:70897 | `class Actor8A7` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 70930 `Process8A7* m_pkProcess;`; none |
| src/fallout/ai/actor.cpp:71625 | `struct ActorView` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 71919 `ProcessView* process;`; none |
| src/fallout/ai/actor.cpp:72357 | `struct ActorSave` | BY-NUMBER | 74 members at or past 0x68, first +0x68 at line 72385 `int unk068;`; none |
| src/fallout/ai/actor.cpp:72655 | `struct SaveActor` | BY-NUMBER | 83 members at or past 0x68, first +0x68 at line 72683 `int unk068;`; none |
| src/fallout/ai/actor.cpp:76023 | `struct CalcActor` | BY-NUMBER | 72 members at or past 0x68, first +0x68 at line 76172 `CalcProcess* process;`; none |
| src/fallout/ai/actor.cpp:77886 | `struct Act2170` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 78103 `Proc2170* process;`; none |
| src/fallout/ai/actor.cpp:78739 | `class TESObjectREFR8B3` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 78771 `int unk068;`; none |
| src/fallout/ai/actor.cpp:78948 | `struct ActorSoundView` | BY-NUMBER | 74 members at or past 0x68, first +0x68 at line 79115 `int unk068;`; none |
| src/fallout/ai/actor.cpp:79581 | `class C8B39D0Actor` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 79610 `int unk068;`; none |
| src/fallout/ai/actor.cpp:82368 | `struct AVActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 82396 `int unk068;`; none |
| src/fallout/ai/actor.cpp:82697 | `struct StatActorPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 82725 `StatEffect* effect;`; none |
| src/fallout/ai/actor.cpp:83185 | `class C8BA210Primary` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 83214 `C8BA210Process* m_pkProcess;`; none |
| src/fallout/ai/actor.cpp:84965 | `struct EventActor` | BY-NUMBER | 43 members at or past 0x68, first +0x68 at line 85293 `EventProcess* process;`; none |
| src/fallout/ai/actor.cpp:85977 | `struct PlayerView` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 86140 `ActorInterface* m_68;`; none |
| src/fallout/ai/actor.cpp:91389 | `struct Actor8d2800` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 91691 `Proc8d2800* pProcess;`; none |
| src/fallout/ai/actor.cpp:92426 | `struct FaceActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 92571 `FaceProcess* process;`; none |
| src/fallout/ai/actor.cpp:93341 | `struct ActorNodeLoader` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 93641 `ProcessNodes* process;`; none |
| src/fallout/ai/actor.cpp:97315 | `struct PickActor` | BY-NUMBER | 17 members at or past 0x68, first +0x68 at line 97643 `PickProcess* process;`; none |
| src/fallout/ai/actor.cpp:101239 | `struct Actor89` | BY-NUMBER | 72 members at or past 0x68, first +0x68 at line 101494 `Process89* process;`; none |
| src/fallout/ai/actor.cpp:102538 | `struct W20Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 102832 `W20Process* process;`; none |
| src/fallout/ai/actor.cpp:104218 | `struct Actor68` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 104221 `void* m_68;`; none |
| src/fallout/ai/actor.cpp:110065 | `struct Actor419` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 110209 `Process419* process;`; none |
| src/fallout/ai/actor.cpp:110474 | `class AlarmActorView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 110768 `int unk068;`; none |
| src/fallout/ai/actor.cpp:112200 | `class AHActor` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 112474 `AHProcess* m_pkProcess; // +0x68`; none |
| src/fallout/ai/actor.cpp:114375 | `struct xActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 114378 `xMid* m_68;`; none |
| src/fallout/ai/actor.cpp:115187 | `struct ActorStandIn008a` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 115216 `ProcStandIn008a* unk68;`; none |
| src/fallout/ai/actor.cpp:116225 | `struct ActorBase_8803a0` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 116253 `int unk68;`; none |
| src/fallout/ai/actor.cpp:116293 | `struct ActorPart_8803a0` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 116612 `int unk68;`; none |
| src/fallout/ai/actor.cpp:121952 | `struct ActorHitOwner` | BY-NUMBER | 6 members at or past 0x68, first +0x80 at line 121973 `int unk064, unk068, unk06c, unk070, unk074, unk078, unk07c, unk080;`; none |
| src/fallout/ai/actor.cpp:125411 | `struct ActorBaseStub` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 125439 `int unk68;`; none |
| src/fallout/ai/actor.cpp:126674 | `struct EActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 126918 `int unk68;`; none |
| src/fallout/ai/actor.cpp:127991 | `struct ZActor` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 128285 `ZProcess* process;`; none |
| src/fallout/ai/actor.cpp:129102 | `struct HActor : HAV4bc` | BY-NUMBER (base: slots) | 76 members at or past 0x68, first +0x68 at line 129129 `HProcess* process68;`; unresolved:HSlots |
| src/fallout/ai/actor.cpp:130420 | `struct LimbActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 130582 `unsigned int unk68;`; none |
| src/fallout/ai/actor.cpp:131157 | `struct SelActor` | BY-NUMBER | 819 members at or past 0x68, first +0x68 at line 131360 `int unk068;`; none |
| src/fallout/ai/actor.cpp:133487 | `struct ActorUpdateActor` | BY-NUMBER | 80 members at or past 0x68, first +0x68 at line 133790 `ActorUpdateProcess* pProcess;`; none |
| src/fallout/ai/actor.cpp:139034 | `struct ActorView` | BY-NUMBER | 42 members at or past 0x68, first +0x68 at line 139196 `ProcessView* process;`; none |
| src/fallout/ai/actor.cpp:140522 | `struct MRef` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 140823 `MProc* unk68;`; none |
| src/fallout/ai/actor.cpp:143498 | `struct MovePlayer454` | BY-NUMBER | 104 members at or past 0x68, first +0x68 at line 143526 `int unk068;`; none |
| src/fallout/ai/actor.cpp:144345 | `class CharacterPackageActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 144563 `CharacterPackageProcess* pProc68;`; none |
| src/fallout/ai/actor.cpp:146957 | `struct AttackActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 147285 `AttackProcess* process;`; none |
| src/fallout/ai/actor.cpp:148468 | `struct KillActor` | BY-NUMBER | 72 members at or past 0x68, first +0x68 at line 148496 `void* m_pBaseProcess;`; none |
| src/fallout/ai/actor.cpp:150283 | `struct EffectAddedOwnerView` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 150311 `EffectAddedProcessView* pProcess;`; none |
| src/fallout/ai/actor_magic.cpp:1361 | `class B8C4890Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 1390 `B8C4890Process* m_pkProcess;`; none |
| src/fallout/ai/actor_magic.cpp:1427 | `struct TargetActorS` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 1455 `int unk68;`; none |
| src/fallout/ai/actor_magic.cpp:3067 | `struct XHost17 : public XHostVtbl17` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 3096 `XProc17* m_pBaseProcess;`; none |
| src/fallout/ai/actor_magic.cpp:3998 | `class Actor8C1` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 4124 `int unk68;`; none |
| src/fallout/ai/actor_magic.cpp:4887 | `struct Actor8c37` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 5012 `Holder8c37 m_kHolder;`; none |
| src/fallout/ai/actor_magic.cpp:5211 | `struct Actor8c39` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 5214 `Holder8c39 m_kHolder;`; none |
| src/fallout/ai/actor_magic.cpp:5653 | `struct Actor5890 : Slots216` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 5657 `Caster5890 caster;`; none |
| src/fallout/ai/actor_magic.cpp:5756 | `struct ActorRefStandIn` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 5799 `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;`; none |
| src/fallout/ai/actor_magic.cpp:5878 | `struct ActorBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 6122 `int unk68;`; none |
| src/fallout/ai/actor_magic.cpp:6971 | `struct SightActor` | BY-NUMBER | 49 members at or past 0x68, first +0x68 at line 7300 `SightProcess* process;`; none |
| src/fallout/ai/actor_magic.cpp:7547 | `class RefBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 7792 `int unk68;`; none |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:1023 | `class RefT8` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1241 `AVOwnerT8 m_kAVOwner;`; none |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4178 | `class RefC7` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4377 `ProcessC7* m_pkProcess;`; none |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4381 | `class ActorC7 : public RefC7` | BY-NUMBER | 3 members at or past 0x68, first +0x6c at line 4390 `char m_acPad2[0xac - 0x6c];`; none |
| src/fallout/ai/backuppackage.cpp:664 | `struct ActorBase897` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 692 `int unk68;`; none |
| src/fallout/ai/character.cpp:2955 | `struct ActorBF : SlotsBF<26, ActorBF0>` | BY-NUMBER (base: slots) | 1 members at or past 0x68, first +0x68 at line 2959 `OtherBF* other;`; unresolved:SlotsBF |
| src/fallout/ai/character.cpp:3678 | `struct RefStandin : public FormStandin, public ChildCellStandin` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 3699 `int unk68;`; none |
| src/fallout/ai/combat/combatgroup.cpp:6294 | `struct ActorMergeData` | BY-NUMBER | 53 members at or past 0x68, first +0x68 at line 6318 `unsigned int unk068;`; none |
| src/fallout/ai/combat/combatgroup_iso_variant.cpp:4373 | `struct ActorMergeData` | BY-NUMBER | 53 members at or past 0x68, first +0x68 at line 4397 `unsigned int unk068;`; none |
| src/fallout/ai/combat/combatmanager.cpp:2996 | `struct ThreatActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3024 `int unk68;`; none |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:1074 | `struct ActorA` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1224 `int m_68;`; none |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:2609 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 2734 `AVOwner avOwner;`; none |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:6325 | `struct Actor_9cf` | BY-NUMBER | 3 members at or past 0x68, first +0x80 at line 6472 `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;`; none |
| src/fallout/ai/combat/combatstate.cpp:8996 | `struct CS_Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 9024 `int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:647 | `struct MobileObject_9b22c0` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 675 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:1185 | `struct MobileObjectBase` | BY-NUMBER | 2 members at or past 0x68, first +0x7c at line 1191 `unsigned int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;`; none |
| src/fallout/ai/combat/explosion.cpp:1434 | `struct Explosion_9b25b0 : ExplosionBase` | BY-NUMBER | 30 members at or past 0x68, first +0x68 at line 1461 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:2664 | `struct RefX` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 2817 `HighProcess* process;`; none |
| src/fallout/ai/combat/explosion.cpp:3153 | `struct DRRef : DRRefPrimary, DRRefSecondary` | BY-NUMBER | 14 members at or past 0x68, first +0x68 at line 3174 `int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:3306 | `class ExplosionSave` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3335 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:482 | `struct MobileObject_9b22c0` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 510 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:912 | `struct MobileObjectBase` | BY-NUMBER | 2 members at or past 0x68, first +0x7c at line 918 `unsigned int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:1145 | `struct Explosion_9b25b0 : ExplosionBase` | BY-NUMBER | 30 members at or past 0x68, first +0x68 at line 1172 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:2057 | `struct RefX` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 2210 `HighProcess* process;`; none |
| src/fallout/ai/combat/flameprojectile.cpp:711 | `class Projectile9B3` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 740 `int unk68;`; none |
| src/fallout/ai/combat/grenadeprojectile.cpp:1362 | `struct ImpactProjectile : Ref` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1415 `int unk068;`; none |
| src/fallout/ai/combat/grenadeprojectile_decl_variant.cpp:1192 | `struct ImpactProjectile : Ref` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1245 `int unk068;`; none |
| src/fallout/ai/combat/grenadeprojectile_o2_variant_od_oy_noo2_variant.cpp:103 | `class PlayerCharacter9B4` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 132 `unsigned int unk68;`; none |
| src/fallout/ai/combat/grenadeprojectile_o2_variant_od_oy_noo2_variant.cpp:247 | `class Actor9B4` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 392 `unsigned int unk68;`; none |
| src/fallout/ai/combat/hitdata.cpp:680 | `struct ActorCore` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 843 `int unk68;`; none |
| src/fallout/ai/combat/hitdata_o2_variant_od_oy_noo2_variant.cpp:334 | `class Ref9B6` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 581 `unsigned int unk68;`; none |
| src/fallout/ai/combat/missileprojectile.cpp:1455 | `struct UpdateProjectile` | BY-NUMBER | 43 members at or past 0x68, first +0x68 at line 1608 `unsigned int unk068;`; none |
| src/fallout/ai/combat/missileprojectile.cpp:2344 | `struct MissileActor` | BY-NUMBER | 46 members at or past 0x68, first +0x68 at line 2541 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:3268 | `struct ProjectileView : VirtualObject` | BY-NUMBER | 50 members at or past 0x68, first +0x68 at line 3295 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:4400 | `struct Mob9c` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4555 `BaseProcess9c* process;`; none |
| src/fallout/ai/combat/projectile.cpp:4659 | `struct Owner_9c4a40` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4687 `BaseProcess_9c4a40* process;`; none |
| src/fallout/ai/combat/projectile.cpp:5006 | `struct PrjActor : PrjRef` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 5033 `int unk068;`; none |
| src/fallout/ai/combat/projectile.cpp:5136 | `struct PrjMobile : PrjFormBase, PrjChildCell` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 5157 `int iUnk68;`; none |
| src/fallout/ai/combat/projectile.cpp:7536 | `struct ProjectileHit` | BY-NUMBER | 37 members at or past 0x68, first +0x68 at line 7757 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:8690 | `struct ZProjectile : ZObject` | BY-NUMBER | 30 members at or past 0x68, first +0x68 at line 8717 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:10103 | `class PVProjectile` | BY-NUMBER | 59 members at or past 0x68, first +0x68 at line 10332 `int unk068;`; none |
| src/fallout/ai/combat/projectile.cpp:10668 | `struct Projectile9b34` | BY-NUMBER | 3 members at or past 0x68, first +0x88 at line 10874 `List9b34 m_kImpacts;`; none |
| src/fallout/ai/combat/projectile.cpp:11064 | `struct Projectile9c58` | BY-NUMBER | 13 members at or past 0x68, first +0x88 at line 11262 `ItemList9c58 m_kChanges;`; none |
| src/fallout/ai/combat/projectile_o2_variant_od_oy_noo2_variant.cpp:155 | `class RefPB` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 361 `AVOwnerPB m_kAVOwner;`; none |
| src/fallout/ai/combat/projectile_o2_variant_od_oy_noo2_variant.cpp:1351 | `class RefP9` | BY-NUMBER | 1 members at or past 0x68, first +0x11c at line 1541 `CollSrcP9 m_kCollSrc;`; none |
| src/fallout/ai/combatcontroller.cpp:4602 | `struct UpdateActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4899 `UpdateActor* baseForm;`; none |
| src/fallout/ai/dialoguepackage.cpp:54 | `struct PC7d` | BY-NUMBER | 1 members at or past 0x68, first +0x208 at line 57 `void* f208;`; none |
| src/fallout/ai/dialoguepackage.cpp:924 | `struct Player114` | BY-NUMBER | 105 members at or past 0x68, first +0x68 at line 952 `unsigned int unk68;`; none |
| src/fallout/ai/highprocess.cpp:12316 | `class C8D8A20Projectile` | BY-NUMBER | 116 members at or past 0x68, first +0x68 at line 12345 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:15239 | `struct RefX` | BY-NUMBER | 2 members at or past 0x68, first +0x7f at line 15405 `bool m_bActorStateFlag;`; none |
| src/fallout/ai/highprocess.cpp:25342 | `struct ActorGroupOwner` | BY-NUMBER | 143 members at or past 0x68, first +0x68 at line 25496 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:32289 | `struct FollowRef` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 32596 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:34253 | `struct Actor93` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 34397 `Process93* process;`; none |
| src/fallout/ai/highprocess.cpp:38489 | `struct ActorProxyFnv` | BY-NUMBER | 148 members at or past 0x68, first +0x68 at line 38817 `unsigned int unk_068;`; none |
| src/fallout/ai/highprocess.cpp:40214 | `struct Actor63` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 40504 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:43866 | `struct Actor104` | BY-NUMBER | 106 members at or past 0x68, first +0x68 at line 44033 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:53662 | `struct MoveActor` | BY-NUMBER | 126 members at or past 0x68, first +0x68 at line 54221 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:62820 | `struct PackageActor` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 63089 `bool bInDialogue;`; none |
| src/fallout/ai/highprocess_o2_variant_od_oy_noo2_variant.cpp:513 | `struct xActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 642 `xMiddle* m_68;`; none |
| src/fallout/ai/middlehighprocess.cpp:2731 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 2734 `AVOwnerIf avOwner;`; none |
| src/fallout/ai/middlehighprocess.cpp:13921 | `struct CFActor` | BY-NUMBER | 274 members at or past 0x68, first +0x68 at line 13979 `int unk068;`; none |
| src/fallout/ai/middlehighprocess.cpp:22122 | `struct ActorStand` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 22327 `int unk68;`; none |
| src/fallout/ai/middlehighprocess.cpp:30461 | `struct Ref92` | BY-NUMBER | 2 members at or past 0x68, first +0x194 at line 30589 `char pad194[0x190 - 4];`; none |
| src/fallout/ai/middlehighprocess.cpp:33563 | `struct Ref91` | BY-NUMBER | 2 members at or past 0x68, first +0xac at line 33566 `Ragdoll91* off0ac;`; none |
| src/fallout/ai/middlehighprocess.cpp:39474 | `struct Actor70` | BY-NUMBER | 69 members at or past 0x68, first +0x68 at line 40571 `int unk68;`; none |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:398 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 401 `AVOwnerIf avOwner;`; none |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:4668 | `struct CFActor` | BY-NUMBER | 274 members at or past 0x68, first +0x68 at line 4726 `int unk068;`; none |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:13183 | `struct Ref91` | BY-NUMBER | 2 members at or past 0x68, first +0xac at line 13186 `Ragdoll91* off0ac;`; none |
| src/fallout/ai/middlehighprocess_o2_variant_od_oy_noo2_variant.cpp:571 | `class PlayerL` | BY-NUMBER | 57 members at or past 0x68, first +0x68 at line 774 `unsigned int unk68;`; none |
| src/fallout/ai/mobileobject.cpp:7313 | `struct FUN_00932880_shell` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 7316 `TESResponse* m_pBaseProcess;`; none |
| src/fallout/ai/mobileobject.cpp:7915 | `struct FUN_0092ec40 : RefStub` | BY-NUMBER | 17 members at or past 0x68, first +0x68 at line 7917 `ProcessStub* m_pBaseProcess;`; none |
| src/fallout/ai/mobileobject.cpp:8823 | `struct ActorStandIn : RefStandIn` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 8994 `ProcessStandIn* unk68;`; none |
| src/fallout/ai/mobileobject.cpp:11557 | `struct Owner : OwnerBase` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 11584 `BaseProcess* m_pBaseProcess;`; none |
| src/fallout/ai/mobileobject.cpp:12086 | `class xActorD` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 12280 `xProc* m_pkProc;`; none |
| src/fallout/ai/mobileobject.cpp:12758 | `class MagicProjectileObject` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 12787 `MagicProjectileRef* unk68;`; none |
| src/fallout/ai/mobileobject.cpp:13332 | `struct ActorObject` | BY-NUMBER | 7 members at or past 0x68, first +0x68 at line 13543 `Process* process;`; none |
| src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp:217 | `struct xRef` | BY-NUMBER | 1 members at or past 0x68, first +0xa0 at line 337 `xPtr m_a0;`; none |
| src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp:1388 | `class Actor9BE` | BY-NUMBER | 38 members at or past 0x68, first +0x68 at line 1548 `Process9BE* m_pkProcess;`; none |
| src/fallout/ai/movement/actormover.cpp:6643 | `struct Actor884750` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 6671 `Process884750* m_pkProcess;`; none |
| src/fallout/ai/playercharacter.cpp:2836 | `struct ActorPrimaryX` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3156 `int unk68;`; none |
| src/fallout/ai/playercharacter.cpp:3529 | `struct MAVActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3859 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:3914 | `class PlayerPrimaryStub` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 4245 `int unk68;`; none |
| src/fallout/ai/playercharacter.cpp:5142 | `struct PlayerLike` | BY-NUMBER | 453 members at or past 0x68, first +0x68 at line 5472 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:7753 | `struct MatchPlayer` | BY-NUMBER | 874 members at or past 0x68, first +0x68 at line 7956 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:9159 | `struct TravelRef` | BY-NUMBER | 387 members at or past 0x68, first +0x68 at line 9440 `int unk68;`; none |
| src/fallout/ai/playercharacter.cpp:14084 | `struct AimPlayer : AimObject` | BY-NUMBER | 416 members at or past 0x68, first +0x68 at line 14163 `AimPlayerProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:16662 | `struct FUN_009481d0_Owner` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 16690 `WeapProcess* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:17265 | `struct PlayerX` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 17569 `ProcessX* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:18342 | `struct CameraPlayer` | BY-NUMBER | 481 members at or past 0x68, first +0x68 at line 18370 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:19002 | `struct Obj117` | BY-NUMBER | 862 members at or past 0x68, first +0x68 at line 19205 `Obj117* process;`; none |
| src/fallout/ai/playercharacter.cpp:22794 | `struct PlayerView` | BY-NUMBER | 835 members at or past 0x68, first +0x68 at line 22822 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:24676 | `struct PlayerCharacterByteField075c` | BY-NUMBER | 446 members at or past 0x68, first +0x68 at line 24704 `unsigned int unk0068;`; none |
| src/fallout/ai/playercharacter.cpp:25454 | `struct FUN_00950030_shell` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 25482 `FUN_00950030_proc* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:26457 | `class B50610Player` | BY-NUMBER | 382 members at or past 0x68, first +0x68 at line 26486 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:26944 | `struct FUN_00950660_shell` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 27062 `Proc950* pkProcess;`; none |
| src/fallout/ai/playercharacter.cpp:30165 | `struct PlayerView` | BY-NUMBER | 396 members at or past 0x68, first +0x68 at line 30368 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:31056 | `struct PlayerCharacterStandIn` | BY-NUMBER | 5 members at or past 0x68, first +0x206 at line 31059 `bool m_bPlayerFlag206;`; none |
| src/fallout/ai/playercharacter.cpp:31277 | `struct PlayerMarkerOwner` | BY-NUMBER | 421 members at or past 0x68, first +0x68 at line 31305 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:31882 | `class xActor` | BY-NUMBER | 8 members at or past 0x68, first +0x190 at line 32062 `xHigh* m_pkHigh;`; none |
| src/fallout/ai/playercharacter.cpp:32681 | `struct PlayerStub` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 32898 `ProcessStub* process;`; none |
| src/fallout/ai/playercharacter.cpp:33303 | `struct TransferOwner` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 33582 `TransferProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:36665 | `struct PlayerX` | BY-NUMBER | 119 members at or past 0x68, first +0x1fc at line 36668 `int i1fc;`; none |
| src/fallout/ai/playercharacter.cpp:38282 | `struct ResetPlayer` | BY-NUMBER | 390 members at or past 0x68, first +0x68 at line 38310 `unsigned unk68;`; none |
| src/fallout/ai/playercharacter.cpp:38898 | `struct PlayerCharacter_StandIn` | BY-NUMBER | 1 members at or past 0x68, first +0x94 at line 38901 `MagicTarget_StandIn magicTarget;`; none |
| src/fallout/ai/playercharacter.cpp:39035 | `struct StandinPlayer : public Base1, public MagicTargetStandin` | BY-NUMBER | 102 members at or past 0x68, first +0xa4 at line 39037 `int unkA4;`; none |
| src/fallout/ai/playercharacter.cpp:40194 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 40498 `xProcess* m_pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:40700 | `class C95DDC0Actor : public C95DDC0ActorBase` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 40729 `C95DDC0Process* m_pkProcess;`; none |
| src/fallout/ai/playercharacter.cpp:44358 | `class PerkCharacter` | BY-NUMBER | 520 members at or past 0x68, first +0x68 at line 44387 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:45881 | `struct PlayerView` | BY-NUMBER | 362 members at or past 0x68, first +0x68 at line 45909 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:46639 | `struct AimPlayer` | BY-NUMBER | 819 members at or past 0x68, first +0x68 at line 46667 `AimObject* process;`; none |
| src/fallout/ai/playercharacter.cpp:47821 | `struct PlayerNoteStub` | BY-NUMBER | 352 members at or past 0x68, first +0x68 at line 47849 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:50323 | `struct LightPlayer` | BY-NUMBER | 823 members at or past 0x68, first +0x68 at line 50351 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:51250 | `struct LocalPlayer` | BY-NUMBER | 105 members at or past 0x68, first +0x68 at line 51278 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:56502 | `struct RMPlayer` | BY-NUMBER | 470 members at or past 0x68, first +0x68 at line 56763 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:57846 | `struct Player` | BY-NUMBER | 515 members at or past 0x68, first +0x68 at line 57874 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:59241 | `struct InputPlayer : InputCharacter` | BY-NUMBER | 525 members at or past 0x68, first +0x68 at line 59296 `InputProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:60268 | `struct PlayerLoadView` | BY-NUMBER | 515 members at or past 0x68, first +0x68 at line 60296 `PlayerLoadProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:65208 | `class PlayerLoadStateQ` | BY-NUMBER | 308 members at or past 0x68, first +0x68 at line 65237 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:66460 | `struct PCStandin` | BY-NUMBER | 823 members at or past 0x68, first +0x68 at line 66488 `LoadProcessView* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:67907 | `struct ActorStandIn` | BY-NUMBER | 102 members at or past 0x68, first +0x68 at line 68155 `ProcStandIn* unk68;`; none |
| src/fallout/ai/playercharacter_gf_variant.cpp:91 | `struct ThisShell` | BY-NUMBER | 381 members at or past 0x68, first +0x68 at line 119 `int f_068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:2237 | `struct ActorPrimaryX` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 2557 `int unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:2863 | `struct MAVActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3193 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:3227 | `class PlayerPrimaryStub` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3558 `int unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:4346 | `struct PlayerLike` | BY-NUMBER | 453 members at or past 0x68, first +0x68 at line 4676 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:6569 | `struct TravelRef` | BY-NUMBER | 387 members at or past 0x68, first +0x68 at line 6850 `int unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:8259 | `struct AimPlayer : AimObject` | BY-NUMBER | 416 members at or past 0x68, first +0x68 at line 8338 `AimPlayerProcess* process;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:9689 | `struct FUN_009481d0_Owner` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 9717 `WeapProcess* pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:10593 | `struct PlayerCharacterByteField075c` | BY-NUMBER | 446 members at or past 0x68, first +0x68 at line 10621 `unsigned int unk0068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:11360 | `struct FUN_00950030_shell` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 11388 `FUN_00950030_proc* pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:12232 | `struct FUN_00950660_shell` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 12350 `Proc950* pkProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:13114 | `struct PlayerMarkerOwner` | BY-NUMBER | 421 members at or past 0x68, first +0x68 at line 13142 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:15292 | `struct PlayerX` | BY-NUMBER | 119 members at or past 0x68, first +0x1fc at line 15295 `int i1fc;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:16479 | `struct PlayerCharacter_StandIn` | BY-NUMBER | 1 members at or past 0x68, first +0x94 at line 16482 `MagicTarget_StandIn magicTarget;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:16572 | `struct StandinPlayer : public Base1, public MagicTargetStandin` | BY-NUMBER | 102 members at or past 0x68, first +0xa4 at line 16574 `int unkA4;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:17550 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 17854 `xProcess* m_pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:17957 | `class C95DDC0Actor : public C95DDC0ActorBase` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 17986 `C95DDC0Process* m_pkProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:20458 | `class PerkCharacter` | BY-NUMBER | 520 members at or past 0x68, first +0x68 at line 20487 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:21906 | `struct PlayerNoteStub` | BY-NUMBER | 352 members at or past 0x68, first +0x68 at line 21934 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:27169 | `struct RMPlayer` | BY-NUMBER | 470 members at or past 0x68, first +0x68 at line 27430 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:28657 | `struct InputPlayer : InputCharacter` | BY-NUMBER | 525 members at or past 0x68, first +0x68 at line 28712 `InputProcess* process;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:29377 | `struct PlayerLoadView` | BY-NUMBER | 515 members at or past 0x68, first +0x68 at line 29405 `PlayerLoadProcess* process;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:33682 | `struct PCStandin` | BY-NUMBER | 823 members at or past 0x68, first +0x68 at line 33710 `LoadProcessView* pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:34975 | `struct ActorStandIn` | BY-NUMBER | 102 members at or past 0x68, first +0x68 at line 35223 `ProcStandIn* unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:36305 | `struct PlayerSave` | BY-NUMBER | 551 members at or past 0x68, first +0x68 at line 36333 `unsigned int unk068;`; none |
| src/fallout/ai/processlists.cpp:5632 | `struct ProcActorStub` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 5872 `int unk68;`; none |
| src/fallout/ai/processlists.cpp:9433 | `struct ActorEntity` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 9635 `int field68;`; none |
| src/fallout/ai/processlists.cpp:16997 | `struct RefEx : Ref` | BY-NUMBER | 1 members at or past 0x68, first +0x82 at line 17000 `bool b82;`; none |
| src/fallout/dialogue/menutopic.cpp:1221 | `class MenuPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1225 `AvOwner actorValues;`; none |
| src/fallout/dialogue/menutopic_decls.h:43 | `class MenuTopicPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 47 `MenuTopicActorValueOwner actorValues;`; none |
| src/fallout/interface/interface.cpp:8120 | `struct DisplayPlayerPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 8175 `int unk68;`; none |
| src/fallout/interface/interface_rtti3_variant.cpp:3958 | `struct DisplayPlayerPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 4013 `int unk68;`; none |
| src/fallout/interface/interfacemanager.cpp:12326 | `struct AnimationPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 12354 `unsigned int unk68;`; none |
| src/fallout/interface/menus/blackjackmenu.cpp:3111 | `struct Player129` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3139 `int unk68;`; none |
| src/fallout/interface/menus/blackjackmenu_ctx_variant.cpp:1709 | `struct Player129` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1737 `int unk68;`; none |
| src/fallout/interface/menus/caravanmenu.cpp:20789 | `struct ActorView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 20817 `int unk068;`; none |
| src/fallout/interface/menus/caravanmenu.cpp:23365 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 23368 `xAVOwner m_av;`; none |
| src/fallout/interface/menus/chargenmenu.cpp:799 | `struct Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 827 `unsigned int unk68;`; none |
| src/fallout/interface/menus/chargenmenu.cpp:1342 | `struct SkillPlayer : PC7d` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1370 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:855 | `struct InteractionActor` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1272 `unsigned int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:2967 | `struct HealingActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3090 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:3249 | `struct ActorBase755d` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3516 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:254 | `struct InteractionActor` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 671 `unsigned int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:2084 | `struct HealingActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 2207 `int unk68;`; none |
| src/fallout/interface/menus/containermenu.cpp:1997 | `struct Actor_75e0b0` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2312 `int unk68;`; none |
| src/fallout/interface/menus/hackingmenu.cpp:3787 | `struct Player84` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3815 `int unk68;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:76 | `struct PlayerDummy` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 219 `AVOwner avOwner;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:4250 | `struct ActorStand` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 4278 `int unk68;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:5176 | `struct HealthActor : RefX` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 5203 `int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:5594 | `struct HudPlayerBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 5622 `int unk68;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:5749 | `struct RadPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 5777 `int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:7635 | `struct PlayerC` | BY-NUMBER | 2 members at or past 0x68, first +0x94 at line 7638 `FirstSrc m_94;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:8587 | `struct CompassRef` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 8905 `int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:10495 | `struct VATSCreateRefX` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 10716 `unsigned int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu_ctx2_variant.cpp:37 | `struct XPPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 65 `int unk68;`; none |
| src/fallout/interface/menus/levelupmenu.cpp:976 | `struct PlayerSkills` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1300 `int unk68;`; none |
| src/fallout/interface/menus/lockpickmenu.cpp:659 | `struct PlayerStandIn` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 662 `ActorValueOwnerStandIn kAVOwner;`; none |
| src/fallout/interface/menus/lockpickmenu.cpp:1627 | `class xPlayerL` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1631 `xAVOwner m_kAV;`; none |
| src/fallout/interface/menus/lockpickmenu.cpp:1843 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 2137 `bool m_20c;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:141 | `struct PC7d` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 144 `InnerV inner;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:295 | `struct Player_007927a0` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 298 `AVOwner_007927a0 avOwner;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:1437 | `struct SKPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1465 `int unk68;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:2763 | `struct InputPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2791 `int unk68;`; none |
| src/fallout/interface/menus/mapmenu.cpp:4302 | `struct Reference` | BY-NUMBER | 360 members at or past 0x68, first +0x68 at line 4505 `int unk068;`; none |
| src/fallout/interface/menus/racesexmenu.cpp:4704 | `struct FaceActor` | BY-NUMBER | 42 members at or past 0x68, first +0x68 at line 4732 `unsigned int unk068;`; none |
| src/fallout/interface/menus/racesexmenu.cpp:5067 | `struct SliderActor` | BY-NUMBER | 6 members at or past 0x68, first +0x7c at line 5072 `int unk60, unk64, unk68, unk6c, unk70, unk74, unk78, unk7c;`; none |
| src/fallout/interface/menus/racesexmenu.cpp:7473 | `class HCPlayer` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 7502 `int unk068;`; none |
| src/fallout/interface/menus/recipemenu.cpp:3423 | `struct ActorData` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3515 `int unk68;`; none |
| src/fallout/interface/menus/recipemenu.cpp:4186 | `struct RecipeStatsPlayerView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 4214 `int unk68;`; none |
| src/fallout/interface/menus/repairmenu.cpp:231 | `struct PlayerStub` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 262 `int unk68;`; none |
| src/fallout/interface/menus/repairservicesmenu.cpp:480 | `struct RSMActor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 483 `RSMExtraList kExtraList;`; none |
| src/fallout/interface/menus/roulettemenu.cpp:10048 | `struct PlayerForRoulette` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 10076 `int unk068;`; none |
| src/fallout/interface/menus/roulettemenu_ctx_variant.cpp:9476 | `struct PlayerForRoulette` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 9504 `int unk068;`; none |
| src/fallout/interface/menus/slotmachinemenu.cpp:987 | `struct Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1015 `int unk68;`; none |
| src/fallout/interface/menus/specialbookmenu.cpp:493 | `struct Player6440` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 521 `int unk68;`; none |
| src/fallout/interface/menus/specialbookmenu.cpp:1763 | `struct BookPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1791 `int unk68;`; none |
| src/fallout/interface/menus/startmenu.cpp:4564 | `class C7D1360Actor` | BY-NUMBER | 877 members at or past 0x68, first +0x68 at line 4593 `int unk068;`; none |
| src/fallout/interface/menus/statsmenu.cpp:2605 | `class B7DDE00Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2634 `int unk068;`; none |
| src/fallout/interface/menus/statsmenu.cpp:2702 | `class DF920Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2731 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:434 | `struct Player_shell` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 437 `Player_a4 sub;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:829 | `struct PlayerX` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 857 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:1046 | `struct PainPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1310 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:1532 | `struct PlayerView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1560 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:3025 | `struct PickPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 3028 `PickActorValues kValues;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:3224 | `struct EventPlayer` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3487 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:3800 | `struct BonePlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3828 `int unk68;`; none |
| src/fallout/interface/menus/vatsmenu.cpp:1230 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1374 `ActorValueOwnerX kAVOwner;`; none |
| src/fallout/interface/menus/vatsmenu.cpp:2867 | `struct PlayerPrompt` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2895 `int unk068;`; none |
| src/fallout/magic/absorbeffect.cpp:599 | `struct BoltActorStandIn` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 744 `BoltAVOwner kAVOwner;`; none |
| src/fallout/magic/bounditemeffect.cpp:3328 | `struct ActorHead` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 3356 `int unk68;`; none |
| src/fallout/magic/chameleoneffect.cpp:707 | `struct ChamActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1000 `int unk68;`; none |
| src/fallout/magic/invisibilityeffect.cpp:1182 | `struct MVActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1435 `int unk068;`; none |
| src/fallout/magic/magicballprojectile.cpp:666 | `struct ProjectileImpact` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 819 `int unk68;`; none |
| src/fallout/magic/magicballprojectile.cpp:1336 | `struct AreaProjectile` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 1559 `int unk68;`; none |
| src/fallout/magic/magicballprojectile.cpp:4517 | `struct ProjectileNodeStandin` | BY-NUMBER | 235 members at or past 0x68, first +0x68 at line 4545 `int unks_068;`; none |
| src/fallout/magic/magicballprojectile.cpp:6537 | `struct CleanupReference : FUN_0092ec40, CleanupSecondary` | BY-NUMBER | 3 members at or past 0x68, first +0x84 at line 6541 `int unk60, unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80, unk84;`; none |
| src/fallout/magic/magicballprojectile.cpp:7905 | `struct DialogueActor` | BY-NUMBER | 7 members at or past 0x68, first +0x68 at line 8080 `DialogueActor* process;`; none |
| src/fallout/magic/magicballprojectile_o2_variant_od_oy_noo2_variant.cpp:384 | `struct xActor` | BY-NUMBER | 3 members at or past 0x68, first +0x68 at line 513 `xMid* m_68;`; none |
| src/fallout/magic/magicboltprojectile.cpp:544 | `struct HUDPlayerBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 572 `int unk068;`; none |
| src/fallout/magic/magicboltprojectile.cpp:1199 | `struct AimActor : AimRef` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 1226 `int unk068;`; none |
| src/fallout/magic/magicboltprojectile.cpp:1283 | `struct AimProjectile` | BY-NUMBER | 20 members at or past 0x68, first +0x68 at line 1311 `int unk068;`; none |
| src/fallout/magic/magicboltprojectile.cpp:2917 | `class AEProjectile : public AERefr` | BY-NUMBER | 9 members at or past 0x68, first +0xf88 at line 2921 `float m_f88;`; none |
| src/fallout/magic/magiccaster.cpp:2674 | `class ExplosionActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2989 `int unk68;`; none |
| src/fallout/magic/magiccaster.cpp:4408 | `struct ActorCast : ActorHead` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 4435 `unsigned int unk68;`; none |
| src/fallout/magic/magicfogprojectile.cpp:652 | `struct FogProjectileInit` | BY-NUMBER | 1 members at or past 0x68, first +0xb8 at line 783 `float m_fScale;`; none |
| src/fallout/magic/magicfogprojectile.cpp:993 | `struct FogProjectileLoad` | BY-NUMBER | 5 members at or past 0x68, first +0xac at line 1115 `float m_fBoundRadius;`; none |
| src/fallout/magic/magicprojectile.cpp:1324 | `struct SecondaryRef` | BY-NUMBER | 7 members at or past 0x68, first +0x6c at line 1347 `int unk6c;`; none |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:955 | `class Actor80F` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 1113 `Process80F* m_pkProcess;`; none |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:2171 | `class Actor80F` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 2329 `Process80F* m_pkProcess;`; none |
| src/fallout/magic/magictarget.cpp:832 | `struct ActorPrefixS` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 860 `int unk68;`; none |
| src/fallout/magic/magictarget.cpp:1614 | `struct ActorPrimaryBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 1858 `int unk68;`; none |
| src/fallout/magic/nighteyeeffect.cpp:265 | `struct FUN_00825990_PlayerData` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 293 `int unk68;`; none |
| src/fallout/magic/reanimateeffect.cpp:1774 | `struct RActorAccess : RActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1801 `int unk68;`; none |
| src/fallout/magic/valuemodifiereffect.cpp:318 | `struct LocalPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 346 `int unk68;`; none |
| src/fallout/misc/main.cpp:7390 | `struct PlayerInit` | BY-NUMBER | 890 members at or past 0x68, first +0x68 at line 7588 `int unk068;`; none |
| src/fallout_shared/aiformulas.cpp:386 | `struct ActorBase0` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 631 `int unk68;`; none |
| src/fallout_shared/bgsdecalmanager.cpp:2482 | `struct XRef` | BY-NUMBER | 3 members at or past 0x68, first +0x72 at line 2494 `unsigned char m72;`; none |
| src/fallout_shared/bgsdehydration.cpp:2335 | `struct ActionActor` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 2637 `unsigned int unknown68;`; none |
| src/fallout_shared/bgsdehydration.cpp:4027 | `class AAActor` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 4299 `AAAnimData m_kAnim; // +0x88`; none |
| src/fallout_shared/bgsdestructibleobjectform.cpp:693 | `struct FUN_00475ab0_ref` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 696 `FUN_00475ab0_emb m_a4;`; none |
| src/fallout_shared/bgsentrypointfunction.cpp:57 | `class E5DF0Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 86 `int unk68;`; none |
| src/fallout_shared/bgsexplosion.cpp:567 | `class ExplosionFB6 : public TESFormFB6, public TESSoundFileFB6, public LoaderClientFB6` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 1 members at or past 0x68, first +0x90 at line 572 `AttachTargetFB6* m_pkTarget;`; none |
| src/fallout_shared/bgsprojectile.cpp:923 | `struct ProjectileSave` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 26 members at or past 0x68, first +0x68 at line 951 `int field68;`; none |
| src/fallout_shared/bgsterminal.cpp:1067 | `struct OwnerActor` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 1095 `int unk068;`; none |
| src/fallout_shared/bgstouchspellform.cpp:131 | `class C47AAF0Player` | BY-NUMBER | 395 members at or past 0x68, first +0x68 at line 160 `int unk068;`; none |
| src/fallout_shared/combatformulas.cpp:1252 | `struct CreatureCombatPrefix` | BY-NUMBER | 14 members at or past 0x68, first +0x68 at line 1280 `int unk068;`; none |
| src/fallout_shared/extradatalist.cpp:19447 | `struct ActorBaseFixup` | BY-NUMBER | 36 members at or past 0x68, first +0x68 at line 19475 `int unk68;`; none |
| src/fallout_shared/extradatalist.cpp:21946 | `struct ActorExtraShell` | BY-NUMBER | 40 members at or past 0x68, first +0x68 at line 22191 `int unk68;`; none |
| src/fallout_shared/extradataobjects.cpp:7155 | `struct MobileObjectBase : FormBase, ChildCellBase` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 7181 `HighProcess* process;`; none |
| src/fallout_shared/inventorychanges.cpp:3923 | `struct ActorStand` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 4015 `int unk68;`; none |
| src/fallout_shared/inventorychanges.cpp:6636 | `struct EquipActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 6780 `EquipProcess* process;`; none |
| src/fallout_shared/inventorychanges.cpp:13755 | `struct Transfer4c37ActorValueView` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 13783 `int unk68;`; none |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:1608 | `struct ActorStand` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 1700 `int unk68;`; none |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:2742 | `struct EquipActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 2886 `EquipProcess* process;`; none |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:6825 | `struct Transfer4c37ActorValueView` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 6853 `int unk68;`; none |
| src/fallout_shared/modelloader.cpp:14604 | `struct CreaturePrefix : Form` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 29 members at or past 0x68, first +0x68 at line 14632 `unsigned int unk68;`; none |
| src/fallout_shared/modelloader.cpp:18460 | `struct Ref3` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 19 members at or past 0x68, first +0x68 at line 18625 `int unk068;`; none |
| src/fallout_shared/package.cpp:8861 | `struct PlayerPackage74 : Package74` | BY-NUMBER | 14 members at or past 0x68, first +0x68 at line 8889 `unsigned int unk68;`; none |
| src/fallout_shared/package_rtti_variant.cpp:548 | `struct A` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 838 `Proc* process;`; none |
| src/fallout_shared/tes.cpp:11976 | `struct ActorBaseView` | BY-NUMBER | 6 members at or past 0x68, first +0x68 at line 12004 `int unk68;`; none |
| src/fallout_shared/tes.cpp:12053 | `struct ActorFields` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 12304 `int unk68;`; none |
| src/fallout_shared/tesactorbase.cpp:549 | `struct ActorBaseSaveView` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 23 members at or past 0x68, first +0x68 at line 577 `int unk68;`; none |
| src/fallout_shared/tesactorbase.cpp:700 | `struct SaveActorBase` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 22 members at or past 0x68, first +0x68 at line 728 `unsigned int unk68;`; none |
| src/fallout_shared/tesactorbase.cpp:1046 | `struct ActorBaseLoad` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 22 members at or past 0x68, first +0x68 at line 1074 `int field68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:14 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 17 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:5522 | `struct ActorState` | BY-NUMBER | 1 members at or past 0x68, first +0x140 at line 5525 `unsigned int state;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:17966 | `class ActorV` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 18059 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:18443 | `class ActorV` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 18536 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:21214 | `class ActorV` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 21307 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:21631 | `class ActorC` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 21724 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions_decl_variant.cpp:15 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 18 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tesconditionfunctions_o2_variant.cpp:14 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 17 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tesconditionfunctions_rtm_variant.cpp:14 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 17 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tescreature.cpp:1880 | `struct CreatureRecord : CreaturePrimary,` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 3 members at or past 0x68, first +0x131 at line 1899 `unsigned char reach, unk131;`; none |
| src/fallout_shared/tescreature.cpp:3132 | `struct ActorPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3294 `Process* process;`; none |
| src/fallout_shared/tescreature_rtti2_variant.cpp:99 | `struct Host_CreatureInit` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 23 members at or past 0x68, first +0x70 at line 205 `Sub70_CreatureInit m_70;`; none |
| src/fallout_shared/tesdatahandler.cpp:7199 | `struct NPCRef : RefView` | BY-NUMBER | 88 members at or past 0x68, first +0x68 at line 7227 `int unk068;`; none |
| src/fallout_shared/tesobjectrefr.cpp:6407 | `struct Dummy` | BY-NUMBER | 1 members at or past 0x68, first +0x70 at line 6410 `MobileObject* m_pMobileObject;`; none |
| src/fallout_shared/tesobjectrefr.cpp:18884 | `struct ActorX : RefX` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 18911 `int unk68;`; none |
| src/fallout_shared/tesobjectrefr.cpp:26410 | `struct RestoreRef` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 26579 `int unk68;`; none |
| src/fallout_shared/tesobjectrefr.cpp:30803 | `struct Reference` | BY-NUMBER | 17 members at or past 0x68, first +0x68 at line 31056 `unsigned int unk68;`; none |
| src/fallout_shared/tesobjectrefr.cpp:39308 | `struct Ref00561860 : RefVt` | BY-NUMBER | 1 members at or past 0x68, first +0xac at line 39310 `QHolder* fAC;`; none |
| src/fallout_shared/tesobjectrefr.cpp:46221 | `struct Actor57` | BY-NUMBER | 1 members at or past 0x68, first +0x7f at line 46364 `unsigned char b7f;`; none |
| src/fallout_shared/tesobjectrefr.cpp:47250 | `struct DlgActor` | BY-NUMBER | 10 members at or past 0x68, first +0x78 at line 47436 `float m_fFirstReferenceTimer;`; none |
| src/fallout_shared/tesobjectrefr.cpp:49551 | `class EqActorView` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 49831 `EqProcess* m_pkProcess; // +0x68`; none |
| src/fallout_shared/tesobjectrefr.cpp:50799 | `struct HealthActorView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 50827 `int unk068;`; none |
| src/fallout_shared/tesobjectweap.cpp:2938 | `struct FireRef {` | BY-NUMBER | 79 members at or past 0x68, first +0x68 at line 3231 `int field068;`; none |
| src/fallout_shared/tessaveloadgame.cpp:10116 | `struct Creature77 : CreatedForm77` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 86 members at or past 0x68, first +0x68 at line 10138 `int unk68;`; none |
| src/fallout_shared/tessaveloadgame.cpp:10250 | `struct Projectile77 : CreatedForm77` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 24 members at or past 0x68, first +0x68 at line 10272 `int unk68;`; none |
| src/fallout_shared/tesscriptcompiler.cpp:834 | `struct ScriptRefHolder` | BY-NUMBER | 5 members at or past 0x68, first +0x200 at line 837 `int m_200;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:22397 | `struct RefS {` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 22549 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:27354 | `struct GrabIKActorView {` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 27381 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:27504 | `struct ActorLookLayout {` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 27531 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:28369 | `struct ActorLayout {` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 28396 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:28596 | `struct ActorProcessState {` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 28623 `unsigned int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:29342 | `struct OtherActor_005bd960 {` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 29369 `unsigned int unk068;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:29409 | `struct Actor_005bd960 {` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 29727 `unsigned int unk068;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:29980 | `class KillActor {` | BY-NUMBER | 3 members at or past 0x68, first +0x94 at line 30119 `KillMagicTarget magicTarget;`; none |
| src/fallout_shared/tesspelllist.cpp:293 | `struct PlayerBaseData` | BY-NUMBER (CHECK: in a base-form unit, may be that form's overlay) | 5 members at or past 0x68, first +0x68 at line 321 `unsigned int unk68;`; none |
| src/fallout_shared/testopicinfo.cpp:1246 | `struct ActorS` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1249 `AVOwner avOwner;`; none |
| src/staging/blk_00420000_od.cpp:2518 | `struct CloneRef` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 2685 `int unk068;`; none |
| src/staging/blk_00420000_od_rtti_variant.cpp:1230 | `struct CloneRef` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 1397 `int unk068;`; none |
| src/staging/blk_00460000_od.cpp:3714 | `struct DRef` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3879 `int unk68;`; none |
| src/staging/blk_007c0000_od.cpp:1469 | `class CA4D0Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1498 `int unk68;`; none |
| src/staging/blk_00880000_od.cpp:1361 | `struct SpellActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 1523 `OwnerInfo* owner;`; none |
| src/staging/blk_00880000_od.cpp:1837 | `struct SubActor` | BY-NUMBER | 58 members at or past 0x68, first +0x68 at line 2132 `B5512Target* m_pFlagTarget;`; none |
| src/staging/blk_008a0000_od.cpp:3178 | `struct ActorX` | BY-NUMBER | 3 members at or past 0x68, first +0xa4 at line 3181 `Sub4 m_a4;`; none |
| src/staging/blk_008c0000_o2_od_noo2_variant.cpp:113 | `struct Ref8` | BY-NUMBER | 25 members at or past 0x68, first +0x68 at line 408 `unsigned int unk068;`; none |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:692 | `struct xActor` | BY-NUMBER | 4 members at or past 0x68, first +0x88 at line 812 `xData* m_88;`; none |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:906 | `struct xActor` | BY-NUMBER | 4 members at or past 0x68, first +0x88 at line 1026 `xData* m_88;`; none |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:1206 | `class Projectile8CD` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1403 `unsigned int unk68;`; none |
| src/staging/blk_008c0000_od.cpp:1819 | `class TESObjectREFR8C4` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 1827 `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;`; none |
| src/staging/blk_008c0000_od.cpp:2748 | `struct Player` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 2944 `unsigned int unknown68;`; none |
| src/staging/blk_008c0000_od.cpp:5307 | `class RefrBase5e30` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 5314 `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:1124 | `class TESObjectREFR8C4` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 1132 `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:1896 | `struct Player` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 2092 `unsigned int unknown68;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:4323 | `struct SceneProjectile` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 4520 `int unk68;`; none |
| src/staging/blk_00920000_od.cpp:4714 | `struct xCharacter : xB0, xB1, xB2, xB3, xB4, xB5` | BY-NUMBER | 8 members at or past 0x68, first +0xac at line 4717 `int m_uiStandInValue[89];`; none |
| src/staging/blk_00920000_od.cpp:5570 | `struct TickPlayer : VSlot<AV17, 0>` | BY-NUMBER (base: slots) | 500 members at or past 0x68, first +0x68 at line 5584 `TickProc* unk68;`; unresolved:VSlot |
| src/staging/blk_00940000_od.cpp:610 | `struct PlayerEnchantStub` | BY-NUMBER | 115 members at or past 0x68, first +0x68 at line 638 `int unk68;`; none |
| src/staging/blk_00940000_od.cpp:856 | `class PlayerStub` | BY-NUMBER | 445 members at or past 0x68, first +0x68 at line 981 `int unk068;`; none |
| src/staging/blk_00940000_od.cpp:1490 | `struct RestorePlayer` | BY-NUMBER | 464 members at or past 0x68, first +0x68 at line 1656 `int unk068;`; none |
| src/staging/blk_00960000_od.cpp:1066 | `struct XActor` | BY-NUMBER | 2 members at or past 0x68, first +0xcc at line 1069 `float m_cc;`; none |
| src/staging/blk_00960000_od.cpp:1992 | `class C978F70Projectile` | BY-NUMBER | 58 members at or past 0x68, first +0x68 at line 2023 `int unk068;`; none |
| src/staging/blk_00960000_od.cpp:2926 | `struct PlayerDOFOwner` | BY-NUMBER | 378 members at or past 0x68, first +0x68 at line 2954 `int unk068;`; none |
| src/staging/blk_00960000_od.cpp:5874 | `struct ActorDecomp` | BY-NUMBER | 481 members at or past 0x68, first +0x68 at line 6030 `int unk068;`; none |
| src/staging/blk_009a0000_od.cpp:3580 | `struct ActorX` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 3608 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:6402 | `struct Actor9af` | BY-NUMBER | 31 members at or past 0x68, first +0x68 at line 6430 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:7046 | `struct ActorHit` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 7347 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:8466 | `struct HitActor` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 8635 `int unk68;`; none |
| src/staging/blk_009c0000_o2_od_oy_noo2_variant.cpp:101 | `struct xActor` | BY-NUMBER | 1 members at or past 0x68, first +0xfc at line 230 `xActor* m_fc;`; none |
| src/staging/blk_009c0000_od.cpp:3284 | `struct ImpProjectile` | BY-NUMBER | 4 members at or past 0x68, first +0xf8 at line 3378 `ImpImpactSet* pImpacts;`; none |
| src/staging/blk_00a40000_o2.cpp:4901 | `struct Ref68` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4929 `int* m_piValue;`; none |
| src/staging/blk_00ba0000_o2.cpp:12380 | `struct BB5DD0Ref` | BY-NUMBER | 21 members at or past 0x68, first +0x68 at line 12408 `int unk68;`; none |
| src/staging/blk_00c40000_od.cpp:5074 | `class ActorTable` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 5084 `int m_90;`; none |
| src/staging/blk_00c60000_o2.cpp:9041 | `class C70B60Character` | BY-NUMBER | 223 members at or past 0x68, first +0x68 at line 9121 `int unk068;`; none |
| src/staging/blk_00c60000_o2.cpp:10673 | `class C761F0Character` | BY-NUMBER | 33 members at or past 0x68, first +0x68 at line 10702 `int unk68;`; none |
| src/staging/blk_00c60000_o2.cpp:25129 | `struct RayRefObject` | BY-NUMBER | 187 members at or past 0x68, first +0x68 at line 25157 `int unk068;`; none |
| src/staging/blk_00c60000_od_o2_nood_variant.cpp:3749 | `struct Actor_c7` | BY-NUMBER | 145 members at or past 0x68, first +0x68 at line 3779 `unsigned int unk068;`; none |
| src/staging/blk_00e40000_o2.cpp:3044 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 3048 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |
| src/staging/blk_00e40000_o2_decl_variant.cpp:1369 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1397 `int unk068;`; none |
| src/staging/blk_00e40000_o2_decl_variant_ob1_variant.cpp:1372 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1400 `int unk068;`; none |
| src/staging/blk_00e40000_o2_fpfast_variant.cpp:1369 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1397 `int unk068;`; none |
| src/staging/blk_00e40000_o2_fpfast_variant_rtm_variant.cpp:1371 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1399 `int unk068;`; none |
| src/staging/blk_00e40000_o2_gs_nogs_variant.cpp:1247 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1251 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |
| src/staging/blk_00e40000_o2_gs_nogs_variant_rtm_variant.cpp:1249 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1253 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |
| src/staging/blk_00e40000_o2_rtm_variant.cpp:1246 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1250 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |

#### E. Declarations that adapt by inheritance (asserts aside) (84)

| path:line | the code | classification | why |
|---|---|---|---|
| include/Actor.h:16 | `class Actor : public MobileObject,` | ADAPTS | 87 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| include/Actor_decl_middlehighprocess.h:17 | `class Actor : public MobileObject,` | ADAPTS | 87 members; asserts 0x1B4; rests on include/TESObjectREFR_decl_middlehighprocess.h:13 |
| include/Actor_decl_middlelowprocess.h:17 | `class Actor : public MobileObject,` | ADAPTS | 87 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| include/Character.h:7 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on include/TESObjectREFR.h:12 |
| include/MobileObject.h:12 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR.h:12 |
| include/MobileObject_decl_grenadeprojectile.h:12 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR_decl_grenadeprojectile.h:13 |
| include/MobileObject_decl_middlehighprocess.h:12 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR_decl_middlehighprocess.h:13 |
| include/PlayerCharacter.h:7 | `class PlayerCharacter : public Character` | ADAPTS | 28 members; asserts 0xE50; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_magic_actor.h:15 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti2_actor.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti_actor.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti_character.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/character_decls.h:16 | `class Character : public Actor` | ADAPTS | 7 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/character_decls_rtti_character.h:16 | `class Character : public Actor` | ADAPTS | 7 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/grenadeprojectile_types.h:114 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/grenadeprojectile_types.h:291 | `class GrenadeProjectile : public Projectile` | ADAPTS | 2 members; asserts 384; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:117 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR_decl_grenadeprojectile.h:13 |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:294 | `class GrenadeProjectile : public Projectile` | ADAPTS | 2 members; asserts 384; rests on include/TESObjectREFR_decl_grenadeprojectile.h:13 |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:123 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:293 | `class FlameProjectile : public Projectile` | ADAPTS | 3 members; asserts 384; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/projectile_types_Projectile.h:122 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/highprocess_actor.h:397 | `class MobileObject : public TESObjectREFR` | ADAPTS | 2 members; rests on src/fallout/ai/highprocess_actor.h:56 |
| src/fallout/ai/highprocess_actor.h:415 | `class Actor : public MobileObject` | ADAPTS | 2 members; rests on src/fallout/ai/highprocess_actor.h:56 |
| src/fallout/ai/lowprocess_Actor.h:17 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/fallout/ai/lowprocess_TESObjectREFR.h:14 |
| src/fallout/ai/lowprocess_MobileObject.h:7 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/ai/lowprocess_TESObjectREFR.h:14 |
| src/fallout/ai/lowprocess_decls.h:347 | `class PlayerCharacter : public Actor` | ADAPTS | 2 members; rests on src/fallout/ai/lowprocess_TESObjectREFR.h:14 |
| src/fallout/ai/mobileobject_decls.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/movement/playermover_actor.h:14 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/movement/playermover_mobile.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_actor_decls.h:15 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_decls.h:50 | `class PlayerCharacter : public Character` | ADAPTS | 23 members; asserts 0xE50; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/processlists_private/processlists_Actor.h:13 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_Character.h:7 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_Explosion.h:16 | `class Explosion : public MobileObject` | ADAPTS | 25 members; asserts 0x104; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_MobileObject.h:7 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:7 | `class PlayerCharacter : public Character` | ADAPTS | 21 members; asserts 0xE50; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_Projectile.h:20 | `class Projectile : public MobileObject` | ADAPTS | 31 members; asserts 0x150; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/interface/interface_rebase_Actor.h:12 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/interface_rebase_Character.h:6 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/interface_rebase_MobileObject.h:6 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/interface_rebase_PlayerCharacter.h:6 | `class PlayerCharacter : public Character` | ADAPTS | 23 members; asserts 0xE50; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/menus/mapmenu_decls.h:435 | `class Character : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout/interface/menus/mapmenu_decls.h:305 |
| src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:437 | `class Character : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:307 |
| src/fallout/magic/magiccaster_private_MobileObject.h:7 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/magic/magiccaster_private_TESObjectREFR.h:10 |
| src/fallout_shared/combatformulas_actor.h:14 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/packagelocation_process.h:338 | `class MobileObject : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout_shared/packagelocation_reference.h:11 |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:10 |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:10 |
| src/fallout_shared/tesnpc_pc_decls.h:393 | `class MobileObject : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout_shared/tesnpc_pc_decls.h:180 |
| src/fallout_shared/tesnpc_pc_decls.h:407 | `class Actor : public MobileObject, public MagicCaster` | ADAPTS | 4 members; rests on src/fallout_shared/tesnpc_pc_decls.h:180 |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:393 | `class MobileObject : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:407 | `class Actor : public MobileObject, public MagicCaster` | ADAPTS | 4 members; rests on src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 |
| src/statsmenu_Actor.h:14 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/statsmenu_Character.h:8 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/statsmenu_MobileObject.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/statsmenu_PlayerCharacter.h:8 | `class PlayerCharacter : public Character` | ADAPTS | 21 members; asserts 0xE50; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/fallout/ai/actor_magic.cpp:8021 | `struct WaterActor : TESObjectREFR` | ADAPTS | 30 members; rests on src/fallout/ai/actor_magic_refr.h:11 |
| src/fallout/ai/character_rtti_variant.cpp:2492 | `struct FUN_008d22b0_shell : public Actor` | ADAPTS | 2 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/highprocess.cpp:10285 | `struct FUN_008feb60_shell : public PlayerCharacter` | ADAPTS | 3 members; rests on src/fallout/ai/highprocess_actor.h:56 |
| src/fallout/ai/middlehighprocess.cpp:19351 | `struct ActivationPlayer : Actor` | ADAPTS | 23 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:7976 | `struct ActivationPlayer : Actor` | ADAPTS | 23 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/mobileobject.cpp:9520 | `struct DialogueHost : TESObjectREFR` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:4662 | `struct PlayerCharacterStandin : public Character` | ADAPTS | 366 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:15372 | `struct ActorAnimation : TESObjectREFR` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:15668 | `struct PCTravelStub : Character` | ADAPTS | 381 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:55762 | `class PlayerNearbyRefs : public Character` | ADAPTS | 389 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:61687 | `struct PlayerLoadFields : Character` | ADAPTS | 596 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:63118 | `struct PlayerAudio : Character` | ADAPTS | 749 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:68400 | `struct PlayerAIControlFields : Character` | ADAPTS | 374 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:69011 | `struct PickPocketWarningState : Character` | ADAPTS | 28 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:69134 | `struct StealWarningState : Character` | ADAPTS | 26 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:3932 | `struct PlayerCharacterStandin : public Character` | ADAPTS | 366 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:8904 | `struct PCTravelStub : Character` | ADAPTS | 381 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:26729 | `class PlayerNearbyRefs : public Character` | ADAPTS | 389 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:30674 | `struct PlayerLoadFields : Character` | ADAPTS | 596 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:31652 | `struct PlayerAudio : Character` | ADAPTS | 749 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:35405 | `struct PlayerAIControlFields : Character` | ADAPTS | 374 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:35964 | `struct PickPocketWarningState : Character` | ADAPTS | 28 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:36049 | `struct StealWarningState : Character` | ADAPTS | 26 members; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/animation.cpp:7770 | `struct ActorView : MobileObject` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/inventorychanges.cpp:5253 | `struct Actor90 : MobileObject` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:2048 | `struct Actor90 : MobileObject` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |

#### F. Size assertions of the family (65)

| path:line | the code | classification | why |
|---|---|---|---|
| include/Actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| include/Actor_decl_middlehighprocess.h:251 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| include/Actor_decl_middlelowprocess.h:254 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| include/Character.h:21 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| include/MobileObject.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| include/MobileObject_decl_grenadeprojectile.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| include/MobileObject_decl_middlehighprocess.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| include/PlayerCharacter.h:52 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| include/TESObjectREFR.h:106 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| include/TESObjectREFR_decl_grenadeprojectile.h:107 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| include/TESObjectREFR_decl_middlehighprocess.h:110 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_magic_actor.h:245 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_magic_refr.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_refr.h:99 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti2_actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti_actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:257 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti_character.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types.h:259 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types.h:321 | `FNV_STATIC_ASSERT(sizeof(GrenadeProjectile) == 384);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:262 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:327 | `FNV_STATIC_ASSERT(sizeof(GrenadeProjectile) == 384);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:260 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:321 | `FNV_STATIC_ASSERT(sizeof(FlameProjectile) == 384);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/projectile_types_Projectile.h:261 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/lowprocess_Actor.h:257 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/lowprocess_MobileObject.h:82 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/lowprocess_TESObjectREFR.h:124 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/mobileobject_decls.h:84 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/movement/playermover_actor.h:226 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/movement/playermover_mobile.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/playercharacter_actor_decls.h:228 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/playercharacter_decls.h:90 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Actor.h:228 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Character.h:20 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Explosion.h:53 | `FNV_STATIC_ASSERT(sizeof(Explosion) == 0x104);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_MobileObject.h:82 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:41 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Projectile.h:83 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 0x150);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:101 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_Actor.h:223 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_Character.h:19 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_MobileObject.h:77 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_PlayerCharacter.h:42 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:96 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/magic/magiccaster_private_MobileObject.h:78 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/bgsperk_worker.h:362 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/combatformulas_actor.h:226 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/medialocationcontroller_update_decls.h:241 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:242 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/packagelocation_reference.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_Actor.h:224 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_Character.h:21 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_MobileObject.h:79 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_PlayerCharacter.h:41 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_TESObjectREFR.h:98 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |

#### G. offsetof assertions at or past 0x68, per file (1600 in 44 files)

| file | asserts | first (path:line, the code) |
|---|---:|---|
| include/Actor.h | 70 | include/Actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| include/Actor_decl_middlehighprocess.h | 70 | include/Actor_decl_middlehighprocess.h:252 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| include/Actor_decl_middlelowprocess.h | 70 | include/Actor_decl_middlelowprocess.h:255 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| include/Character.h | 6 | include/Character.h:22 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| include/MobileObject.h | 17 | include/MobileObject.h:103 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| include/MobileObject_decl_grenadeprojectile.h | 17 | include/MobileObject_decl_grenadeprojectile.h:103 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| include/MobileObject_decl_middlehighprocess.h | 17 | include/MobileObject_decl_middlehighprocess.h:103 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| include/PlayerCharacter.h | 13 | include/PlayerCharacter.h:53 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, ActorValueModifierData) == 0x244);` |
| src/fallout/ai/actor.h | 70 | src/fallout/ai/actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_magic_actor.h | 70 | src/fallout/ai/actor_magic_actor.h:246 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti2_actor.h | 70 | src/fallout/ai/actor_rtti2_actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti_actor.h | 70 | src/fallout/ai/actor_rtti_actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h | 70 | src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:258 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti_character.h | 70 | src/fallout/ai/actor_rtti_character.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/combat/grenadeprojectile_types.h | 32 | src/fallout/ai/combat/grenadeprojectile_types.h:260 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h | 32 | src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:263 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h | 33 | src/fallout/ai/combat/projectile_types_FlameProjectile.h:261 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/combat/projectile_types_Projectile.h | 31 | src/fallout/ai/combat/projectile_types_Projectile.h:262 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/lowprocess_Actor.h | 70 | src/fallout/ai/lowprocess_Actor.h:258 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/lowprocess_MobileObject.h | 17 | src/fallout/ai/lowprocess_MobileObject.h:83 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/mobileobject_decls.h | 17 | src/fallout/ai/mobileobject_decls.h:85 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/movement/playermover_actor.h | 70 | src/fallout/ai/movement/playermover_actor.h:227 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/movement/playermover_mobile.h | 17 | src/fallout/ai/movement/playermover_mobile.h:81 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/playercharacter_actor_decls.h | 70 | src/fallout/ai/playercharacter_actor_decls.h:229 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/playercharacter_decls.h | 14 | src/fallout/ai/playercharacter_decls.h:91 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, m_pCombatData) == 0xD64);` |
| src/fallout/ai/processlists_private/processlists_Actor.h | 70 | src/fallout/ai/processlists_private/processlists_Actor.h:229 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/processlists_private/processlists_Character.h | 6 | src/fallout/ai/processlists_private/processlists_Character.h:21 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| src/fallout/ai/processlists_private/processlists_Explosion.h | 25 | src/fallout/ai/processlists_private/processlists_Explosion.h:54 `FNV_STATIC_ASSERT(offsetof(Explosion, m_fFirstFloatValue) == 0x88);` |
| src/fallout/ai/processlists_private/processlists_MobileObject.h | 17 | src/fallout/ai/processlists_private/processlists_MobileObject.h:83 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h | 13 | src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:42 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, ActorValueModifierData) == 0x244);` |
| src/fallout/ai/processlists_private/processlists_Projectile.h | 31 | src/fallout/ai/processlists_private/processlists_Projectile.h:84 `FNV_STATIC_ASSERT(offsetof(Projectile, kImpacts) == 0x88);` |
| src/fallout/interface/interface_rebase_Actor.h | 70 | src/fallout/interface/interface_rebase_Actor.h:224 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/interface/interface_rebase_Character.h | 6 | src/fallout/interface/interface_rebase_Character.h:20 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| src/fallout/interface/interface_rebase_MobileObject.h | 17 | src/fallout/interface/interface_rebase_MobileObject.h:78 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/interface/interface_rebase_PlayerCharacter.h | 14 | src/fallout/interface/interface_rebase_PlayerCharacter.h:43 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, p1stPersonAnimation) == 0x690);` |
| src/fallout/interface/menus/dialogmenu_runtime.h | 1 | src/fallout/interface/menus/dialogmenu_runtime.h:937 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, actorValueOwner) == 0xA4);` |
| src/fallout/magic/magiccaster_private_MobileObject.h | 17 | src/fallout/magic/magiccaster_private_MobileObject.h:79 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout_shared/combatformulas_actor.h | 70 | src/fallout_shared/combatformulas_actor.h:227 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h | 17 | src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:81 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h | 17 | src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:81 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/statsmenu_Actor.h | 70 | src/statsmenu_Actor.h:225 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/statsmenu_Character.h | 6 | src/statsmenu_Character.h:22 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| src/statsmenu_MobileObject.h | 17 | src/statsmenu_MobileObject.h:80 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/statsmenu_PlayerCharacter.h | 13 | src/statsmenu_PlayerCharacter.h:42 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, ActorValueModifierData) == 0x244);` |

#### H. Counted, not listed row by row

- REAL NO-LAYOUT: 700 declarations in 350 files
- VIEW NO-LAYOUT: 868 declarations in 97 files
- REAL BELOW-0x68: 7 declarations in 7 files
- VIEW BELOW-0x68: 10 declarations in 4 files
- STANDIN BELOW-0x68: 1479 declarations in 428 files

## Category 1: the edit list by file

Sets: A a TESObjectREFR declaration (the field or its pad), B/C/D a layout placed by number (real-name, view, stand-in), F a size check, G offset checks (one row per file and line range: every offsetof check of the named classes at or past 0x68 in those lines gets +4). Hex values after "->" are the new numbers.

2232 edits in 248 files: A 26, B 62, C 31, D 422, F 67, G 1624; 3 marked MANUAL.

| path:line | the code | set | the edit |
|---|---|---|---|
| include/Actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| include/Actor.h:251-320 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| include/Actor_decl_middlehighprocess.h:251 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| include/Actor_decl_middlehighprocess.h:252-321 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| include/Actor_decl_middlelowprocess.h:254 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| include/Actor_decl_middlelowprocess.h:255-324 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| include/Character.h:21 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | F | size 0x1C8 -> 0x1cc |
| include/Character.h:22-27 | 6 offsetof asserts (Character) | G | each value +4 (every offsetof assert of Character at or past 0x68 in these lines) |
| include/MobileObject.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| include/MobileObject.h:103-119 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| include/MobileObject_decl_grenadeprojectile.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| include/MobileObject_decl_grenadeprojectile.h:103-119 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| include/MobileObject_decl_middlehighprocess.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| include/MobileObject_decl_middlehighprocess.h:103-119 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| include/PlayerCharacter.h:52 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | F | size 0xE50 -> 0xe54 |
| include/PlayerCharacter.h:53-65 | 13 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| include/TESObjectREFR.h:21 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| include/TESObjectREFR.h:106 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| include/TESObjectREFR_decl_grenadeprojectile.h:22 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| include/TESObjectREFR_decl_grenadeprojectile.h:107 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| include/TESObjectREFR_decl_middlehighprocess.h:25 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| include/TESObjectREFR_decl_middlehighprocess.h:110 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/bsaudio/bsaudio_player_decls.h:168 | `char padding004[0x64a - 4];` | B | grow this pad by 4: [0x64a - 4] -> [0x64a - 4 + 4] (it spans +0x68; ends at +0x64a, after the edit +0x64e) |
| src/fallout/ai/actor.cpp:4248 | `DummyProcess_00888ac0* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:4875 | `char pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa8, after the edit +0xac) |
| src/fallout/ai/actor.cpp:14544 | `Process_008be180* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:18926 | `char pad2[0x6c];` | D | in its base BMobile_S (src/fallout/ai/actor.cpp:18922), shared by every declaration deriving from it: grow this pad by 4: [0x6c] -> [0x6c + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout/ai/actor.cpp:28455 | `Process_S* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:40938 | `char _pad[0xA0];` | B | grow this pad by 4: [0xA0] -> [0xA0 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/actor.cpp:47390 | `AcObj* m_ac;` | B | insert a 4-byte pad before this member (it is at +0xac; after the edit +0xb0) |
| src/fallout/ai/actor.cpp:50261 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:50887 | `Proc1130* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:51532 | `ProcessMove* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:52406 | `Proc* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:53817 | `TransitionProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:54400 | `ProcS* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:55767 | `ProcVT* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:56352 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:56792 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:59159 | `SProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:60379 | `Process* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:60976 | `Proc8* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:61477 | `void* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:62223 | `void* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:63029 | `unsigned int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:65858 | `MiddleObj* unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:66437 | `ResetProcess* process;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:68033 | `AHMiddle* pMiddle;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:68320 | `TargetProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:68962 | `CheckProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:69328 | `ProcStub* unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:69679 | `int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:70930 | `Process8A7* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:71919 | `ProcessView* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:72385 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:72683 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:76172 | `CalcProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:77060 | `MatchProc* process;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:78103 | `Proc2170* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:78771 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:79115 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:79610 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:82396 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:82725 | `StatEffect* effect;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:83214 | `C8BA210Process* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:85293 | `EventProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:86140 | `ActorInterface* m_68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:91691 | `Proc8d2800* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:92571 | `FaceProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:93641 | `ProcessNodes* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:97643 | `PickProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:99413 | `unsigned int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:101494 | `Process89* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:102832 | `W20Process* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:104218 | `struct Actor68` | D | MANUAL: no member could be placed at +0x68 by the scan; check by hand |
| src/fallout/ai/actor.cpp:105626 | `int unk60, unk64, unk68, unk6C;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x60 and ends at +0x70) |
| src/fallout/ai/actor.cpp:109379 | `MatchProcess* process;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:110209 | `Process419* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:110768 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:112474 | `AHProcess* m_pkProcess; // +0x68` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:114378 | `xMid* m_68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:114583 | `Controller* m_pkController;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:115216 | `ProcStandIn008a* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:116253 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:116612 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:117400 | `bool m_bHasUpdated;` | C | insert a 4-byte pad before this member (it is at +0xed; after the edit +0xf1) |
| src/fallout/ai/actor.cpp:121973 | `int unk064, unk068, unk06c, unk070, unk074, unk078, unk07c, unk080;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/fallout/ai/actor.cpp:125439 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:126918 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:128285 | `ZProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:129130 | `int unk6c;` | D | insert a 4-byte pad before this member (it is at +0x6c; after the edit +0x70) |
| src/fallout/ai/actor.cpp:130582 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:131360 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:133790 | `ActorUpdateProcess* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:139196 | `ProcessView* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:140823 | `MProc* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:143526 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:144563 | `CharacterPackageProcess* pProc68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:147285 | `AttackProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:148496 | `void* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.cpp:150311 | `EffectAddedProcessView* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/actor.h:251-320 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/actor_magic.cpp:1390 | `B8C4890Process* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic.cpp:1455 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic.cpp:3096 | `XProc17* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic.cpp:4124 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic.cpp:5011 | `char m_acPad4[0x84];` | D | grow this pad by 4: [0x84] -> [0x84 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout/ai/actor_magic.cpp:5213 | `char m_acPad0[0x88];` | D | grow this pad by 4: [0x88] -> [0x88 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout/ai/actor_magic.cpp:5653 | `struct Actor5890 : Slots216` | D | MANUAL: no member could be placed at +0x68 by the scan; check by hand |
| src/fallout/ai/actor_magic.cpp:5799 | `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/fallout/ai/actor_magic.cpp:6122 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic.cpp:7300 | `SightProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic.cpp:7792 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_magic_actor.h:245 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/actor_magic_actor.h:246-315 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/actor_magic_refr.h:20 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/ai/actor_magic_refr.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:1240 | `char m_acPad[0xa4 - 4];` | D | grow this pad by 4: [0xa4 - 4] -> [0xa4 - 4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4377 | `ProcessC7* m_pkProcess;` | D | in its base RefC7 (src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4178), shared by every declaration deriving from it: insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4377 | `ProcessC7* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_refr.h:19 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/ai/actor_refr.h:99 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:20 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/ai/actor_rtm_variant.cpp:784 | `Process* pProcess;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/actor_rtti2_actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/actor_rtti2_actor.h:251-320 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/actor_rtti_actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/actor_rtti_actor.h:251-320 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:257 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:258-333 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/actor_rtti_character.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/actor_rtti_character.h:251-320 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/actorpackage.cpp:201 | `unsigned char m_padding208[0x208];` | B | grow this pad by 4: [0x208] -> [0x208 + 4] (it spans +0x68; ends at +0x208, after the edit +0x20c) |
| src/fallout/ai/backuppackage.cpp:692 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/character.cpp:2955 | `struct ActorBF : SlotsBF<26, ActorBF0>` | D | MANUAL: no member could be placed at +0x68 by the scan; check by hand |
| src/fallout/ai/character.cpp:3699 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/character_packet.h:7 | `unsigned char layoutPadding000[0x1C1];` | B | grow this pad by 4: [0x1C1] -> [0x1C1 + 4] (it spans +0x68; ends at +0x1c1, after the edit +0x1c5) |
| src/fallout/ai/combat/beamprojectile.cpp:14 | `NiPointer m_actorCause; // +0x120` | B | insert a 4-byte pad before this member (it is at +0x120; after the edit +0x124) |
| src/fallout/ai/combat/combatgroup.cpp:6318 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/combatgroup_iso_variant.cpp:4397 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/combatmanager.cpp:3024 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:1224 | `int m_68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:2733 | `char pad04[0xa0];` | D | grow this pad by 4: [0xa0] -> [0xa0 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:6472 | `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/fallout/ai/combat/combatstate.cpp:9024 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion.cpp:675 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion.cpp:1191 | `unsigned int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x60 and ends at +0x80) |
| src/fallout/ai/combat/explosion.cpp:1461 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion.cpp:2103 | `int f68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion.cpp:2817 | `HighProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion.cpp:3174 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion.cpp:3335 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:510 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:918 | `unsigned int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x60 and ends at +0x80) |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:1172 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:1520 | `int f68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:2210 | `HighProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/flameprojectile.cpp:740 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/grenadeprojectile.cpp:1415 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/grenadeprojectile_decl_variant.cpp:1245 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/grenadeprojectile_o2_variant_od_oy_noo2_variant.cpp:132 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/grenadeprojectile_o2_variant_od_oy_noo2_variant.cpp:392 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/grenadeprojectile_types.h:259 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | F | size 368 -> 0x174 |
| src/fallout/ai/combat/grenadeprojectile_types.h:321 | `FNV_STATIC_ASSERT(sizeof(GrenadeProjectile) == 384);` | F | size 384 -> 0x184 |
| src/fallout/ai/combat/grenadeprojectile_types.h:260-322 | 32 offsetof asserts (GrenadeProjectile, Projectile) | G | each value +4 (every offsetof assert of GrenadeProjectile/Projectile at or past 0x68 in these lines) |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:262 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | F | size 368 -> 0x174 |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:327 | `FNV_STATIC_ASSERT(sizeof(GrenadeProjectile) == 384);` | F | size 384 -> 0x184 |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:263-328 | 32 offsetof asserts (GrenadeProjectile, Projectile) | G | each value +4 (every offsetof assert of GrenadeProjectile/Projectile at or past 0x68 in these lines) |
| src/fallout/ai/combat/hitdata.cpp:843 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/hitdata_o2_variant_od_oy_noo2_variant.cpp:581 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/missileprojectile.cpp:1608 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/missileprojectile.cpp:2541 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/missileprojectile_o2_variant_od_oy_noo2_variant.cpp:1268 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:49 | `visualB = 0;` | C | in its base MobileObject (src/fallout/ai/combat/projectile_decls.h:43), shared by every declaration deriving from it: insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:1287 | `char pad_00[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/combat/projectile.cpp:3295 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:4555 | `BaseProcess9c* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:4687 | `BaseProcess_9c4a40* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:5033 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:5157 | `int iUnk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:7757 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:8717 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:10332 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile.cpp:10873 | `char m_acForm[0x84];` | D | grow this pad by 4: [0x84] -> [0x84 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout/ai/combat/projectile.cpp:11261 | `char m_acForm[0x84];` | D | grow this pad by 4: [0x84] -> [0x84 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout/ai/combat/projectile.cpp:11786 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile_decls.h:49 | `unsigned int word68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile_decls.h:49 | `unsigned int word68;` | B | in its base MobileObject (src/fallout/ai/combat/projectile_decls.h:43), shared by every declaration deriving from it: insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/combat/projectile_o2_variant_od_oy_noo2_variant.cpp:360 | `char m_acPad[0xa4 - 4];` | D | grow this pad by 4: [0xa4 - 4] -> [0xa4 - 4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/combat/projectile_o2_variant_od_oy_noo2_variant.cpp:1540 | `char m_acPad[0x11c - 4];` | D | grow this pad by 4: [0x11c - 4] -> [0x11c - 4 + 4] (it spans +0x68; ends at +0x11c, after the edit +0x120) |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:260 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | F | size 368 -> 0x174 |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:321 | `FNV_STATIC_ASSERT(sizeof(FlameProjectile) == 384);` | F | size 384 -> 0x184 |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:261-323 | 33 offsetof asserts (FlameProjectile, Projectile) | G | each value +4 (every offsetof assert of FlameProjectile/Projectile at or past 0x68 in these lines) |
| src/fallout/ai/combat/projectile_types_Projectile.h:261 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | F | size 368 -> 0x174 |
| src/fallout/ai/combat/projectile_types_Projectile.h:262-292 | 31 offsetof asserts (Projectile) | G | each value +4 (every offsetof assert of Projectile at or past 0x68 in these lines) |
| src/fallout/ai/combat/vats_decls.h:32 | `unsigned char layoutPadding0[0xE18];` | B | grow this pad by 4: [0xE18] -> [0xE18 + 4] (it spans +0x68; ends at +0xe18, after the edit +0xe1c) |
| src/fallout/ai/combat/vats_decls.h:40 | `typedef char VATSPlayerSizeCheck[sizeof(PlayerCharacter) == 0xE50 ? 1 : -1];` | F | size 0xE50 -> 0xe54 |
| src/fallout/ai/combat/vats_decls.h:39-39 | 1 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| src/fallout/ai/combatcontroller.cpp:4899 | `UpdateActor* baseForm;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/creature.h:26 | `void* pAnimData;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/creature_decls.h:246 | `CreatureProcessAccess* pAnimData;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/creature_decls.h:261 | `char _pdbpad_1b5[3];` | B | insert a 4-byte pad before this member (it is at +0x1b5; after the edit +0x1b9) |
| src/fallout/ai/dialoguepackage.cpp:56 | `char pad[0x208];` | D | grow this pad by 4: [0x208] -> [0x208 + 4] (it spans +0x68; ends at +0x208, after the edit +0x20c) |
| src/fallout/ai/dialoguepackage.cpp:952 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/falloutcharacterprogression.cpp:55 | `char _pad[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/highprocess.cpp:12345 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:15404 | `char _pad004[0x7b];` | D | grow this pad by 4: [0x7b] -> [0x7b + 4] (it spans +0x68; ends at +0x7f, after the edit +0x83) |
| src/fallout/ai/highprocess.cpp:25496 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:32596 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:34397 | `Process93* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:38817 | `unsigned int unk_068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:40504 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:44033 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:54221 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess.cpp:63088 | `char pad04[0x208];` | D | grow this pad by 4: [0x208] -> [0x208 + 4] (it spans +0x68; ends at +0x20c, after the edit +0x210) |
| src/fallout/ai/highprocess_actor.h:386 | `unsigned char layout04[0x64];` | A | grow the pad by 4: [0x64] -> [0x64 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout/ai/highprocess_o2_variant_od_oy_noo2_variant.cpp:642 | `xMiddle* m_68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/highprocess_rtti_variant.cpp:459 | `unsigned int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/lowprocess_Actor.h:257 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/lowprocess_Actor.h:258-327 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/lowprocess_MobileObject.h:82 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout/ai/lowprocess_MobileObject.h:83-99 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout/ai/lowprocess_TESObjectREFR.h:45 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/ai/lowprocess_TESObjectREFR.h:124 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/ai/middlehighprocess.cpp:2733 | `char pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/middlehighprocess.cpp:13979 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/middlehighprocess.cpp:22327 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/middlehighprocess.cpp:30589 | `char pad194[0x190 - 4];` | D | grow this pad by 4: [0x190 - 4] -> [0x190 - 4 + 4] (it spans +0x68; ends at +0x190, after the edit +0x194) |
| src/fallout/ai/middlehighprocess.cpp:33565 | `char off000[0xac];` | D | grow this pad by 4: [0xac] -> [0xac + 4] (it spans +0x68; ends at +0xac, after the edit +0xb0) |
| src/fallout/ai/middlehighprocess.cpp:40571 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:400 | `char pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:4726 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:13185 | `char off000[0xac];` | D | grow this pad by 4: [0xac] -> [0xac + 4] (it spans +0x68; ends at +0xac, after the edit +0xb0) |
| src/fallout/ai/middlehighprocess_iso_variant.cpp:2232 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/middlehighprocess_o2_variant_od_oy_noo2_variant.cpp:774 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:7316 | `TESResponse* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:7917 | `ProcessStub* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:8994 | `ProcessStandIn* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:11584 | `BaseProcess* m_pBaseProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:12280 | `xProc* m_pkProc;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:12787 | `MagicProjectileRef* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject.cpp:13543 | `Process* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/mobileobject_decls.h:84 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout/ai/mobileobject_decls.h:85-101 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp:336 | `char m_pad04[0x9c];` | D | grow this pad by 4: [0x9c] -> [0x9c + 4] (it spans +0x68; ends at +0xa0, after the edit +0xa4) |
| src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp:1548 | `Process9BE* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/movement/actormover.cpp:6671 | `Process884750* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/movement/playermover_actor.h:226 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/movement/playermover_actor.h:227-296 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/movement/playermover_mobile.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout/ai/movement/playermover_mobile.h:81-97 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout/ai/playercharacter.cpp:3156 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:3859 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:4245 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:5472 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:7956 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:9440 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:12216 | `int unk0068;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:14163 | `AimPlayerProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:16690 | `WeapProcess* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:17569 | `ProcessX* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:18370 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:19205 | `Obj117* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:22822 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:24704 | `unsigned int unk0068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:25482 | `FUN_00950030_proc* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:26486 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:27062 | `Proc950* pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:30368 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:31058 | `unsigned char pad000[0x206];` | D | grow this pad by 4: [0x206] -> [0x206 + 4] (it spans +0x68; ends at +0x206, after the edit +0x20a) |
| src/fallout/ai/playercharacter.cpp:31305 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:32061 | `int m_aiPad0[99];` | D | grow this array by one 4-byte element: [99] -> [99 + 1] (it spans +0x68; ends at +0x190, after the edit +0x194) |
| src/fallout/ai/playercharacter.cpp:32898 | `ProcessStub* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:33582 | `TransferProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:36667 | `char _pad000[0x1fc];` | D | grow this pad by 4: [0x1fc] -> [0x1fc + 4] (it spans +0x68; ends at +0x1fc, after the edit +0x200) |
| src/fallout/ai/playercharacter.cpp:38310 | `unsigned unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:38900 | `unsigned char padding[0x94];` | D | grow this pad by 4: [0x94] -> [0x94 + 4] (it spans +0x68; ends at +0x94, after the edit +0x98) |
| src/fallout/ai/playercharacter.cpp:39022 | `int unk68;` | D | in its base Base1 (src/fallout/ai/playercharacter.cpp:38994), shared by every declaration deriving from it: insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:40498 | `xProcess* m_pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:40728 | `int unk64;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:44387 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:45909 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:46667 | `AimObject* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:47849 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:50351 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:51278 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:56763 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:57874 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:59296 | `InputProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:60296 | `PlayerLoadProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:65237 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:66488 | `LoadProcessView* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:68155 | `ProcStandIn* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter.cpp:5039-67322 | 12 offsetof asserts (PCStandin, PlayerCharacterStandin) | G | each value +4 (every offsetof assert of PCStandin/PlayerCharacterStandin at or past 0x68 in these lines) |
| src/fallout/ai/playercharacter_actor_decls.h:228 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/playercharacter_actor_decls.h:229-298 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/playercharacter_decls.h:90 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | F | size 0xE50 -> 0xe54 |
| src/fallout/ai/playercharacter_decls.h:91-104 | 14 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| src/fallout/ai/playercharacter_gf_variant.cpp:119 | `int f_068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_o2_variant_od_oy_noo2_variant.cpp:1454 | `int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;` | B | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x60 and ends at +0x80) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:2557 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:3193 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:3558 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:4676 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:6850 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:8338 | `AimPlayerProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:9717 | `WeapProcess* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:10621 | `unsigned int unk0068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:11388 | `FUN_00950030_proc* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:12350 | `Proc950* pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:13142 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:15294 | `char _pad000[0x1fc];` | D | grow this pad by 4: [0x1fc] -> [0x1fc + 4] (it spans +0x68; ends at +0x1fc, after the edit +0x200) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:16481 | `unsigned char padding[0x94];` | D | grow this pad by 4: [0x94] -> [0x94 + 4] (it spans +0x68; ends at +0x94, after the edit +0x98) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:16560 | `int unk68;` | D | in its base Base1 (src/fallout/ai/playercharacter_rtti2_variant.cpp:16532), shared by every declaration deriving from it: insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:17854 | `xProcess* m_pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:17985 | `int unk64;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:20487 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:21934 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:27430 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:28712 | `InputProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:29405 | `PlayerLoadProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:33710 | `LoadProcessView* pProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:35223 | `ProcStandIn* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:36333 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:34534-34544 | 11 offsetof asserts (PCStandin) | G | each value +4 (every offsetof assert of PCStandin at or past 0x68 in these lines) |
| src/fallout/ai/processlists.cpp:5872 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/processlists.cpp:9635 | `int field68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/ai/processlists.cpp:16999 | `char pad[0x7e];` | D | grow this pad by 4: [0x7e] -> [0x7e + 4] (it spans +0x68; ends at +0x82, after the edit +0x86) |
| src/fallout/ai/processlists_private/processlists_Actor.h:228 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/ai/processlists_private/processlists_Actor.h:229-298 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/ai/processlists_private/processlists_Character.h:20 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | F | size 0x1C8 -> 0x1cc |
| src/fallout/ai/processlists_private/processlists_Character.h:21-26 | 6 offsetof asserts (Character) | G | each value +4 (every offsetof assert of Character at or past 0x68 in these lines) |
| src/fallout/ai/processlists_private/processlists_Explosion.h:53 | `FNV_STATIC_ASSERT(sizeof(Explosion) == 0x104);` | F | size 0x104 -> 0x108 |
| src/fallout/ai/processlists_private/processlists_Explosion.h:54-78 | 25 offsetof asserts (Explosion) | G | each value +4 (every offsetof assert of Explosion at or past 0x68 in these lines) |
| src/fallout/ai/processlists_private/processlists_MobileObject.h:82 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout/ai/processlists_private/processlists_MobileObject.h:83-99 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:41 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | F | size 0xE50 -> 0xe54 |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:42-54 | 13 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| src/fallout/ai/processlists_private/processlists_Projectile.h:83 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 0x150);` | F | size 0x150 -> 0x154 |
| src/fallout/ai/processlists_private/processlists_Projectile.h:84-114 | 31 offsetof asserts (Projectile) | G | each value +4 (every offsetof assert of Projectile at or past 0x68 in these lines) |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:19 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:101 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/audio/falloutaudio_decls.h:308 | `char regionPadding[0x5f9 - 4];` | B | grow this pad by 4: [0x5f9 - 4] -> [0x5f9 - 4 + 4] (it spans +0x68; ends at +0x5f9, after the edit +0x5fd) |
| src/fallout/dialogue/menutopic.cpp:1224 | `char pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/dialogue/menutopic_decls.h:46 | `unsigned char padding[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:21 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/interface/fopipboymanager_decls.h:180 | `unsigned char prefix[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/fopipboymanager_decls_decl_fopipboymanager.h:181 | `unsigned char prefix[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/interface.cpp:8175 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/interface_rebase_Actor.h:223 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout/interface/interface_rebase_Actor.h:224-293 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout/interface/interface_rebase_Character.h:19 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | F | size 0x1C8 -> 0x1cc |
| src/fallout/interface/interface_rebase_Character.h:20-25 | 6 offsetof asserts (Character) | G | each value +4 (every offsetof assert of Character at or past 0x68 in these lines) |
| src/fallout/interface/interface_rebase_MobileObject.h:77 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout/interface/interface_rebase_MobileObject.h:78-94 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout/interface/interface_rebase_PlayerCharacter.h:42 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | F | size 0xE50 -> 0xe54 |
| src/fallout/interface/interface_rebase_PlayerCharacter.h:43-56 | 14 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:18 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:96 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/interface/interface_rtti3_variant.cpp:4013 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/interfacemanager.cpp:12354 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/blackjackmenu.cpp:3139 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/blackjackmenu_ctx_variant.cpp:1737 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/caravanmenu.cpp:20817 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/caravanmenu.cpp:23367 | `char m_auiShapeKeys[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/chargenmenu.cpp:827 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/chargenmenu.cpp:1369 | `int unk64;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu.cpp:1272 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu.cpp:2638 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu.cpp:3090 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu.cpp:3516 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:671 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:1800 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:2207 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/containermenu.cpp:2312 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/dialogmenu_runtime.h:494 | `unsigned char layoutPadding4[0x78];` | B | grow this pad by 4: [0x78] -> [0x78 + 4] (it spans +0x68; ends at +0x7c, after the edit +0x80) |
| src/fallout/interface/menus/dialogmenu_runtime.h:494 | `unsigned char layoutPadding4[0x78];` | B | in its base MobileObject (src/fallout/interface/menus/dialogmenu_runtime.h:195), shared by every declaration deriving from it: grow this pad by 4: [0x78] -> [0x78 + 4] (it spans +0x68; ends at +0x7c, after the edit +0x80) |
| src/fallout/interface/menus/dialogmenu_runtime.h:937-937 | 1 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| src/fallout/interface/menus/hackingmenu.cpp:3815 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu.cpp:218 | `char pad[0xa0];` | D | grow this pad by 4: [0xa0] -> [0xa0 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/hudmainmenu.cpp:4278 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu.cpp:5203 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu.cpp:5622 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu.cpp:5777 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu.cpp:7637 | `int m_00[37];` | D | grow this array by one 4-byte element: [37] -> [37 + 1] (it spans +0x68; ends at +0x94, after the edit +0x98) |
| src/fallout/interface/menus/hudmainmenu.cpp:8905 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu.cpp:10716 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/hudmainmenu_ctx2_variant.cpp:65 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/inventorymenu_decls.h:215 | `unsigned char layoutPadding00[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/inventorymenu_decls_decl_inventorymenu.h:219 | `unsigned char layoutPadding00[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/inventorymenu_decls_rtti_variant.h:217 | `unsigned char layoutPadding00[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/levelupmenu.cpp:1300 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/lockpickmenu.cpp:661 | `char pad00[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/lockpickmenu.cpp:1630 | `int m_aiPad[0x29];` | D | grow this array by one 4-byte element: [0x29] -> [0x29 + 1] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/lockpickmenu.cpp:2136 | `char m_auiShapeKeys[0x208];` | D | grow this pad by 4: [0x208] -> [0x208 + 4] (it spans +0x68; ends at +0x20c, after the edit +0x210) |
| src/fallout/interface/menus/lovetestermenu.cpp:143 | `char _pad[0xA4];` | D | grow this pad by 4: [0xA4] -> [0xA4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/lovetestermenu.cpp:297 | `char _pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/lovetestermenu.cpp:1465 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/lovetestermenu.cpp:2791 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/mapmenu.cpp:4505 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/mapmenu_decls.h:429 | `char refrData[0x60];` | A | grow the pad by 4: [0x60] -> [0x60 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:431 | `char refrData[0x60];` | A | grow the pad by 4: [0x60] -> [0x60 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout/interface/menus/racesexmenu.cpp:4732 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/racesexmenu.cpp:5072 | `int unk60, unk64, unk68, unk6c, unk70, unk74, unk78, unk7c;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x60 and ends at +0x80) |
| src/fallout/interface/menus/racesexmenu.cpp:7502 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/recipemenu.cpp:3515 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/recipemenu.cpp:4214 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/repairmenu.cpp:262 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/repairservicesmenu.cpp:482 | `int unk00[0x29];` | D | grow this array by one 4-byte element: [0x29] -> [0x29 + 1] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/roulettemenu.cpp:10076 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/roulettemenu_ctx_variant.cpp:9504 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/slotmachinemenu.cpp:1015 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/specialbookmenu.cpp:521 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/specialbookmenu.cpp:1791 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/startmenu.cpp:4593 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/statsmenu.cpp:2634 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/statsmenu.cpp:2731 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/surgerymenu.cpp:436 | `char pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/surgerymenu.cpp:857 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/surgerymenu.cpp:1310 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/surgerymenu.cpp:1560 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/surgerymenu.cpp:3027 | `char pad00[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/surgerymenu.cpp:3487 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/surgerymenu.cpp:3828 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/interface/menus/vatsmenu.cpp:1373 | `char _pad04[0xa0];` | D | grow this pad by 4: [0xa0] -> [0xa0 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/interface/menus/vatsmenu.cpp:2895 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/absorbeffect.cpp:743 | `char pad04[0xa4 - 4];` | D | grow this pad by 4: [0xa4 - 4] -> [0xa4 - 4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/magic/bounditemeffect.cpp:3356 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/chameleoneffect.cpp:582 | `int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/chameleoneffect.cpp:1000 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/concussioneffect_decls.h:261 | `char layoutPadding04[0xa0];` | B | grow this pad by 4: [0xa0] -> [0xa0 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/magic/invisibilityeffect.cpp:1076 | `int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/invisibilityeffect.cpp:1435 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:819 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:1254 | `char pad[0xb0 - 4];` | B | grow this pad by 4: [0xb0 - 4] -> [0xb0 - 4 + 4] (it spans +0x68; ends at +0xb0, after the edit +0xb4) |
| src/fallout/magic/magicballprojectile.cpp:1559 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:2370 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:4545 | `int unks_068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:5028 | `int unkp_068;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:6541 | `int unk60, unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80, unk84;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x60 and ends at +0x88) |
| src/fallout/magic/magicballprojectile.cpp:8080 | `DialogueActor* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile.cpp:8265 | `unsigned int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicballprojectile_o2_variant_od_oy_noo2_variant.cpp:513 | `xMid* m_68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicboltprojectile.cpp:572 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicboltprojectile.cpp:1226 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicboltprojectile.cpp:1311 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicboltprojectile.cpp:1696 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicboltprojectile.cpp:2920 | `char pad004[0x84];` | D | grow this pad by 4: [0x84] -> [0x84 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout/magic/magiccaster.cpp:2989 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magiccaster.cpp:4435 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magiccaster_private_MobileObject.h:78 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout/magic/magiccaster_private_MobileObject.h:79-95 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:19 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout/magic/magicfogprojectile.cpp:98 | `char _pad[0xC8];` | B | grow this pad by 4: [0xC8] -> [0xC8 + 4] (it spans +0x68; ends at +0xc8, after the edit +0xcc) |
| src/fallout/magic/magicfogprojectile.cpp:487 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicfogprojectile.cpp:782 | `char pad004[0xb8 - 4];` | D | grow this pad by 4: [0xb8 - 4] -> [0xb8 - 4 + 4] (it spans +0x68; ends at +0xb8, after the edit +0xbc) |
| src/fallout/magic/magicfogprojectile.cpp:1114 | `char pad004[0xac - 4];` | D | grow this pad by 4: [0xac - 4] -> [0xac - 4 + 4] (it spans +0x68; ends at +0xac, after the edit +0xb0) |
| src/fallout/magic/magicprojectile.cpp:1352 | `int unk80;` | C | in its base MobileObject (src/fallout/magic/magicprojectile.cpp:1355), shared by every declaration deriving from it: in its base SecondaryRef (src/fallout/magic/magicprojectile.cpp:1324), shared by every declaration deriving from it: insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicprojectile.cpp:1352 | `int unk80;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:1113 | `Process80F* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:2329 | `Process80F* m_pkProcess;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:3538 | `Scene* scene;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magictarget.cpp:860 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magictarget.cpp:1858 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/magictarget_decls.h:205 | `char baseLayout[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/magic/nighteyeeffect.cpp:293 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/reanimateeffect.cpp:1801 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/summoncreatureeffect.cpp:244 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/valuemodifiereffect.cpp:346 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/magic/valuemodifiereffect_decls.h:264 | `char padding04[160];` | B | grow this pad by 4: [160] -> [160 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout/magic/valuemodifiereffect_decls.h:335 | `char padding00[148];` | B | grow this pad by 4: [148] -> [148 + 4] (it spans +0x68; ends at +0x94, after the edit +0x98) |
| src/fallout/misc/main.cpp:7588 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/misc/saveload/bgssaveloadinitialdata.cpp:511 | `unsigned int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout/misc/taskqueueinterface_decls.h:382 | `unsigned char layoutPadding04[0xbc];` | B | grow this pad by 4: [0xbc] -> [0xbc + 4] (it spans +0x68; ends at +0xc0, after the edit +0xc4) |
| src/fallout/misc/taskqueueinterface_decls.h:779 | `char _pdbpad_1[435];` | B | grow this pad by 4: [435] -> [435 + 4] (it spans +0x68; ends at +0x1b3, after the edit +0x1b7) |
| src/fallout_shared/aiformulas.cpp:631 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/animation.cpp:6579 | `int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/bgsdecalmanager.cpp:2493 | `char pad60[0x12];` | D | grow this pad by 4: [0x12] -> [0x12 + 4] (it spans +0x68; ends at +0x72, after the edit +0x76) |
| src/fallout_shared/bgsdehydration.cpp:2637 | `unsigned int unknown68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/bgsdehydration.cpp:4298 | `int unk[33];` | D | grow this array by one 4-byte element: [33] -> [33 + 1] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/fallout_shared/bgsdestructibleobjectform.cpp:695 | `char _pad0[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout_shared/bgsentrypointfunction.cpp:86 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/bgsexplosion.cpp:536 | `class LoaderClientFB6` | D | in its base LoaderClientFB6 (src/fallout_shared/bgsexplosion.cpp:536), shared by every declaration deriving from it: MANUAL: no member could be placed at +0x68 by the scan; check by hand |
| src/fallout_shared/bgsperk_worker.h:359 | `unsigned char referenceData[0x50];` | A | grow the pad by 4: [0x50] -> [0x50 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/bgsperk_worker.h:362 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/bgsprojectile.cpp:951 | `int field68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/bgsterminal.cpp:1095 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/bgsterminal_decls.h:299 | `unsigned char layoutPadding0[0x5e4];` | B | grow this pad by 4: [0x5e4] -> [0x5e4 + 4] (it spans +0x68; ends at +0x5e4, after the edit +0x5e8) |
| src/fallout_shared/bgstouchspellform.cpp:160 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/combatformulas.cpp:1280 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/combatformulas_actor.h:226 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/fallout_shared/combatformulas_actor.h:227-296 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/fallout_shared/extradatalist.cpp:19475 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/extradatalist.cpp:22191 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/extradataobjects.cpp:7181 | `HighProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/inventorychanges.cpp:4015 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/inventorychanges.cpp:6780 | `EquipProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/inventorychanges.cpp:13783 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:1700 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:2886 | `EquipProcess* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:6853 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/medialocationcontroller_update_decls.h:190 | `unsigned char refData[0x50];` | A | grow the pad by 4: [0x50] -> [0x50 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/medialocationcontroller_update_decls.h:241 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:191 | `unsigned char refData[0x50];` | A | grow the pad by 4: [0x50] -> [0x50 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:242 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/modelloader.cpp:14631 | `unsigned int unk64;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/modelloader.cpp:18625 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/package.cpp:8888 | `unsigned int unk64;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/package_rtti_variant.cpp:838 | `Proc* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/packagelocation_reference.h:20 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/packagelocation_reference.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:19 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/tes.cpp:12004 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tes.cpp:12304 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesactorbase.cpp:577 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesactorbase.cpp:728 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesactorbase.cpp:1074 | `int field68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesactorbasedata.cpp:718 | `char pad[0xa4];` | B | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/fallout_shared/tesconditionfunctions.cpp:16 | `unsigned char padding[0x20c];` | D | grow this pad by 4: [0x20c] -> [0x20c + 4] (it spans +0x68; ends at +0x20c, after the edit +0x210) |
| src/fallout_shared/tesconditionfunctions.cpp:5524 | `unsigned char padding[0x140];` | D | grow this pad by 4: [0x140] -> [0x140 + 4] (it spans +0x68; ends at +0x140, after the edit +0x144) |
| src/fallout_shared/tesconditionfunctions.cpp:18059 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesconditionfunctions.cpp:18536 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesconditionfunctions.cpp:21307 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesconditionfunctions.cpp:21724 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:81-97 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:81-97 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:19 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:22 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |
| src/fallout_shared/tesconditionfunctions_decl_variant.cpp:17 | `unsigned char padding[0x20c];` | D | grow this pad by 4: [0x20c] -> [0x20c + 4] (it spans +0x68; ends at +0x20c, after the edit +0x210) |
| src/fallout_shared/tesconditionfunctions_o2_variant.cpp:16 | `unsigned char padding[0x20c];` | D | grow this pad by 4: [0x20c] -> [0x20c + 4] (it spans +0x68; ends at +0x20c, after the edit +0x210) |
| src/fallout_shared/tesconditionfunctions_rtm_variant.cpp:16 | `unsigned char padding[0x20c];` | D | grow this pad by 4: [0x20c] -> [0x20c + 4] (it spans +0x68; ends at +0x20c, after the edit +0x210) |
| src/fallout_shared/tescontainer.cpp:1088 | `unsigned unk64;` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/tescreature.cpp:1899 | `unsigned char reach, unk131;` | D | insert a 4-byte pad before this member (it is at +0x131; after the edit +0x135) |
| src/fallout_shared/tescreature.cpp:3294 | `Process* process;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tescreature_rtti2_variant.cpp:205 | `Sub70_CreatureInit m_70;` | D | insert a 4-byte pad before this member (it is at +0x70; after the edit +0x74) |
| src/fallout_shared/tesdatahandler.cpp:6190 | `int unk068;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesdatahandler.cpp:6283 | `int unk068;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesdatahandler.cpp:7227 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesdatahandler.cpp:7344 | `int unk068;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesdatahandler_forms.h:589 | `unsigned char formData[0x34];` | A | grow the pad by 4: [0x34] -> [0x34 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/tesdatahandler_forms.h:591 | `typedef char check_TESObjectREFR_size[(sizeof(TESObjectREFR) == 0x68) ? 1 : -1];` | F | size 0x68 -> 0x6c |
| src/fallout_shared/tesnpc_pc_decls.h:372 | `unsigned char refrData[0x68 - 0x18];` | A | grow the pad by 4: [0x68 - 0x18] -> [0x68 - 0x18 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:372 | `unsigned char refrData[0x68 - 0x18];` | A | grow the pad by 4: [0x68 - 0x18] -> [0x68 - 0x18 + 4] (TESObjectREFR then ends at +0x6C) |
| src/fallout_shared/tesobjectbook.cpp:744 | `unsigned int unk068;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesobjectdoor_decls.h:738 | `char unknown204[8];` | B | insert a 4-byte pad before this member (it is at +0x204; after the edit +0x208) |
| src/fallout_shared/tesobjectdoor_decls_decl_tesobjectdoor.h:738 | `char unknown204[8];` | B | insert a 4-byte pad before this member (it is at +0x204; after the edit +0x208) |
| src/fallout_shared/tesobjectrefr.cpp:6409 | `char pad[0x70];` | D | grow this pad by 4: [0x70] -> [0x70 + 4] (it spans +0x68; ends at +0x70, after the edit +0x74) |
| src/fallout_shared/tesobjectrefr.cpp:18911 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesobjectrefr.cpp:26579 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesobjectrefr.cpp:31056 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesobjectrefr.cpp:39305 | `int pad[0x2a];` | D | in its base RefVt (src/fallout_shared/tesobjectrefr.cpp:39161), shared by every declaration deriving from it: grow this array by one 4-byte element: [0x2a] -> [0x2a + 1] (it spans +0x68; ends at +0xac, after the edit +0xb0) |
| src/fallout_shared/tesobjectrefr.cpp:46363 | `char pad00[0x7f - 4];` | D | grow this pad by 4: [0x7f - 4] -> [0x7f - 4 + 4] (it spans +0x68; ends at +0x7f, after the edit +0x83) |
| src/fallout_shared/tesobjectrefr.cpp:47435 | `char pad04[0x74];` | D | grow this pad by 4: [0x74] -> [0x74 + 4] (it spans +0x68; ends at +0x78, after the edit +0x7c) |
| src/fallout_shared/tesobjectrefr.cpp:48212 | `unk78, unk7C, unk80, unk84;` | B | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x88) |
| src/fallout_shared/tesobjectrefr.cpp:48225 | `unk1A0, unk1A4, unk1A8, unk1AC, unk1B0, unk1B4, unk1B8, unk1BC, unk1C0, unk1C4;` | B | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:48238 | `unk1A0, unk1A4, unk1A8, unk1AC, unk1B0, unk1B4, unk1B8, unk1BC;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:48249 | `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154, unk158, unk15C;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:48260 | `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:48271 | `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:48282 | `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:48293 | `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x40 and ends at +0x98) |
| src/fallout_shared/tesobjectrefr.cpp:49831 | `EqProcess* m_pkProcess; // +0x68` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesobjectrefr.cpp:50827 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesobjectweap.cpp:3231 | `int field068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tessaveloadgame.cpp:10138 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tessaveloadgame.cpp:10272 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptcompiler.cpp:836 | `char unk00[0x200];` | D | grow this pad by 4: [0x200] -> [0x200 + 4] (it spans +0x68; ends at +0x200, after the edit +0x204) |
| src/fallout_shared/tesscriptfunctions.cpp:22549 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:27310 | `unsigned int field_68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:27381 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:27531 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:28396 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:28623 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:29369 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:29727 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:30118 | `char unk04[0x90];` | D | grow this pad by 4: [0x90] -> [0x90 + 4] (it spans +0x68; ends at +0x94, after the edit +0x98) |
| src/fallout_shared/tesscriptfunctions.cpp:31875 | `unsigned int unk68;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesscriptfunctions.cpp:45108 | `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;` | C | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/fallout_shared/tesscriptfunctions.cpp:47604 | `unsigned int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/tesspelllist.cpp:321 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/fallout_shared/testopicinfo.cpp:1248 | `char pad[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/havok/physics/dynamics/world/util/hkpworldoperationutil.cpp:4058 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00420000_od.cpp:2685 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00420000_od_rtti_variant.cpp:1397 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00460000_od.cpp:3879 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_007c0000_od.cpp:1498 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00860000_od.cpp:6705 | `Process* process;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00880000_od.cpp:1523 | `OwnerInfo* owner;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00880000_od.cpp:2132 | `B5512Target* m_pFlagTarget;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008a0000_od.cpp:3180 | `char pad0[0xa4];` | D | grow this pad by 4: [0xa4] -> [0xa4 + 4] (it spans +0x68; ends at +0xa4, after the edit +0xa8) |
| src/staging/blk_008c0000_o2_od_noo2_variant.cpp:408 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:811 | `char m_pad04[0x84];` | D | grow this pad by 4: [0x84] -> [0x84 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:1025 | `char m_pad04[0x84];` | D | grow this pad by 4: [0x84] -> [0x84 + 4] (it spans +0x68; ends at +0x88, after the edit +0x8c) |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:1403 | `unsigned int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_od.cpp:1827 | `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/staging/blk_008c0000_od.cpp:2944 | `unsigned int unknown68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_od.cpp:4565 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_od.cpp:5314 | `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/staging/blk_008c0000_od.cpp:5481 | `unsigned int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_od_rtti_variant.cpp:1132 | `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;` | D | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x64 and ends at +0x84) |
| src/staging/blk_008c0000_od_rtti_variant.cpp:2092 | `unsigned int unknown68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_od_rtti_variant.cpp:3507 | `int unk68;` | B | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_008c0000_od_rtti_variant.cpp:4520 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00920000_od.cpp:4694 | `int m_6c[7];` | D | in its base xB1 (src/staging/blk_00920000_od.cpp:4689), shared by every declaration deriving from it: grow this array by one 4-byte element: [7] -> [7 + 1] (it spans +0x68; ends at +0x70, after the edit +0x74) |
| src/staging/blk_00920000_od.cpp:5584 | `TickProc* unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00940000_od.cpp:638 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00940000_od.cpp:981 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00940000_od.cpp:1656 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00960000_od.cpp:1068 | `char pad[0xcc];` | D | grow this pad by 4: [0xcc] -> [0xcc + 4] (it spans +0x68; ends at +0xcc, after the edit +0xd0) |
| src/staging/blk_00960000_od.cpp:2023 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00960000_od.cpp:2954 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00960000_od.cpp:3594 | `int unk068;` | C | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00960000_od.cpp:6030 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_009a0000_od.cpp:3608 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_009a0000_od.cpp:6430 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_009a0000_od.cpp:7347 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_009a0000_od.cpp:8296 | `int unk4C, unk50, unk54, unk58, unk5C, unk60, unk64, unk68, unk6C, unk70, unk74, unk78;` | B | insert a 4-byte name inside this declarator list at +0x68 (before the name for +0x68; the list starts at +0x4c and ends at +0x7c) |
| src/staging/blk_009a0000_od.cpp:8312 | `NiPointer<AnimIdle> m_spUnk150;` | B | insert a 4-byte pad before this member (it is at +0x150; after the edit +0x154) |
| src/staging/blk_009a0000_od.cpp:8635 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_009c0000_o2_od_oy_noo2_variant.cpp:229 | `char m_pad04[0xf8];` | D | grow this pad by 4: [0xf8] -> [0xf8 + 4] (it spans +0x68; ends at +0xfc, after the edit +0x100) |
| src/staging/blk_009c0000_od.cpp:3377 | `char pad04[0xf4];` | D | grow this pad by 4: [0xf4] -> [0xf4 + 4] (it spans +0x68; ends at +0xf8, after the edit +0xfc) |
| src/staging/blk_00a40000_o2.cpp:4929 | `int* m_piValue;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00ba0000_o2.cpp:12408 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00c40000_od.cpp:5083 | `unsigned char unk28[0x68];` | D | grow this pad by 4: [0x68] -> [0x68 + 4] (it spans +0x68; ends at +0x90, after the edit +0x94) |
| src/staging/blk_00c60000_o2.cpp:9121 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00c60000_o2.cpp:10702 | `int unk68;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00c60000_o2.cpp:25157 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00c60000_od_o2_nood_variant.cpp:3779 | `unsigned int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2.cpp:3048 | `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_decl_variant.cpp:1397 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_decl_variant_ob1_variant.cpp:1400 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_fpfast_variant.cpp:1397 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_fpfast_variant_rtm_variant.cpp:1399 | `int unk068;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_gs_nogs_variant.cpp:1251 | `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_gs_nogs_variant_rtm_variant.cpp:1253 | `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/staging/blk_00e40000_o2_rtm_variant.cpp:1250 | `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;` | D | insert a 4-byte pad before this member (it is at +0x68; after the edit +0x6c) |
| src/statsmenu_Actor.h:224 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | F | size 0x1B4 -> 0x1b8 |
| src/statsmenu_Actor.h:225-294 | 70 offsetof asserts (Actor) | G | each value +4 (every offsetof assert of Actor at or past 0x68 in these lines) |
| src/statsmenu_Character.h:21 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | F | size 0x1C8 -> 0x1cc |
| src/statsmenu_Character.h:22-27 | 6 offsetof asserts (Character) | G | each value +4 (every offsetof assert of Character at or past 0x68 in these lines) |
| src/statsmenu_MobileObject.h:79 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | F | size 0x88 -> 0x8c |
| src/statsmenu_MobileObject.h:80-96 | 17 offsetof asserts (MobileObject) | G | each value +4 (every offsetof assert of MobileObject at or past 0x68 in these lines) |
| src/statsmenu_PlayerCharacter.h:41 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | F | size 0xE50 -> 0xe54 |
| src/statsmenu_PlayerCharacter.h:42-54 | 13 offsetof asserts (PlayerCharacter) | G | each value +4 (every offsetof assert of PlayerCharacter at or past 0x68 in these lines) |
| src/statsmenu_TESObjectREFR.h:20 | `CellDataNode* m_pRenderData; // +0x64` | A | add the 4-byte field after this last member (TESObjectREFR then ends at +0x6C) |
| src/statsmenu_TESObjectREFR.h:98 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | F | size 0x68 -> 0x6c |

## Category 2: every `new` of a family object (45)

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
| src/fallout_shared/tesscriptfunctions.cpp:8447 | `pplacedref = (RefVt*)new FUN_008d1d30();` | BY-NUMBER | sizeof(FUN_008d1d30) 0x1c8 from src/fallout_shared/tesscriptfunctions.cpp:8394, placed by number (none) |
| src/fallout_shared/teswater.cpp:5944 | `Reference61* reference2 = new Reference61;` | BY-NUMBER | sizeof(Reference61) 0x68 from src/fallout_shared/teswater.cpp:5613, placed by number (none) |
| src/staging/blk_00420000_od.cpp:3026 | `pRef = new CloneRef;` | BY-NUMBER | sizeof(CloneRef) 0x88 from src/staging/blk_00420000_od.cpp:2518, placed by number (none) |
| src/staging/blk_009a0000_od.cpp:5919 | `result = new FUN_009ac200(form, owner, flags, position, rotation);` | BY-NUMBER | sizeof(FUN_009ac200) 0x104 from src/staging/blk_009a0000_od.cpp:5806, placed by number (none) = the Explosion constructor |
| src/staging/blk_009a0000_od.cpp:8201 | `obj = new FUN_009b4020(a1, a2, a4, *(NiPoint3*)&DAT_011f426c, 0.0f, 0.0f);` | BY-NUMBER | sizeof(FUN_009b4020) 0x154 from src/staging/blk_009a0000_od.cpp:8102, placed by number (none) = the GrenadeProjectile constructor |

## Category 3: raw offsets on family-typed pointers (265; 245 at or past 0x68)

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:301 | `return *(int*)((char*)this + 0x108);` | MOVES (+0x108) | `this` is FUN_004f8960_shell; by the header: Actor::m_eLifeState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:414 | `return *((bool*)((char*)pThis + 0x145));` | MOVES (+0x145) | `pThis` is Actor; by the header: Actor::ActorBaseConfiguration |
| src/fallout/ai/actor.cpp:437 | `return *((bool*)((char*)this + 0x1b0));` | MOVES (+0x1b0) | `this` is FUN_0087eeb0_shell; by the header: Actor::m_bFlagAfterSitSleepState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:690 | `if (*reinterpret_cast<void**>(reinterpret_cast<char*>(this) + 0x170) &&` | MOVES (+0x170) | `this` is FUN_0087f750_shell; by the header: Actor::FormReferenceState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:691 | `_FNV_GetFormType(*reinterpret_cast<void**>(reinterpret_cast<char*>(this) + 0x170)) == 0...` | MOVES (+0x170) | `this` is FUN_0087f750_shell; by the header: Actor::FormReferenceState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:693 | `pCell = *reinterpret_cast<TESObjectCELL**>(reinterpret_cast<char*>(this) + 0x170);` | MOVES (+0x170) | `this` is FUN_0087f750_shell; by the header: Actor::FormReferenceState (class guessed from the unit) |
| src/fallout/ai/actor.cpp:918 | `*(S12_0087f800*)((char*)apRef + 0x160) = *(S12_0087f800*)reinterpret_cast<TESTopicInfo*...` | MOVES (+0x160) | `apRef` is TESObjectREFR; by the header: Actor::m_kFormPosition (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:919 | `*(float*)((char*)apRef + 0x16c) = reinterpret_cast<Vtbl_0087f800*>(apRef)->v175(0);` | MOVES (+0x16c) | `apRef` is TESObjectREFR; by the header: Actor::FormPositionData (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:921 | `*(TESObjectCELL**)((char*)apRef + 0x170) = apRef->GetParentCell();` | MOVES (+0x170) | `apRef` is TESObjectREFR; by the header: Actor::FormReferenceState (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:923 | `*(TESWorldSpace**)((char*)apRef + 0x170) = FUN_00575d70(apRef);` | MOVES (+0x170) | `apRef` is TESObjectREFR; by the header: Actor::FormReferenceState (past the declared TESObjectREFR; by the Actor header) |
| src/fallout/ai/actor.cpp:1279 | `if (*(VTableHelper_0087fa10**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_0087fa10_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1281 | `(*(VTableHelper_0087fa10**)((char*)this + 0x68))->vfn_118(abValue);` | MOVES (+0x68) | `this` is FUN_0087fa10_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1282 | `(*(VTableHelper_0087fa10**)((char*)this + 0x68))->vfn_4a0();` | MOVES (+0x68) | `this` is FUN_0087fa10_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1464 | `if (*(DummyProcess_0087faa0**)((char*)this + 0x68) != 0)` | MOVES (+0x68) | `this` is FUN_0087faa0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1466 | `(*(DummyProcess_0087faa0**)((char*)this + 0x68))->v294(this);` | MOVES (+0x68) | `this` is FUN_0087faa0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1491 | `FUN_0087fad0_Node* pNode = reinterpret_cast<FUN_0087fad0_Node*>(reinterpret_cast<char*>...` | MOVES (+0xfc) | `this` is FUN_0087fad0_Actor; by the header: Actor::m_kSecondPointerList (class guessed from the unit) |
| src/fallout/ai/actor.cpp:1497 | `reinterpret_cast<FUN_0087fad0_Node*>(reinterpret_cast<char*>(this) + 0xfc)->_ref_009053...` | MOVES (+0xfc) | `this` is FUN_0087fad0_Actor; by the header: Actor::m_kSecondPointerList (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2046 | `if (*(int*)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_00881650_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2048 | `ActorPackageContext* actorPack = (ActorPackageContext*)(*(int*)((char*)this + 0x68) + 4);` | MOVES (+0x68) | `this` is FUN_00881650_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2715 | `if (*(DummyProcess0x40c**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_00884560_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:2717 | `if ((*(DummyProcess0x40c**)((char*)this + 0x68))->v40c())` | MOVES (+0x68) | `this` is FUN_00884560_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3183 | `return *reinterpret_cast<_Vtbl008846e0**>(reinterpret_cast<char*>(this) + 0x190)` | MOVES (+0x190) | `this` is FUN_008846e0_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3184 | `? (*reinterpret_cast<_Vtbl008846e0**>(reinterpret_cast<char*>(this) + 0x190))->vfn_20()` | MOVES (+0x190) | `this` is FUN_008846e0_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3300 | `*((bool*)((char*)pThis + 0x14d)) = true;` | MOVES (+0x14d) | `pThis` is Actor; by the header: Actor::m_bSecondActorFlag |
| src/fallout/ai/actor.cpp:3304 | `*((bool*)((char*)pThis + 0x14d)) = false;` | MOVES (+0x14d) | `pThis` is Actor; by the header: Actor::m_bSecondActorFlag |
| src/fallout/ai/actor.cpp:3534 | `if (*reinterpret_cast<_Dummy_00884f80**>(reinterpret_cast<char*>(this) + 0x68))` | MOVES (+0x68) | `this` is FUN_00884f80_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3536 | `(*reinterpret_cast<_Dummy_00884f80**>(reinterpret_cast<char*>(this) + 0x68))->FUN_00884...` | MOVES (+0x68) | `this` is FUN_00884f80_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:3537 | `(*reinterpret_cast<_Dummy_00884f80**>(reinterpret_cast<char*>(this) + 0x68))->FUN_00884...` | MOVES (+0x68) | `this` is FUN_00884f80_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4462 | `(*(DummyProcess_00888af0**)((char*)this + 0x68))->fn_2f4();` | MOVES (+0x68) | `this` is FUN_00888af0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4549 | `(*reinterpret_cast<float(__thiscall***)(void*, int)>(reinterpret_cast<char*>(this) + 0x...` | MOVES (+0xa4) | `this` is FUN_0088b740_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4550 | `reinterpret_cast<char*>(this) + 0xa4, aiWhich) < 0.0f)` | MOVES (+0xa4) | `this` is FUN_0088b740_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4702 | `if (!*(void**)((char*)this + 0x68) \|\| (*(TESResponse**)((char*)this + 0x68))->GetNext()...` | MOVES (+0x68) | `this` is FUN_0088c650_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4702 | `if (!*(void**)((char*)this + 0x68) \|\| (*(TESResponse**)((char*)this + 0x68))->GetNext()...` | MOVES (+0x68) | `this` is FUN_0088c650_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4709 | `(*(FakeProc**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_0088c650_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4843 | `return ((VTable0xa4*)((char*)this + 0xa4))->v3(0x16);` | MOVES (+0xa4) | `this` is FUN_00893500_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4863 | `int ibaseFatigue = ((ActorValueOwner_00893530*)((char*)this + 0xa4))->GetBaseActorValue...` | MOVES (+0xa4) | `this` is FUN_00893530_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4864 | `return ibaseFatigue ? ((ActorValueOwner_00893530*)((char*)this + 0xa4))->GetCurrentActo...` | MOVES (+0xa4) | `this` is FUN_00893530_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:4958 | `return *(Animation**)((char*)this + 0x6a0);` | MOVES (+0x6a0) | `this` is FUN_00897b30_shell; by the header: no named field in the Actor header near 0x6a0 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5461 | `return *(TESObjectREFR**)((char*)this + 0x638);` | MOVES (+0x638) | `this` is FUN_0089f4e0_shell; by the header: no named field in the Actor header near 0x638 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5483 | `float fresult = ((DummyAVOwner*)((char*)this + 0xa4))->v3(0xd);` | MOVES (+0xa4) | `this` is FUN_008a0c20_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5521 | `return *(Actor**)((char*)this + 0x128);` | MOVES (+0x128) | `this` is FUN_008a16b0_shell; by the header: Actor::m_pCurrentActor (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5920 | `if (*(DummyVtable_008a1710**)((char*)this + 0x68) &&` | MOVES (+0x68) | `this` is FUN_008a1710_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5921 | `(*(DummyVtable_008a1710**)((char*)this + 0x68))->GetCurrentWeaponData())` | MOVES (+0x68) | `this` is FUN_008a1710_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:5923 | `return (TESObjectWEAP*)(*(DummyVtable_008a1710**)((char*)this + 0x68))->GetCurrentWeapo...` | MOVES (+0x68) | `this` is FUN_008a1710_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:6784 | `if (*(DummyProcess008a5e40**)((char*)this + 0x68) != 0)` | MOVES (+0x68) | `this` is FUN_008a5e40_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:6786 | `(*(DummyProcess008a5e40**)((char*)this + 0x68))->v320(abflag);` | MOVES (+0x68) | `this` is FUN_008a5e40_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:7518 | `if (*((bool*)((char*)this + 0x7d)))` | MOVES (+0x7d) | `this` is FUN_008a67f0_shell; by the header: MobileObject::m_bSecondBooleanValue (class guessed from the unit) |
| src/fallout/ai/actor.cpp:8118 | `if (*reinterpret_cast<_FakeProcess_008a7570**>(reinterpret_cast<char*>(this) + 0x68))` | MOVES (+0x68) | `this` is FUN_008a7570_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:8120 | `return (*reinterpret_cast<_FakeProcess_008a7570**>(reinterpret_cast<char*>(this) + 0x68...` | MOVES (+0x68) | `this` is FUN_008a7570_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:9315 | `return *(ActorMagicProcess**)((char*)this + 0x68)` | MOVES (+0x68) | `this` is FUN_008ace90_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:9316 | `? (*(ActorMagicProcess**)((char*)this + 0x68))->GetCachedFlag(0x10000000)` | MOVES (+0x68) | `this` is FUN_008ace90_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:9720 | `return *(TESActorBase**)((char*)this + 0x148);` | MOVES (+0x148) | `this` is FUN_008ae600_get; by the header: Actor::m_pActorBase (class guessed from the unit) |
| src/fallout/ai/actor.cpp:9731 | `*((bool*)((char*)this + 0x126)) = abvalue;` | MOVES (+0x126) | `this` is FUN_008ae640_shell; by the header: Actor::ActorReferenceListData (class guessed from the unit) |
| src/fallout/ai/actor.cpp:9950 | `(*reinterpret_cast<Tgt_b**>(reinterpret_cast<char*>(this) + 0x190))->FUN_009dba30(pRequ...` | MOVES (+0x190) | `this` is B_008b3630; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:10427 | `(*(_DummyMover_008b39f0**)((char*)this + 0x190))->v1(auiMoveMode);` | MOVES (+0x190) | `this` is FUN_008b39f0_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:10444 | `(*(ActorMover**)((char*)this + 0x190))->StopMoving();` | MOVES (+0x190) | `this` is FUN_008b3ab0_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:10457 | `return GetByteAtOffset70(*(void**)((char*)this + 0x190));` | MOVES (+0x190) | `this` is FUN_008b3b90_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:10489 | `return FUN_008b3c10(*(void**)((char*)this + 0x190));` | MOVES (+0x190) | `this` is FUN_008b3bf0_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:11014 | `if (*reinterpret_cast<DummyProcess008b70d0**>(reinterpret_cast<char*>(this) + 0x68))` | MOVES (+0x68) | `this` is FUN_008b70d0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:11016 | `return (*reinterpret_cast<DummyProcess008b70d0**>(reinterpret_cast<char*>(this) + 0x68)...` | MOVES (+0x68) | `this` is FUN_008b70d0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:12490 | `if (*(_Process_008ba3e0**)((char*)this + 0x68) != 0)` | MOVES (+0x68) | `this` is FUN_008ba3e0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:12492 | `return (*(_Process_008ba3e0**)((char*)this + 0x68))->v445();` | MOVES (+0x68) | `this` is FUN_008ba3e0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:12954 | `if (*(DummyVtable_008ba410**)((char*)this + 0x68) != 0)` | MOVES (+0x68) | `this` is FUN_008ba410_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:12956 | `return (*(DummyVtable_008ba410**)((char*)this + 0x68))->v6ec();` | MOVES (+0x68) | `this` is FUN_008ba410_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13419 | `if (*(VCall_6e8**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is FUN_008ba440_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13421 | `return (*(VCall_6e8**)((char*)this + 0x68))->v442();` | MOVES (+0x68) | `this` is FUN_008ba440_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13514 | `*(NiAVObject**)((char*)this + 0xe34) = apSightingNode;` | MOVES (+0xe34) | `this` is FUN_008bbbf0_shell; by the header: no named field in the Actor header near 0xe34 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13788 | `if (*(_FakeProcess_008bbc10**)((char*)this + 0x68) != 0)` | MOVES (+0x68) | `this` is FUN_008bbc10_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13790 | `return (*(_FakeProcess_008bbc10**)((char*)this + 0x68))->v257();` | MOVES (+0x68) | `this` is FUN_008bbc10_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13804 | `*(float*)((char*)this + 0x178) = -1.0f;` | MOVES (+0x178) | `this` is FUN_008bbdb0_shell; by the header: Actor::TwoBooleanFourFloatData (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13805 | `*(float*)((char*)this + 0x17c) = -1.0f;` | MOVES (+0x17c) | `this` is FUN_008bbdb0_shell; by the header: Actor::BooleanAndFiveFloatSettings (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13806 | `*(float*)((char*)this + 0x180) = -1.0f;` | MOVES (+0x180) | `this` is FUN_008bbdb0_shell; by the header: Actor::FiveFloatBooleanData (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13807 | `*(float*)((char*)this + 0x184) = -1.0f;` | MOVES (+0x184) | `this` is FUN_008bbdb0_shell; by the header: Actor::FloatFlagSettings (class guessed from the unit) |
| src/fallout/ai/actor.cpp:13818 | `*(float*)((char*)this + 0x188) = -1.0f;` | MOVES (+0x188) | `this` is FUN_008bbe00_shell; by the header: Actor::m_fFourthFloat (class guessed from the unit) |
| src/fallout/ai/actor.cpp:15831 | `*(float*)((char*)this + 0x19c) = -1.0f;` | MOVES (+0x19c) | `this` is FUN_008c4400_shell; by the header: Actor::m_fPackageParameter (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16463 | `if (*(GarbageCollectorDeleteB**)((char*)this + 0x1b4) != 0)` | MOVES (+0x1b4) | `this` is FUN_008d29b0_impl; by the header: Actor::ActorSleepState+0x3 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16465 | `if (*(GarbageCollectorDeleteB**)((char*)this + 0x1b4) == pArg)` | MOVES (+0x1b4) | `this` is FUN_008d29b0_impl; by the header: Actor::ActorSleepState+0x3 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16470 | `FUN_00868560(*(GarbageCollectorDeleteB**)((char*)this + 0x1b4));` | MOVES (+0x1b4) | `this` is FUN_008d29b0_impl; by the header: Actor::ActorSleepState+0x3 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16474 | `delete *(GarbageCollectorDeleteB**)((char*)this + 0x1b4);` | MOVES (+0x1b4) | `this` is FUN_008d29b0_impl; by the header: Actor::ActorSleepState+0x3 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16477 | `*(GarbageCollectorDeleteB**)((char*)this + 0x1b4) = pArg;` | MOVES (+0x1b4) | `this` is FUN_008d29b0_impl; by the header: Actor::ActorSleepState+0x3 (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16489 | `*reinterpret_cast<bool*>(reinterpret_cast<char*>(apActor) + 0x1c0) =` | MOVES (+0x1c0) | `apActor` is Actor; by the header: Actor::ActorSleepState+0xf |
| src/fallout/ai/actor.cpp:16895 | `if (*reinterpret_cast<_Proc9344a0**>(reinterpret_cast<char*>(this) + 0x68))` | MOVES (+0x68) | `this` is FUN_009344a0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:16897 | `return (*reinterpret_cast<_Proc9344a0**>(reinterpret_cast<char*>(this) + 0x68))->GetCur...` | MOVES (+0x68) | `this` is FUN_009344a0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:17144 | `bool bResult = FUN_009526b0() ? false : (((VTable0A4*)((char*)this + 0xa4))->vfn_8(0x2e...` | MOVES (+0xa4) | `this` is FUN_00954cc0_shell; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:17202 | `if (*(DummyMover**)((char*)this + 0x190))` | MOVES (+0x190) | `this` is FUN_00964190_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:17204 | `delete *(DummyMover**)((char*)this + 0x190);` | MOVES (+0x190) | `this` is FUN_00964190_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:17206 | `*(DummyMover**)((char*)this + 0x190) = new DummyMover(this);` | MOVES (+0x190) | `this` is FUN_00964190_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:17704 | `*((unsigned char*)this + 0xf0) = abBlock;` | MOVES (+0xf0) | `this` is FUN_00894cc0_shell; by the header: Actor::m_bFlagBeforeTwoBooleans (class guessed from the unit) |
| src/fallout/ai/actor.cpp:21781 | `if (*(ProcVT**)((char*)this + 0x68))` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:21783 | `bnoWeapon = !(*(ProcVT**)((char*)this + 0x68))->V454();` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:21784 | `parmor = (*(ProcVT**)((char*)this + 0x68))->V148();` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:21792 | `FUN_00647d10(this ? (void*)((char*)this + 0xa4) : 0, uiArmorFlags, pWeap, bsneaking,` | MOVES (+0xa4) | `this` is ActorX; by the header: Actor::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22961 | `if (*(Proc**)((char*)this + 0x68) && !Interface::IsMenuActive(0x3f0, 0))` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22963 | `(*(Proc**)((char*)this + 0x68))->V464(this);` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22964 | `if ((*(Proc**)((char*)this + 0x68))->V6b8())` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22965 | `(*(Proc**)((char*)this + 0x68))->V6b8()->FUN_009bb080(fTime, this);` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22975 | `if (*(Proc**)((char*)this + 0x68) && !(*(Proc**)((char*)this + 0x68))->GetNext())` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22975 | `if (*(Proc**)((char*)this + 0x68) && !(*(Proc**)((char*)this + 0x68))->GetNext())` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:22976 | `(*(Proc**)((char*)this + 0x68))->ClearProcessState(this);` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25361 | `*(int*)((char*)this + 0x110) = 0xff;` | MOVES (+0x110) | `this` is ActorX; by the header: Actor::m_eAnimationGroup (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25362 | `(*(Proc**)((char*)this + 0x68))->V620(1);` | MOVES (+0x68) | `this` is ActorX; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25698 | `if (!((ActorVT_8a1a70*)this)->V22c(false) && *(int*)((char*)this + 0x10c))` | MOVES (+0x10c) | `this` is FUN_008a1a70_shell; by the header: Actor::m_eCriticalStage (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25699 | `_FNV_Warning("Applying critical stage %i to actor '%s' (%08X) who is not dead", *(int*)...` | MOVES (+0x10c) | `this` is FUN_008a1a70_shell; by the header: Actor::m_eCriticalStage (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25701 | `switch (*(int*)((char*)this + 0x10c))` | MOVES (+0x10c) | `this` is FUN_008a1a70_shell; by the header: Actor::m_eCriticalStage (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25713 | `if (!((ActorVT_8a1a70*)this)->V360() && *(ActorVT_8a1a70**)((char*)this + 0xc0) &&` | MOVES (+0xc0) | `this` is FUN_008a1a70_shell; by the header: Actor::m_pActorReference (class guessed from the unit) |
| src/fallout/ai/actor.cpp:25714 | `(*(ActorVT_8a1a70**)((char*)this + 0xc0))->V360())` | MOVES (+0xc0) | `this` is FUN_008a1a70_shell; by the header: Actor::m_pActorReference (class guessed from the unit) |
| src/fallout/ai/actor.cpp:30013 | `if (*(void**)((char*)this + 0x68) && apObject)` | MOVES (+0x68) | `this` is FUN_008b0bd0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:30046 | `(*(VT68_8b0bd0**)((char*)this + 0x68))->V4fc(pProperty);` | MOVES (+0x68) | `this` is FUN_008b0bd0_shell; by the header: MobileObject::m_pBaseProcess (class guessed from the unit) |
| src/fallout/ai/actor.cpp:30136 | `*(fnv_008b30f0::FUN_009dad00**)((char*)this + 0x190) = new fnv_008b30f0::FUN_009dad00(t...` | MOVES (+0x190) | `this` is ActorX; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/actor.cpp:33237 | `return *(reinterpret_cast<char*>(this) + 0xe2d);` | MOVES (+0xe2d) | `this` is ActorStub; by the header: no named field in the Actor header near 0xe2d (class guessed from the unit) |
| src/fallout/ai/actor.cpp:33497 | `*reinterpret_cast<float*>(reinterpret_cast<char*>(this) + 0x1b8) = -1.0f;` | MOVES (+0x1b8) | `this` is Character; by the header: Character::m_fFirstResetValue |
| src/fallout/ai/actor.cpp:33498 | `*reinterpret_cast<float*>(reinterpret_cast<char*>(this) + 0x1bc) = -1.0f;` | MOVES (+0x1bc) | `this` is Character; by the header: Character::m_fSecondValue |
| src/fallout/ai/actor.cpp:43393 | `pnode = ((Aad40ProcVT*)((char*)this + 0x94))->s2();` | MOVES (+0x94) | `this` is P09A; by the header: Actor::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:58644 | `((UEMagicTarget*)((char*)this + 0x94))->FUN_008248e0(apObject, true);` | MOVES (+0x94) | `this` is FUN_0088d7d0_shell; by the header: Actor::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/actor.cpp:58649 | `((UEMagicTarget*)((char*)g_thePlayer + 0x94))->FUN_00823c40(0.0f);` | MOVES (+0x94) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::MagicTarget subobject |
| src/fallout/ai/actor.h:368 | `if (!*(unsigned char*)((char*)this + 0x64a) && DAT_011e07d0)` | MOVES (+0x64a) | `this` is Actor; by the header: no named field in the Actor header near 0x64a |
| src/fallout/ai/actor_magic.cpp:976 | `reinterpret_cast<FUN_00815380_shell*>(reinterpret_cast<char*>(this) + 0x88)->TryCast(0);` | MOVES (+0x88) | `this` is FUN_008c1de0_shell; by the header: Actor::MagicCaster subobject (class guessed from the unit) |
| src/fallout/ai/actor_magic.cpp:4609 | `((FUN_00824400_target*)((char*)this + 0x94))->FUN_00824400(pSpell_2, 0, 0);` | MOVES (+0x94) | `this` is FUN_008c2b60_shell; by the header: Actor::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/actor_magic.cpp:4618 | `((FUN_00824400_target*)((char*)this + 0x94))->FUN_00824400(_pRaceSpell, 0, 0);` | MOVES (+0x94) | `this` is FUN_008c2b60_shell; by the header: Actor::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/actor_magic.cpp:4629 | `((FUN_00824400_target*)((char*)this + 0x94))->FUN_008248e0((MagicItem*)pItemCur->GetObj...` | MOVES (+0x94) | `this` is FUN_008c2b60_shell; by the header: Actor::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/actor_magic.cpp:4638 | `((FUN_00824400_target*)((char*)this + 0x94))->FUN_00824400(pAddiction, 0, 0);` | MOVES (+0x94) | `this` is FUN_008c2b60_shell; by the header: Actor::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/actor_rtti2_actor.h:368 | `if (!*(unsigned char*)((char*)this + 0x64a) && DAT_011e07d0)` | MOVES (+0x64a) | `this` is Actor; by the header: no named field in the Actor header near 0x64a |
| src/fallout/ai/actor_rtti_actor.h:368 | `if (!*(unsigned char*)((char*)this + 0x64a) && DAT_011e07d0)` | MOVES (+0x64a) | `this` is Actor; by the header: no named field in the Actor header near 0x64a |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:381 | `if (!*(unsigned char*)((char*)this + 0x64a) && DAT_011e07d0)` | MOVES (+0x64a) | `this` is Actor; by the header: no named field in the Actor header near 0x64a |
| src/fallout/ai/actor_rtti_character.h:368 | `if (!*(unsigned char*)((char*)this + 0x64a) && DAT_011e07d0)` | MOVES (+0x64a) | `this` is Actor; by the header: no named field in the Actor header near 0x64a |
| src/fallout/ai/aitaskmanager.cpp:1221 | `if (*(bool*)((char*)pact + 0xbc))` | MOVES (+0xbc) | `pact` is Actor; by the header: Actor::m_bFirstActorFlag |
| src/fallout/ai/character.cpp:27 | `return this ? reinterpret_cast<MagicTarget*>(reinterpret_cast<char*>(this) + 0x94) : 0;` | MOVES (+0x94) | `this` is Character; by the header: Character::MagicTarget subobject |
| src/fallout/ai/character.cpp:44 | `if (*(void**)(reinterpret_cast<char*>(this) + 0x7dc) != 0 &&` | MOVES (+0x7dc) | `this` is Character; by the header: no named field in the Character header near 0x7dc |
| src/fallout/ai/character.cpp:45 | `*(void**)((char*)*(void**)(reinterpret_cast<char*>(this) + 0x7dc) + 4) != 0)` | MOVES (+0x7dc) | `this` is Character; by the header: no named field in the Character header near 0x7dc |
| src/fallout/ai/character.cpp:48 | `*(void**)((char*)*(void**)(reinterpret_cast<char*>(this) + 0x7dc) + 4))` | MOVES (+0x7dc) | `this` is Character; by the header: no named field in the Character header near 0x7dc |
| src/fallout/ai/character.cpp:54 | `if (marker && *(void**)(reinterpret_cast<char*>(marker) + 4) != 0)` | STAYS (+0x4) | `marker` is MusicMarkerReference; by the header: ? |
| src/fallout/ai/character.cpp:55 | `return reinterpret_cast<AudioMarkerDataCalls*>(*(void**)(reinterpret_cast<char*>(marker...` | STAYS (+0x4) | `marker` is MusicMarkerReference; by the header: ? |
| src/fallout/ai/character.cpp:100 | `*(float*)((char*)this_ptr + 0x1c4) = value;` | MOVES (+0x1c4) | `this_ptr` is Character; by the header: Character::m_fThirdValue |
| src/fallout/ai/character.cpp:135 | `((float*)((char*)this + 0x1b8))[0] = -1.0f;` | MOVES (+0x1b8) | `this` is FUN_008d34f0_shell; by the header: Character::m_fFirstResetValue (class guessed from the unit) |
| src/fallout/ai/character.cpp:136 | `((float*)((char*)this + 0x1bc))[0] = -1.0f;` | MOVES (+0x1bc) | `this` is FUN_008d34f0_shell; by the header: Character::m_fSecondValue (class guessed from the unit) |
| src/fallout/ai/character.cpp:137 | `((float*)((char*)this + 0x1c4))[0] = -1.0f;` | MOVES (+0x1c4) | `this` is FUN_008d34f0_shell; by the header: Character::m_fThirdValue (class guessed from the unit) |
| src/fallout/ai/character.cpp:138 | `((unsigned char*)((char*)this + 0x1c0))[0] = 0;` | MOVES (+0x1c0) | `this` is FUN_008d34f0_shell; by the header: Character::m_bTrespassing (class guessed from the unit) |
| src/fallout/ai/character.cpp:139 | `((unsigned char*)((char*)this + 0x1c1))[0] = 0;` | MOVES (+0x1c1) | `this` is FUN_008d34f0_shell; by the header: Character::m_bActorGuard (class guessed from the unit) |
| src/fallout/ai/character.cpp:202 | `FUN_00646310(this ? (char*)this + 0xa4 : 0, 0, &fx, &fy);` | MOVES (+0xa4) | `this` is FUN_008d24a0_shell; by the header: Character::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/character.cpp:291 | `apSaveGameBuffer->SaveData((char*)this + 0x1c0, 1, 0);` | MOVES (+0x1c0) | `this` is FUN_008d33a0_shell; by the header: Character::m_bTrespassing (class guessed from the unit) |
| src/fallout/ai/character.cpp:292 | `apSaveGameBuffer->SaveData((char*)this + 0x1c1, 1, 0);` | MOVES (+0x1c1) | `this` is FUN_008d33a0_shell; by the header: Character::m_bActorGuard (class guessed from the unit) |
| src/fallout/ai/character.cpp:334 | `if (*(MusicMarkerReference**)((char*)this + 0x7dc) && *(AudioMarkerDataCalls**)(*(char*...` | MOVES (+0x7dc) | `this` is FUN_009698a0_shell; by the header: no named field in the Character header near 0x7dc (class guessed from the unit) |
| src/fallout/ai/character.cpp:334 | `if (*(MusicMarkerReference**)((char*)this + 0x7dc) && *(AudioMarkerDataCalls**)(*(char*...` | MOVES (+0x7dc) | `this` is FUN_009698a0_shell; by the header: no named field in the Character header near 0x7dc (class guessed from the unit) |
| src/fallout/ai/character.cpp:336 | `return (MediaLocationController*)(*(AudioMarkerDataCalls**)(*(char**)((char*)this + 0x7...` | MOVES (+0x7dc) | `this` is FUN_009698a0_shell; by the header: no named field in the Character header near 0x7dc (class guessed from the unit) |
| src/fallout/ai/character.cpp:341 | `if (pMarkerInfo && *(AudioMarkerDataCalls**)((char*)pMarkerInfo + 4))` | STAYS (+0x4) | `pMarkerInfo` is MusicMarkerReference; by the header: ? |
| src/fallout/ai/character.cpp:343 | `return (MediaLocationController*)(*(AudioMarkerDataCalls**)((char*)pMarkerInfo + 4))->G...` | STAYS (+0x4) | `pMarkerInfo` is MusicMarkerReference; by the header: ? |
| src/fallout/ai/combat/beamprojectile.cpp:21 | `((NiPointer*)((char*)this + 0x120))->operator=(apCause);` | MOVES (+0x120) | `this` is Projectile; by the header: past MobileObject; class not known |
| src/fallout/ai/combat/combatstate.cpp:8131 | `param->FUN_005076c0((float)((int(__thiscall*)(void*, unsigned int))(*(unsigned int**)((...` | MOVES (+0xa4) | `actor` is MobileObject; by the header: Actor::ActorValueOwner subobject (past the declared MobileObject; by the Actor header) |
| src/fallout/ai/combat/combatstate.cpp:8132 | `(char*)actor + 0xa4, 0x10));` | MOVES (+0xa4) | `actor` is MobileObject; by the header: Actor::ActorValueOwner subobject (past the declared MobileObject; by the Actor header) |
| src/fallout/ai/combat/flameprojectile.cpp:42 | `apLoadGameBuffer->ReadTypedData((char*)this + 0x150, 4);` | MOVES (+0x150) | `this` is FlameProjectile; by the header: past MobileObject; class not known |
| src/fallout/ai/combat/flameprojectile.cpp:43 | `apLoadGameBuffer->ReadTypedData((char*)this + 0x154, 4);` | MOVES (+0x154) | `this` is FlameProjectile; by the header: past MobileObject; class not known |
| src/fallout/ai/combat/missileprojectile.cpp:64 | `apLoadGameBuffer->ReadTypedData((void*)((char*)this + 0x150), 4);` | MOVES (+0x150) | `this` is MissileProjectile; by the header: past MobileObject; class not known |
| src/fallout/ai/combat/projectile.cpp:8 | `if (*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x654) > 0)` | MOVES (+0x654) | `this` is PlayerCharacter; by the header: PlayerCharacter::bThirdPerson+0x8 |
| src/fallout/ai/combat/projectile.cpp:73 | `return *(float*)((char*)this + 0xd0);` | MOVES (+0xd0) | `this` is FUN_00453700_shell; by the header: Actor::m_kFirstActorData (past the declared MobileObject; by the Actor header) |
| src/fallout/ai/creature.cpp:78 | `*(void**)((char*)this + 0x18) = &DAT_010870a0;` | STAYS (+0x18) | `this` is FUN_008d4500; by the header: TESObjectREFR::tESChildCellComponent (class guessed from the unit) |
| src/fallout/ai/creature.cpp:79 | `*(void**)((char*)this + 0x88) = &DAT_0108704c;` | MOVES (+0x88) | `this` is FUN_008d4500; by the header: Creature::MagicCaster subobject (class guessed from the unit) |
| src/fallout/ai/creature.cpp:80 | `*(void**)((char*)this + 0x94) = &DAT_01087014;` | MOVES (+0x94) | `this` is FUN_008d4500; by the header: Creature::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/creature.cpp:81 | `*(void**)((char*)this + 0xa4) = &DAT_01086fe4;` | MOVES (+0xa4) | `this` is FUN_008d4500; by the header: Creature::ActorValueOwner subobject (class guessed from the unit) |
| src/fallout/ai/creature.cpp:82 | `*(void**)((char*)this + 0xa8) = &DAT_01086f9c;` | MOVES (+0xa8) | `this` is FUN_008d4500; by the header: Creature::CachedValuesOwner subobject (class guessed from the unit) |
| src/fallout/ai/creature.cpp:84 | `*((char*)this + 0x1b4) = 0;` | MOVES (+0x1b4) | `this` is FUN_008d4500; by the header: Actor::ActorSleepState+0x3 (class guessed from the unit) |
| src/fallout/ai/creature.cpp:85 | `*(float*)((char*)this + 0x1b8) = -1.0f;` | MOVES (+0x1b8) | `this` is FUN_008d4500; by the header: Actor::ActorSleepState+0x7 (class guessed from the unit) |
| src/fallout/ai/creature.cpp:86 | `*(float*)((char*)this + 0x1bc) = -1.0f;` | MOVES (+0x1bc) | `this` is FUN_008d4500; by the header: Actor::ActorSleepState+0xb (class guessed from the unit) |
| src/fallout/ai/creature.cpp:87 | `*(int*)((char*)this + 0x140) = 0;` | MOVES (+0x140) | `this` is FUN_008d4500; by the header: Actor::m_uiActorFlags (class guessed from the unit) |
| src/fallout/ai/creature.cpp:88 | `*(int*)((char*)this + 0x13c) = 0;` | MOVES (+0x13c) | `this` is FUN_008d4500; by the header: Actor::m_uiFirstValueAfterInteger (class guessed from the unit) |
| src/fallout/ai/highprocess.cpp:3877 | `*reinterpret_cast<bool*>(reinterpret_cast<char*>(this) + 0x6cc) = true;` | MOVES (+0x6cc) | `this` is FUN_008dd880_shell; by the header: past MobileObject; class not known |
| src/fallout/ai/highprocess.cpp:3888 | `return *((bool*)((char*)this + 0x6cc));` | MOVES (+0x6cc) | `this` is FUN_008defe0_shell; by the header: past MobileObject; class not known |
| src/fallout/ai/highprocess.cpp:10301 | `((int*)((char*)this + 0x3e8))[0] = 5;` | MOVES (+0x3e8) | `this` is FUN_008feb60_shell; by the header: past MobileObject; class not known |
| src/fallout/ai/highprocess.cpp:10302 | `((int*)((char*)this + 0x3f0))[0] = 0;` | MOVES (+0x3f0) | `this` is FUN_008feb60_shell; by the header: past MobileObject; class not known |
| src/fallout/ai/highprocess.cpp:10303 | `if (((float*)((char*)this + 0x3ec))[0] <= 0.0)` | MOVES (+0x3ec) | `this` is FUN_008feb60_shell; by the header: past MobileObject; class not known |
| src/fallout/ai/highprocess.cpp:10304 | `((float*)((char*)this + 0x3ec))[0] = 1.0f;` | MOVES (+0x3ec) | `this` is FUN_008feb60_shell; by the header: past MobileObject; class not known |
| src/fallout/ai/highprocess.cpp:69980 | `pMover_2 = *(Mover**)((char*)actor + 0x190);` | MOVES (+0x190) | `actor` is Ref; by the header: past MobileObject; class not known |
| src/fallout/ai/lowprocess.cpp:4351 | `float f = FUN_0066eea0(apActor ? (char*)apActor + 0xa4 : 0, aiWhich, afValue);` | MOVES (+0xa4) | `apActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout/ai/mobileobject.cpp:1085 | `if (*(int*)((char*)this + 0x64) && (unsigned int)*(Flt*)(*(char**)((char*)this + 0x64) ...` | STAYS (+0x64) | `this` is FUN_00931620_shell; by the header: TESObjectREFR::m_pRenderData (class guessed from the unit) |
| src/fallout/ai/mobileobject.cpp:1085 | `if (*(int*)((char*)this + 0x64) && (unsigned int)*(Flt*)(*(char**)((char*)this + 0x64) ...` | STAYS (+0x64) | `this` is FUN_00931620_shell; by the header: TESObjectREFR::m_pRenderData (class guessed from the unit) |
| src/fallout/ai/mobileobject.cpp:1087 | `reinterpret_cast<FUN_00440460_S*>((unsigned int)*(Flt*)(*(char**)((char*)this + 0x64) +...` | STAYS (+0x64) | `this` is FUN_00931620_shell; by the header: TESObjectREFR::m_pRenderData (class guessed from the unit) |
| src/fallout/ai/mobileobject.cpp:5028 | `*((unsigned char*)this + 0x83) = 1;` | MOVES (+0x83) | `this` is FUN_00934250_shell; by the header: MobileObject::m_bEighthFlag (class guessed from the unit) |
| src/fallout/ai/mobileobject.cpp:5031 | `*((unsigned char*)this + 0x84) = 0xff;` | MOVES (+0x84) | `this` is FUN_00934250_shell; by the header: MobileObject::m_cCharacterValue (class guessed from the unit) |
| src/fallout/ai/mobileobject.cpp:5036 | `*((unsigned char*)this + 0x80) = 1;` | MOVES (+0x80) | `this` is FUN_00934250_shell; by the header: MobileObject::m_bFifthFlag (class guessed from the unit) |
| src/fallout/ai/mobileobject.cpp:5037 | `*((unsigned char*)this + 0x7f) = 1;` | MOVES (+0x7f) | `this` is FUN_00934250_shell; by the header: MobileObject::m_bFourthBooleanValue (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:26297 | `((char*)this)[0x64F] = 1;` | MOVES (+0x64f) | `this` is FUN_00950460_shell; by the header: PlayerCharacter::bThirdPerson+0x3 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:26306 | `else if (!((unsigned char*)this)[0x64A])` | MOVES (+0x64a) | `this` is FUN_00950460_shell; by the header: no named field in the PlayerCharacter header near 0x64a (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:26312 | `((char*)this)[0x650] = 1;` | MOVES (+0x650) | `this` is FUN_00950460_shell; by the header: PlayerCharacter::bThirdPerson+0x4 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:27637 | `if (*(Animation**)((char*)this + 0x690))` | MOVES (+0x690) | `this` is PlayerCharacterUpdate; by the header: PlayerCharacter::m_ucValueAt680+0x10 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:27638 | `(*(AnimationUpdate**)((char*)this + 0x690))->FUN_00491180(this, fTime, -1.0f);` | MOVES (+0x690) | `this` is PlayerCharacterUpdate; by the header: PlayerCharacter::m_ucValueAt680+0x10 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:31118 | `if (*(void**)((char*)this + 0x6f4))` | MOVES (+0x6f4) | `this` is FUN_00952c30_shell; by the header: PlayerCharacter::m_kObjectiveList+0x38 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:31119 | `((PlayerOps*)this)->FUN_00952d60(*(void**)((char*)this + 0x6f4), (char*)this + 0x6f8, 0);` | MOVES (+0x6f4) | `this` is FUN_00952c30_shell; by the header: PlayerCharacter::m_kObjectiveList+0x38 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:31119 | `((PlayerOps*)this)->FUN_00952d60(*(void**)((char*)this + 0x6f4), (char*)this + 0x6f8, 0);` | MOVES (+0x6f8) | `this` is FUN_00952c30_shell; by the header: PlayerCharacter::m_kObjectiveList+0x3c (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:38948 | `reinterpret_cast<MT*>(reinterpret_cast<unsigned char*>(this) + 0x94)->FUN_008255a0();` | MOVES (+0x94) | `this` is PlayerCharacter_StandIn; by the header: PlayerCharacter::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:38949 | `reinterpret_cast<Hack*>(reinterpret_cast<unsigned char*>(this) + 0x94)->UpdateActiveEff...` | MOVES (+0x94) | `this` is PlayerCharacter_StandIn; by the header: PlayerCharacter::MagicTarget subobject (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:41240 | `if (reinterpret_cast<GO*>((char*)this + 0x694)->operator unsigned int())` | MOVES (+0x694) | `this` is FUN_0095f590_shell; by the header: PlayerCharacter::m_ucValueAt680+0x14 (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:41251 | `*reinterpret_cast<FUN_0095f590_MoveModeTarget**>(reinterpret_cast<char*>(this) + 0x190))` | MOVES (+0x190) | `this` is FUN_0095f590_shell; by the header: Actor::m_pActorMover (class guessed from the unit) |
| src/fallout/ai/playercharacter.cpp:43096 | `(*(Stand**)((char*)this + 0x21c))->FUN_00620ba0(pController->FUN_00819250());` | MOVES (+0x21c) | `this` is PC962; by the header: no named field in the PlayerCharacter header near 0x21c (class guessed from the unit) |
| src/fallout/ai/processlists.cpp:2820 | `*(RagH**)((char*)pactor + 0xac) && (*(RagH**)((char*)pactor + 0xac))->FUN_00552490();` | MOVES (+0xac) | `pactor` is Actor; by the header: Actor::m_pRagdollController |
| src/fallout/ai/processlists.cpp:2820 | `*(RagH**)((char*)pactor + 0xac) && (*(RagH**)((char*)pactor + 0xac))->FUN_00552490();` | MOVES (+0xac) | `pactor` is Actor; by the header: Actor::m_pRagdollController |
| src/fallout/ai/processlists.cpp:2828 | `(*(RagH**)((char*)pactor + 0xac))->SetByte50(1);` | MOVES (+0xac) | `pactor` is Actor; by the header: Actor::m_pRagdollController |
| src/fallout/interface/menus/hudmainmenu.cpp:1516 | `entry->iXP = (int)((ActorValueOwner*)((char*)g_thePlayer + 0xa4))->GetActorValue(0x18);` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/fallout/interface/menus/mapmenu.cpp:171 | `return *(TESObjectREFR**)((char*)this + 0x6f4);` | MOVES (+0x6f4) | `this` is FUN_00798400_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1752 | `if (worldSpace != 0 && *reinterpret_cast<unsigned int*>(reinterpret_cast<unsigned char*...` | MOVES (+0x80) | `this` is FUN_0079c380_shell; by the header: MobileObject::m_bFifthFlag (class not known; by MobileObject) |
| src/fallout/interface/menus/mapmenu.cpp:1757 | `markerPosition.x = (position.x - *reinterpret_cast<float*>(reinterpret_cast<unsigned ch...` | MOVES (+0xe8) | `this` is FUN_0079c380_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1758 | `(*reinterpret_cast<float*>(reinterpret_cast<unsigned char*>(this) + 0xf0) -` | MOVES (+0xf0) | `this` is FUN_0079c380_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1759 | `*reinterpret_cast<float*>(reinterpret_cast<unsigned char*>(this) + 0xe8));` | MOVES (+0xe8) | `this` is FUN_0079c380_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1761 | `markerPosition.y = (position.y - *reinterpret_cast<float*>(reinterpret_cast<unsigned ch...` | MOVES (+0xec) | `this` is FUN_0079c380_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1762 | `(*reinterpret_cast<float*>(reinterpret_cast<unsigned char*>(this) + 0xf4) -` | MOVES (+0xf4) | `this` is FUN_0079c380_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1763 | `*reinterpret_cast<float*>(reinterpret_cast<unsigned char*>(this) + 0xec));` | MOVES (+0xec) | `this` is FUN_0079c380_shell; by the header: past MobileObject; class not known |
| src/fallout/interface/menus/mapmenu.cpp:1767 | `if (*reinterpret_cast<unsigned int*>(reinterpret_cast<unsigned char*>(this) + 0x80) == ...` | MOVES (+0x80) | `this` is FUN_0079c380_shell; by the header: MobileObject::m_bFifthFlag (class not known; by MobileObject) |
| src/fallout/interface/menus/startmenu.cpp:38 | `return *reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x7C0);` | MOVES (+0x7c0) | `this` is PlayerCharacter; by the header: PlayerCharacter::m_bHasPerks+0x4 |
| src/fallout/interface/menus/statsmenu.cpp:295 | `return ((DummyAVOwner*)((char*)g_thePlayer + 0xa4))->GetActorValueI(etargetAV) <` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/fallout/interface/menus/statsmenu.cpp:296 | `((DummyAVOwner*)((char*)g_thePlayer + 0xa4))->GetPermanentActorValueI(etargetAV);` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/fallout/interface/menus/statsmenu.cpp:1472 | `for (node = ((EffectList*)((char*)g_thePlayer + 0x94))->GetFirst(); node && *node->FUN_...` | MOVES (+0x94) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::MagicTarget subobject |
| src/fallout/interface/menus/statsmenu.cpp:1478 | `fmax = (float)((ValueSrc*)((char*)g_thePlayer + 0xa4))->GetCur(0x10);` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/fallout/interface/menus/statsmenu.cpp:1479 | `fdmg = fmax - ((ValueSrc*)((char*)g_thePlayer + 0xa4))->GetMax(0x10);` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/fallout/interface/menus/statsmenu.cpp:3054 | `if (apArg[2] != 0 && ((SubObject_b5367*)((char*)g_thePlayer + 0xa4))->Unk_0C(0x36) > DA...` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/fallout/magic/activeeffect.cpp:478 | `if (((AVOStub*)((char*)pactor + 0xa4))->s2(0x48) > 0)` | MOVES (+0xa4) | `pactor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout/magic/darknesseffect.cpp:304 | `1.0 - reinterpret_cast<FUN_0080c570_Inner*>(reinterpret_cast<char*>(ptargetActor) + 0xa4)` | MOVES (+0xa4) | `ptargetActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout/magic/darknesseffect.cpp:664 | `float fnewDarkness = 1.0 - (reinterpret_cast<FUN_0080c7b0_helper*>(reinterpret_cast<cha...` | MOVES (+0xa4) | `apActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout/magic/magictarget.cpp:73 | `if (caster == (g_thePlayer ? (MagicCaster*)((char*)g_thePlayer + 0x88) : 0) &&` | MOVES (+0x88) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::MagicCaster subobject |
| src/fallout/magic/magictarget.cpp:74 | `this == (g_thePlayer ? (MagicTarget*)((char*)g_thePlayer + 0x94) : 0))` | MOVES (+0x94) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::MagicTarget subobject |
| src/fallout/magic/magictarget.cpp:276 | `target == (g_thePlayer ? (MagicTarget*)((char*)g_thePlayer + 0x94) : 0) && spell->GetTy...` | MOVES (+0x94) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::MagicTarget subobject |
| src/fallout/magic/sundamageeffect.cpp:76 | `(g_thePlayer ? (unsigned int)(reinterpret_cast<char*>(g_thePlayer) + 0x94) : 0))` | MOVES (+0x94) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::MagicTarget subobject |
| src/fallout/misc/memorylevelmanager.cpp:240 | `return *((bool*)((char*)this + 0x75d));` | MOVES (+0x75d) | `this` is FUN_00878340_shell; by the header: past MobileObject; class not known |
| src/fallout/misc/saveload/bgssaveloadglobaldata.cpp:1070 | `*(LLD_Quest**)((char*)g_thePlayer + 0xe4c) = pIter->GetItem();` | MOVES (+0xe4c) | `g_thePlayer` is PlayerCharacter; by the header: no named field in the PlayerCharacter header near 0xe4c |
| src/fallout_shared/combatformulas.cpp:1687 | `int baseValue_ = (unsigned int)(reinterpret_cast<CombatAVOwner*>((char*)actor + 0xa4)->...` | MOVES (+0xa4) | `actor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/combatformulas.cpp:1697 | `float categoryValueB = reinterpret_cast<CombatAVOwner*>((char*)actor + 0xa4)->FUN_0066e...` | MOVES (+0xa4) | `actor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/creaturesounds.cpp:35 | `((BSStringT<char>*)((char*)this + 0x1c))->Set(text, 0);` | STAYS (+0x1c) | `this` is CreatureSoundCollection; by the header: TESObjectREFR::m_pSoundForm (class guessed from the unit) |
| src/fallout_shared/inventorychanges.cpp:1651 | `ScriptS* script3 = ((FUN_00474a40*)((char*)pRef + 0xa4))->GetScript();` | MOVES (+0xa4) | `pRef` is TESObjectREFR; by the header: Actor::ActorValueOwner subobject (past the declared TESObjectREFR; by the Actor header) |
| src/fallout_shared/inventorychanges.cpp:1675 | `TESForm* form4 = ((FUN_00474a00*)((char*)pRef + 0xa4))->GetForm();` | MOVES (+0xa4) | `pRef` is TESObjectREFR; by the header: Actor::ActorValueOwner subobject (past the declared TESObjectREFR; by the Actor header) |
| src/fallout_shared/inventorychanges.cpp:18474 | `reinterpret_cast<Target_5b4e90*>(reinterpret_cast<char*>(pActor) + 0x94)` | MOVES (+0x94) | `pActor` is Actor; by the header: Actor::MagicTarget subobject |
| src/fallout_shared/magic/effectitem.cpp:293 | `((ActorValueOwner*)((char*)apActor + 0xa4))->GetActorValueAsInteger(GetEffectID()),` | MOVES (+0xa4) | `apActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/magic/effectitem.cpp:294 | `((ActorValueOwner*)((char*)apActor + 0xa4))->GetActorValueAsInteger(0xb));` | MOVES (+0xa4) | `apActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/magic/spellitem.cpp:400 | `ScaleBySettingBlend(cost, ((ActorValues*)((char*)effectiveCaster + 0xa4))->FUN_0066ef20...` | MOVES (+0xa4) | `effectiveCaster` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/magic/spellitem.cpp:401 | `((ActorValues*)((char*)effectiveCaster + 0xa4))->FUN_0066ef20(11));` | MOVES (+0xa4) | `effectiveCaster` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/medialocationcontroller.cpp:432 | `return *(void**)((char*)this + 0xd48);` | MOVES (+0xd48) | `this` is FUN_00595d10_shell; by the header: past MobileObject; class not known |
| src/fallout_shared/tesactorbasedata.cpp:2228 | `*(unsigned int*)((unsigned char*)aRefF + 5), 0xc77,` | STAYS (+0x5) | `aRefF` is SaveRefRecord; by the header: ? |
| src/fallout_shared/tesconditionfunctions.cpp:136 | `return *(MobileObject**)((char*)this + 0x70);` | MOVES (+0x70) | `this` is FUN_004fd380_shell; by the header: MobileObject::m_pMobileObject (class not known; by MobileObject) |
| src/fallout_shared/tesconditionfunctions.cpp:302 | `result = ((ActorValueOwner_vtable*)((char*)actor + 0xa4))->GetActorValueF(avCode);` | MOVES (+0xa4) | `actor` is ActorView; by the header: past MobileObject; class not known |
| src/fallout_shared/tesconditionfunctions.cpp:9254 | `reinterpret_cast<FUN_0059c5d0_ActorValueInterface*>(reinterpret_cast<unsigned char*>(pA...` | MOVES (+0xa4) | `pActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/tesconditionfunctions.cpp:13689 | `result = reinterpret_cast<FUN_00822eb0_shell*>(reinterpret_cast<unsigned char*>(pactor)...` | MOVES (+0x94) | `pactor` is Actor; by the header: Actor::MagicTarget subobject |
| src/fallout_shared/tesconditionfunctions.cpp:14791 | `*reinterpret_cast<void**>(reinterpret_cast<unsigned char*>(pactor) + 0xc0))` | MOVES (+0xc0) | `pactor` is Actor; by the header: Actor::m_pActorReference |
| src/fallout_shared/tesdatahandler.cpp:2551 | `return reinterpret_cast<NiNodeBooleanState*>(reinterpret_cast<char*>(this) + 0x878);` | MOVES (+0x878) | `this` is FUN_00464e10_shell; by the header: past MobileObject; class not known |
| src/fallout_shared/tesnpc.cpp:1295 | `return *((bool*)((char*)this + 0x7c5));` | MOVES (+0x7c5) | `this` is FUN_006047a0_shell; by the header: past MobileObject; class not known |
| src/fallout_shared/tesobjectrefr.cpp:4165 | `*(float*)((char*)this + 0x24) = afx;` | STAYS (+0x24) | `this` is FUN_00575770_shell; by the header: TESObjectREFR::data+0x4 (class guessed from the unit) |
| src/fallout_shared/tesobjectrefr.cpp:4181 | `*(float*)((char*)this + 0x2c) = afz;` | STAYS (+0x2c) | `this` is FUN_005757d0_shell; by the header: TESObjectREFR::data+0xc (class guessed from the unit) |
| src/fallout_shared/tesobjectrefr.cpp:4183 | `*(float*)((char*)this + 0x2c) = WrapAngle(*(float*)((char*)this + 0x2c));` | STAYS (+0x2c) | `this` is FUN_005757d0_shell; by the header: TESObjectREFR::data+0xc (class guessed from the unit) |
| src/fallout_shared/tesobjectrefr.cpp:4183 | `*(float*)((char*)this + 0x2c) = WrapAngle(*(float*)((char*)this + 0x2c));` | STAYS (+0x2c) | `this` is FUN_005757d0_shell; by the header: TESObjectREFR::data+0xc (class guessed from the unit) |
| src/fallout_shared/tesobjectrefr.cpp:6325 | `return *(int*)((char*)this + 0x64) ? *(float*)(*(int*)((char*)this + 0x64) + 8) : DAT_0...` | STAYS (+0x64) | `this` is FUN_0057b0a0_shell; by the header: TESObjectREFR::m_pRenderData (class guessed from the unit) |
| src/fallout_shared/tesobjectrefr.cpp:6325 | `return *(int*)((char*)this + 0x64) ? *(float*)(*(int*)((char*)this + 0x64) + 8) : DAT_0...` | STAYS (+0x64) | `this` is FUN_0057b0a0_shell; by the header: TESObjectREFR::m_pRenderData (class guessed from the unit) |
| src/fallout_shared/tesobjectrefr.cpp:41461 | `if (*(int*)((char*)this + 0x20) && _FNV_GetFormType(_FNV_GetObjectReference(this)) == 0...` | STAYS (+0x20) | `this` is FUN_00568680_shell; by the header: TESObjectREFR::data (class guessed from the unit) |
| src/fallout_shared/tesscriptfunctions.cpp:29957 | `float amount = (float)((double)newValue - (double)(reinterpret_cast<ActorValueOwner*>((...` | MOVES (+0xa4) | `pActor` is Actor; by the header: Actor::ActorValueOwner subobject |
| src/fallout_shared/tesscriptfunctions.cpp:34898 | `float current = ((FUN_005c6b60_ActorValueOwner*)((char*)localActor2 + 0xa4))->GetActorV...` | MOVES (+0xa4) | `localActor2` is FUN_005c6b60_Actor; by the header: past MobileObject; class not known |
| src/fallout_shared/tesscriptfunctions.cpp:34900 | `float base = ((FUN_005c6b60_ActorValueOwner*)((char*)localActor2 + 0xa4))->GetBaseActor...` | MOVES (+0xa4) | `localActor2` is FUN_005c6b60_Actor; by the header: past MobileObject; class not known |
| src/staging/blk_004e0000_od.cpp:477 | `return *(EffectSetting**)((char*)this + 0xa0);` | MOVES (+0xa0) | `this` is MagicProjectile; by the header: past MobileObject; class not known |
| src/staging/blk_00780000_od.cpp:260 | `float currentXP = ((Player*)(char*)g_thePlayer + 0xa4 / 4)->v3(0x18);` | MOVES (+0xa4) | `g_thePlayer` is PlayerCharacter; by the header: PlayerCharacter::ActorValueOwner subobject |
| src/staging/blk_008c0000_od.cpp:768 | `*(char*)(this + 0x1c1) = 0;` | MOVES (+0x1c1) | `this` is FUN_008d1d30; by the header: past MobileObject; class not known |
| src/staging/blk_008c0000_od.cpp:770 | `*(char*)(this + 0x1c0) = 0;` | MOVES (+0x1c0) | `this` is FUN_008d1d30; by the header: past MobileObject; class not known |
| src/staging/blk_008c0000_od.cpp:771 | `*(char*)(this + 0x134) = 0;` | MOVES (+0x134) | `this` is FUN_008d1d30; by the header: past MobileObject; class not known |
| src/staging/blk_008c0000_od.cpp:775 | `*(char*)(this + 0x144) = 0;` | MOVES (+0x144) | `this` is FUN_008d1d30; by the header: past MobileObject; class not known |
| src/staging/blk_00920000_od.cpp:428 | `if (*(TESResponse**)((char*)pActor + 0x68) != 0)` | MOVES (+0x68) | `pActor` is Actor; by the header: MobileObject::m_pBaseProcess |
| src/staging/blk_00920000_od.cpp:430 | `if (((TESResponse*)*(void**)((char*)pActor + 0x68))->GetNext() == 0)` | MOVES (+0x68) | `pActor` is Actor; by the header: MobileObject::m_pBaseProcess |
| src/staging/blk_00920000_od.cpp:432 | `((FUN_008e56b0_cls*)*(void**)((char*)pActor + 0x68))->ClearNode();` | MOVES (+0x68) | `pActor` is Actor; by the header: MobileObject::m_pBaseProcess |
| src/staging/blk_00940000_od.cpp:244 | `return *(Biped**)((char*)this + 0x68c);` | MOVES (+0x68c) | `this` is PlayerCharacter; by the header: PlayerCharacter::m_ucValueAt680+0xc |
| src/staging/blk_009a0000_od.cpp:1159 | `*(void**)((char*)this + 0) = (void*)0x0108f2f4;` | STAYS (+0x0) | `this` is FUN_009b3160; by the header: ? |
| src/staging/blk_009a0000_od.cpp:1160 | `*(void**)((char*)this + 0x18) = (void*)0x0108f2e8;` | STAYS (+0x18) | `this` is FUN_009b3160; by the header: TESObjectREFR::tESChildCellComponent (class not known; by MobileObject) |
| src/staging/blk_009a0000_od.cpp:1162 | `*(float*)((char*)this + 0x150) = 0.0f;` | MOVES (+0x150) | `this` is FUN_009b3160; by the header: past MobileObject; class not known |
| src/staging/blk_009a0000_od.cpp:1163 | `*(float*)((char*)this + 0x154) = 0.0f;` | MOVES (+0x154) | `this` is FUN_009b3160; by the header: past MobileObject; class not known |
| src/staging/blk_00c60000_o2.cpp:1075 | `if (pCurRef && *(void**)((char*)pCurRef + 8) != pOwner)` | STAYS (+0x8) | `pCurRef` is FUN_00c671f0_Ref; by the header: ? |

## Category 3: raw offsets with an untyped base in the family's own units (437; 355 at or past 0x68)

Not attributable without types: the base is `this` of a class the source does not tie to the family, or a parameter typed `void*`/`int`. Listed for the A3 worker to read.

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:198 | `pPlayerActorBaseData = pbase ? reinterpret_cast<TESActorBaseData*>(reinterpret_cast<cha...` | STAYS? (+0x30) | base `pbase` in `FUN_0047ded0_shell` |
| src/fallout/ai/actor.cpp:268 | `return ((BSAnimGroupSequence**)((char*)this + 0xe0))[iIndex];` | MOVES? (+0xe0) | base `this` in `FUN_00491040_shell` |
| src/fallout/ai/actor.cpp:290 | `return *(float*)((char*)this + 0x114);` | MOVES? (+0x114) | base `this` in `FUN_004e3d00_shell` |
| src/fallout/ai/actor.cpp:540 | `return FUN_0087f480((char*)pbase + 0x30) \|\| FUN_008c1b30(this);` | STAYS? (+0x30) | base `pbase` in `FUN_0087f3d0_shell` |
| src/fallout/ai/actor.cpp:710 | `if (*(void**)((char*)thisPtr + 0x170) != 0)` | MOVES? (+0x170) | base `thisPtr` |
| src/fallout/ai/actor.cpp:712 | `if (_FNV_GetFormType(*(void**)((char*)thisPtr + 0x170)) == 0x39)` | MOVES? (+0x170) | base `thisPtr` |
| src/fallout/ai/actor.cpp:714 | `cell = *(TESObjectCELL_Ext**)((char*)thisPtr + 0x170);` | MOVES? (+0x170) | base `thisPtr` |
| src/fallout/ai/actor.cpp:929 | `if (*reinterpret_cast<int*>(reinterpret_cast<char*>(thisPtr) + 0x170))` | MOVES? (+0x170) | base `thisPtr` |
| src/fallout/ai/actor.cpp:3158 | `return *(unsigned short*)((char*)this + 0x122) != 0xff ? true : false;` | MOVES? (+0x122) | base `this` in `FUN_008846c0_shell` |
| src/fallout/ai/actor.cpp:4031 | `return *(unsigned char*)((char*)thisptr + 0x146);` | MOVES? (+0x146) | base `thisptr` |
| src/fallout/ai/actor.cpp:4473 | `*(float*)((char*)this + 0x114) = fValue;` | MOVES? (+0x114) | base `this` in `FUN_0088b030_shell` |
| src/fallout/ai/actor.cpp:4947 | `*(float*)((char*)this + 0x10c) = moveSpeed;` | MOVES? (+0x10c) | base `this` in `FUN_008950f0_shell` |
| src/fallout/ai/actor.cpp:9334 | `if (*(FUN_008acfa0_s**)((char*)this + 0x2c) != 0)` | STAYS? (+0x2c) | base `this` in `FUN_008acf70_s` |
| src/fallout/ai/actor.cpp:9336 | `(*(FUN_008acfa0_s**)((char*)this + 0x2c))->FUN_008acfa0(aeWhich, abSet);` | STAYS? (+0x2c) | base `this` in `FUN_008acf70_s` |
| src/fallout/ai/actor.cpp:10871 | `*reinterpret_cast<float*>(reinterpret_cast<char*>(kDest) + 0x30) =` | STAYS? (+0x30) | base `kDest` in `FUN_008b42e0_shell` |
| src/fallout/ai/actor.cpp:10872 | `1.0f / *reinterpret_cast<float*>(reinterpret_cast<char*>(this) + 0x30);` | STAYS? (+0x30) | base `this` in `FUN_008b42e0_shell` |
| src/fallout/ai/actor.cpp:10873 | `*reinterpret_cast<NiPoint3*>(reinterpret_cast<char*>(kDest) + 0x24) = NiPosData::Comput...` | STAYS? (+0x24) | base `kDest` in `FUN_008b42e0_shell` |
| src/fallout/ai/actor.cpp:10874 | `*reinterpret_cast<float*>(reinterpret_cast<char*>(kDest) + 0x30),` | STAYS? (+0x30) | base `kDest` in `FUN_008b42e0_shell` |
| src/fallout/ai/actor.cpp:10876 | `reinterpret_cast<NiPoint3_ext*>(reinterpret_cast<char*>(this) + 0x24)->FUN_004a0bd0());` | STAYS? (+0x24) | base `this` in `FUN_008b42e0_shell` |
| src/fallout/ai/actor.cpp:11028 | `return *(unsigned char*)(pThis + 0x69) && *(unsigned int*)(pThis + 0x6c) > 0;` | MOVES? (+0x69) | base `pThis` |
| src/fallout/ai/actor.cpp:11163 | `int iFactionReaction = ((_FactionSub*)((char*)apFaction1 + 0x24))->FUN_0048c1b0(apFacti...` | STAYS? (+0x24) | base `apFaction1` |
| src/fallout/ai/actor.cpp:14373 | `*((char*)this + 0x221) = val;` | MOVES? (+0x221) | base `this` in `FUN_008bd570_helper` |
| src/fallout/ai/actor.cpp:14374 | `*((char*)this + 0x1ed) = val;` | MOVES? (+0x1ed) | base `this` in `FUN_008bd570_helper` |
| src/fallout/ai/actor.cpp:14375 | `*((char*)this + 0x1bd) = val;` | MOVES? (+0x1bd) | base `this` in `FUN_008bd570_helper` |
| src/fallout/ai/actor.cpp:14376 | `*((char*)this + 0xb2) = val;` | MOVES? (+0xb2) | base `this` in `FUN_008bd570_helper` |
| src/fallout/ai/actor.cpp:14377 | `*((char*)this + 0x43) = val;` | STAYS? (+0x43) | base `this` in `FUN_008bd570_helper` |
| src/fallout/ai/actor.cpp:14429 | `FUN_00561500((char*)this + 0xc0, arRot);` | MOVES? (+0xc0) | base `this` in `FUN_008bd5e0_shell` |
| src/fallout/ai/actor.cpp:15521 | `abSet.v ? (*reinterpret_cast<unsigned int*>(reinterpret_cast<char*>(pThis) + 0x140) \|= ...` | MOVES? (+0x140) | base `pThis` |
| src/fallout/ai/actor.cpp:15522 | `: (*reinterpret_cast<unsigned int*>(reinterpret_cast<char*>(pThis) + 0x140) &= ~0x80000...` | MOVES? (+0x140) | base `pThis` |
| src/fallout/ai/actor.cpp:16401 | `return *(float*)((char*)pThis + 0x2b0);` | MOVES? (+0x2b0) | base `pThis` |
| src/fallout/ai/actor.cpp:17168 | `DAT_011e0d60 = *(float*)((char*)pThis + 0x6e4);` | MOVES? (+0x6e4) | base `pThis` |
| src/fallout/ai/actor.cpp:17172 | `*(float*)((char*)pThis + 0x6e4) = DAT_011e0d60;` | MOVES? (+0x6e4) | base `pThis` |
| src/fallout/ai/actor.cpp:26790 | `fResult = (1.0f + *(float*)((char*)this + 0x158)) * fResult;` | MOVES? (+0x158) | base `this` in `ActorX_S` |
| src/fallout/ai/actor.cpp:30757 | `((char*)DAT_011df680)[0x7d] = 0;` | MOVES? (+0x7d) | base `DAT_011df680` |
| src/fallout/ai/actor.cpp:30758 | `((char*)DAT_011df680)[0x7c] = 1;` | MOVES? (+0x7c) | base `DAT_011df680` |
| src/fallout/ai/actor.cpp:30761 | `((char*)DAT_011df680)[0x7e] = 1;` | MOVES? (+0x7e) | base `DAT_011df680` |
| src/fallout/ai/actor.cpp:30772 | `((char*)DAT_011df680)[0x7e] = 0;` | MOVES? (+0x7e) | base `DAT_011df680` |
| src/fallout/ai/actor.cpp:31378 | `if (FUN_00405d80((int*)((char*)apSpell + 0xc)) &&` | STAYS? (+0xc) | base `apSpell` in `FUN_008c48d0` |
| src/fallout/ai/actor.cpp:32806 | `akDest = *reinterpret_cast<const NiPoint3*>(reinterpret_cast<char*>(this) + 0x160);` | MOVES? (+0x160) | base `this` in `FUN_0087d600` |
| src/fallout/ai/actor.cpp:32818 | `return *(reinterpret_cast<char*>(this) + 0x144);` | MOVES? (+0x144) | base `this` in `FUN_0087d650_struct` |
| src/fallout/ai/actor.cpp:32859 | `return ((unsigned char*)this)[0x42];` | STAYS? (+0x42) | base `this` in `FUN_0087ea20_Class` |
| src/fallout/ai/actor.cpp:32870 | `*(char*)((char*)this + 0x224) = bValue;` | MOVES? (+0x224) | base `this` in `FUN_0087ea60_Class` |
| src/fallout/ai/actor.cpp:32983 | `((T_*)((char*)this + 0x40))->FUN_004a3f10(apArg);` | STAYS? (+0x40) | base `this` in `T_` |
| src/fallout/ai/actor.cpp:32994 | `*reinterpret_cast<unsigned char*>(reinterpret_cast<char*>(this) + 0x5C) = ucParam;` | STAYS? (+0x5c) | base `this` in `FUN_00887b70_Class` |
| src/fallout/ai/actor.cpp:33005 | `return ((unsigned char*)this)[0xb3];` | MOVES? (+0xb3) | base `this` in `bhkRagdollController` |
| src/fallout/ai/actor.cpp:33031 | `return ((DummyFlags*)((char*)this + 0x410))->FUN_00621270(0x100) != 0;` | MOVES? (+0x410) | base `this` in `DummyFlags` |
| src/fallout/ai/actor.cpp:33042 | `return reinterpret_cast<char*>(this) + 0x570;` | MOVES? (+0x570) | base `this` in `FUN_0088b130_Class` |
| src/fallout/ai/actor.cpp:33054 | `return ((unsigned char*)this)[0x7c7];` | MOVES? (+0x7c7) | base `this` in `FUN_0088d2d0Class` |
| src/fallout/ai/actor.cpp:33192 | `return ((char*)this)[0x28d];` | MOVES? (+0x28d) | base `this` in `FUN_0089d670_Class` |
| src/fallout/ai/actor.cpp:33203 | `return ((unsigned char*)this)[0x28e];` | MOVES? (+0x28e) | base `this` in `FUN_0089d690_class` |
| src/fallout/ai/actor.cpp:33226 | `return *(unsigned int*)((char*)this + 0x298);` | MOVES? (+0x298) | base `this` in `FUN_0089d6d0_Class` |
| src/fallout/ai/actor.cpp:33249 | `return ((unsigned char*)this)[0x18a];` | MOVES? (+0x18a) | base `this` in `FUN_0089f540_S` |
| src/fallout/ai/actor.cpp:33276 | `return ((BSSimpleList<int>*)((char*)this + 0x98))->IsEmpty();` | MOVES? (+0x98) | base `this` in `FUN_008a67d0_class` |
| src/fallout/ai/actor.cpp:33287 | `*(float*)((char*)this + 0x344) = value;` | MOVES? (+0x344) | base `this` in `FUN_008a7f40_Class` |
| src/fallout/ai/actor.cpp:33298 | `return *(float*)((char*)this + 0x344);` | MOVES? (+0x344) | base `this` in `FUN_008a7f60_Standin` |
| src/fallout/ai/actor.cpp:33309 | `*(unsigned char*)((char*)this + 0x9b) = value;` | MOVES? (+0x9b) | base `this` in `FUN_008ad8f0Class` |
| src/fallout/ai/actor.cpp:33320 | `return *(unsigned int*)((char*)this + 0x3a8);` | MOVES? (+0x3a8) | base `this` in `FUN_008afef0_Class` |
| src/fallout/ai/actor.cpp:33336 | `return ((FUN_00621b00_shell*)((char*)this + 0x54))->FUN_00621b00();` | STAYS? (+0x54) | base `this` in `FUN_008aff10_obj` |
| src/fallout/ai/actor.cpp:33366 | `((FUN_009dcab0Class*)*(void**)((char*)this + 0x190))->FUN_009dcab0();` | MOVES? (+0x190) | base `this` in `FUN_008b3980Class` |
| src/fallout/ai/actor.cpp:33383 | `return ((FUN_008b3c90Class*)*(void**)((char*)this + 0x190))->GetByteAtOffset114();` | MOVES? (+0x190) | base `this` in `FUN_008b3c70Class` |
| src/fallout/ai/actor.cpp:33395 | `return ((unsigned char*)this)[0xa8];` | MOVES? (+0xa8) | base `this` in `FUN_008b6240_class` |
| src/fallout/ai/actor.cpp:33421 | `return ((char*)this)[0x650];` | MOVES? (+0x650) | base `this` in `FUN_008bbbd0_Class` |
| src/fallout/ai/actor.cpp:33441 | `*(float*)((char*)this + 0x11c) = value;` | MOVES? (+0x11c) | base `this` in `FUN_008c1aa0_Class` |
| src/fallout/ai/actor.cpp:33509 | `((unsigned char*)this)[0x97] = value;` | MOVES? (+0x97) | base `this` in `FUN_009314f0` |
| src/fallout/ai/actor.cpp:33520 | `*(unsigned char*)((char*)this + 0x96) = value;` | MOVES? (+0x96) | base `this` in `FUN_00931510_Class` |
| src/fallout/ai/actor.cpp:33531 | `((float*)((char*)this + 0x55c))[0] = value;` | MOVES? (+0x55c) | base `this` in `FUN_00931560_cls` |
| src/fallout/ai/actor.cpp:33542 | `return *(int*)((char*)this + 0x738);` | MOVES? (+0x738) | base `this` in `FUN_00939790_Class` |
| src/fallout/ai/actor.cpp:33553 | `((char*)this)[0x6e8] = value;` | MOVES? (+0x6e8) | base `this` in `FUN_00953fd0_Class` |
| src/fallout/ai/actor.cpp:33586 | `reinterpret_cast<FUN_004a4120_Class*>(reinterpret_cast<char*>(this) + 0x54)->FUN_004a41...` | STAYS? (+0x54) | base `this` in `FUN_004a4100_Class` |
| src/fallout/ai/actor.cpp:33602 | `reinterpret_cast<FUN_004a4160_class*>(reinterpret_cast<char*>(this) + 0x54)->FUN_004a41...` | STAYS? (+0x54) | base `this` in `FUN_004a4140_class` |
| src/fallout/ai/actor.cpp:33618 | `((FUN_004a41a0*)((char*)this + 0x54))->Call();` | STAYS? (+0x54) | base `this` in `FUN_004a4180_Class` |
| src/fallout/ai/actor.cpp:33634 | `((FUN_004a4200_class*)((char*)this + 0x54))->FUN_004a4200();` | STAYS? (+0x54) | base `this` in `FUN_004a41e0_class` |
| src/fallout/ai/actor.cpp:33700 | `return *(int*)((char*)p + 0xc);` | STAYS? (+0xc) | base `p` in `FUN_0057a740_shell` |
| src/fallout/ai/actor.cpp:33750 | `return _GetFormByNumericID(*(unsigned int*)((char*)this + 0x214));` | MOVES? (+0x214) | base `this` in `FUN_007316d0_Class` |
| src/fallout/ai/actor.cpp:33785 | `*(bool*)((char*)this + 0x144) = abValue;` | MOVES? (+0x144) | base `this` in `Actor_StandIn` |
| src/fallout/ai/actor.cpp:33859 | `*(unsigned int*)((char*)this + 0x120) = g_calendar.GetGameHoursPassed();` | MOVES? (+0x120) | base `this` in `FUN_00881d10` |
| src/fallout/ai/actor.cpp:33893 | `return *(float*)((char*)this + 0xdc);` | MOVES? (+0xdc) | base `this` in `FUN_00885d70_Class` |
| src/fallout/ai/actor.cpp:33985 | `return *(float*)((char*)this + 0x548);` | MOVES? (+0x548) | base `this` in `FUN_0088b0f0_Class` |
| src/fallout/ai/actor.cpp:33996 | `return ((unsigned char*)this)[0x100] & 8;` | MOVES? (+0x100) | base `this` in `FUN_00891b70_class` |
| src/fallout/ai/actor.cpp:34024 | `*(unsigned char*)((char*)this + 0x81) = b;` | MOVES? (+0x81) | base `this` in `FUN_00898280` |
| src/fallout/ai/actor.cpp:34035 | `((char*)this)[0xa8] = value;` | MOVES? (+0xa8) | base `this` in `FUN_008982a0_Class` |
| src/fallout/ai/actor.cpp:34046 | `return ((*(const int*)((const char*)this + 0x12c)) & 0x10) ? true : false;` | MOVES? (+0x12c) | base `this` in `FUN_00898fd0_Class` |
| src/fallout/ai/actor.cpp:34057 | `((char*)this)[0x18a] = b;` | MOVES? (+0x18a) | base `this` in `FUN_0089f520_Class` |
| src/fallout/ai/actor.cpp:34081 | `return ((char*)this)[0xb2];` | MOVES? (+0xb2) | base `this` in `FUN_008a3bd0_Class` |
| src/fallout/ai/actor.cpp:34145 | `return ((FUN_00999100_shell*)((char*)this + 0x410))->FUN_006296b0(0x80);` | MOVES? (+0x410) | base `this` in `FUN_008a6630_shell` |
| src/fallout/ai/actor.cpp:34162 | `++(*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0xd68));` | MOVES? (+0xd68) | base `this` in `FUN_008abfa0_Class` |
| src/fallout/ai/actor.cpp:34163 | `reinterpret_cast<G2*>(reinterpret_cast<char*>(this) + 0x5fc)->AddHead(reinterpret_cast<...` | MOVES? (+0x5fc) | base `this` in `FUN_008abfa0_Class` |
| src/fallout/ai/actor.cpp:34196 | `return ((ML_0092ce00*)((char*)this + 0x2c))->GetActorValueModifierAmount(modifier);` | STAYS? (+0x2c) | base `this` in `FUN_008b0db0_Class` |
| src/fallout/ai/actor.cpp:34207 | `*(unsigned char*)((char*)this + 0xbe) = value;` | MOVES? (+0xbe) | base `this` in `FUN_008b2860_Class` |
| src/fallout/ai/actor.cpp:34218 | `((char*)this)[0xc0] = (char)param;` | MOVES? (+0xc0) | base `this` in `FUN_008b28a0` |
| src/fallout/ai/actor.cpp:34229 | `return !(*(unsigned char*)((char*)this + 0x100) & 0x40) ? true : false;` | MOVES? (+0x100) | base `this` in `FUN_008b2bf0_Class` |
| src/fallout/ai/actor.cpp:34373 | `return ((char*)this)[0x72];` | MOVES? (+0x72) | base `this` in `FUN_008b3c90_class` |
| src/fallout/ai/actor.cpp:34385 | `((FUN_008b3cb0_class*)*(int**)((char*)this + 0x190))->SetFormID(a);` | MOVES? (+0x190) | base `this` in `FUN_008b3cb0_class` |
| src/fallout/ai/actor.cpp:34396 | `return ((const unsigned char*)this)[0x60] & 8;` | STAYS? (+0x60) | base `this` in `FUN_008b4360_Class` |
| src/fallout/ai/actor.cpp:34408 | `return ((char*)this)[0x66];` | STAYS? (+0x66) | base `this` in `FUN_008b4380_Class` |
| src/fallout/ai/actor.cpp:34419 | `return *(unsigned char*)((char*)this + 0x78);` | MOVES? (+0x78) | base `this` in `FUN_008b6220_StandIn` |
| src/fallout/ai/actor.cpp:34591 | `(*(int*)((char*)this + 0x13c))++;` | MOVES? (+0x13c) | base `this` in `FUN_008bff50_Standin` |
| src/fallout/ai/actor.cpp:34603 | `*(int*)((char*)this + 0x744 + aiIndex * 4) += aiDelta;` | MOVES? (+0x744) | base `this` in `FUN_008bff70_Class` |
| src/fallout/ai/actor.cpp:34619 | `*(int*)((char*)this + 0x140) =` | MOVES? (+0x140) | base `this` in `FUN_008c09b0Class` |
| src/fallout/ai/actor.cpp:34620 | `((FUN_005a4c00Class*)this)->GetMaskedState() + 1 \| (*(int*)((char*)this + 0x140) & 0xC0...` | MOVES? (+0x140) | base `this` in `FUN_008c09b0Class` |
| src/fallout/ai/actor.cpp:34631 | `*(float*)((char*)this + 0x118) = value;` | MOVES? (+0x118) | base `this` in `FUN_008c1920Class` |
| src/fallout/ai/actor.cpp:34682 | `return *(float*)((char*)this + 0x1c4);` | MOVES? (+0x1c4) | base `this` in `FUN_008d1eb0_Class` |
| src/fallout/ai/actor.cpp:34693 | `return *(int*)((char*)this + 0x1a4);` | MOVES? (+0x1a4) | base `this` in `FUN_008d8940_class` |
| src/fallout/ai/actor.cpp:34734 | `return ((Flt*)((char*)this + 0x434))->operator unsigned int();` | MOVES? (+0x434) | base `this` in `FUN_00931580_Class` |
| src/fallout/ai/actor.cpp:34745 | `return *(int*)((char*)this + 0xd44);` | MOVES? (+0xd44) | base `this` in `FUN_009396a0_Class` |
| src/fallout/ai/actor.cpp:34833 | `return *(int*)((char*)this + 0xec);` | MOVES? (+0xec) | base `this` in `FUN_009d8d20_Class` |
| src/fallout/ai/actor.cpp:38037 | `FUN_004a3e00((char*)this + 0xD0, a0);` | MOVES? (+0xd0) | base `this` in `Holder008a3b70` |
| src/fallout/ai/actor.cpp:38038 | `((bhkCharacterController*)((char*)this + 0xD0))->GetVectorElement(3) = 0.0f;` | MOVES? (+0xd0) | base `this` in `Holder008a3b70` |
| src/fallout/ai/actor.cpp:38042 | `*(char*)((char*)this + 0xB2) = 0;` | MOVES? (+0xb2) | base `this` in `Holder008a3b70` |
| src/fallout/ai/actor.cpp:38043 | `*(char*)((char*)this + 0x43) = 0;` | STAYS? (+0x43) | base `this` in `Holder008a3b70` |
| src/fallout/ai/actor.cpp:38975 | `if (*(Pkg**)((char*)this + 0x68))` | MOVES? (+0x68) | base `this` in `S008a69d0` |
| src/fallout/ai/actor.cpp:38976 | `return (*(Pkg**)((char*)this + 0x68))->At4E0();` | MOVES? (+0x68) | base `this` in `S008a69d0` |
| src/fallout/ai/actor.cpp:40760 | `return *(float*)((char*)this + 0xE24) < _gModifierZero;` | MOVES? (+0xe24) | base `this` in `Struct_008bc520` |
| src/fallout/ai/actor.cpp:41232 | `result = result + *(float*)((char*)this + 0x6e4);` | MOVES? (+0x6e4) | base `this` in `S953f20` |
| src/fallout/ai/actor.cpp:64423 | `if (((AB30Obj*)((char*)b5d0 + 0x30))->FUN_005d8a70()->FUN_008256d0())` | STAYS? (+0x30) | base `b5d0` in `FUN_008987f0_shell` |
| src/fallout/ai/actor.cpp:64428 | `((AB30Obj*)((char*)b5d0 + 0x30))->FUN_0047ead0(1);` | STAYS? (+0x30) | base `b5d0` in `FUN_008987f0_shell` |
| src/fallout/ai/actor_magic.cpp:512 | `*(float*)((char*)this + 0x2b0) = afAlpha;` | MOVES? (+0x2b0) | base `this` in `FUN_008c47d0_shell` |
| src/fallout/ai/actor_magic.cpp:569 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x4c) = 0;` | STAYS? (+0x4c) | base `this` in `FUN_008c5330_shell` |
| src/fallout/ai/actor_magic.cpp:5341 | `float current = ((Value5610*)((char*)actor + 0xa4))->Get(aiValueIndex);` | MOVES? (+0xa4) | base `actor` in `Owner5610` |
| src/fallout/ai/actor_magic.cpp:5347 | `((Target5610*)((char*)actor + 0x94))->FUN_00824400(oldStage->FUN_00441110(), 0, 0);` | MOVES? (+0x94) | base `actor` in `Owner5610` |
| src/fallout/ai/actor_magic.cpp:5349 | `((Caster5610*)((char*)actor + 0x88))->Cast(newStage->FUN_00441110(), 0);` | MOVES? (+0x88) | base `actor` in `Owner5610` |
| src/fallout/ai/actor_magic.cpp:5374 | `((Target5610*)((char*)actor + 0x94))->FUN_00823c40(0.0f);` | MOVES? (+0x94) | base `actor` in `Owner5610` |
| src/fallout/ai/actor_o2_nood_variant.cpp:3430 | `mStream.setEnd((char*)(h + 1));` | STAYS? (+0x1) | base `h` in `hkaSkeletonMapper` |
| src/fallout/ai/actor_o2_nood_variant.cpp:3439 | `mStream.setEnd((char*)(h + 1));` | STAYS? (+0x1) | base `h` in `hkaSkeletonMapper` |
| src/fallout/ai/actor_o2_nood_variant.cpp:3459 | `mStream.setEnd((char*)(h + 1));` | STAYS? (+0x1) | base `h` in `hkaSkeletonMapper` |
| src/fallout/ai/actor_o2_nood_variant.cpp:3520 | `mStream.setEnd((char*)(h + 1));` | STAYS? (+0x1) | base `h` in `hkaSkeletonMapper` |
| src/fallout/ai/actor_o2_nood_variant.cpp:3545 | `mStream.setEnd((char*)(h + 1));` | STAYS? (+0x1) | base `h` in `hkaSkeletonMapper` |
| src/fallout/ai/actor_o2_nood_variant.cpp:3562 | `mStream.setEnd((char*)(h + 1));` | STAYS? (+0x1) | base `h` in `hkaSkeletonMapper` |
| src/fallout/ai/actor_o2_variant.cpp:93 | `return (char*)this + 0x10;` | STAYS? (+0x10) | base `this` in `FUN_00cda8d0_class` |
| src/fallout/ai/actor_o2_variant.cpp:105 | `return (char*)this + 4;` | STAYS? (+0x4) | base `this` in `FUN_00cdb290` |
| src/fallout/ai/actor_o2_variant.cpp:274 | `*(unsigned int*)((char*)this + 0x414) &= 0xffff7fff;` | MOVES? (+0x414) | base `this` in `FUN_00c6ffc0_Class` |
| src/fallout/ai/actor_o2_variant.cpp:418 | `if (!node \|\| !(*(unsigned short*)((char*)node + 0xc) & 0x20) \|\| GetFlag6(*(unsigned sho...` | STAYS? (+0xc) | base `node` |
| src/fallout/ai/actor_o2_variant.cpp:418 | `if (!node \|\| !(*(unsigned short*)((char*)node + 0xc) & 0x20) \|\| GetFlag6(*(unsigned sho...` | STAYS? (+0xc) | base `node` |
| src/fallout/ai/actor_o2_variant.cpp:434 | `char* n10 = *(char**)((char*)node + 0x10);` | STAYS? (+0x10) | base `node` |
| src/fallout/ai/actor_o2_variant.cpp:705 | `FUN_00d6b4b0((char*)this + 0x18, *(unsigned int*)((char*)this + 0x2c));` | STAYS? (+0x18) | base `this` in `FUN_00cdb3e0_cls` |
| src/fallout/ai/actor_o2_variant.cpp:705 | `FUN_00d6b4b0((char*)this + 0x18, *(unsigned int*)((char*)this + 0x2c));` | STAYS? (+0x2c) | base `this` in `FUN_00cdb3e0_cls` |
| src/fallout/ai/actor_o2_variant.cpp:1031 | `SpawnAndAttach(context ? (char*)context + 4 : 0);` | STAYS? (+0x4) | base `context` |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:1823 | `special = ((Sub410*)((char*)sub + 0x410))->FUN_008a5170();` | MOVES? (+0x410) | base `sub` in `HostShell` |
| src/fallout/ai/character.cpp:160 | `return (*(FUN_009dcc80_target**)((char*)this + 0x190))->GetVec(f);` | MOVES? (+0x190) | base `this` in `FUN_008b3b30_shell` |
| src/fallout/ai/character.cpp:170 | `return *((unsigned char*)this + 0x1c0);` | MOVES? (+0x1c0) | base `this` in `FUN_008d1e70_t` |
| src/fallout/ai/character.cpp:302 | `*(int*)((char*)this + 0xd64) = value;` | MOVES? (+0xd64) | base `this` in `FUN_009396f0_shell` |
| src/fallout/ai/character.cpp:459 | `apRefr = *(TESObjectREFR**)((char*)extra9 + 0xc);` | STAYS? (+0xc) | base `extra9` in `FUN_008b1910_shell` |
| src/fallout/ai/character.cpp:460 | `apOutRefr = *(TESObjectREFR**)((char*)extra9 + 0xc);` | STAYS? (+0xc) | base `extra9` in `FUN_008b1910_shell` |
| src/fallout/ai/character.cpp:466 | `(*(Slot12cHolder**)((char*)this + 0x68))->Method12c(apRefr);` | MOVES? (+0x68) | base `this` in `FUN_008b1910_shell` |
| src/fallout/ai/character.cpp:545 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x18) = reinterpret_cast<int>(&...` | STAYS? (+0x18) | base `this` |
| src/fallout/ai/character.cpp:546 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x88) = reinterpret_cast<int>(&...` | MOVES? (+0x88) | base `this` |
| src/fallout/ai/character.cpp:547 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x94) = reinterpret_cast<int>(&...` | MOVES? (+0x94) | base `this` |
| src/fallout/ai/character.cpp:548 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0xA4) = reinterpret_cast<int>(&...` | MOVES? (+0xa4) | base `this` |
| src/fallout/ai/character.cpp:549 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0xA8) = reinterpret_cast<int>(&...` | MOVES? (+0xa8) | base `this` |
| src/fallout/ai/character.cpp:553 | `*reinterpret_cast<BipedAnim**>(reinterpret_cast<char*>(this) + 0x1B4) = 0;` | MOVES? (+0x1b4) | base `this` |
| src/fallout/ai/character.cpp:557 | `*reinterpret_cast<unsigned char*>(reinterpret_cast<char*>(this) + 0x1C1) = 0;` | MOVES? (+0x1c1) | base `this` |
| src/fallout/ai/character.cpp:558 | `*reinterpret_cast<float*>(reinterpret_cast<char*>(this) + 0x1C4) = -1.0f;` | MOVES? (+0x1c4) | base `this` |
| src/fallout/ai/character.cpp:559 | `*reinterpret_cast<unsigned char*>(reinterpret_cast<char*>(this) + 0x1C0) = 0;` | MOVES? (+0x1c0) | base `this` |
| src/fallout/ai/character.cpp:560 | `*reinterpret_cast<unsigned char*>(reinterpret_cast<char*>(this) + 0x134) = 0;` | MOVES? (+0x134) | base `this` |
| src/fallout/ai/character.cpp:561 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x138) = 0;` | MOVES? (+0x138) | base `this` |
| src/fallout/ai/character.cpp:562 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x13C) = 0;` | MOVES? (+0x13c) | base `this` |
| src/fallout/ai/character.cpp:563 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x140) = 0;` | MOVES? (+0x140) | base `this` |
| src/fallout/ai/character.cpp:564 | `*reinterpret_cast<unsigned char*>(reinterpret_cast<char*>(this) + 0x144) = 0;` | MOVES? (+0x144) | base `this` |
| src/fallout/ai/combat/beamprojectile.cpp:46 | `*(float*)((char*)this + 0xd4) = value;` | MOVES? (+0xd4) | base `this` in `FUN_009795c0_shell` |
| src/fallout/ai/combat/beamprojectile.cpp:1631 | `if (((FUN_00979510_sub88*)((char*)this + 0x88))->FUN_008256d0())` | MOVES? (+0x88) | base `this` in `FUN_00979510_cls` |
| src/fallout/ai/combat/explosion.cpp:78 | `return ((NavMeshPtr*)((char*)this + 8))->FUN_00458b50();` | STAYS? (+0x8) | base `this` in `FUN_009afc30_shell` |
| src/fallout/ai/combat/flameprojectile.cpp:18 | `return ((Flt*)((char*)this + 0x11c))->operator unsigned int();` | MOVES? (+0x11c) | base `this` in `FUN_009b3cb0_shell` |
| src/fallout/ai/combat/flameprojectile.cpp:113 | `apSaveGameBuffer->SaveData((char*)this + 0x150, 4, 0);` | MOVES? (+0x150) | base `this` in `StandInFlame` |
| src/fallout/ai/combat/flameprojectile.cpp:114 | `apSaveGameBuffer->SaveData((char*)this + 0x154, 4, 0);` | MOVES? (+0x154) | base `this` in `StandInFlame` |
| src/fallout/ai/combat/flameprojectile.cpp:414 | `*reinterpret_cast<FloatMatrix3*>(reinterpret_cast<char*>(this) + 0x94) = *(` | MOVES? (+0x94) | base `this` in `ProjectileObject` |
| src/fallout/ai/combat/flameprojectile.cpp:418 | `*reinterpret_cast<float*>(reinterpret_cast<char*>(this) + 0x154) =` | MOVES? (+0x154) | base `this` in `ProjectileObject` |
| src/fallout/ai/combat/missileprojectile.cpp:163 | `*(void**)((char*)this + 0xc) = p ? p->GetLocalData() : 0;` | STAYS? (+0xc) | base `this` in `FUN_009ba350_shell` |
| src/fallout/ai/combat/missileprojectile.cpp:198 | `int obj = *(int*)((char*)this + 4);` | STAYS? (+0x4) | base `this` in `FUN_009ba3d0_shell` |
| src/fallout/ai/combat/missileprojectile.cpp:323 | `reinterpret_cast<BGSSaveFormBuffer*>(buffer)->SaveData(reinterpret_cast<char*>(this) + ...` | MOVES? (+0x150) | base `this` in `FUN_009baaa0_shell` |
| src/fallout/ai/combat/missileprojectile.cpp:625 | `if (*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x150) == 4 \|\|` | MOVES? (+0x150) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/missileprojectile.cpp:626 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x150) == 3)` | MOVES? (+0x150) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/missileprojectile.cpp:628 | `pimpact = *reinterpret_cast<FUN_009babe0_list*>(reinterpret_cast<char*>(this) + 0x88)->...` | MOVES? (+0x88) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/missileprojectile.cpp:630 | `if (*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x150) == 4)` | MOVES? (+0x150) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/missileprojectile.cpp:632 | `pimpact = reinterpret_cast<FUN_009babe0_list*>(reinterpret_cast<char*>(this) + 0x88)->_...` | MOVES? (+0x88) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/missileprojectile.cpp:633 | `? *reinterpret_cast<FUN_009babe0_list*>(reinterpret_cast<char*>(this) + 0x88)` | MOVES? (+0x88) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/missileprojectile.cpp:643 | `if (*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x150) == 4)` | MOVES? (+0x150) | base `this` in `S5870_Holder` |
| src/fallout/ai/combat/projectile.cpp:370 | `return (void*)((char*)this + 0x10);` | STAYS? (+0x10) | base `this` in `FUN_00458820_shell` |
| src/fallout/ai/combat/projectile.cpp:524 | `ListNode9c* node = (ListNode9c*)((char*)this + 0x88);` | MOVES? (+0x88) | base `this` in `FUN_009c3ee0_shell` |
| src/fallout/ai/combat/projectile.cpp:563 | `*(NiPoint3*)((char*)this + 0x104) = a;` | MOVES? (+0x104) | base `this` in `Dummy009c4e60` |
| src/fallout/ai/combat/projectile.cpp:566 | `*(float*)((char*)this + 0x110) += ((NiPoint3Helper*)((char*)this + 0x104))->GetLengthSq...` | MOVES? (+0x110) | base `this` in `Dummy009c4e60` |
| src/fallout/ai/combat/projectile.cpp:566 | `*(float*)((char*)this + 0x110) += ((NiPoint3Helper*)((char*)this + 0x104))->GetLengthSq...` | MOVES? (+0x104) | base `this` in `Dummy009c4e60` |
| src/fallout/ai/combat/projectile.cpp:570 | `((NiPoint3Helper*)((char*)this + 0x104))->ComputeMagnitude();` | MOVES? (+0x104) | base `this` in `Dummy009c4e60` |
| src/fallout/ai/combat/projectile.cpp:587 | `if (reinterpret_cast<SndX*>(reinterpret_cast<char*>(this) + 0x134)->IsValid())` | MOVES? (+0x134) | base `this` in `FUN_009c4f90_This` |
| src/fallout/ai/combat/projectile.cpp:589 | `reinterpret_cast<SndX*>(reinterpret_cast<char*>(this) + 0x134)->Stop();` | MOVES? (+0x134) | base `this` in `FUN_009c4f90_This` |
| src/fallout/ai/combat/projectile.cpp:590 | `if (reinterpret_cast<SndX*>(reinterpret_cast<char*>(this) + 0x134)->IsValid())` | MOVES? (+0x134) | base `this` in `FUN_009c4f90_This` |
| src/fallout/ai/combat/projectile.cpp:591 | `reinterpret_cast<SndX*>(reinterpret_cast<char*>(this) + 0x134)->PausePlayback();` | MOVES? (+0x134) | base `this` in `FUN_009c4f90_This` |
| src/fallout/ai/combat/projectile.cpp:623 | `pCurrentElementNext = (S5870_List*)((char*)this + 0x88);` | MOVES? (+0x88) | base `this` in `S5870_Holder` |
| src/fallout/ai/creature.cpp:94 | `return *(unsigned char*)((char*)thisPtr + 0x1b4);` | MOVES? (+0x1b4) | base `thisPtr` |
| src/fallout/ai/creature.cpp:830 | `(((((SubA4*)((char*)this + 0xa4))->vfunc_18(f) + temp) + ((SubA4*)((char*)this + 0xa4))...` | MOVES? (+0xa4) | base `this` in `FUN_008d4cc0_shell` |
| src/fallout/ai/creature.cpp:830 | `(((((SubA4*)((char*)this + 0xa4))->vfunc_18(f) + temp) + ((SubA4*)((char*)this + 0xa4))...` | MOVES? (+0xa4) | base `this` in `FUN_008d4cc0_shell` |
| src/fallout/ai/creature.cpp:831 | `((SubA4*)((char*)this + 0xa4))->vfunc_14(f));` | MOVES? (+0xa4) | base `this` in `FUN_008d4cc0_shell` |
| src/fallout/ai/mobileobject.cpp:287 | `*(char*)(this_ptr + 0x7c) = 1;` | MOVES? (+0x7c) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:288 | `*(char*)(this_ptr + 0x7d) = 0;` | MOVES? (+0x7d) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:289 | `*(char*)(this_ptr + 0x7e) = 0;` | MOVES? (+0x7e) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:290 | `*(char*)(this_ptr + 0x84) = -1;` | MOVES? (+0x84) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:291 | `*(char*)(this_ptr + 0x85) = 0;` | MOVES? (+0x85) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:292 | `*(char*)(this_ptr + 0x7f) = 1;` | MOVES? (+0x7f) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:293 | `*(char*)(this_ptr + 0x80) = 1;` | MOVES? (+0x80) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:294 | `*(char*)(this_ptr + 0x86) = 1;` | MOVES? (+0x86) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:295 | `*(char*)(this_ptr + 0x81) = 0;` | MOVES? (+0x81) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:296 | `*(char*)(this_ptr + 0x82) = 0;` | MOVES? (+0x82) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:297 | `*(char*)(this_ptr + 0x87) = 0;` | MOVES? (+0x87) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:299 | `*(char*)(this_ptr + 0x83) = 0;` | MOVES? (+0x83) | base `this_ptr` |
| src/fallout/ai/mobileobject.cpp:644 | `afAngle = afAngle - *(float*)((char*)this + 0x2c);` | STAYS? (+0x2c) | base `this` in `VTableHelper` |
| src/fallout/ai/mobileobject.cpp:746 | `reinterpret_cast<Helper_00629670*>(reinterpret_cast<char*>(pcon) + 0x410)->FUN_00629670...` | MOVES? (+0x410) | base `pcon` in `FUN_00931fb0_shell` |
| src/fallout/ai/mobileobject.cpp:1166 | `return *(unsigned int*)((unsigned char*)this + 0xd2c);` | MOVES? (+0xd2c) | base `this` in `FUN_0092f140_shell` |
| src/fallout/ai/mobileobject.cpp:1185 | `return ((DummyFlags*)((char*)this_ + 0x410))->FUN_00621270(0x40000) != 0;` | MOVES? (+0x410) | base `this_` |
| src/fallout/ai/mobileobject.cpp:1191 | `*(float*)((char*)thisPtr + 0x558) = value;` | MOVES? (+0x558) | base `thisPtr` |
| src/fallout/ai/mobileobject.cpp:1225 | `((int*)this)[0] \|= 0x4000;` | STAYS? (+0x0) | base `this` in `FUN_00810f90_shell` |
| src/fallout/ai/mobileobject.cpp:1227 | `((int*)this)[0] &= ~0x4000;` | STAYS? (+0x0) | base `this` in `FUN_00810f90_shell` |
| src/fallout/ai/mobileobject.cpp:1261 | `*(float*)((char*)this + 0x530) = DAT_011b014c;` | MOVES? (+0x530) | base `this` in `FUN_00930620_shell` |
| src/fallout/ai/mobileobject.cpp:1348 | `TESPackage* pkg = *(TESPackage**)((char*)this + 0x28);` | STAYS? (+0x28) | base `this` in `FUN_00672850_shell` |
| src/fallout/ai/mobileobject.cpp:1350 | `result = *(float*)((char*)pkg + 4);` | STAYS? (+0x4) | base `pkg` in `FUN_00672850_shell` |
| src/fallout/ai/mobileobject.cpp:1436 | `void* tmp = *(void**)((char*)this + 0x28);` | STAYS? (+0x28) | base `this` in `StandIn_00672760` |
| src/fallout/ai/mobileobject.cpp:1439 | `result = *(TESPackage**)((char*)tmp + 8);` | STAYS? (+0x8) | base `tmp` in `StandIn_00672760` |
| src/fallout/ai/mobileobject.cpp:6441 | `while (!((BSSimpleList_standin*)((char*)this + 0x88))->_ref_008256d0())` | MOVES? (+0x88) | base `this` in `FUN_009c4da0_shell` |
| src/fallout/ai/mobileobject.cpp:6443 | `delete *((BSSimpleList_standin*)((char*)this + 0x88))->_ref_006815c0();` | MOVES? (+0x88) | base `this` in `FUN_009c4da0_shell` |
| src/fallout/ai/mobileobject.cpp:6444 | `((BSSimpleList_standin*)((char*)this + 0x88))->_ref_0063f7b0();` | MOVES? (+0x88) | base `this` in `FUN_009c4da0_shell` |
| src/fallout/ai/mobileobject.cpp:6447 | `((NiPointer<ActorCause>*)((char*)this + 0x120))->operator=(0);` | MOVES? (+0x120) | base `this` in `FUN_009c4da0_shell` |
| src/fallout/ai/mobileobject_o2_variant_rtm_variant.cpp:91 | `mStream.setEnd((char*)(h+1));` | STAYS? (+0x1) | base `h` |
| src/fallout/ai/playercharacter.cpp:1208 | `((unsigned char*)this)[0x7d] = 0;` | MOVES? (+0x7d) | base `this` |
| src/fallout/ai/playercharacter.cpp:1306 | `return ((char*)this)[0x104];` | MOVES? (+0x104) | base `this` in `FUN_00493bb0_Class` |
| src/fallout/ai/playercharacter.cpp:1590 | `*(float*)((char*)this + 4) = 0.0f;` | STAYS? (+0x4) | base `this` in `FUN_0078d900` |
| src/fallout/ai/playercharacter.cpp:1591 | `*(int*)((char*)this + 8) = 0;` | STAYS? (+0x8) | base `this` in `FUN_0078d900` |
| src/fallout/ai/playercharacter.cpp:2123 | `*(int*)((char*)this + 0x734) = value;` | MOVES? (+0x734) | base `this` in `FUN_00939730_Class` |
| src/fallout/ai/playercharacter.cpp:2134 | `return *(unsigned int*)((char*)this + 0x734);` | MOVES? (+0x734) | base `this` in `FUN_00939750_class` |
| src/fallout/ai/playercharacter.cpp:2145 | `*(int*)((char*)this + 0x738) = value;` | MOVES? (+0x738) | base `this` in `FUN_00939770_Class` |
| src/fallout/ai/playercharacter.cpp:2158 | `return (char*)this + 0x87c;` | MOVES? (+0x87c) | base `this` in `FUN_009397b0_shell` |
| src/fallout/ai/playercharacter.cpp:2160 | `return (char*)this + 0xad4;` | MOVES? (+0xad4) | base `this` in `FUN_009397b0_shell` |
| src/fallout/ai/playercharacter.cpp:2187 | `return *(unsigned int*)((char*)this + 0x190);` | MOVES? (+0x190) | base `this` in `FUN_00939820_Class` |
| src/fallout/ai/playercharacter.cpp:2198 | `*(int*)((char*)this + 0x190) = value;` | MOVES? (+0x190) | base `this` in `FUN_00939840_Class` |
| src/fallout/ai/playercharacter.cpp:2209 | `*(int*)((char*)this + 0x604) = value;` | MOVES? (+0x604) | base `this` in `FUN_00939860_Class` |
| src/fallout/ai/playercharacter.cpp:2220 | `*(float*)((char*)this + 0x198) = 0.0f;` | MOVES? (+0x198) | base `this` in `FUN_00939880_t` |
| src/fallout/ai/playercharacter.cpp:2260 | `if (!*(FUN_00985d10**)((char*)this + 0xd64))` | MOVES? (+0xd64) | base `this` in `FUN_0093a690_shell` |
| src/fallout/ai/playercharacter.cpp:2262 | `*(FUN_00985d10**)((char*)this + 0xd64) =` | MOVES? (+0xd64) | base `this` in `FUN_0093a690_shell` |
| src/fallout/ai/playercharacter.cpp:2264 | `(*(FUN_00985d10**)((char*)this + 0xd64))->AddMember((Actor*)this);` | MOVES? (+0xd64) | base `this` in `FUN_0093a690_shell` |
| src/fallout/ai/playercharacter.cpp:2266 | `(*(FUN_00985d10**)((char*)this + 0xd64))->FUN_00986410(apActor);` | MOVES? (+0xd64) | base `this` in `FUN_0093a690_shell` |
| src/fallout/ai/playercharacter.cpp:2287 | `*(int*)((char*)this + 0x760) = value;` | MOVES? (+0x760) | base `this` in `FUN_0093a7a0_Class` |
| src/fallout/ai/playercharacter.cpp:10660 | `return (((char*)this)[0x66d] & 1) != 0;` | MOVES? (+0x66d) | base `this` in `FUN_0093db40_Class` |
| src/fallout/ai/playercharacter.cpp:12168 | `return *(unsigned int**)((char*)this + 0x634);` | MOVES? (+0x634) | base `this` in `FUN_0093e4f0_Class` |
| src/fallout/ai/playercharacter.cpp:12182 | `((FUN_005272b0_class*)((char*)this + 0x1c))->ClearAndDestroy();` | STAYS? (+0x1c) | base `this` in `FUN_0093e510_class` |
| src/fallout/ai/playercharacter.cpp:13234 | `if (*(PathingSolution**)((char*)this + 0xd64) &&` | MOVES? (+0xd64) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13235 | `!(*(PathingSolution**)((char*)this + 0xd64))->GetVirtualNodeCount())` | MOVES? (+0xd64) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13237 | `((FUN_009869a0_shell*)(*(PathingSolution**)((char*)this + 0xd64)))->FUN_009869a0((Playe...` | MOVES? (+0xd64) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13238 | `*(PathingSolution**)((char*)this + 0xd64) = 0;` | MOVES? (+0xd64) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13240 | `if (*(PathingSolution**)((char*)this + 0xd64))` | MOVES? (+0xd64) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13241 | `*(float*)((char*)this + 0xd6c) = *(float*)((char*)this + 0xd6c) + afDelta;` | MOVES? (+0xd6c) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13241 | `*(float*)((char*)this + 0xd6c) = *(float*)((char*)this + 0xd6c) + afDelta;` | MOVES? (+0xd6c) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13243 | `*(float*)((char*)this + 0xd6c) = 0.0f;` | MOVES? (+0xd6c) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13249 | `*(bool*)((char*)this + 0xdf0) = true;` | MOVES? (+0xdf0) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13250 | `*(bool*)((char*)this + 0xdf1) = (iplayerCombatantCount == iplayerCombatantLostCount) ? ...` | MOVES? (+0xdf1) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13254 | `*(bool*)((char*)this + 0xdf0) = false;` | MOVES? (+0xdf0) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:13255 | `*(bool*)((char*)this + 0xdf1) = false;` | MOVES? (+0xdf1) | base `this` in `FUN_009444d0_shell` |
| src/fallout/ai/playercharacter.cpp:15185 | `return *reinterpret_cast<const float*>(reinterpret_cast<const char*>(this) + 0x198) <= ...` | MOVES? (+0x198) | base `this` in `MotionRule` |
| src/fallout/ai/playercharacter.cpp:16212 | `((DxLst*)((char*)this + 0x7d4))->Insert(&foo);` | MOVES? (+0x7d4) | base `this` in `FUN_00947d80_cls` |
| src/fallout/ai/playercharacter.cpp:16241 | `((DxLst*)((char*)this + 0x7d4))->Insert(&foo);` | MOVES? (+0x7d4) | base `this` in `FUN_00947d80_cls` |
| src/fallout/ai/playercharacter.cpp:16285 | `return reinterpret_cast<char*>(this) + 0x7C8;` | MOVES? (+0x7c8) | base `this` in `FUN_00948030_Class` |
| src/fallout/ai/playercharacter.cpp:16325 | `if (*reinterpret_cast<TESWorldSpace**>(reinterpret_cast<char*>(this) + 0x7D0) != pworld)` | MOVES? (+0x7d0) | base `this` in `FUN_009480c0_shell` |
| src/fallout/ai/playercharacter.cpp:16346 | `reinterpret_cast<G2*>(reinterpret_cast<char*>(this) + 0x7C8)` | MOVES? (+0x7c8) | base `this` in `FUN_009480c0_shell` |
| src/fallout/ai/playercharacter.cpp:16361 | `*reinterpret_cast<TESWorldSpace**>(reinterpret_cast<char*>(this) + 0x7D0) = pworld;` | MOVES? (+0x7d0) | base `this` in `FUN_009480c0_shell` |
| src/fallout/ai/playercharacter.cpp:18263 | `return ((unsigned char*)this)[0x198];` | MOVES? (+0x198) | base `this` in `FUN_0094a0a0_Class` |
| src/fallout/ai/playercharacter.cpp:20616 | `if (result && (unsigned int)(weapon ? ((char*)weapon + 0x18) : 0) == ((FUN_0094c8c0_cla...` | STAYS? (+0x18) | base `weapon` in `FUN_0094c7a0_class` |
| src/fallout/ai/playercharacter.cpp:20637 | `if (*(MagicItem**)((char*)this + 0x6ec) != apSelectedSpell)` | MOVES? (+0x6ec) | base `this` in `FUN_0094c8e0_shell` |
| src/fallout/ai/playercharacter.cpp:20639 | `if (*(MagicItem**)((char*)this + 0x6ec))` | MOVES? (+0x6ec) | base `this` in `FUN_0094c8e0_shell` |
| src/fallout/ai/playercharacter.cpp:20640 | `((FUN_0040b800_shell*)*(MagicItem**)((char*)this + 0x6ec))->FUN_0040b800(true);` | MOVES? (+0x6ec) | base `this` in `FUN_0094c8e0_shell` |
| src/fallout/ai/playercharacter.cpp:20641 | `*(MagicItem**)((char*)this + 0x6ec) = apSelectedSpell;` | MOVES? (+0x6ec) | base `this` in `FUN_0094c8e0_shell` |
| src/fallout/ai/playercharacter.cpp:20642 | `if (*(MagicItem**)((char*)this + 0x6ec))` | MOVES? (+0x6ec) | base `this` in `FUN_0094c8e0_shell` |
| src/fallout/ai/playercharacter.cpp:20643 | `((MagicItem*)*(MagicItem**)((char*)this + 0x6ec))->Preload(false);` | MOVES? (+0x6ec) | base `this` in `FUN_0094c8e0_shell` |
| src/fallout/ai/playercharacter.cpp:24548 | `((SkyObject*)((char*)this + 0x878))->Update(a, b);` | MOVES? (+0x878) | base `this` in `FUN_0094fce0_s` |
| src/fallout/ai/playercharacter.cpp:25592 | `((char*)this)[0x64d] = 1;` | MOVES? (+0x64d) | base `this` in `FUN_00950340_Class` |
| src/fallout/ai/playercharacter.cpp:25595 | `if (((unsigned char*)this)[0x64a])` | MOVES? (+0x64a) | base `this` in `FUN_00950340_Class` |
| src/fallout/ai/playercharacter.cpp:25597 | `((char*)this)[0x64e] = 1;` | MOVES? (+0x64e) | base `this` in `FUN_00950340_Class` |
| src/fallout/ai/playercharacter.cpp:26427 | `if (*reinterpret_cast<unsigned char*>((char*)this + 0x64f) && !FUN_00967ae0() &&` | MOVES? (+0x64f) | base `this` in `FUN_00950530_shell` |
| src/fallout/ai/playercharacter.cpp:26430 | `if (DAT_011e0780 \|\| !FUN_008bbc10() \|\| !((ActorRef82*)*(void**)((char*)this + 0x68))->v...` | MOVES? (+0x68) | base `this` in `FUN_00950530_shell` |
| src/fallout/ai/playercharacter.cpp:26431 | `!((ActorRef82*)*(void**)((char*)this + 0x68))->v82()->FUN_0044ddc0()->FUN_00504e60()->F...` | MOVES? (+0x68) | base `this` in `FUN_00950530_shell` |
| src/fallout/ai/playercharacter.cpp:26433 | `*reinterpret_cast<unsigned char*>((char*)this + 0x64f) = 0;` | MOVES? (+0x64f) | base `this` in `FUN_00950530_shell` |
| src/fallout/ai/playercharacter.cpp:26435 | `if (*reinterpret_cast<unsigned char*>((char*)this + 0x650))` | MOVES? (+0x650) | base `this` in `FUN_00950530_shell` |
| src/fallout/ai/playercharacter.cpp:26437 | `*reinterpret_cast<unsigned char*>((char*)this + 0x650) = 0;` | MOVES? (+0x650) | base `this` in `FUN_00950530_shell` |
| src/fallout/ai/playercharacter.cpp:27654 | `if (*(Animation**)((char*)this + 0x6a0))` | MOVES? (+0x6a0) | base `this` in `FUN_00950a10_shell` |
| src/fallout/ai/playercharacter.cpp:27655 | `return *(Animation**)((char*)this + 0x6a0);` | MOVES? (+0x6a0) | base `this` in `FUN_00950a10_shell` |
| src/fallout/ai/playercharacter.cpp:27656 | `if (!*(unsigned char*)((char*)this + 0x64a) && *(Animation**)((char*)this + 0x690))` | MOVES? (+0x64a) | base `this` in `FUN_00950a10_shell` |
| src/fallout/ai/playercharacter.cpp:27656 | `if (!*(unsigned char*)((char*)this + 0x64a) && *(Animation**)((char*)this + 0x690))` | MOVES? (+0x690) | base `this` in `FUN_00950a10_shell` |
| src/fallout/ai/playercharacter.cpp:27657 | `return *(Animation**)((char*)this + 0x690);` | MOVES? (+0x690) | base `this` in `FUN_00950a10_shell` |
| src/fallout/ai/playercharacter.cpp:27674 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(this) + 0x68c))` | MOVES? (+0x68c) | base `this` in `FUN_00950a90_Class` |
| src/fallout/ai/playercharacter.cpp:27675 | `return *reinterpret_cast<Biped**>(reinterpret_cast<char*>(this) + 0x68c);` | MOVES? (+0x68c) | base `this` in `FUN_00950a90_Class` |
| src/fallout/ai/playercharacter.cpp:27688 | `if (reinterpret_cast<BipedAnim**>(reinterpret_cast<char*>(this) + 0x68c)[0] &&` | MOVES? (+0x68c) | base `this` in `FUN_00950b30_Class` |
| src/fallout/ai/playercharacter.cpp:27689 | `reinterpret_cast<BipedAnim**>(reinterpret_cast<char*>(this) + 0x68c)[0] == apBiped)` | MOVES? (+0x68c) | base `this` in `FUN_00950b30_Class` |
| src/fallout/ai/playercharacter.cpp:27707 | `return *(GO*)((char*)this + 0x694);` | MOVES? (+0x694) | base `this` in `FUN_00950bb0_shell` |
| src/fallout/ai/playercharacter.cpp:27718 | `return (int)*(GO*)((char*)self + 0x694);` | MOVES? (+0x694) | base `self` |
| src/fallout/ai/playercharacter.cpp:32301 | `if (*(PathingSolution**)((char*)this + 0xd64))` | MOVES? (+0xd64) | base `this` in `FUN_00953c20_shell` |
| src/fallout/ai/playercharacter.cpp:32302 | `return (*(PathingSolution**)((char*)this + 0xd64))->GetVirtualNodeCount();` | MOVES? (+0xd64) | base `this` in `FUN_00953c20_shell` |
| src/fallout/ai/playercharacter.cpp:32316 | `*outCombat = *(char*)((char*)this + 0xdf1);` | MOVES? (+0xdf1) | base `this` in `FUN_00953c50_Class` |
| src/fallout/ai/playercharacter.cpp:32317 | `return *(char*)((char*)this + 0xdf0);` | MOVES? (+0xdf0) | base `this` in `FUN_00953c50_Class` |
| src/fallout/ai/playercharacter.cpp:32365 | `*(char*)((char*)this + 0x6cc) = 0;` | MOVES? (+0x6cc) | base `this` in `FUN_00953ce0_Class` |
| src/fallout/ai/playercharacter.cpp:32366 | `*(float*)((char*)this + 0x6d0) = 0.0f;` | MOVES? (+0x6d0) | base `this` in `FUN_00953ce0_Class` |
| src/fallout/ai/playercharacter.cpp:32379 | `if (*((unsigned char*)((char*)this + 0x6CC)) && (*(float*)((char*)this + 0x6D0) > DAT_0...` | MOVES? (+0x6cc) | base `this` in `FUN_00953d00_StandIn` |
| src/fallout/ai/playercharacter.cpp:32379 | `if (*((unsigned char*)((char*)this + 0x6CC)) && (*(float*)((char*)this + 0x6D0) > DAT_0...` | MOVES? (+0x6d0) | base `this` in `FUN_00953d00_StandIn` |
| src/fallout/ai/playercharacter.cpp:33016 | `if (*reinterpret_cast<char*>(reinterpret_cast<char*>(this) + 0x6d8))` | MOVES? (+0x6d8) | base `this` in `FUN_00953f60_Class` |
| src/fallout/ai/playercharacter.cpp:33035 | `((char*)this)[0x6d8] = 1;` | MOVES? (+0x6d8) | base `this` in `FUN_00953f80_Class` |
| src/fallout/ai/playercharacter.cpp:36398 | `*reinterpret_cast<float*>(reinterpret_cast<unsigned char*>(this) + 0xc8) = 0.0f;` | MOVES? (+0xc8) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36401 | `*reinterpret_cast<float*>(reinterpret_cast<unsigned char*>(this) + 0xc8) = 0.0f;` | MOVES? (+0xc8) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36413 | `reinterpret_cast<Node008061b0*>(*reinterpret_cast<int*>(reinterpret_cast<unsigned char*...` | MOVES? (+0x210) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36417 | `*reinterpret_cast<void**>(reinterpret_cast<unsigned char*>(this) + 0x690) != 0)` | MOVES? (+0x690) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36420 | `*reinterpret_cast<void**>(reinterpret_cast<unsigned char*>(this) + 0x690))` | MOVES? (+0x690) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36426 | `reinterpret_cast<List_009e03e0*>(reinterpret_cast<unsigned char*>(this) + 0x84c)->Remov...` | MOVES? (+0x84c) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36429 | `reinterpret_cast<TESForm*>(reinterpret_cast<unsigned char*>(this) + 0x878)` | MOVES? (+0x878) | base `this` in `PlayerCharacter_stand_in_00958fc0` |
| src/fallout/ai/playercharacter.cpp:36442 | `*(bool*)((char*)this + 0xe39) = aNeedReset;` | MOVES? (+0xe39) | base `this` in `FUN_009590d0_Class` |
| src/fallout/ai/playercharacter.cpp:43049 | `if (!((DispatchNode*)((char*)this + 0x84c))->TestNode())` | MOVES? (+0x84c) | base `this` in `SpawnOwner` |
| src/fallout/ai/playercharacter.cpp:43051 | `DispatchNode* prev = (DispatchNode*)((char*)this + 0x84c);` | MOVES? (+0x84c) | base `this` in `SpawnOwner` |
| src/fallout/ai/playercharacter.cpp:43060 | `((DispatchNode*)((char*)this + 0x84c))->RemoveItem(&item);` | MOVES? (+0x84c) | base `this` in `SpawnOwner` |
| src/fallout/ai/playercharacter.cpp:44116 | `plist4 = reinterpret_cast<BSSimpleList<BGSPerk*>*>(reinterpret_cast<unsigned char*>(thi...` | MOVES? (+0x87c) | base `this` in `FUN_00963790_Class` |
| src/fallout/ai/playercharacter.cpp:44120 | `plist4 = reinterpret_cast<BSSimpleList<BGSPerk*>*>(reinterpret_cast<unsigned char*>(thi...` | MOVES? (+0xad4) | base `this` in `FUN_00963790_Class` |
| src/fallout/ai/playercharacter.cpp:44155 | `if (!reinterpret_cast<LH*>(reinterpret_cast<unsigned char*>(this) + 0x87c)` | MOVES? (+0x87c) | base `this` in `FUN_00963790_Class` |
| src/fallout/ai/playercharacter.cpp:44158 | `reinterpret_cast<G2*>(reinterpret_cast<unsigned char*>(this) + 0x87c)` | MOVES? (+0x87c) | base `this` in `FUN_00963790_Class` |
| src/fallout/ai/playercharacter.cpp:44164 | `if (!reinterpret_cast<LH*>(reinterpret_cast<unsigned char*>(this) + 0xad4)` | MOVES? (+0xad4) | base `this` in `FUN_00963790_Class` |
| src/fallout/ai/playercharacter.cpp:44167 | `reinterpret_cast<G2*>(reinterpret_cast<unsigned char*>(this) + 0xad4)` | MOVES? (+0xad4) | base `this` in `FUN_00963790_Class` |
| src/fallout/ai/playercharacter.cpp:44249 | `FUN_006815c0* pList = reinterpret_cast<FUN_006815c0*>(reinterpret_cast<char*>(this) + 0...` | MOVES? (+0x87c) | base `this` in `FUN_009639e0_s` |
| src/fallout/ai/playercharacter.cpp:44251 | `pList = reinterpret_cast<FUN_006815c0*>(reinterpret_cast<char*>(this) + 0xad4);` | MOVES? (+0xad4) | base `this` in `FUN_009639e0_s` |
| src/fallout/ai/playercharacter.cpp:44336 | `*(float*)((char*)this + 8) = -1.0f;` | STAYS? (+0x8) | base `this` in `FUN_00963b00_class` |
| src/fallout/ai/playercharacter.cpp:46320 | `if (*(ImageSpaceModifierInstance**)((char*)this + 0x5ec))` | MOVES? (+0x5ec) | base `this` in `FUN_009655a0_Class` |
| src/fallout/ai/playercharacter.cpp:46322 | `FUN_005293f0(*(ImageSpaceModifierInstance**)((char*)this + 0x5ec));` | MOVES? (+0x5ec) | base `this` in `FUN_009655a0_Class` |
| src/fallout/ai/playercharacter.cpp:46323 | `*(ImageSpaceModifierInstance**)((char*)this + 0x5ec) = 0;` | MOVES? (+0x5ec) | base `this` in `FUN_009655a0_Class` |
| src/fallout/ai/playercharacter.cpp:46340 | `if (*(ImageSpaceModifierInstance**)((char*)this + 0x5f0))` | MOVES? (+0x5f0) | base `this` in `ImageSpaceModifierInstance` |
| src/fallout/ai/playercharacter.cpp:46342 | `FUN_005293f0(*(ImageSpaceModifierInstance**)((char*)this + 0x5f0));` | MOVES? (+0x5f0) | base `this` in `ImageSpaceModifierInstance` |
| src/fallout/ai/playercharacter.cpp:46343 | `*(ImageSpaceModifierInstance**)((char*)this + 0x5f0) = 0;` | MOVES? (+0x5f0) | base `this` in `ImageSpaceModifierInstance` |
| src/fallout/ai/playercharacter.cpp:48305 | `else if (((TermHack*)terminal)->IsSkillSufficient(refr, ((MemberA4*)((char*)this + 0xa4...` | MOVES? (+0xa4) | base `this` in `PlayerCharShell` |
| src/fallout/ai/playercharacter.cpp:48372 | `BSSimpleList<ActorCombatEntry*>* pCurrentElementNext = *(BSSimpleList<ActorCombatEntry*...` | MOVES? (+0xd48) | base `this` in `FUN_00967090_t` |
| src/fallout/ai/playercharacter.cpp:49359 | `FUN_00967220_node* cur = *(FUN_00967220_node**)((char*)this + 0xd48);` | MOVES? (+0xd48) | base `this` in `FUN_00967220_cls` |
| src/fallout/ai/playercharacter.cpp:51235 | `if (*((bool*)((char*)this + 0x160)) \|\| *((bool*)((char*)this + 0x161)))` | MOVES? (+0x160) | base `this` in `FUN_00967700_class` |
| src/fallout/ai/playercharacter.cpp:51235 | `if (*((bool*)((char*)this + 0x160)) \|\| *((bool*)((char*)this + 0x161)))` | MOVES? (+0x161) | base `this` in `FUN_00967700_class` |
| src/fallout/ai/playercharacter.cpp:51587 | `((char*)this)[0x608] = c;` | MOVES? (+0x608) | base `this` in `FUN_00967ac0_Class` |
| src/fallout/ai/playercharacter.cpp:53813 | `if (!reinterpret_cast<DialogueCollection*>(reinterpret_cast<unsigned char*>(this) + 0xd...` | MOVES? (+0xdf4) | base `this` in `DialoguePlayer` |
| src/fallout/ai/playercharacter.cpp:53815 | `DialogueEntry* entry = *reinterpret_cast<DialogueCollection*>(reinterpret_cast<unsigned...` | MOVES? (+0xdf4) | base `this` in `DialoguePlayer` |
| src/fallout/ai/playercharacter.cpp:53817 | `reinterpret_cast<unsigned char*>(this) + 0xdf4)` | MOVES? (+0xdf4) | base `this` in `DialoguePlayer` |
| src/fallout/ai/playercharacter.cpp:53851 | `for (; i < ((ArrSI*)((char*)this + 0xdf4))->GetFlags(); ++i)` | MOVES? (+0xdf4) | base `this` in `FUN_009690a0_shell` |
| src/fallout/ai/playercharacter.cpp:53853 | `((FUN_004bc780_shell*)*(((Arr*)((char*)this + 0xdf4))->GetAt(i)))->ClearExtraDataList();` | MOVES? (+0xdf4) | base `this` in `FUN_009690a0_shell` |
| src/fallout/ai/playercharacter.cpp:53855 | `((GlobalObject_00869f00*)((char*)this + 0xdf4))->Clear(true);` | MOVES? (+0xdf4) | base `this` in `FUN_009690a0_shell` |
| src/fallout/ai/playercharacter.cpp:55202 | `if (*((unsigned char*)this + 0x7c6) == (unsigned char)flag)` | MOVES? (+0x7c6) | base `this` in `FUN_009697c0_cls` |
| src/fallout/ai/playercharacter.cpp:55206 | `*((unsigned char*)this + 0x7c6) = (unsigned char)flag;` | MOVES? (+0x7c6) | base `this` in `FUN_009697c0_cls` |
| src/fallout/ai/playercharacter.cpp:55740 | `if (m_pVoidPointer && *(int*)((char*)m_pVoidPointer + 0x94))` | MOVES? (+0x94) | base `m_pVoidPointer` in `FUN_00969860_Class` |
| src/fallout/ai/playercharacter.cpp:56478 | `return *(char*)((char*)this + 0xe39);` | MOVES? (+0xe39) | base `this` in `FUN_00969e70_Class` |
| src/fallout/ai/playercharacter.cpp:57267 | `*reinterpret_cast<bool*>(reinterpret_cast<char*>(this) + 0xa0) = false;` | MOVES? (+0xa0) | base `this` in `FUN_009e16c0_Class` |
| src/fallout/ai/playercharacter_o2_variant.cpp:15 | `if (*reinterpret_cast<void**>(reinterpret_cast<char*>(this) + 0x60c))` | MOVES? (+0x60c) | base `this` in `FUN_00c6fd20_class` |
| src/fallout/ai/playercharacter_o2_variant.cpp:17 | `reinterpret_cast<char*>(*reinterpret_cast<void**>(reinterpret_cast<char*>(this) + 0x60c...` | MOVES? (+0x60c) | base `this` in `FUN_00c6fd20_class` |
| src/fallout/magic/magicballprojectile.cpp:13 | `return ((float*)((char*)this + 0x53c))[0];` | MOVES? (+0x53c) | base `this` in `FUN_00810a80_shell` |
| src/fallout/magic/magicballprojectile.cpp:58 | `return *reinterpret_cast<const int*>(reinterpret_cast<const char*>(this) + 0xac) != 2 &&` | MOVES? (+0xac) | base `this` in `FUN_00811030_shell` |
| src/fallout/magic/magicballprojectile.cpp:90 | `if (*(unsigned int*)((char*)this + 0xac) == 2)` | MOVES? (+0xac) | base `this` in `FUN_00811070_shell` |
| src/fallout/magic/magicballprojectile.cpp:417 | `reinterpret_cast<PC7d*>(this)->FUN_00484ce0(reinterpret_cast<char*>(this) + 0xa8, 4);` | MOVES? (+0xa8) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:418 | `reinterpret_cast<PC7d*>(this)->FUN_00484ce0(reinterpret_cast<char*>(this) + 0x88, 4);` | MOVES? (+0x88) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:422 | `reinterpret_cast<PC7d*>(this)->FUN_00484ce0(reinterpret_cast<char*>(this) + 0x8c, 4);` | MOVES? (+0x8c) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:425 | `reinterpret_cast<TESSaveLoadGameHelper*>(g_TESSaveLoadGame)->FUN_008579b0(reinterpret_c...` | MOVES? (+0xac) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:427 | `reinterpret_cast<PC7d*>(this)->FUN_00484ce0(reinterpret_cast<char*>(this) + 0xb0, 4);` | MOVES? (+0xb0) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:429 | `if (*reinterpret_cast<unsigned int*>(reinterpret_cast<char*>(this) + 0xac) == 2)` | MOVES? (+0xac) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:434 | `if (*reinterpret_cast<ActorPackageContext**>(reinterpret_cast<char*>(this) + 0xc0))` | MOVES? (+0xc0) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:437 | `reinterpret_cast<ActorPackageContext*>(*reinterpret_cast<ActorPackageContext**>(reinter...` | MOVES? (+0xc0) | base `this` in `FUN_00811110_shell` |
| src/fallout/magic/magicballprojectile.cpp:3299 | `reinterpret_cast<TESSaveLoadGameHelper*>(DAT_011de45c)->FUN_008579b0(reinterpret_cast<c...` | MOVES? (+0x8c) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3301 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0x90, 4);` | MOVES? (+0x90) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3303 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0x94, 4);` | MOVES? (+0x94) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3305 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0x98, 4);` | MOVES? (+0x98) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3307 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0x9c, 4);` | MOVES? (+0x9c) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3309 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0xa0, 4);` | MOVES? (+0xa0) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3311 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0xb4, 12);` | MOVES? (+0xb4) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3315 | `if (*reinterpret_cast<SaveHandle**>(reinterpret_cast<char*>(this) + 0xa4))` | MOVES? (+0xa4) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3316 | `hasState = (*reinterpret_cast<SaveHandle**>(reinterpret_cast<char*>(this) + 0xa4))->FUN...` | MOVES? (+0xa4) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3322 | `if (*reinterpret_cast<SaveHandle**>(reinterpret_cast<char*>(this) + 0xa8))` | MOVES? (+0xa8) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3323 | `idA = (*reinterpret_cast<SaveHandle**>(reinterpret_cast<char*>(this) + 0xa8))->FUN_0084...` | MOVES? (+0xa8) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3329 | `if (*reinterpret_cast<SaveHandle**>(reinterpret_cast<char*>(this) + 0xb0))` | MOVES? (+0xb0) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3330 | `blockLength = (*reinterpret_cast<SaveHandle**>(reinterpret_cast<char*>(this) + 0xb0))->...` | MOVES? (+0xb0) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3336 | `if (*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3345 | `->FUN_008579b0((*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + ...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3347 | `FUN_00484ce0(&(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3349 | `FUN_00484ce0(&(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3351 | `FUN_00484ce0(&(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3361 | `&(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->extend...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3366 | `if ((*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->typ...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3367 | `(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->type == 0)` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3372 | `if ((*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->han...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3374 | `(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->handle)` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3383 | `if ((*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->han...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3384 | `(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->packed)` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3387 | `if (*reinterpret_cast<unsigned char*>(reinterpret_cast<char*>(this) + 0xc0) == 0)` | MOVES? (+0xc0) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3391 | `(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->type == 0;` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3393 | `low = FUN_004b66d0((*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3398 | `(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->packed);` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3400 | `high = FilterByFlags((*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(th...` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3408 | `(*reinterpret_cast<MotionStateRecord**>(reinterpret_cast<char*>(this) + 0x88))->packed;` | MOVES? (+0x88) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3425 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0xc1, 1);` | MOVES? (+0xc1) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3431 | `FUN_00484ce0(reinterpret_cast<char*>(this) + 0xc2, 1);` | MOVES? (+0xc2) | base `this` in `FUN_008ce610_owner` |
| src/fallout/magic/magicballprojectile.cpp:3454 | `*reinterpret_cast<int*>(reinterpret_cast<char*>(finished) + 5), 0x8ea, &UNK_01085d58);` | STAYS? (+0x5) | base `finished` in `FUN_008ce610_owner` |
| src/fallout/magic/magicboltprojectile.cpp:37 | `*(int*)((char*)this + 0xac) = value;` | MOVES? (+0xac) | base `this` in `FUN_008133d0_shell` |
| src/fallout/magic/magicboltprojectile.cpp:89 | `SinglyLinkedListNode* bolt = *(SinglyLinkedListNode**)((char*)this + 0xb0);` | MOVES? (+0xb0) | base `this` in `FUN_00814590_shell` |
| src/fallout/magic/magicboltprojectile.cpp:93 | `bolt = *(SinglyLinkedListNode**)((char*)bolt + 0x1c);` | STAYS? (+0x1c) | base `bolt` in `FUN_00814590_shell` |
| src/fallout/magic/magicfogprojectile.cpp:33 | `return *(int*)((char*)this + 0xb4) != 1 && !IsDeleted();` | MOVES? (+0xb4) | base `this` in `FUN_0081a920_shell` |
| src/fallout/magic/magicprojectile.cpp:40 | `*(void**)((char*)this + 0x3E0) = (void*)&DAT_010795d4;` | MOVES? (+0x3e0) | base `this` in `FUN_00806eb0` |
| src/fallout/magic/magicprojectile.cpp:41 | `*(void**)((char*)this + 0x410) = (void*)&DAT_010795b8;` | MOVES? (+0x410) | base `this` in `FUN_00806eb0` |
| src/fallout/magic/magicprojectile.cpp:42 | `*(int*)((char*)this + 0x650) = aiValue;` | MOVES? (+0x650) | base `this` in `FUN_00806eb0` |
| src/fallout/magic/magicprojectile.cpp:102 | `reinterpret_cast<FUN_00818be0_shell*>(*reinterpret_cast<void**>(reinterpret_cast<unsign...` | MOVES? (+0x94) | base `this` in `FUN_0081e8c0_shell` |
| src/fallout/magic/magicprojectile.cpp:106 | `reinterpret_cast<FUN_0040a1e0_shell*>(*reinterpret_cast<void**>(reinterpret_cast<unsign...` | MOVES? (+0x98) | base `this` in `FUN_0081e8c0_shell` |
| src/fallout/magic/magicprojectile.cpp:110 | `reinterpret_cast<unsigned int>(reinterpret_cast<unsigned char*>(this) + 0xa4), 4);` | MOVES? (+0xa4) | base `this` in `FUN_0081e8c0_shell` |
| src/fallout/magic/magicprojectile.cpp:113 | `reinterpret_cast<unsigned int>(reinterpret_cast<unsigned char*>(this) + 0x90), 4);` | MOVES? (+0x90) | base `this` in `FUN_0081e8c0_shell` |
| src/fallout/magic/magicprojectile.cpp:116 | `reinterpret_cast<unsigned int>(reinterpret_cast<unsigned char*>(this) + 0x8c), 4);` | MOVES? (+0x8c) | base `this` in `FUN_0081e8c0_shell` |
| src/fallout/magic/magicprojectile.cpp:138 | `*(unsigned int*)((char*)this + 0x94) = icasterID;` | MOVES? (+0x94) | base `this` in `FUN_0081e980_shell` |
| src/fallout/magic/magicprojectile.cpp:141 | `*(unsigned int*)((char*)this + 0x98) = ispellID;` | MOVES? (+0x98) | base `this` in `FUN_0081e980_shell` |
| src/fallout/magic/magicprojectile.cpp:142 | `((STR00*)this)->FUN_00484d00((char*)this + 0xa4, 4);` | MOVES? (+0xa4) | base `this` in `FUN_0081e980_shell` |
| src/fallout/magic/magicprojectile.cpp:144 | `((STR00*)this)->FUN_00484d00((char*)this + 0x90, 4);` | MOVES? (+0x90) | base `this` in `FUN_0081e980_shell` |
| src/fallout/magic/magicprojectile.cpp:146 | `((STR00*)this)->FUN_00484d00((char*)this + 0x8c, 4);` | MOVES? (+0x8c) | base `this` in `FUN_0081e980_shell` |
| src/fallout_shared/tesobjectrefr.cpp:181 | `return *(int*)((char*)pextra + 0xc);` | STAYS? (+0xc) | base `pextra` |
| src/fallout_shared/tesobjectrefr.cpp:6069 | `*(void**)((char*)this + 0xc) = a2;` | STAYS? (+0xc) | base `this` in `FUN_0057a870_helper` |
| src/fallout_shared/tesobjectrefr.cpp:6908 | `(*(ActorMover**)((char*)thisPtr + 0x190))->ForceStopMoving();` | MOVES? (+0x190) | base `thisPtr` |
| src/fallout_shared/tesobjectrefr.cpp:8904 | `v126(((ABD575*)((char*)pbase + 0x30))->FUN_0055e200());` | STAYS? (+0x30) | base `pbase` in `Fn575690` |
| src/fallout_shared/tesobjectrefr.cpp:10459 | `return reinterpret_cast<unsigned char*>(this) + 0x94;` | MOVES? (+0x94) | base `this` in `FUN_0055ac00_t` |
| src/fallout_shared/tesobjectrefr.cpp:10470 | `*(int*)((char*)this + 0x638) = 0;` | MOVES? (+0x638) | base `this` in `FUN_0055ac20_Class` |
| src/fallout_shared/tesobjectrefr.cpp:10824 | `return ((S3e60*)((char*)this + 0x40))->FUN_0056d340(index);` | STAYS? (+0x40) | base `this` in `S3e60` |
| src/fallout_shared/tesobjectrefr.cpp:10833 | `FUN_004b4fc0((char*)apObject + 0x10);` | STAYS? (+0x10) | base `apObject` |
| src/fallout_shared/tesobjectrefr.cpp:10834 | `FUN_004b4fc0((char*)apObject + 0x20);` | STAYS? (+0x20) | base `apObject` |
| src/fallout_shared/tesobjectrefr.cpp:10836 | `*(float*)((char*)apObject + 0x14) = 1.0F;` | STAYS? (+0x14) | base `apObject` |
| src/fallout_shared/tesobjectrefr.cpp:10837 | `*(float*)((char*)apObject + 0x28) = 1.0F;` | STAYS? (+0x28) | base `apObject` |
| src/fallout_shared/tesobjectrefr.cpp:10847 | `*(reinterpret_cast<unsigned char*>(this) + 0x14) = 0;` | STAYS? (+0x14) | base `this` in `FUN_0056e350_t` |
| src/fallout_shared/tesobjectrefr.cpp:10984 | `return *(reinterpret_cast<unsigned char*>(this) + 0x61f);` | MOVES? (+0x61f) | base `this` in `FUN_00572fa0_t` |
| src/fallout_shared/tesobjectrefr.cpp:11087 | `*(float*)((char*)this + 0x6e4) = 0.0f;` | MOVES? (+0x6e4) | base `this` in `FUN_005098c0Class` |
| src/fallout_shared/tesobjectrefr.cpp:11156 | `(reinterpret_cast<FUN_0056e2a0*>(reinterpret_cast<char*>(this) + 0x10))->FUN_004b4fa0();` | STAYS? (+0x10) | base `this` in `FUN_0056e2a0` |
| src/fallout_shared/tesobjectrefr.cpp:11157 | `(reinterpret_cast<FUN_0056e2a0*>(reinterpret_cast<char*>(this) + 0x20))->FUN_004b4fa0();` | STAYS? (+0x20) | base `this` in `FUN_0056e2a0` |
| src/fallout_shared/tesobjectrefr.cpp:11527 | `return ((unsigned char*)((char*)m_04 + 5))[0] & 1 ? true : false;` | STAYS? (+0x5) | base `m_04` in `FUN_00576100_Class` |
| src/fallout_shared/tesobjectrefr.cpp:22313 | `return *reinterpret_cast<ReferenceNode**>(reinterpret_cast<char*>(this) + 0xdc);` | MOVES? (+0xdc) | base `this` in `FUN_009ac190_object` |
| src/fallout_shared/tesobjectrefr.cpp:24508 | `float value = FUN_00647f00(DAT_011dea3c ? (char*)DAT_011dea3c + 0xa4 : 0, 0, 0, 0, 1, 0...` | MOVES? (+0xa4) | base `DAT_011dea3c` in `InitReference` |
| src/fallout_shared/tesobjectrefr.cpp:39482 | `*pOutA = *(Vec3*)((char*)pBase + 0xc);` | STAYS? (+0xc) | base `pBase` in `S00561df0` |
| src/fallout_shared/tesobjectrefr.cpp:39483 | `*pOutB = *(Vec3*)((char*)pBase + 0x18);` | STAYS? (+0x18) | base `pBase` in `S00561df0` |
| src/fallout_shared/tesobjectrefr.cpp:45013 | `return z != 0 ? (char*)z + 0xc : 0;` | STAYS? (+0xc) | base `z` in `FUN_00575e30_cls` |
| src/fallout_shared/tesobjectrefr.cpp:51447 | `if (*(void**)((char*)this + 0x64))` | STAYS? (+0x64) | base `this` in `Standin_00576680` |
| src/fallout_shared/tesobjectrefr.cpp:51449 | `((NP*)(*(char**)((char*)this + 0x64) + 0x18))->operator=(0);` | STAYS? (+0x64) | base `this` in `Standin_00576680` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:110 | `if (*(void**)((char*)p + 0x210))` | MOVES? (+0x210) | base `p` in `FUN_00c9d4c0_holder` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:111 | `((hkReferencedObject*)*(void**)((char*)p + 0x210))->removeReference();` | MOVES? (+0x210) | base `p` in `FUN_00c9d4c0_holder` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:112 | `*(void**)((char*)p + 0x210) = 0;` | MOVES? (+0x210) | base `p` in `FUN_00c9d4c0_holder` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:495 | `void* q = *(void**)((char*)p + 0x210);` | MOVES? (+0x210) | base `p` in `FUN_00c9d620_holder` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:498 | `*(void**)((char*)p + 0x210) = 0;` | MOVES? (+0x210) | base `p` in `FUN_00c9d620_holder` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:2362 | `void* q = (m08 != 0) ? (void*)((char*)m08 + 0x20) : (void*)&DAT_01267e30;` | STAYS? (+0x20) | base `m08` in `FUN_00ca0090_cls` |
| src/fallout_shared/tesobjectrefr_o2_variant.cpp:5530 | `FUN_00c85c80_Class* p = *(FUN_00c85c80_Class**)((char*)a2 + 0x594);` | MOVES? (+0x594) | base `a2` in `S00cbe9f0_cls` |

Untyped raw offsets outside the family's units: 11391 in 1146 files (counts only).

## Debt: the copied EH tails of functions in the family's units (45 pieces, 29 functions)

| function | unit | kind | symbol | pieces |
|---|---|---|---|---:|
| 0x0080feb0 | src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_0080feb0@Actor80F@@QAEXXZ` | 1 |
| 0x00812220 | src/fallout/magic/magicboltprojectile.cpp | function | `?InitEffect@Bolt@@QAEXXZ` | 3 |
| 0x008139f0 | src/fallout/magic/magicboltprojectile.cpp | function | `?AttachEffectToSpine@F139This@@QAEXPAUF139Owner@@PAUF139Arg@@@Z` | 1 |
| 0x0081aab0 | src/fallout/magic/magicprojectile.cpp | function | `?CreateMagicAreaDisplay@MagicAreaOwner@@QAEXXZ` | 1 |
| 0x008b2c30 | src/fallout/ai/actor.cpp | function | `?FUN_008b2c30@ActorHelper@fnv_008b2c30@@QAEXXZ` | 2 |
| 0x008b52a0 | src/fallout/ai/actor.cpp | function | `?FUN_008b52a0@ActorView@fnv_008b52a0@@QAEXPAXI_N111@Z` | 2 |
| 0x008c4d10 | src/fallout/ai/actor.cpp | function | `?CreateMagicHitEffect@FUN_008c4d10_cls@@QAEXHH@Z` | 1 |
| 0x008caea0 | src/fallout/magic/magicballprojectile_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_008caea0@xActor@@QAEXPAU1@M@Z` | 1 |
| 0x0094cae0 | src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_0094cae0@kSelf@fnv_0094cae0@@QAEXPAUkActor@2@@Z` | 2 |
| 0x0095f930 | src/fallout/ai/playercharacter_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_0095f930@GrabHost@@QAEXPAUGrabRef@@HM@Z` | 1 |
| 0x009614b0 | src/fallout/ai/playercharacter.cpp | function | `?FUN_009614b0@Player@fnv_009614b0@@QAE_NPAUBound@2@PAUV3@2@_N2@Z` | 1 |
| 0x00962de0 | src/fallout/ai/playercharacter.cpp | function | `?FUN_00962de0@PlayerAudio@@QAEXXZ` | 3 |
| 0x009ad670 | src/fallout/ai/combat/explosion_o2_variant_od_noo2_variant.cpp | function | `?FUN_009ad670@This@@QAEXXZ` | 6 |
| 0x009ae280 | src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_009ae280@xRef@@QAEXXZ` | 2 |
| 0x009b90b0 | src/fallout/ai/combat/missileprojectile_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_009b90b0@Actor@fnv_009b90b0@@QAEXXZ` | 1 |
| 0x009be0a0 | src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp | function | `?FUN_009be0a0@Actor9BE@@QAEXXZ` | 2 |
| 0x00c59a50 | src/fallout/ai/actor_ob1_variant.cpp | function | `?FUN_00c59a50@@YAPAUArrowGeometry@@ABUArrowPoint@@PBUArrowColor@@@Z` | 1 |
| 0x00c7d480 | src/fallout/ai/actor_o2_variant.cpp | function | `?FUN_00c7d480@FUN_00c7d480_cls@@QAEXXZ` | 1 |
| 0x00c7d520 | src/fallout/ai/actor_o2_variant.cpp | function | `?FUN_00c7d520@FUN_00c7d520_cls@fnv_00c7d520@@QAEXXZ` | 1 |
| 0x00c7e3b0 | src/fallout/ai/actor_o2_nood_variant.cpp | function | `?FUN_00c7e3b0@AnimationOwner@SkeletonBuild@@QAEXXZ` | 2 |
| 0x00c7e9a0 | src/fallout/ai/actor_o2_nood_variant.cpp | function | `?FUN_00c7e9a0@SceneOwner@@QAEXPAUArgument@@PBD@Z` | 1 |
| 0x00c7f060 | src/fallout/ai/actor_o2_nood_variant.cpp | ctor | `??0FUN_00c7f060@@QAE@PAUNodeArg@@TNodeOrFlag@@PAX@Z` | 1 |
| 0x00c9efa0 | src/fallout_shared/tesobjectrefr_o2_variant.cpp | function | `?FUN_00c9efa0@FUN_00c9efa0_cls@@QAEPAUbhkRefObject@@I@Z` | 1 |
| 0x00c9f5a0 | src/fallout_shared/tesobjectrefr_o2_variant.cpp | function | `?FUN_00c9f5a0@@YAPAXXZ` | 1 |
| 0x00c9f640 | src/fallout_shared/tesobjectrefr_o2_variant.cpp | function | `?FUN_00c9f640@ProjectileCreator@@QAEPAUObject_00c9f5a0@@H@Z` | 1 |
| 0x00c9fe30 | src/fallout_shared/tesobjectrefr_o2_variant.cpp | function | `?FUN_00c9fe30@@YAPAUB00c9fde0@@XZ` | 1 |
| 0x00cb3650 | src/fallout_shared/tesobjectrefr_o2_nood_variant.cpp | function | `?FUN_00cb3650@Owner@fnv_00cb3650@@QAEXPAUArgObj@2@@Z` | 2 |
| 0x00cb39d0 | src/fallout_shared/tesobjectrefr_o2_variant.cpp | function | `?FUN_00cb39d0@@YAXPAX000@Z` | 1 |
| 0x00cbca20 | src/fallout/ai/combat/explosion_o2_variant.cpp | function | `?FUN_00cbca20@FUN_00cbca20_class@@QAEPAUFUN_00cbc550_class@@H@Z` | 1 |
