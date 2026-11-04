# Draft issue: two lone `dynamic_cast<TESFaction*>` where the original casts to `TESNPC`

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02). Marks: `[unverified: <source>]` = taken from that report and not re-checked for this draft; no mark =
> checked for this draft (read in the source, the recipe, the built object or the image, or compiled).

## Summary

Two functions cast a form to `TESFaction` where the original casts it to `TESNPC`. Each unit's symbols map binds
`??_R0?AVTESFaction@@@8` to `TESNPC`'s type descriptor, so the casts match byte for byte. Unlike draft 02, neither
cast is one of a tried pair: each stands alone, and its result decides what the function does. In a program linked by
name, `dynamic_cast<TESFaction*>` returns NULL for every NPC, which is exactly the case the original handles.

## Where

| site | function | line | the cast |
|---|---|---|---|
| 1 | `BipedAnim::QueueBipedObjectLoads` (`@fnv 0x004abfe0`) | `src/fallout_shared/bipedanim.cpp:558` | `TESNPC* npc = (TESNPC*)dynamic_cast<TESFaction*>(m_pActor->GetObjectReference());` |
| 2 | `LowProcess::ResolvePackageTarget` (`@fnv 0x009082d0`) | `src/fallout/ai/lowprocess.cpp:1021` | `TESFaction* faction = dynamic_cast<TESFaction*>(m_pDetectionData60->pObject->GetOwner());` |

`build/units.json`: `bipedanim.cpp` (line 160960) and `lowprocess.cpp` (line 68905, the unit's 123-function entry)
bind `"??_R0?AVTESFaction@@@8": "0x01183a1c"`. Both units also bind `??_R0?AVTESNPC@@@8` to `0x01183a1c`. Four other
units (`alarmpackage.cpp`, `extradatalist_rtti_variant.cpp`, `tesactorbasedata.cpp`, `tesfaction.cpp`) bind
`??_R0?AVTESFaction@@@8` to `0x01184704`.

## What the original has

In the image the type descriptor at `0x01183a1c` carries `.?AVTESNPC@@` and the one at `0x01184704` carries
`.?AVTESFaction@@`. In the built objects the cast's target-type operand is at `QueueBipedObjectLoads + 0x27` (the
original's `0x004ac007`) and at `ResolvePackageTarget + 0x612` (`0x009088e2`); both name `??_R0?AVTESFaction@@@8` and
match `0x01183a1c` through the map. So the original casts to `TESNPC` at both.

The two classes are unrelated. In the original's RTTI, `TESNPC` has 34 bases (`TESActorBase`, `TESBoundAnimObject`,
`TESBoundObject`, `TESObject`, `TESForm` at offset 0, and its components), none of them `TESFaction`; `TESFaction` has
`TESForm`, `TESFullName` and `TESReactionForm`, none of them `TESNPC`.

## Why byte matching cannot see it

The descriptor operand of a cast is a relocated field, compared through the unit's map. A map entry that binds one
class's descriptor name to another class's descriptor makes a cast to the wrong class match byte for byte.

## The behavioural effect, per site

A lone `dynamic_cast` to the wrong class returns NULL for every object of the right class. Both functions are on the
original's strict reachability walk, from the entry point and the initialiser tables, so they run in the game
[unverified: `docs/image_diff/compiled.md`: "all eight casting functions are on W8's own strict walk"].

1. `QueueBipedObjectLoads`, a lone cast, stop: the whole body is under `if (npc)`. For every NPC the cast returns NULL,
   so none of the biped objects the flags select (2, 4, 8) and not the race's modified body texture are queued for
   loading.
2. `ResolvePackageTarget`, a lone cast, stop: for a target object that is not an actor, the original looks its owner up
   (`DAT_011e0e80.GetValueFromForm(owner, false)`) when the owner is an NPC. The source does so only when the owner is a
   faction, which the original never does here, and never when it is an NPC.

That is our reading of the code; no run measured it. An executable this project linked from the objects pushes
`TESFaction`'s descriptor at both sites (read in its linked bytes; the compile step found the same from both images'
bytes [unverified: `compiled.md`, "The wrong-class casts"]) [the effect in play: not measured].

## Suggested fix (byte-preserving)

Name `TESNPC` in the source. The relocation then names `??_R0?AVTESNPC@@@8`, which each unit already binds to
`0x01183a1c`, so the target does not move, and the `TESFaction` entry, used by nothing else, goes.

Site 1, `bipedanim.cpp`:

```diff
-    TESNPC* npc = (TESNPC*)dynamic_cast<TESFaction*>(m_pActor->GetObjectReference());
+    TESNPC* npc = dynamic_cast<TESNPC*>(m_pActor->GetObjectReference());
```

```diff
-    "??_R0?AVTESFaction@@@8": "0x01183a1c",
```

Site 2, `lowprocess.cpp`. `TESNPC` is declared in this file at line 6867, after the function, and a `dynamic_cast` needs
the complete type, so the declaration moves up, unchanged, to just before the function:

```diff
+class TESNPC : public TESBoundObject
+{
+  public:
+    void InitWornForm(Actor* apActor, ValidBip01Names* apNames, bool abUpdate);
+};
+
 // @fnv 0x009082d0
 TESObjectREFR* LowProcess::ResolvePackageTarget(Actor* actor, TESPackage* package)
```

```diff
-                        TESFaction* faction = dynamic_cast<TESFaction*>(m_pDetectionData60->pObject->GetOwner());
-                        if (faction)
-                            result = DAT_011e0e80.GetValueFromForm(faction, false);
+                        TESNPC* npc = dynamic_cast<TESNPC*>(m_pDetectionData60->pObject->GetOwner());
+                        if (npc)
+                            result = DAT_011e0e80.GetValueFromForm(npc, false);
```

(and the same five lines removed at line 6867), and in this unit's `symbols` (line 68905):

```diff
-    "??_R0?AVTESFaction@@@8": "0x01183a1c",
```

The unit's other use of `TESFaction`, line 958, is a `static_cast` and names no descriptor.

**Compiled and matched byte for byte with this change**, at `87eb937`: `--only fallout_shared/bipedanim.cpp` gives 75
of 75 functions, 19,915 of 19,915 bytes, 11 of 11 exception-handling tails; `--only ai/lowprocess.cpp` (the unit's two
entries) gives 129 of 129 functions, 50,601 of 50,601 bytes.

<details><summary>The exact patch we compiled, against <code>87eb937</code> (it applies with <code>git apply</code>)</summary>

```diff
diff --git a/build/units.json b/build/units.json
index 3e1811b..9778493 100644
--- a/build/units.json
+++ b/build/units.json
@@ -68902,7 +68902,6 @@
     "??_R0?AVMobileObject@@@8": "0x01184920",
     "??_R0?AVActor@@@8": "0x011846d4",
     "??_R0?AVTESForm@@@8": "0x01183028",
-    "??_R0?AVTESFaction@@@8": "0x01183a1c",
     "?GetParentCell@TESObjectREFR@@QAEPAVTESObjectCELL@@XZ": "0x008d6f30",
     "___RTDynamicCast": "0x00ec43fb",
     "??2@YAPAXI@Z": "0x00401000",
@@ -160957,7 +160956,6 @@
     "?g_011c5cf0@@3VGlobalObject_0044fae0@@A": "0x011c5cf0",
     "?g_011d5a10@@3VGlobalObject_0045cf30@@A": "0x011d5a10",
     "?g_011d5a44@@3VGlobalObject_0045cf30@@A": "0x011d5a44",
-    "??_R0?AVTESFaction@@@8": "0x01183a1c",
     "?FUN_004ab130@BipedAnim_Ext@@QAEXPAVNiAVObject@@@Z": "0x004ab130",
     "?FUN_004ab0c0@@YAXPAVNiAVObject@@@Z": "0x004ab0c0",
     "?FUN_004537b0@@YAPAUTaskQueueInterface_Ext@@XZ": "0x004537b0",
diff --git a/src/fallout/ai/lowprocess.cpp b/src/fallout/ai/lowprocess.cpp
index fa71454..f85be3e 100644
--- a/src/fallout/ai/lowprocess.cpp
+++ b/src/fallout/ai/lowprocess.cpp
@@ -837,6 +837,12 @@ void LowProcess::SetMobileObjectState(MobileObject* mobile, bool runEvents)
     reinterpret_cast<HighProcess*>(reinterpret_cast<Actor*>(actor)->GetProcess())->vfn_1c0(false);
 }
 
+class TESNPC : public TESBoundObject
+{
+  public:
+    void InitWornForm(Actor* apActor, ValidBip01Names* apNames, bool abUpdate);
+};
+
 // @fnv 0x009082d0
 TESObjectREFR* LowProcess::ResolvePackageTarget(Actor* actor, TESPackage* package)
 {
@@ -1018,9 +1024,9 @@ TESObjectREFR* LowProcess::ResolvePackageTarget(Actor* actor, TESPackage* packag
                         result = m_pDetectionData60->pObject;
                     else
                     {
-                        TESFaction* faction = dynamic_cast<TESFaction*>(m_pDetectionData60->pObject->GetOwner());
-                        if (faction)
-                            result = DAT_011e0e80.GetValueFromForm(faction, false);
+                        TESNPC* npc = dynamic_cast<TESNPC*>(m_pDetectionData60->pObject->GetOwner());
+                        if (npc)
+                            result = DAT_011e0e80.GetValueFromForm(npc, false);
                     }
                 }
                 else
@@ -6864,12 +6870,6 @@ void OwnerBase::FUN_00908cd0(Actor* apActor, TESObjectREFR* apRef, int a3)
     pProcess->vfn_12c(apActor);
 }
 
-class TESNPC : public TESBoundObject
-{
-  public:
-    void InitWornForm(Actor* apActor, ValidBip01Names* apNames, bool abUpdate);
-};
-
 class TESCreature : public TESBoundObject
 {
   public:
diff --git a/src/fallout_shared/bipedanim.cpp b/src/fallout_shared/bipedanim.cpp
index 6d6a1d4..90b89f8 100644
--- a/src/fallout_shared/bipedanim.cpp
+++ b/src/fallout_shared/bipedanim.cpp
@@ -555,7 +555,7 @@ void BipedAnim::QueueBipedObjectLoads(unsigned int flags, IO_TASK_PRIORITY prior
 {
     if (!flags)
         return;
-    TESNPC* npc = (TESNPC*)dynamic_cast<TESFaction*>(m_pActor->GetObjectReference());
+    TESNPC* npc = dynamic_cast<TESNPC*>(m_pActor->GetObjectReference());
     if (npc)
     {
         if (flags & 2)
```

</details>

## Evidence

- Checked for this draft at `87eb937`: both sites and their functions, `lowprocess.cpp:958` and `:6867`, every
  unit's binding of `0x01183a1c` and of `??_R0?AVTESFaction@@@8`.
- Checked in the built objects: the two relocations and the names they carry.
- Checked in the plain image (names and offsets only): the descriptors' class names and both classes' RTTI
  hierarchies (`TESNPC` from its vftable `0x0104a138`, `TESFaction` from its locator `0x01110f7c`).
- Checked in this project's snapshot relink: the descriptor each site pushes.
- Compiled for this draft: the fix above, in a throwaway clone at `87eb937`, with the exact compilers, against the
  plain image (the verdicts above).
- From the project's reports, not re-checked: `docs/image_diff/reloc.md` (W1), rule 2 (its table names
  `lowprocess.cpp` and `bipedanim.cpp`); `docs/image_diff/symbols.md` (W2), stop 10; `docs/image_diff/linkrecords.md`
  (W4), pattern P5; `docs/image_diff/ghidra.md` (W3), rule `descriptor-by-address`.
