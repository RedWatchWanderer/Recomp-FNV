# Draft issue: five lone `dynamic_cast<TESObjectANIO*>` where the original casts to `TESIdleForm`

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02). Marks: `[unverified: <source>]` = taken from that report and not re-checked for this draft; no mark =
> checked for this draft (read in the source, the recipe, the built object or the image, or compiled).

## Summary

Five functions cast a form to `TESObjectANIO` where the original casts it to `TESIdleForm`. Each unit's symbols map
binds `??_R0?AVTESObjectANIO@@@8` to `TESIdleForm`'s type descriptor, so the casts match byte for byte. Each cast stands
alone, and its result is the idle the function goes on with. In a program linked by name, `dynamic_cast<TESObjectANIO*>`
returns NULL for every idle form.

## Where

| site | function | line | original field |
|---|---|---|---|
| 1 | `HighProcess::LoadGame` (`@fnv 0x008fce90`) | `src/fallout/ai/highprocess.cpp:338` | `0x008fd5a8` |
| 2 | `BGSIdleCollection::InitItem` (`@fnv 0x00479b00`) | `src/fallout_shared/bgsidlecollection.cpp:26` | `0x00479b5b` |
| 3 | `PackageEventActionData::InitItem` (`@fnv 0x0067e190`) | `src/fallout_shared/packageeventaction.cpp:16` | `0x0067e1bb` |
| 4 | `TESIdleForm::BuildIdleParentPath` (`@fnv 0x005fefa0`) | `src/fallout_shared/tesidleform.cpp:132` | `0x005ff01b` |
| 5 | `TESObjectANIO::InitItem` (`@fnv 0x00511a90`) | `src/fallout_shared/tesobjectanio.cpp:15` | `0x00511ae5` |

`build/units.json`: those five units bind `"??_R0?AVTESObjectANIO@@@8": "0x01186a18"` (lines 64887, 153356, 195273,
235073 and 243495); `tesidleform.cpp` also binds `??_R0?AVTESIdleForm@@@8` to `0x01186a18`. One unit,
`tesobjectanio_iso_variant.cpp`, binds `??_R0?AVTESObjectANIO@@@8` to `0x01186244`.

## What the original has

In the image the type descriptor at `0x01186a18` carries `.?AVTESIdleForm@@` and the one at `0x01186244` carries
`.?AVTESObjectANIO@@`. In the built objects each site's target-type operand (the "original field" column) names
`??_R0?AVTESObjectANIO@@@8` and matches `0x01186a18` through the map. So the original casts to `TESIdleForm` at all
five.

The two classes are unrelated. In the original's RTTI, `TESIdleForm` has the bases `TESForm` (at offset 0) and
`TESModelAnim`/`TESModel`; `TESObjectANIO` has `TESForm` and `TESModelTextureSwap`/`TESModel`; neither has the other.
The decomp's own headers disagree with each other on this: `bgsidlecollection_decls.h:19` declares
`class TESIdleForm : public TESObjectANIO`, `tesidleform_match_decls.h:208` declares
`class TESObjectANIO : public TESIdleForm`.

## Why byte matching cannot see it

The descriptor operand of a cast is a relocated field, compared through the unit's map. A map entry that binds one
class's descriptor name to another class's descriptor makes a cast to the wrong class match byte for byte.

## The behavioural effect, per site

A lone `dynamic_cast` to the wrong class returns NULL for every object of the right class, here every idle form. All
five functions are on the original's strict reachability walk, from the entry point and the initialiser tables, so
they run in the game [unverified: `docs/image_diff/compiled.md`: "all eight casting functions are on W8's own strict
walk"].

1. `HighProcess::LoadGame`, a lone cast, stop: the idle read from the save (`iAnimationStateCode`) becomes NULL on
   every load.
2. `BGSIdleCollection::InitItem`, a lone cast, stop: every idle of the collection fails the cast, so each one is
   reported missing (`kBGSIdleCollectionMissingIdle`) and removed; the collection ends up empty.
3. `PackageEventActionData::InitItem`, a lone cast, stop: `m_item` becomes 0 and "MASTERFILE: Unable to find Idle" is
   reported for every idle.
4. `TESIdleForm::BuildIdleParentPath`, a lone cast, stop: no element of the array counts as an idle, so the parent
   path is not built.
5. `TESObjectANIO::InitItem`, a lone cast, stop: the animated object's idle (`pObject`) becomes NULL.

That is our reading of the code; no run measured it. An executable this project linked from the objects pushes
`TESObjectANIO`'s descriptor at all five sites (read in its linked bytes; the compile step found the same from both
images' bytes [unverified: `compiled.md`, "The wrong-class casts"]) [the effect in play: not measured].

## Suggested fix (byte-preserving)

Name `TESIdleForm` in the source, and bind `??_R0?AVTESIdleForm@@@8` to the same address, so the relocation target does
not move. Per unit (each `units.json` change is in that unit's `symbols`):

1. `highprocess.cpp`. The cast changes; the redundant `(TESIdleForm*)` before it stays:

   ```diff
   -        iAnimationStateCode = (TESIdleForm*)dynamic_cast<TESObjectANIO*>(
   +        iAnimationStateCode = (TESIdleForm*)dynamic_cast<TESIdleForm*>(
   ```

   Removing that cast as well renumbers the unit's string literals: we measured 7 of the unit's 352 functions then
   failing on `$SG` names. Map: `"??_R0?AVTESObjectANIO@@@8"` becomes `"??_R0?AVTESIdleForm@@@8"`, same address.
2. `bgsidlecollection.cpp`: the local `TESObjectANIO* idle;` becomes `TESIdleForm* idle;` and the cast
   `dynamic_cast<TESIdleForm*>(...)`. Map: the same rename.
3. `packageeventaction.cpp`: `TESIdleForm* idle = dynamic_cast<TESIdleForm*>(GetFormByID(id));`. The unit's header
   `packageeventaction_decls.h` declares the cast's class as an empty stub, `class TESObjectANIO : public TESForm {};`,
   used by nothing else; the stub is renamed `TESIdleForm`. Map: the same rename.
4. `tesidleform.cpp`: `TESIdleForm* idle = dynamic_cast<TESIdleForm*>(array->FUN_00877a30(i));`. Map: the
   `??_R0?AVTESObjectANIO@@@8` entry goes, since the unit already binds `??_R0?AVTESIdleForm@@@8` to `0x01186a18`.
5. `tesobjectanio.cpp`: `pObject = dynamic_cast<TESIdleForm*>(...)`, and the raw form ID that `Load` stores in the
   same field (line 57) becomes `pObject = (TESIdleForm*)formID;`. In `tesobjectanio_decls.h`, the field becomes
   `TESIdleForm* pObject;`, with an empty `class TESIdleForm : public TESForm {};` declared before `TESObjectANIO`.
   Map: the same rename. The two other units that include this header still match.

**Compiled and matched byte for byte with this change**, at `87eb937`:

| `--only` | functions | bytes | exception-handling tails |
|---|---:|---:|---:|
| `ai/highprocess.cpp` | 352 of 352 | 179,933 of 179,933 | 1 of 1 |
| `fallout_shared/bgsidlecollection.cpp` | 14 of 14 | 2,240 of 2,240 | |
| `fallout_shared/packageeventaction.cpp` | 7 of 7 | 2,315 of 2,315 | 1 of 1 |
| `fallout_shared/tesidleform.cpp` | 29 of 29 | 5,364 of 5,364 | 3 of 3 |
| `fallout_shared/tesobjectanio.cpp` | 6 of 6 | 1,010 of 1,010 | 1 of 1 |
| `fallout_shared/tesobjectanio_iso_variant.cpp`, `_o2_variant.cpp` (they share the header) | 2 of 2, 1 of 1 | 173, 8 | |

<details><summary>The exact patch we compiled, against <code>87eb937</code> (it applies with <code>git apply</code>)</summary>

```diff
diff --git a/build/units.json b/build/units.json
index 3e1811b..9778493 100644
--- a/build/units.json
+++ b/build/units.json
@@ -64884,7 +64884,7 @@
     "?originalRuntimeFloatSetting106@@3V?$SettingT@VGameSettingCollection@@@@A": "0x011cd45c",
     "?g_011cdf10@@3VGlobalObject_0040e0b0@@A": "0x011cdf10",
     "?Float@?$SettingT@VGameSettingCollection@@@@QAEPATSETTING_VALUE@@XZ": "0x00403e20",
-    "??_R0?AVTESObjectANIO@@@8": "0x01186a18",
+    "??_R0?AVTESIdleForm@@@8": "0x01186a18",
     "?GetItem@?$BSSimpleList@PAVTESTopicInfo@@@@QAEAAPAVTESTopicInfo@@XZ": "0x006815c0",
     "?GetNext@?$BSSimpleList@PAVTESTopicInfo@@@@QAEPAV1@XZ": "0x00726070",
     "?RemoveAll@?$BSSimpleList@PAVTESTopicInfo@@@@QAEXXZ": "0x00470470",
@@ -153353,7 +153352,7 @@
     "_kBGSIdleCollectionMissingIdle": "0x0101aaa8",
     "_kBGSIdleCollectionMissingAnim": "0x0101aae8",
     "??_R0?AVTESForm@@@8": "0x01183028",
-    "??_R0?AVTESObjectANIO@@@8": "0x01186a18",
+    "??_R0?AVTESIdleForm@@@8": "0x01186a18",
     "?GetChunkID@TESFile@@QAEIXZ": "0x004726b0",
     "?GetChunkSize@TESFile@@QAEIXZ": "0x00401660",
     "?GetChunkData@TESFile@@QAE_NPAXI@Z": "0x00472890",
@@ -195270,7 +195268,7 @@
     "?GetFile@TESForm@@QAEPAVTESFile@@H@Z": "0x00484e60",
     "___RTDynamicCast": "0x00ec43fb",
     "??_R0?AVTESForm@@@8": "0x01183028",
-    "??_R0?AVTESObjectANIO@@@8": "0x01186a18",
+    "??_R0?AVTESIdleForm@@@8": "0x01186a18",
     "??_R0?AVTESTopic@@@8": "0x01184720",
     "?HasNameForWarning@BGSCameraPath@@QAEHXZ": "0x00474cb0",
     "?GetFormID@TESForm@@QAEIXZ": "0x0084e3a0",
@@ -235070,7 +235068,6 @@
     "?Compact@NiFormArray@@QAEXXZ": "0x0061bdc0",
     "___RTDynamicCast": "0x00ec43fb",
     "??_R0?AVTESForm@@@8": "0x01183028",
-    "??_R0?AVTESObjectANIO@@@8": "0x01186a18",
     "___security_cookie": "0x011c16bc",
     "??_C@_0CI@EJPHFPHF@MASTERFILE?3?5Multiple?5next?5idles?5@": "0x01049f9c",
     "?GetFormID@TESForm@@QAEIXZ": "0x0084e3a0",
@@ -243492,7 +243489,7 @@
     "?InitItem@TESModelTextureSwap@@QAEXPAVTESForm@@@Z": "0x0048aa80",
     "?GetFile@TESForm@@QAEPAVTESFile@@H@Z": "0x00484e60",
     "___RTDynamicCast": "0x00ec43fb",
-    "??_R0?AVTESObjectANIO@@@8": "0x01186a18",
+    "??_R0?AVTESIdleForm@@@8": "0x01186a18",
     "??_R0?AVTESForm@@@8": "0x01183028",
     "__security_cookie": "0x011c16bc",
     "?GetTESForm@TESFile@@QAEEXZ": "0x00472660",
diff --git a/src/fallout/ai/highprocess.cpp b/src/fallout/ai/highprocess.cpp
index 03b3e65..6db473e 100644
--- a/src/fallout/ai/highprocess.cpp
+++ b/src/fallout/ai/highprocess.cpp
@@ -335,7 +335,7 @@ void HighProcess::LoadGame(BGSLoadFormBuffer* buffer)
         buffer->ReadFormIdentifier(&m_pFadeReference);
         buffer->ReadFormIdentifier(&coordinate);
         buffer->ReadFormIdentifier(&m_pSavedReference);
-        iAnimationStateCode = (TESIdleForm*)dynamic_cast<TESObjectANIO*>(
+        iAnimationStateCode = (TESIdleForm*)dynamic_cast<TESIdleForm*>(
             (TESForm*)TESForm::GetFormByID((unsigned int)buffer->BGSLoadGameBuffer::ReadFormIdentifier()));
         if (buffer->GetVersion() >= 14)
             buffer->ReadFormIdentifier(&m_pTrackedReference);
diff --git a/src/fallout_shared/bgsidlecollection.cpp b/src/fallout_shared/bgsidlecollection.cpp
index 2f3600d..9eb6314 100644
--- a/src/fallout_shared/bgsidlecollection.cpp
+++ b/src/fallout_shared/bgsidlecollection.cpp
@@ -15,7 +15,7 @@ void BGSIdleCollection::InitializeComponent()
 // @fnv 0x00479b00
 void BGSIdleCollection::InitItem(TESForm* form)
 {
-    TESObjectANIO* idle;
+    TESIdleForm* idle;
 
     idle = 0;
     for (unsigned int index = 0; index < m_ucPickType; ++index)
@@ -23,7 +23,7 @@ void BGSIdleCollection::InitItem(TESForm* form)
         unsigned int formID;
         formID = reinterpret_cast<unsigned int>(m_ppIdleForms[index]);
         TESForm::RemapFormIDForFile(formID, form->GetFile(-1));
-        idle = dynamic_cast<TESObjectANIO*>(TESFormInitFlag::GetFormByID(formID));
+        idle = dynamic_cast<TESIdleForm*>(TESFormInitFlag::GetFormByID(formID));
         if (idle)
         {
             if (static_cast<TESIdleForm*>(idle)->IsIdleFile())
diff --git a/src/fallout_shared/packageeventaction.cpp b/src/fallout_shared/packageeventaction.cpp
index 379a255..817d609 100644
--- a/src/fallout_shared/packageeventaction.cpp
+++ b/src/fallout_shared/packageeventaction.cpp
@@ -13,7 +13,7 @@ void PackageEventActionData::InitItem(TESForm* owner)
 {
     unsigned int id = (unsigned int)m_item;
     TESForm::RemapFormIDForFile(id, owner->GetFile(-1));
-    TESObjectANIO* idle = dynamic_cast<TESObjectANIO*>(GetFormByID(id));
+    TESIdleForm* idle = dynamic_cast<TESIdleForm*>(GetFormByID(id));
     if (idle)
         m_item = idle;
     else if (id)
diff --git a/src/fallout_shared/packageeventaction_decls.h b/src/fallout_shared/packageeventaction_decls.h
index 1860b1e..9380614 100644
--- a/src/fallout_shared/packageeventaction_decls.h
+++ b/src/fallout_shared/packageeventaction_decls.h
@@ -12,7 +12,7 @@ class PerkEntryConditionSet;
 #include "Script.h"
 #include "ScriptVariableInfo.h"
 #include "ScriptReferencedObject.h"
-class TESObjectANIO : public TESForm
+class TESIdleForm : public TESForm
 {
 };
 class TESTopic : public TESForm
diff --git a/src/fallout_shared/tesidleform.cpp b/src/fallout_shared/tesidleform.cpp
index 6bf7e3c..e9a58d5 100644
--- a/src/fallout_shared/tesidleform.cpp
+++ b/src/fallout_shared/tesidleform.cpp
@@ -129,7 +129,7 @@ void TESIdleForm::BuildIdleParentPath(NiFormArray* array)
     orderState.next = 0;
     for (unsigned int i = 0; i < orderState.size; ++i)
     {
-        TESIdleForm* idle = dynamic_cast<TESObjectANIO*>(array->FUN_00877a30(i));
+        TESIdleForm* idle = dynamic_cast<TESIdleForm*>(array->FUN_00877a30(i));
         if (idle)
         {
             if (idle == this)
diff --git a/src/fallout_shared/tesobjectanio.cpp b/src/fallout_shared/tesobjectanio.cpp
index a3b3337..4b89868 100644
--- a/src/fallout_shared/tesobjectanio.cpp
+++ b/src/fallout_shared/tesobjectanio.cpp
@@ -12,7 +12,7 @@ void TESObjectANIO::InitItem()
     {
         unsigned int formID = (unsigned int)pObject;
         TESForm::RemapFormIDForFile(formID, GetFile(-1));
-        pObject = dynamic_cast<TESObjectANIO*>(TESForm::GetFormByID(formID));
+        pObject = dynamic_cast<TESIdleForm*>(TESForm::GetFormByID(formID));
     }
     SetInitializationState(true);
 }
@@ -54,7 +54,7 @@ bool TESObjectANIO::Load(TESFile* file)
         case 0x41544144: {
             unsigned int formID = 0;
             file->GetChunkData(&formID);
-            pObject = (TESObjectANIO*)formID;
+            pObject = (TESIdleForm*)formID;
             break;
         }
         }
diff --git a/src/fallout_shared/tesobjectanio_decls.h b/src/fallout_shared/tesobjectanio_decls.h
index 42b58f8..ebbba15 100644
--- a/src/fallout_shared/tesobjectanio_decls.h
+++ b/src/fallout_shared/tesobjectanio_decls.h
@@ -131,10 +131,13 @@ class TESModelTextureSwap : public TESModel
     bool ParseTextureSwapData(void*, unsigned int, unsigned int);
 };
 
+class TESIdleForm : public TESForm
+{
+};
 class TESObjectANIO : public TESForm, public TESModelTextureSwap
 {
   public:
-    TESObjectANIO* pObject;
+    TESIdleForm* pObject;
     virtual void InitItem();
     virtual bool Load(TESFile*);
 };
```

</details>

## Evidence

- Checked for this draft at `87eb937`: the five sites and their functions; the failure branches (`bgsidlecollection.cpp`
  lines 41 to 46, `packageeventaction.cpp` lines 19 to 26); the headers named above; every unit's binding of
  `0x01186a18`, `0x01186244` and `??_R0?AVTESObjectANIO@@@8`.
- Checked in the built objects: the five relocations and the names they carry.
- Checked in the plain image (names and offsets only): the descriptors' class names and both classes' RTTI
  hierarchies (locators `0x011110e0` for `TESIdleForm`, `0x0110b304` for `TESObjectANIO`).
- Checked in this project's snapshot relink: the descriptor each site pushes.
- Compiled for this draft: the fix above, in a throwaway clone at `87eb937`, with the exact compilers, against the
  plain image (the verdicts above), and the first attempt at `highprocess.cpp` without the redundant cast (7
  functions failed on `$SG` names).
- From the project's reports, not re-checked: `docs/image_diff/reloc.md` (W1), rule 2 (its table names three of the
  five units: `highprocess.cpp`, `bgsidlecollection.cpp`, `packageeventaction.cpp`); `docs/image_diff/reach.md` (W8),
  which names all five; `docs/image_diff/symbols.md` (W2), stop 12; `docs/image_diff/linkrecords.md` (W4), pattern P5.
