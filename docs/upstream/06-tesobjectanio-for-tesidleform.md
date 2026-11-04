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
not move. Per unit, with each `units.json` change in that unit's `symbols`:

1. `highprocess.cpp:338`. The cast changes; the redundant `(TESIdleForm*)` before it stays:

   ```diff
   -        iAnimationStateCode = (TESIdleForm*)dynamic_cast<TESObjectANIO*>(
   +        iAnimationStateCode = (TESIdleForm*)dynamic_cast<TESIdleForm*>(
   ```

   That cast is needed: removing it as well renumbers the unit's string literals, and we measured 7 of the unit's 352
   functions then failing on `$SG` names. Map (line 64887): `"??_R0?AVTESObjectANIO@@@8"` becomes
   `"??_R0?AVTESIdleForm@@@8"`, same address.
2. `bgsidlecollection.cpp:18` and `:26`; map (line 153356): the same rename.

   ```diff
   -    TESObjectANIO* idle;
   +    TESIdleForm* idle;
   ```

   ```diff
   -        idle = dynamic_cast<TESObjectANIO*>(TESFormInitFlag::GetFormByID(formID));
   +        idle = dynamic_cast<TESIdleForm*>(TESFormInitFlag::GetFormByID(formID));
   ```

3. `packageeventaction.cpp:16`, and the unit's header, whose empty stub class for the cast is used by nothing else;
   map (line 195273): the same rename.

   ```diff
   -    TESObjectANIO* idle = dynamic_cast<TESObjectANIO*>(GetFormByID(id));
   +    TESIdleForm* idle = dynamic_cast<TESIdleForm*>(GetFormByID(id));
   ```

   ```diff
   -class TESObjectANIO : public TESForm
   +class TESIdleForm : public TESForm
   ```

4. `tesidleform.cpp:132`; map (line 235073): the `??_R0?AVTESObjectANIO@@@8` entry goes, since the unit already binds
   `??_R0?AVTESIdleForm@@@8` to `0x01186a18`.

   ```diff
   -        TESIdleForm* idle = dynamic_cast<TESObjectANIO*>(array->FUN_00877a30(i));
   +        TESIdleForm* idle = dynamic_cast<TESIdleForm*>(array->FUN_00877a30(i));
   ```

5. `tesobjectanio.cpp:15` and `:57`, and `tesobjectanio_decls.h`; map (line 243495): the same rename. The field
   `pObject` becomes a `TESIdleForm*`, with an empty `class TESIdleForm : public TESForm {};` declared before
   `TESObjectANIO`. The raw form ID that `Load` stores in the same field must follow the new type: that line is
   needed too.

   ```diff
   -        pObject = dynamic_cast<TESObjectANIO*>(TESForm::GetFormByID(formID));
   +        pObject = dynamic_cast<TESIdleForm*>(TESForm::GetFormByID(formID));
   ```

   ```diff
   -            pObject = (TESObjectANIO*)formID;
   +            pObject = (TESIdleForm*)formID;
   ```

   ```diff
   +class TESIdleForm : public TESForm
   +{
   +};
    class TESObjectANIO : public TESForm, public TESModelTextureSwap
    {
      public:
   -    TESObjectANIO* pObject;
   +    TESIdleForm* pObject;
   ```

   The two other units that include this header still match.

**Compiled and matched byte for byte with this change**, at `87eb937`:

| `--only` | functions | bytes | exception-handling tails |
|---|---:|---:|---:|
| `ai/highprocess.cpp` | 352 of 352 | 179,933 of 179,933 | 1 of 1 |
| `fallout_shared/bgsidlecollection.cpp` | 14 of 14 | 2,240 of 2,240 | |
| `fallout_shared/packageeventaction.cpp` | 7 of 7 | 2,315 of 2,315 | 1 of 1 |
| `fallout_shared/tesidleform.cpp` | 29 of 29 | 5,364 of 5,364 | 3 of 3 |
| `fallout_shared/tesobjectanio.cpp` | 6 of 6 | 1,010 of 1,010 | 1 of 1 |
| `fallout_shared/tesobjectanio_iso_variant.cpp`, `_o2_variant.cpp` (they share the header) | 2 of 2, 1 of 1 | 173, 8 | |

The full patch, with the `units.json` hunks, applies forward at `87eb937` (checked with `git apply --check`)
and is available on request.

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
