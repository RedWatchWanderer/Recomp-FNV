# Draft issue: `TESTopicInfo::InitItem` casts in the other order, and its map swaps two type descriptors

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02) through this project's clone.

## Summary

`TESTopicInfo::InitItem` (`src/fallout_shared/testopicinfo.cpp`) resolves its perk-or-skill field with two
`dynamic_cast`s. The source does them in the other order than the original. To make the bytes match anyway, the
unit's symbols map binds each class's type-descriptor name to the other class's descriptor. The unit matches. The
source and the map both state something false. In a linked program each cast tests the other class than the
original's at that spot. We could not find a change in what the function ends up storing; see below.

## Where

- `src/fallout_shared/testopicinfo.cpp:396`: `@fnv 0x0061d290`, `TESTopicInfo::InitItem`.
- Lines 472 to 479:

  ```cpp
  resolved.actorValue = dynamic_cast<ActorValueInfo*>(resolved.form);
  if (resolved.actorValue)
      m_pPerkSkillStat = resolved.actorValue;
  else
  {
      BGSPerk* perk = dynamic_cast<BGSPerk*>(resolved.form);
      m_pPerkSkillStat = perk;
  }
  ```

- `build/units.json`, this unit's `symbols`: `"??_R0?AVActorValueInfo@@@8": "0x011861dc"` and
  `"??_R0?AVBGSPerk@@@8": "0x0119a554"`.

## What the original has

The type descriptor at `0x011861dc` carries the class name `.?AVBGSPerk@@`. The one at `0x0119a554` carries
`.?AVActorValueInfo@@`. That is W1's reading of the original image (`docs/image_diff/reloc.md`, rule 2). Every
other unit that binds these names agrees with the image:

- `??_R0?AVBGSPerk@@@8` is bound to `0x011861dc` by `playercharacter.cpp`, `creditsmenu.cpp`, `bgsperk.cpp` and
  `tesscriptfunctions.cpp`;
- `??_R0?AVActorValueInfo@@@8` is bound to `0x0119a554` by `actorvalue.cpp`.

So the original's `InitItem` first casts to `BGSPerk` (W8, `docs/image_diff/reach.md`: the `push` at `0x0061d604`
gives BGSPerk's descriptor) and then to `ActorValueInfo`.

## Why byte matching cannot see it

The descriptor operand of each cast is a relocated field, compared through the unit's map. With the two entries
swapped, the first cast's operand is `0x011861dc` and the second's `0x0119a554`, as in the original. A linker binds
by name, and each name has its own class's descriptor (`actorvalue.obj` defines ActorValueInfo's, for example).

## The behavioural effect

In a linked program the function does what the source says. It tests `ActorValueInfo` first where the original
tests `BGSPerk` first, and the reverse for the second test. W1 and W8 flagged it as a type check against the wrong
class (stop) before this was traced to the order.

As far as we can see, the stored value does not change. Both classes have `TESForm` as their first base, and
neither derives from the other (`actorvalue_decls.h:535`, `bgsperk_worker.h:248`). So for any form at most one cast
succeeds, and both give the same pointer `m_pPerkSkillStat` (a `TESForm*`, `testopicinfo_topicinfo_TESTopicInfo.h:21`)
in either order. The harm is in what the source and the map say. A reader of the source, and any tool that trusts
the map's name-to-address pairs, is told that ActorValueInfo's descriptor is at BGSPerk's address.

## Suggested fix (byte-preserving)

1. In `InitItem`, cast to `BGSPerk` first and to `ActorValueInfo` second, renaming the local struct's field to a
   `BGSPerk*`.
2. In the map, set `"??_R0?AVBGSPerk@@@8": "0x011861dc"` and `"??_R0?AVActorValueInfo@@@8": "0x0119a554"`, as
   every other unit has them.

The compiled sequence stays the same: two `__RTDynamicCast` calls with the same descriptor addresses in the same
order. The assignments to a `TESForm*` from a first base generate no code. So the unit should match as before:

```
python tools/build_and_match.py --image <your FalloutNV.exe> --only testopicinfo
```

Not compiled by us: the expected match is a prediction.

## Evidence

- Checked by us at `87eb937`:
  - the casts and their order (lines 472 and 477);
  - the two map entries;
  - the five other units' bindings;
  - the class declarations and the field's type.
- From the project's reports:
  - `docs/image_diff/reloc.md` (W1), rule 2, the table of descriptor names bound at another class's descriptor
    (the two testopicinfo rows);
  - `docs/image_diff/reach.md` (W8), the stop at `TESTopicInfo::InitItem 0x0061d290`, site `0x0061d604`;
  - `docs/image_diff/linkrecords.md` (W4), pattern P5, "another class's type descriptor", item `0x011861dc`.
