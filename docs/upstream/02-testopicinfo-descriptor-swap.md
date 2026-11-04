# Draft issue: `TESTopicInfo::InitItem` casts in the other order, and its map swaps two type descriptors

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02). Marks: `[unverified: <source>]` = taken from that report and not re-checked for this draft; no mark =
> checked for this draft (read in the source, the recipe, the built object or the image, or compiled).

## Summary

`TESTopicInfo::InitItem` (`src/fallout_shared/testopicinfo.cpp`) resolves its perk-or-skill field with two
`dynamic_cast`s, in the other order than the original's. To keep the bytes, the unit's symbols map binds each class's
type-descriptor name to the other class's descriptor. The unit matches, but the map and the source are both
inconsistent with the original's order. The byte-preserving fix swaps both. We found no change in behaviour: with each
name bound to its own class, the function stores the same pointer in either order.

## Where

- `src/fallout_shared/testopicinfo.cpp:396`: `@fnv 0x0061d290`, `TESTopicInfo::InitItem`.
- Lines 467 and 472 to 478:

  ```cpp
  ActorValueInfo* actorValue;                                  // line 467, a field of a local struct
  ...
  resolved.actorValue = dynamic_cast<ActorValueInfo*>(resolved.form);
  if (resolved.actorValue)
      m_pPerkSkillStat = resolved.actorValue;
  else
  {
      BGSPerk* perk = dynamic_cast<BGSPerk*>(resolved.form);
      m_pPerkSkillStat = perk;
  }
  ```

- `build/units.json:277452` and `277453`, this unit's `symbols`: `"??_R0?AVActorValueInfo@@@8": "0x011861dc"` and
  `"??_R0?AVBGSPerk@@@8": "0x0119a554"`.

## What the original has

In the image, the type descriptor at `0x011861dc` carries the class name `.?AVBGSPerk@@` and the one at `0x0119a554`
carries `.?AVActorValueInfo@@`. Every other unit that binds these names agrees with the image:

- `??_R0?AVBGSPerk@@@8` is bound to `0x011861dc` by `playercharacter.cpp`, `creditsmenu.cpp`, `bgsperk.cpp` and
  `tesscriptfunctions.cpp`;
- `??_R0?AVActorValueInfo@@@8` is bound to `0x0119a554` by `actorvalue.cpp`.

In the built object the first cast's target-type operand sits at `InitItem + 0x374` and names
`??_R0?AVActorValueInfo@@@8`; the second sits at `+0x3b1` and names `??_R0?AVBGSPerk@@@8`. The function's layout is the
original's, so those are the original's fields at `0x0061d604` and `0x0061d641`, and through the map they match
`0x011861dc` and `0x0119a554`. So the original's `InitItem` first casts to `BGSPerk` and then to `ActorValueInfo`.

## Why byte matching cannot see it

The descriptor operand of each cast is a relocated field, compared through the unit's map. A cast written with the
other class and a map entry swapped to match cancel out, and the function matches byte for byte.

## The behavioural effect

None found. The stored value does not depend on the order:

- The two classes are unrelated. In the original's RTTI (read in the image), `BGSPerk` and `ActorValueInfo` each have
  the bases `TESForm` (at offset 0), `TESFullName`, `TESDescription` and `TESIcon`, and neither has the other as a base.
  The declarations this unit compiles against say the same about the first base:
  `testopicinfo_topicinfo_forms.h:13` and `:16` declare both classes `: public TESForm` (fuller declarations in other
  units, `actorvalue_decls.h:535` and `bgsperk_worker.h:248`, agree).
- So for any form at most one of the two casts succeeds, and that cast's result is the form itself.
- The result goes into `m_pPerkSkillStat`, a `TESForm*` (`testopicinfo_topicinfo_TESTopicInfo.h:21`), and `TESForm` is
  the first base of both, so the pointer stored is the same in either order.

What is wrong is what the source and the map say. A reader of the source is told the function tests `ActorValueInfo`
first. Any tool that trusts the map's name-to-address pairs is told that ActorValueInfo's descriptor is at BGSPerk's
address and the reverse; they are the only two bindings of these names that disagree with the image.

This project's static checks rated the first site a stop by their rule ("verified code reaches another class's
descriptor"): the rule, not an effect anyone observed in the decomp's code [unverified for the ratings: `reach.md`,
`reloc.md` rule 2, `symbols.md` stop 11, `ghidra.md` rule `descriptor-by-address`].

## Suggested fix (byte-preserving)

Cast to `BGSPerk` first and to `ActorValueInfo` in the `else`, and swap the two map values, so that each name is bound
to its own class's descriptor, as every other unit has it:

```diff
                     unsigned int formID;
                     TESForm* form;
-                    ActorValueInfo* actorValue;
+                    BGSPerk* perk;
                 } resolved;
                 resolved.formID = reinterpret_cast<unsigned int>(m_pPerkSkillStat);
                 RemapFormIDForFile(resolved.formID, GetFile(-1));
                 resolved.form = GetFormByID(resolved.formID);
-                resolved.actorValue = dynamic_cast<ActorValueInfo*>(resolved.form);
-                if (resolved.actorValue)
-                    m_pPerkSkillStat = resolved.actorValue;
+                resolved.perk = dynamic_cast<BGSPerk*>(resolved.form);
+                if (resolved.perk)
+                    m_pPerkSkillStat = resolved.perk;
                 else
                 {
-                    BGSPerk* perk = dynamic_cast<BGSPerk*>(resolved.form);
-                    m_pPerkSkillStat = perk;
+                    ActorValueInfo* actorValue = dynamic_cast<ActorValueInfo*>(resolved.form);
+                    m_pPerkSkillStat = actorValue;
                 }
```

```diff
-    "??_R0?AVActorValueInfo@@@8": "0x011861dc",
-    "??_R0?AVBGSPerk@@@8": "0x0119a554",
+    "??_R0?AVActorValueInfo@@@8": "0x0119a554",
+    "??_R0?AVBGSPerk@@@8": "0x011861dc",
```

Swapping only the map would break the match: the first cast would then name the descriptor at `0x0119a554` where the
original has `0x011861dc`. **Compiled and matched byte for byte with this change**: `python tools/build_and_match.py
--image <your FalloutNV.exe> --only fallout_shared/testopicinfo.cpp`, at `87eb937`, gives 51 of 51 functions, 12,292 of
12,292 bytes, and 8 of 8 exception-handling tails.

## Evidence

- Checked for this draft at `87eb937`: the casts and their order (lines 472 and 477), the local struct (line 467), the
  two map entries, the five other units' bindings, the declarations the unit compiles against and the field's type.
- Checked in the built object: the relocations at `+0x374` and `+0x3b1` and the names they carry, each followed 5 bytes
  later by `??_R0?AVTESForm@@@8` (the cast's source type).
- Checked in the plain image (names and offsets only): the descriptors' class names; both classes' RTTI hierarchies,
  from their complete-object locators (`0x01110210` for BGSPerk, `0x01113c74` for ActorValueInfo).
- Compiled for this draft: the fix above, in a throwaway clone at `87eb937`, with the exact compilers, against the
  plain image (the verdict above).
- For the owner, not for the issue: this project's own relink is where a difference does show. In the snapshot it
  links both sites to ActorValueInfo's descriptor (relink `0x01104158`, read in the linked bytes), so a topic info
  tagged with a perk would get `m_pPerkSkillStat` = NULL there. That is this project's link binding one site by name
  and the other by address, a matter for the link rules, not for the decomp. With the fix above, both ways of binding
  name the same descriptor at each site [not measured: no relink was made with the fix].
- From the project's reports, not re-checked: the stop ratings named above.
