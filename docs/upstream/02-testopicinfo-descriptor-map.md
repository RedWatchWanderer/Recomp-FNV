# Draft 2: `TESTopicInfo::InitItem` casts in the opposite order, and the unit's map swaps two type descriptors to match

Status: **draft, owner review pending.** Not filed, not sent. Checked against upstream commit `87eb937`
(2026-11-02); check it against upstream's current `main` before filing.

Everything between the two rules below is the issue text, written for a reader who has only `fnv_decomp`.

---

**Title:** `testopicinfo.cpp`: `InitItem` (0x0061d290) tests `ActorValueInfo` before `BGSPerk`, and the unit's map binds
the two type descriptors the other way round to match

**Body:**

`TESTopicInfo::InitItem` (`src/fallout_shared/testopicinfo.cpp`, `@fnv 0x0061d290`, line 396) resolves the info's
perk, skill or stat reference (`m_pPerkSkillStat`, +0x40) at lines 461-480:

```cpp
resolved.actorValue = dynamic_cast<ActorValueInfo*>(resolved.form);   // line 472
if (resolved.actorValue)
    m_pPerkSkillStat = resolved.actorValue;
else
{
    BGSPerk* perk = dynamic_cast<BGSPerk*>(resolved.form);            // line 477
    m_pPerkSkillStat = perk;
}
```

The unit's `symbols` map (`build/units.json`, lines 277452-277453) binds the two type descriptors as

```json
    "??_R0?AVActorValueInfo@@@8": "0x011861dc",
    "??_R0?AVBGSPerk@@@8": "0x0119a554",
```

Every other unit binds them the other way round: `??_R0?AVBGSPerk@@@8` is 0x011861dc in `bgsperk.cpp`,
`playercharacter.cpp`, `creditsmenu.cpp` and `tesscriptfunctions.cpp`, and `??_R0?AVActorValueInfo@@@8` is 0x0119a554 in
`actorvalue.cpp`. The image agrees with them: the type descriptor at 0x011861dc carries the name `.?AVBGSPerk@@`, the
one at 0x0119a554 `.?AVActorValueInfo@@`.

So the original tests `BGSPerk` first and `ActorValueInfo` second. In the compiled unit, the first cast's target-type
argument (the field at `InitItem` + 0x374, the original's 0x0061d604) names `??_R0?AVActorValueInfo@@@8`, and it
matches only because the map sends that name to BGSPerk's descriptor; the second (+0x3b1, 0x0061d641) names
`??_R0?AVBGSPerk@@@8` and is matched against ActorValueInfo's.

**Why the match cannot show it.** A descriptor pointer is a relocated field: the matcher masks it and checks it
through the unit's own map. A cast written with the other class and a map entry swapped to match cancel out, and
the function matches byte for byte.

**What it changes.**

- The source states the precedence backwards. With the real descriptors the outcome is the same for any form (no
  form is both a perk and an actor value), so this part is a readability error.
- The map is wrong for anyone who uses it as a symbol table: these are the only two bindings of these names that
  disagree with the image and with every other unit.
- A link can end up with neither order. In an executable linked from the matched objects, where each reference is
  bound by the original address and these two names resolved by name, both cast sites reached ActorValueInfo's
  descriptor, so a topic info tagged with a perk would get `m_pPerkSkillStat` = NULL.

**Proposed fix (byte-preserving):** swap the two casts and the two map values together. The instructions stay the
same; only the symbol each relocation names changes, and the map then sends each name to the address the original
has at that spot.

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

The local structure keeps its size (a pointer for a pointer), and both classes convert to `TESForm*` the same way they
do today. We have not compiled the unit with this change; `python tools/build_and_match.py --image <exe> --only
testopicinfo` should still report every function of the unit as a match.

**The same kind elsewhere (not examined in detail).** Three more descriptor names are bound where the image's
descriptor carries another class: `??_R0?AVTESObjectANIO@@@8` at 0x01186a18 (`.?AVTESIdleForm@@`) in `highprocess.cpp`,
`bgsidlecollection.cpp`, `packageeventaction.cpp`, `tesidleform.cpp` and `tesobjectanio.cpp`
(`tesobjectanio_iso_variant.cpp` binds it to 0x01186244); `??_R0?AVTESFaction@@@8` at 0x01183a1c (`.?AVTESNPC@@`) in
`lowprocess.cpp` and `bipedanim.cpp` (four other units bind it to 0x01184704); and
`??_R0?AVTESFaction@TESDataHandlerTypes@@@8` at 0x01184704 (`.?AVTESFaction@@`, in a namespace the original does not
have) in `tesdatahandler.cpp`. Each is probably a cast to the wrong class in the source with a map entry to match.

---

## For the owner (not part of the issue)

**Provenance.** `docs/image_diff/reach.md`, stage 2, "C: verified code reaching another storage than the original's
target" (the site 0x0061d604, the swap, and the other bindings); `docs/image_diff/reloc.md`, rule 2 (the table of the
five names bound at another class's descriptor, the descriptor names read from the image); `docs/image_diff/symbols.md`,
stop 11; `docs/image_diff/ghidra.md`, rule `descriptor-by-address`; `docs/image_diff/linkrecords.md`, P5.

**Checked by this session (2026-11-04):**
- lines 396, 461-480 of `testopicinfo.cpp` and lines 277452-277453 of `build/units.json` at upstream `87eb937`;
  `TESForm* m_pPerkSkillStat` at +0x40 in `include/TESTopicInfo.h`;
- every unit's binding of 0x011861dc, 0x0119a554, 0x01186a18, 0x01186244, 0x01183a1c and 0x01184704 in
  `build/units.json` (the counts in the issue);
- the built object `testopicinfo.obj`: `InitItem`'s relocations name `??_R0?AVActorValueInfo@@@8` at offset 0x374 and
  `??_R0?AVBGSPerk@@@8` at 0x3b1, each followed 5 bytes later by `??_R0?AVTESForm@@@8` (the source type); with the
  function at 0x0061d290 those are the original's 0x0061d604 and 0x0061d641;
- the snapshot relink (SHA-256 `b25039b4...`): both sites push relink 0x01104158 (the map's
  `?typeinfo_BGSPerk@@3HB` of actorvalue.obj, a descriptor whose name string is `.?AVActorValueInfo@@`), the source type
  at both is TESForm's copy. This is the "both cast sites reached ActorValueInfo's descriptor" of the issue;
- the plain image (names only): the descriptors at 0x011861dc, 0x0119a554, 0x01186a18, 0x01183a1c and 0x01184704 carry
  `.?AVBGSPerk@@`, `.?AVActorValueInfo@@`, `.?AVTESIdleForm@@`, `.?AVTESNPC@@` and `.?AVTESFaction@@`.

**Not checked:** the unit compiled with the fix: run `build_and_match.py --only testopicinfo` on a branch of the clone
before filing. The effect on play (a perk-tagged dialogue line without its perk) is derived from the linked bytes, not
observed in a run. The three related names: only their bindings and the image's descriptor names were checked, not
their sources.
