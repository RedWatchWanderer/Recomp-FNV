# Scouting question for agy: the magic system survey for Track B

**Why.** Track B brings spellcasting and spellcrafting back. `docs/findings.md` already maps the cast entry points,
the cost formula, the stage-spell pattern and the dormant effect archetypes; the plan needs the complete picture: every
effect class under `fnv_decomp\src\fallout\magic`, what each does, whether it is complete and matched, and whether
anything in the game can still reach it. A long-context survey over 59 files is the right first pass; a worker
verifies what the plan will build on.

**How to run it.** Interactive agy in the repository root (a trusted workspace), Gemini 4 Argon (High), `rg` allowed.
Save the answer as `docs/scout/trackb_magic_survey_answer_<date>.md`.

---

Read-only reconnaissance over `fnv_decomp\src` and `fnv_decomp\build\units.json` in the current folder, plus
`docs\findings.md` for what is already known; modify nothing, create nothing; never read anything under
`C:\fnv-toolchain` or the game folder. Search with `rg` (allowed). Cite every claim as `path:line` and, for a function,
the `@fnv 0x...` address comment above it. Keep the answer under about 500 lines.

Context. The decompilation `fnv_decomp` reproduces Fallout: New Vegas 1.4.0.525. Its engine still carries the magic
system of its ancestor (Oblivion): a caster class, effect archetypes as classes, spell projectiles, a cost formula, and
a script opcode reserved for a spellmaking menu with no implementation (`SCRIPT_OUTPUT_FUNCTION_SHOW_SPELLMAKING_MENU
= 4330`). Most of it is dormant: present, compiled, byte-matched, but unreachable from the game's data and scripts.
`docs\findings.md` records what a previous pass found; read it first and do not repeat it, extend it.

Survey:

1. **The effect classes.** For every `*effect.cpp` and its headers under `fnv_decomp\src\fallout\magic` (and any effect
   class defined elsewhere: search for classes deriving from `ActiveEffect`): the class name, its base, the archetype
   it implements (from its name and its code), the virtual functions it overrides (list them), the unit's status in
   `units.json` (how many functions it lists, and whether the unit is complete as far as the recipe shows), and the
   `@fnv` address of its constructor and of its main update or apply function.
2. **Reachability.** For each effect class: where is it constructed? Search for `new <Class>`, factory tables keyed by
   archetype (an `EffectSetting` archetype enum mapped to a constructor), and the archetype enum itself (list its
   values with their numbers and which class each maps to). Say whether anything in the game's data path can select
   that archetype today (an `EffectSetting` record from the editor can carry any archetype value: say what the loader
   does with it), or whether only hard-coded code reaches it. Classify each class: live (used by the game), reachable
   by data (a plugin could use it without engine changes), dormant (code exists, nothing reaches it), stub (empty or
   returns at once).
3. **The cast pipeline.** From `MagicCaster::CastSpellOnCaster`, `CastSpellAtTarget` and `CastMagicItem` (in
   `magiccaster.cpp`): the call chain to an `ActiveEffect` being created and applied to a `MagicTarget`, with
   `path:line` and `@fnv` per step; where the cost, the magnitude, the duration and the area are computed; where
   projectiles are chosen (`magicball/bolt/fogprojectile.cpp`); what the actor's "magicka" equivalent is in this
   engine (an actor value? which?) and where it is checked and spent, if anywhere.
4. **Spellmaking.** Every reference to opcode 4330, to a "spellmaking" or "enchanting" menu, to `SpellItem`
   construction at run time (a spell made from effect items in code rather than loaded from data), and to the cost
   formula `CalcEffectCost` (`fallout_shared\magic\magicformulas.cpp`): callers, with `path:line`.
5. **What the game data still carries.** Searching the source only (not the game's files): which form types and
   fields of `SpellItem`, `EffectItem`, `EffectSetting`, `MagicItem` the loader reads from the plugin files, and which
   fields exist in the class but are never loaded (candidates for a data-driven design).

Output: a table for 1 and 2 (class | base | archetype | overrides | unit status | ctor @fnv | constructed at | reach
class), a numbered call chain for 3, tables for 4 and 5. End with: the five archetypes most useful for a first
spellcasting build in your judgement, with why (completeness, reachability, visible effect), and the three places a
patch must touch to make a spell castable from a script. Do not propose code.
