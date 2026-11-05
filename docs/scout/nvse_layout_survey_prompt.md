# Scouting question for agy (Gemini 4 Argon): the NVSE layout survey

**Why this survey.** After milestone 3 the relink is byte-identical to the original. The next step is a modified
build (plan item A3), and after it a choice for the long run: keep the engine's binary layout (struct sizes, field
offsets, virtual-function table order, function addresses) so that the existing NVSE plugin ecosystem keeps working,
or change layouts freely and offer a new modding API. This survey measures what the ecosystem depends on. It is
research on public sources only; it reads nothing from this machine and needs no game file.

**How to run it (the owner, by hand).** Open your agy session (any trusted workspace), pick the model Gemini 4
Argon (High), and paste everything below the line as one prompt. It will use web search and page reading; approve
those when asked. Save the answer, unchanged, as `docs/scout/nvse_layout_survey_answer_<date>.md` and commit it (it
holds names, offsets, addresses and citations: no game bytes). A worker then verifies every row it will use against
the plugin sources and the decomp before anything from it reaches `docs/findings.md`; until then it is data, not fact.

**Why not headless.** `agy -p` applies no command permission in headless mode (tested 2026-11-05, ten runs), so it
cannot search a codebase; this survey needs only the web, which its interactive session can do.

---

You are doing a read-only research survey over public sources. Modify no file and create no file. Use web search and
read the repositories' source files directly (the raw files on GitHub). For every claim cite the repository, the file
path and, where possible, the line numbers or a short code excerpt. Where you could not read the source yourself,
write UNVERIFIED next to the claim. Prefer fewer, verified rows over many guessed ones. Keep the whole answer under
about 400 lines.

Context. A project rebuilds Fallout: New Vegas 1.4.0.525 (the Steam build, the 32-bit Windows executable) from the
byte-matching decompilation at github.com/momusdigital/fnv_decomp. The rebuilt executable is byte-identical to the
original's code and data. The next step is a modified build, and after it a choice: keep the engine's binary layout
(struct sizes, field offsets, virtual-function table order, function addresses) so that existing NVSE plugins keep
working, or change layouts freely and offer a new modding API. Your survey measures what the ecosystem depends on.

Sources to cover, in this order of weight: xNVSE (github.com/xNVSE/NVSE), JIP LN NVSE
(github.com/jazzisparis/JIP-LN-NVSE), JohnnyGuitar NVSE (github.com/carxt/JohnnyGuitarNVSE), ShowOff NVSE
(github.com/Demorome/ShowOff-NVSE), kNVSE (github.com/korri123/kNVSE), NVTF (New Vegas Tick Fix), SUP NVSE,
lStewieAl's Tweaks and NVAC (say whether each is open source; if not, use only what its documentation states), and
any other NVSE plugin that is widely used (Nexus download counts) and has public source.

Questions.

1. Executable identification. How do `nvse_loader.exe` and `nvse_1_4.dll` decide that a `FalloutNV.exe` is the
   supported 1.4.0.525 build: the version resource, the file size, the PE time stamp, a checksum, specific bytes at
   specific addresses, something else? Cite the code. Does the loader support launching an executable under another
   name or from another path (an `-altexe` option or similar), and what does it require of that file? What do plugins
   check at load time through the NVSE plugin interface (`runtimeVersion`, `isEditor`, `nvseVersion`, the
   `NVSEPlugin_Query` / `NVSEPlugin_Load` contract)?

2. Engine classes the plugins lay out themselves. For each class below, which plugins declare their own definition
   with explicit field offsets, and what size does each plugin assume where it states one (a `STATIC_ASSERT`, a
   `static_assert`, or a comment such as `// 0x60`)? Classes: `TESForm`, `TESObjectREFR`, `Actor`, `Character`,
   `PlayerCharacter`, `Creature`, `TESObjectCELL`, `TESWorldSpace`, `BaseProcess` and `HighProcess`, `MagicCaster`,
   `MagicTarget`, `ActiveEffect`, `SpellItem`, `MagicItem`, `EffectItem`, `EffectSetting`, `Script`,
   `ScriptEventList`, `TESObjectWEAP`, `InventoryMenu` or any menu class they hook. Flag disagreements between
   plugins about a size or an offset.

3. Absolute addresses. How do the plugins call engine functions and reach engine globals: patterns such as
   `ThisStdCall(0x...)`, `CdeclCall(0x...)`, `StdCall(0x...)`, hooks written at fixed addresses (`WriteRelJump`,
   `WriteRelCall`, `SafeWrite8/32`), pointers to globals (`*(T**)0x...`)? Roughly how many distinct hard-coded
   engine addresses does each major plugin contain? Count literals of the form `0x00[4-9A-Fa-f]......` or
   `0x[4-9A-Fa-f]......` in its source tree and say exactly how you counted (which files, which pattern). Say which of
   those addresses fall in the engine's code (the original's `.text` is 0x00401000 to about 0x00ed0000) and which in
   its data (above that, below 0x01280000).

4. Virtual-function tables. Do plugins depend on vftable slot order: calling through a vtable index, replacing a
   vtable entry (`SafeWrite32` at a vtable address plus 4*slot), subclassing an engine class with their own
   virtuals? List the classes and slots they touch, with citations.

5. The address-independent interfaces. Which parts of the NVSE API are address-free: the command table and script
   command registration, the serialization interface, the messaging interface, the event interfaces, the string and
   array variable interfaces? If a rebuilt engine kept only those interfaces stable and changed its internal layout,
   which plugins (or which parts of them) would still work, and which would not? Be concrete and cite.

6. Names for addresses. For each address below, what do the plugins (or NVSE's own headers) name the function or
   object there, and in which file? `0x008C5350` (the decomp's `OnActorValueStageChange`), `0x006490B0` (the decomp's
   `CalcEffectCost`), `0x005E58F0` (`ExecuteEntryPoint`), `0x005E1550` (`ScriptRunner::ParseBlock`), `0x00681600` and
   `0x00681050` (condition evaluation), `0x00847850` (`BGSSaveLoadGame::SaveGame`). Also, for the engine's
   `MagicCaster::CastSpellOnCaster`, `MagicCaster::CastSpellAtTarget` and `MagicCaster::CastMagicItem`, give the
   addresses the plugins use for them, if any. Write UNVERIFIED where you infer rather than read.

Output format. One summary table per question, then one list of citations (repository, file path, line numbers or
excerpt). For question 2 the table columns are: class | plugin | file | declared size | number of fields with
explicit offsets | notes. For question 3: plugin | distinct hard-coded addresses | how counted | typical call pattern
| citation. For question 6: address | name | plugin and file | verified or UNVERIFIED. End with a ten-line summary:
what the ecosystem depends on most, in order, and what it never touches.
