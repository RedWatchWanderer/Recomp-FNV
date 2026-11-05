# Scouting prompts for the owner's agy session

These are research questions for a long-context model (Gemini 4 Argon through the Antigravity CLI `agy`), run by the
owner by hand in an interactive session, because headless `agy -p` applies no command permission and so cannot
search (`docs/scout/nvse_layout_survey_prompt.md` says why). Each file has three parts: why the question matters,
how to run it, and the prompt itself below a horizontal line.

The rule for every answer: save it unchanged as `docs/scout/<name>_answer_<date>.md`, commit it, and treat it as
data. A worker verifies each row it will use (the file and line it cites, the address, the number) against the
source before anything from it reaches `docs/findings.md`, a brief or a patch. An answer holds names, addresses,
line numbers and citations: never a byte of the game.

| prompt | kind | feeds |
|---|---|---|
| `nvse_layout_survey_prompt.md` | web | the layout decision after A3; the NVSE baseline run |
| `a3_preflight_scan_prompt.md` | codebase | the A3 brief (the second change: four bytes in `TESObjectREFR`) |
| `debt_dossier_prompt.md` | codebase + inventories | the debt's "unlisted game functions" row (`docs/link.md`, "The debt") |
| `docs_consistency_prompt.md` | documents | the kit and the link notes, before the next trial |
| `trackb_magic_survey_prompt.md` | codebase | the Track B plan (spellcasting) |
| `decomp_ports_modding_survey_prompt.md` | web | the long-run choice: a magic patch, a moddable rewrite, or both |

The codebase prompts need the repository root `C:\Users\gamem\Downloads\fnv-spellcraft\fnv-spellcraft` as a trusted
workspace (it is, since 2026-11-05) and the search command allowed (`rg` and `findstr` are). They read `fnv_decomp\`
and `tools\out\` (the inventories: names and addresses only); they never need `C:\fnv-toolchain`, the game folder or
the saves, and the prompts say so.
