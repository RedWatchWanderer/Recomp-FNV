# The decomp-ports modding survey, spot-checked against the projects' pages (2026-11-06)

`docs/scout/decomp_ports_modding_survey_answer_2026-11-06.md` is a web-grounded model's answer, kept as data. It covers
16 projects. This file spot-checks four kinds of claim against each project's own repository pages: the licence, the
"started from a byte-matching decompilation" claim, the modding model, and the compatibility with the original's mods.
Worker session `a4-survey-verify`, for the Track A manager.

**How it was checked.** Five page-reading subagents of this session each read the GitHub pages and documentation
named per row (README, LICENSE, CONTRIBUTING, docs, wiki pages) and reported only what the page states. The table
relays their reports; I did not reread the pages. Pages read on 2026-11-06, at the default branch shown on each
project's page. No release was downloaded and nothing was run.

**Verdicts.**
- **verified**: the page says it.
- **partly**: one part is on the page, another is not; the note says which.
- **refuted**: the page says otherwise.

| # | project | claim (from the answer) | verdict | page read | note |
|---|---|---|---|---|---|
| 1 | Ship of Harkinian | no root licence file | verified | github.com/HarbourMasters/Shipwright (develop, root listing) | No LICENSE, LICENSE.md or COPYING; no licence on the About sidebar. |
| 2 | Ship of Harkinian | built from the zeldaret/oot decompilation; ships no Nintendo assets, the user supplies the ROM | partly | `README.md` (develop) | It depends on "the OOT decompilation project" but never names zeldaret or byte-matching. No assets and user-supplied ROM: verified. |
| 3 | Ship of Harkinian | mods are `.otr` / `.o2r` archives in `mods/`; no scripting or DLL API | partly | `README.md`, `docs/MODDING.md` | Custom assets are `.otr` archives in `mods/`; `.o2r` is the base game only. A "code mod" is a source fork plus a rebuild. Neither page mentions scripting or a DLL API. |
| 4 | 2Ship2Harkinian | licensed CC0 1.0 | verified | HarbourMasters/2ship2harkinian `LICENSE` (develop) | "CC0 1.0 Universal". |
| 5 | Starship | CC0 1.0; the README says it comes from sonicdcer/sf64 | partly | `LICENSE.md`, `README.md` (main) | CC0 1.0: verified. The README credits sf64 only under "Special Thanks" and does not say the code comes from it. |
| 6 | SpaghettiKart | no root licence; users must supply the US ROM | verified | root listing, `README.md` (main) | "The US ROM is the only supported version". The README also says `.otr` archives are not supported. |
| 7 | n64decomp/sm64 | licensed CC0 1.0 | verified | `LICENSE.md` | The sidebar shows CC0-1.0 too. |
| 8 | sm64ex | no licence, source only, forbids uploading assets, ROM required at build time | partly | root listing, Releases page, `README.md` (nightly) | No LICENSE; "There aren't any releases here"; asset uploads forbidden: verified. The README does not state the build-time ROM. |
| 9 | sm64coopdx | Lua modding API; no root licence; checks the user's ROM at run time | partly | root listing, `README.md` (main) | "moddable via Lua" with links to `docs/lua`, and no LICENSE: verified. The run-time ROM check is not on the pages read. |
| 10 | Perfect Dark PC port | a fork of n64decomp/perfect_dark; MIT licence | verified | fgsfdsfgs/perfect_dark (now served as perfect-dark-pc-port/perfect_dark), `README.md`, `LICENSE` (port) | "forked from n64decomp/perfect_dark"; MIT License. |
| 11 | n64decomp/perfect_dark | MIT; the build matches the original ROM | verified | `README.md`, `LICENSE` | MIT License. The build is "exactly the same as the retail game, byte for byte" with the original compiler. The repository is a mirror of a GitLab one. |
| 12 | isledecomp/isle | byte-for-byte rebuild of the Windows binaries with MSVC 4.20 | verified | `README.md` (repo page) | Its ReproBit build reproduces the binaries "byte for byte" with the original Microsoft Visual C++ 4.2 toolchain. |
| 13 | isledecomp/isle | licensed LGPL-3.0 | verified | `LICENSE` | GNU Lesser General Public License, version 3. |
| 14 | isledecomp/isle-portable | LGPL-3.0; a port of isle; isle is the "source of truth" and its work is merged downstream | verified | `README.md`, `LICENSE`, `CONTRIBUTING.md` | It says it is "based on the decompilation project", calls isle the "source of truth", and says changes "will be continually merged". |
| 15 | diasurgical/devilution | all functions binary-identical to Diablo 1.09b | verified | `README.md`, `docs/CHANGELOG.md` | CHANGELOG 0.10.0 (June 2019): "All functions are now binary identical to the 1.09b version". |
| 16 | DevilutionX | the Sustainable Use License (non-commercial); earlier The Unlicense | partly | `LICENSE.md`, `docs/CHANGELOG.md` (partly read) | The Sustainable Use License 1.0 (internal or non-commercial use, free distribution only): verified. The Unlicense period was not found on the pages read. |
| 17 | DevilutionX | Lua mods; no native DLL loader | partly | `README.md`, `docs/`, wiki Community-Mods and Modding pages | Lua is documented on the wiki's Modding page ("Requires version 1.6.0+"), not in the README or docs. No DLL loader is described; binary mods "recompile the project". |
| 18 | RSDKv5 decompilation | a custom non-commercial licence; not a byte-matching decompilation | partly | `LICENSE.md`, `README.md`, `FAQ.md` | A custom licence with a no-commercial-use clause: verified. There is no matching statement; LICENSE.md says most code is "functionally the same". |
| 19 | RSDKv5 decompilation | rejects a mod built for another engine version | verified | `RSDKv5/RSDK/Core/ModAPI.cpp` | In `LoadMod`: `if (modInfo->engineVer != targetModVersion.engineVer)` returns false. A mismatch of the mod loader's own version is only logged. |
| 20 | RSDK modding wiki | the Steam Sonic Mania DLL mods do not work and must be rewritten for the GameAPI | verified | `docs/Guides/RSDKv5/Decompilation/ModSetup.md` | They "will not work" and "will need to be rewritten to use GameAPI". The page says "Mania Mod Manager", not "Loader". |
| 21 | OpenMW | GPL-3.0; a new engine, not a decompilation | verified | `LICENSE`, repo page, modding foreword and differences pages | GPL version 3. It is contrasted with "the original Morrowind engine"; decompilation is not mentioned. |
| 22 | OpenMW | tools that patch or extend Morrowind.exe, such as MWSE, do not work | verified | openmw.readthedocs.io, modding/differences | "All external programs and libraries that depend on morrowind.exe cannot function with OpenMW." The page names the Morrowind Script Extender. |
| 23 | OpenMW | its Lua cannot load DLLs; scripts see an API revision | verified | lua-scripting/overview, openmw_core | "Loading DLLs and precompiled Lua files is intentionally prohibited"; `core.API_REVISION` (v166 shown). |
| 24 | LostArtefacts TRX | GPL-3.0; began as a DLL injected into the original Tomb Raider executable | partly | `README.md`, `COPYING.md`, `docs/CHANGELOG.md` (partly read) | GPL v3: verified. The DLL origin was not found on the pages read; the changelog's oldest entries were not readable. |
| 25 | LostArtefacts/decomp-tools | exists; matching TR2 to TR5 decompilations with MSVC 5.0/6.0 | verified | repository page `README.md` | Tooling (no game source) for byte-for-byte matching of TR2 to TR5 with MSVC 5 and 6 under Wine; also TR1 DOS with Watcom. |
| 26 | OpenRCT2 | GPL-3.0; began as a DLL injected into rct2.exe; JavaScript plugins with an API version | partly | `readme.md`, `distribution/scripting/scripting.md`, `src/openrct2/scripting/ScriptEngine.h` (develop) | GPL v3 or later, and `kPluginApiVersion = 124`: verified. The DLL origin is not in the readme, which has no history section. |
| 27 | Touhou 6 (th06) | happyhavoc/th06 byte-matches 1.02h; the portable branch says translation patches do not work; GPL-3.0 | partly | happyhavoc/th06 (now GensokyoClub/th06), the portable branch, both LICENSE files | Static and thcrap patches "do not currently work": verified. The master branch "aims to perfectly reconstruct the source code", with no byte-matching statement. Master is CC0-1.0 and portable is GPL-3.0: the licence depends on the branch. |
| 28 | Daggerfall Unity | MIT; a clean-room recreation in Unity | partly | `README.md`, `LICENSE` | MIT and "open source recreation of Daggerfall in the Unity engine": verified. "Clean-room" is not stated. |

**Totals.** 28 checks over 15 of the 16 projects: 16 verified, 12 partly, 0 refuted.

**Not checked:**
- The Sonic 1/2/CD decompilations (RSDKv4 and v3).
- The answer's tables 2 (from matching to port), 5 (build and distribution) and 6 (governance), except where a row
  above touches them (isle-portable's CONTRIBUTING).
- Its file-and-line citations inside the projects' source trees (for example `Extract.cpp:60-135`), apart from row 19.

## Verdict on the synthesis

1. **The precedents it relies on hold where checked.**
   - isle is rebuilt byte for byte with MSVC 4.2 under LGPL-3.0, and isle-portable merges from it as its "source of
     truth".
   - devilution's functions are all binary-identical to 1.09b, and DevilutionX ships under a non-commercial licence.
   - RSDKv5 refuses a mod built for another engine version, and its wiki says the Steam DLL mods must be rewritten.
   - OpenMW says nothing that depends on morrowind.exe can work, and its Lua forbids DLLs.
2. **Its central claim matches every compatibility statement read**: no surveyed port kept address-hard-coding DLL mods
   working across a re-laid-out executable. No counterexample turned up, but that is absence, not proof.
3. **The details are looser than its tables suggest.**
   - Several origin and history claims are not on the cited pages: SoH's and Starship's READMEs do not name their
     decompilations, and DevilutionX's Unlicense period and TRX's and OpenRCT2's DLL beginnings were not found.
   - RSDKv5 calls itself "functionally the same" rather than stating it does not match.
   - th06's licence depends on the branch.
4. **Its two-track recommendation is a pattern both sources verify.** A layout-frozen build on `fnv_decomp`, plus a
   separate port that changes freely and merges names from it, is the isle / isle-portable and devilution / DevilutionX
   pattern. Whether it suits an engine of FNV's size, with its plugin ecosystem, is a judgement no page makes.
5. **Use it for the shape of the choice, not as a source**: any row quoted in a brief or in `docs/findings.md` needs its
   own page read first.
