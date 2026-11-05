# Scouting question for agy: how decompilation-based ports expose modding (web survey)

**Why.** The owner's long-run choice after the modified build: a separate magic patch, a moddable engine rewrite in
the manner of OpenMW or Ship of Harkinian, or both. Other projects went from a byte-matching decompilation to a port
that people mod, and each chose how to treat the original's mod ecosystem, what to ship, and how users supply their
own copy. Their choices, with the reasons, are the data for ours. This survey needs only the web.

**How to run it.** Interactive agy (any trusted workspace), Gemini 4 Argon (High); approve its web searches and page
reads. Save the answer as `docs/scout/decomp_ports_modding_survey_answer_<date>.md`.

---

You are doing a read-only research survey over public sources (project repositories, their documentation, their
licence files, their release notes, developer write-ups and talks). Modify no file, create no file. Cite every claim
with a URL and, for code or documentation, the file path within the repository. Mark what you infer rather than read
as UNVERIFIED. Keep the answer under about 400 lines.

Context. A project has rebuilt Fallout: New Vegas 1.4.0.525 (Windows, 32-bit, a Gamebryo-derived engine with a large
plugin ecosystem built on NVSE, a DLL-injection script extender whose plugins hard-code engine addresses and struct
layouts) from a byte-matching decompilation, so that the rebuilt executable equals the original. It ships no game
bytes: a user supplies their own copy and rebuilds. The next decisions are whether to (a) add features as patches on
the byte-identical build, (b) turn the decompilation into a maintained, moddable engine that changes freely, or (c)
both, and in every case how to treat the existing NVSE plugins (keep binary compatibility, offer a shim, or replace
them with a new API).

Projects to cover: Ship of Harkinian and 2Ship 2 Harkinian (the Zelda ports from the OoT and MM decompilations),
Starship (Star Fox 64), Spaghetti Kart (Mario Kart 64), the Perfect Dark PC port, sm64ex and sm64coopdx (Super Mario
64), the Sonic Mania and Sonic 1/2 decompilation ports (RSDK), DevilutionX (Diablo), OpenMW (a new engine for
Morrowind rather than a decompilation, included for its modding API), Daggerfall Unity, and any port from a
byte-matching decompilation of a Windows game you find (for example from the ones listed on decomp.me or the
"decompilation projects" lists). Say for each whether it started from a byte-matching decompilation.

For each project answer:

1. **Legal and asset posture.** What the project ships (source, binaries, both), how the user supplies the original
   (a ROM, an installed copy, an extraction step such as OTR/O2R archives), what the licence says, and any takedown or
   legal event in its history, with citations.
2. **The path from matching to port.** How the port branched from the matching decompilation: a fork that stopped
   matching, a build flag (`NON_MATCHING`), a separate repository; whether the matching build is still maintained
   alongside; how changes flow between them.
3. **The modding model.** What mods can do and through what: a scripting language (Lua, others), plugin binaries
   (DLLs, shared objects) with an API, data or asset archives, hooks or event systems, configuration files; whether
   there is a stable API or ABI promise, and how breaking changes are handled (versioning, deprecation).
4. **Compatibility with the original's mods.** Whether the port runs mods made for the original game or for its
   earlier modding stack (OpenMW and MWSE; DevilutionX and Diablo mods; Ship of Harkinian and OoT randomizer or ROM
   hacks; sm64 ROM hacks), partially or not at all, and what the project said about the choice.
5. **Build and distribution for users.** Installers or launchers, how the first run finds the original copy, what the
   build requires of a user who builds from source, and release cadence.
6. **Governance.** Who maintains it, how contributions are reviewed, how the matching project and the port
   coordinate.

Output: one table with a row per project for each question (or one wide table), then a synthesis of at most 40
lines: which model fits a Windows-only engine with a DLL-plugin ecosystem whose plugins hard-code addresses; what the
projects that kept binary compatibility had to freeze; what the ones that offered a new API gained and lost; and the
two or three precedents closest to this project's situation, with why.
