# Plan

Two tracks. **Track A comes first (owner's decision, 2026-11-03):** a plain rebuild that boots, and the
scripts + docs that let anyone with a legal copy repeat it. Track B (spellcasting) follows in a separate chat
as patches on top of that rebuild, because then its later phases are ordinary C++ work. Check items off here
as they land; add notes under each phase rather than rewriting history.

Rebuild-kit milestones for Track A, in order (each one is demonstrable on its own):
1. **Links.** `tools/link.py` turns the 2,988 matched objects + the SP1 CRT libraries into a PE with no
   unresolved symbols (storage for the extern-only globals generated from the user's own image).
2. **Boots.** That PE reaches the main menu and loads a save. Correctness per function is already proven by
   the matcher; this milestone proves the data, initialisers and out-of-scope code are right.
3. **Byte-identical.** `.text` (then the whole image) equals the user's plain image, so a modified build
   differs only where we changed source. Layout work (`/ORDER`, section ordering) lives here.
4. **Shareable.** `docs/rebuild.md`: a third party with their own copy runs `setup.ps1`,
   `tools/get_compilers.ps1`, `tools/dump_image.py` (Steam) or their GOG exe, `build_and_match.py`,
   `tools/link.py`, and boots the result. We never distribute the image, objects or the executable.

## Track A — relink the decomp into a bootable executable

(The heading said "nobody has done this yet" when it was written on 2026-11-03. Ours booted that day, launch 40; upstream's
own builder, `momusdigital/fnv_decomp_exe`, followed on 2026-11-06.)

### A0. Toolchain on Windows
- [x] Clone upstream: `setup.ps1` (puts it in `./fnv_decomp`). Done 2026-11-03, shallow clone at upstream `87eb937` (2026-11-02).
- [x] Install VC++ 2008 Express SP1 from Microsoft's ISO (SHA-256
      `6d3b5eedfa461969c5d645871b53002d162a2e238486900d2fdf71774d53fb91`, URL in
      `fnv_decomp/.github/ci/compilers.sh`). Also RTM (`632318ef...`) and VC 2005 SP1 / Feb-2007 SDK
      (`f544c8ec...`). Native Windows: no Wine needed; set `FNV_MSVC9_ROOT`, `FNV_MSVC9_RTM_ROOT`,
      `FNV_MSVC8_ROOT` per README "Build and compare".
      Done 2026-11-03 with `tools/get_compilers.ps1` (7-Zip + `msiexec /a`, no installer). All three unpacked
      trees reproduce the CI digests in `match.yml` exactly (sp1 `8d83bb2b…`, rtm `3ac1c851…`, vc8 `53f5254e…`),
      so they are byte-for-byte what CI builds with. `cl` reports 15.00.30729.01 / 15.00.21022.08 /
      14.00.50727.762. Roots in `C:\fnv-toolchain\{sp1,rtm,vc8}`, stored as User env vars
      (`tools/toolchain_env.ps1 -Persist`); ISOs kept in `C:\fnv-toolchain\iso`. `miscstats.cpp`,
      `magiccaster.cpp`, one rtm unit and the vc8 unit compile with the recipe's exact commands (the half of the
      check that needs no image).
- [x] Extract the plain `FalloutNV.exe` from your own Steam copy (it is encrypted on disk; the game must
      be running to capture a plain image — the README refuses to document this, so handle it yourself
      and keep the file out of every repo). Verify: `python fnv_decomp/tools/build_and_match.py --image
      <exe> --only miscstats` → MATCH.
      Done 2026-11-03 with `tools/dump_image.py`. Confirmed first: the installed Steam file is 1.4.0.525 but
      its `.text` has entropy 8.00 and fails the fingerprint check 0/16; an extra `.bind` section holds the
      Steam stub and the entry point. All other sections are plain. The tool waits for the running game,
      reads the 16 probes from the process until they match (16/16 after the stub ran), then splices the
      in-memory `.text` (SizeOfRawData bytes) into a copy of the file. Output lives in
      `C:\fnv-toolchain\image\` (outside every repo). miscstats: 5 of 5 functions, 496 of 496 bytes MATCH.
- [x] Full build once: `build_and_match.py --image <exe>` (≈2,988 units, slow). Expect exit 0. Save
      `results.json` outside the repo.
      Done 2026-11-03: exit 0 in **170 s** with the default 8 jobs on this 16-thread machine (the whole tree is
      cheap to rebuild; it costs no tokens). 2,988 units ok; functions 68,667/68,667; bytes 11,458,254/11,458,254;
      EH tails 1,954/1,954. Results in `C:/fnv-toolchain/results/full.json` + `full.log` (outside the repo).
      This is the baseline every patch in `patches/` is measured against.

Notes (2026-11-03, first setup on the owner's Windows 11 machine):
- Compiler ISOs (SP1 785 MB, RTM 938 MB, Feb-2007 SDK 1.24 GB) are fetched by `tools/get_compilers.ps1`, which
  mirrors `fnv_decomp/.github/ci/compilers.sh` with 7-Zip + `msiexec /a` (administrative install = extract only,
  no system changes). Two Windows-specific wrinkles it handles: the VS MSIs want loose files (`vcredist_x86.exe`,
  `vcredistmin_x86.exe`) next to them that live in `WCU\` on the disc (msiexec error 1308; msitools silently
  skips them), and an administrative install lays files out under *source* folder names (`Vc7`, not `VC`), which
  is what the `VC:Vc7` in the upstream script refers to.
- Fallout: New Vegas (appid 22380) is installed in `E:\SteamLibrary` (installed 2026-11-03, 9.9 GB,
  FalloutNV.exe 1.4.0.525, Steam-encrypted `.text`; see the capture note above).
- Python on PATH is 3.8.2; `setup.ps1` warns 3.10+ but the tools parse and `--help` runs on 3.8. Install
  3.12 only if a real failure appears.
- Ghidra 12.1.4 + portable Temurin JDK 21 unpacked by `tools/get_ghidra.ps1` into `%USERPROFILE%` (no
  installer, nothing on PATH). Dot-source `tools/ghidra_env.ps1`, then `analyzeHeadless.bat` works.

### A1. Inventory what the link step needs (doable without the exe)
- [x] From `fnv_decomp/build/units.json`: list every unit, its object name, compiler, and the address
      range of its functions → derive the original section order (`.text` is laid out in link order;
      sort units by lowest function address). Done 2026-11-03: `tools/linkorder.py` → `tools/out/linkorder.json`.
      **The premise failed**: units are not contiguous (17,997 runs for 2,988 units); see findings §9. The
      inventory records the runs instead, and A2 should use `/ORDER:@file` built from the recipe's addresses.
- [x] Dump the original PE's section table, import table, export table, resources and `.rdata`/`.data`
      extents (Ghidra or `pefile`). Record in `tools/linkinfo.json`. Done 2026-11-03: `tools/pe_info.py` (own
      parser, no pefile) → `tools/out/linkinfo.json` (gitignored). Facts in findings §10: linker 9.0, linked
      2011-07-01, `/FIXED:NO` without `/DYNAMICBASE`, no LOAD_CONFIG, 17 DLLs / 280 imports, PDB path kept.
- [x] Enumerate what is **out of scope** (the ~2% the project excludes): CRT functions, compiler
      helpers (`__ehhandler`, `_SEH_prolog`, `memcpy` intrinsics), thunks, padding. These must come from
      the MSVC 2008 SP1 CRT libs (`libcmt.lib`, `libcpmt.lib`) and the linker, not from source. List
      every out-of-scope address and what provides it.
      Done 2026-11-03: `tools/out_of_scope.py` (+ `tools/coff_lib.py`, `tools/eh_check.py`,
      `tools/ghidra/analyze_image.ps1`) → `docs/out_of_scope.md` (every unlisted range of 16+ bytes, all 406 of
      them, plus every library member in link order) and findings §11. Of the 854,593 unlisted bytes:
      - 488,224 are INT3 fill.
      - 146,453 are stock SP1 runtime (323 members, byte-exact, relocations consistent; 318 since milestone 2
        found nine same-bytes misidentifications, findings §11).
      - 134,138 are EH code of recipe functions. Their units already compile 122,691 bytes of it byte for byte
        (the matcher never checked them); the rest compile differently.
      - 7,278 are NVAPI and DirectInput static code.
      - About 78 KB have no matching provider yet: 534 initialisers, 286 atexit destructors, 476 EH pieces of
        unlisted parents and 125 unlisted game functions.
      - Switched 2026-11-04 to the Ghidra analysis redone with the Microsoft analyzers (`docs/ghidra_reanalysis.md`,
        "The switch, measured"): three items re-cut into eight adjustor thunks, so 488,264 bytes of INT3 fill and
        130 unlisted game functions (4,741 bytes). Relinked (code islands 92 functions, 4,194 bytes), booted to the
        main menu (launch 106) and checked again (W1, W5, W8: no stop moved).

      The real entry point is libcmt `_WinMainCRTStartup` at 0x00ecc4db, recovered both by the library match and
      by decoding the SteamStub 2.x payload. For A2:
      - `wincrt0.obj` needs `_WinMain@16`, which the decomp names `?FUN_0086a850@@YGHIIII@Z`.
      - The recipe binds 27 library names to code a relink would not reach, among them `operator new`, `delete`,
        `new[]` and `delete[]`. They need real names first (`docs/out_of_scope.md`, "Recipe names a relink would
        resolve differently").
      - `nvapi.lib`, `dinput8.lib` and several DirectX/Steam/Bink import libraries are not in the toolchain.
      re-analysed with the Microsoft analyzers 2026-11-04; the link still reads the A1.3 files; switch recipe in docs/ghidra_reanalysis.md
- [x] Identify data the source declares `extern` but never defines (the `DAT_xxxxxxxx` globals).
      These live in `.data`/`.rdata` in the original; for a relink they need definitions, and for
      byte-identity they need the original initial values — which are game data we can't copy. Decide:
      (a) a generated `globals.cpp` with zeroed/declared storage for a non-matching but bootable build,
      or (b) a script that extracts initializers from the user's own exe at build time (keeps the repo
      clean; mirrors the fingerprint-check philosophy). Prefer (b).
      Survey done 2026-11-03 (findings §9): 5,648 extern-only `DAT_` names, 6,693 defined, 455 defined without
      a declaration; the recipe's `symbols` maps hold the data-range addresses.
      Done 2026-11-03 with option (b); findings §12, tables in `docs/undefined_symbols.md`.
      - `tools/build_objs.py` keeps all 2,988 objects in `C:\fnv-toolchain\obj` (130 s).
      - `tools/undefined_symbols.py` classifies every name the objects reference that nothing defines. There are
        174,378: 52,468 data and 121,910 functions. Most are the same address under another name: the recipe binds
        names to addresses per unit, and the linker binds by name.
      - `tools/gen_globals.py` writes `globals.obj` from the owner's image, outside the repo. It holds 36,715 storage
        names with relocated pointers and 15,534 aliases, and reproduces the image byte for byte at the original
        addresses.
      - `tools/link_check.py` runs trial links: 174,379 unresolved → 121,916 with `globals.obj` and generated import
        libraries, none of them data. The functions left (5,982 once names are bound by address) and 5,128 LNK2005
        duplicates are A2's.

### A2. First link
- [x] Write `tools/link.py`: order objects per A1, link with `link.exe` from VC9 SP1 against the CRT
      libs, `/BASE:0x400000 /SUBSYSTEM:WINDOWS /LARGEADDRESSAWARE` as the original (confirm from the PE
      header), plus the original `.res`. Goal #1 is a PE whose `.text` matches byte for byte —
      `tools/compare_builds.py` logic can be reused for the whole-image diff.
      Done 2026-11-03 as **milestone 1 (links)**, per the milestone order above; byte identity is the next two items
      (milestone 3). `python tools/link.py` links all 2,988 objects into `C:\fnv-toolchain\link\FalloutNV_relink.exe`
      with **0 unresolved externals and 0 LNK2005** (from 5,993 and 5,199), `link.exe` exit 0, in about 2 minutes.
      The header confirms the original has no LARGE_ADDRESS_AWARE: the link uses `/LARGEADDRESSAWARE:NO`, plus
      `/FIXED:NO /DYNAMICBASE:NO /NXCOMPAT:NO /SAFESEH:NO`, entry `_WinMainCRTStartup`, the stock SP1 runtime and a
      `.res` rebuilt from your image. How, the table per step, the debt and the hazards: `docs/link.md`; findings
      section 13. The first source patch is `patches/0001-*` (12 imports called under another API's name; the 14
      units still match). Eleven launches (`tools/launch_probe.py`) took it from a crash in the first initialiser to
      all 17,725 initialisers, Steam and Direct3D start-up and `WinMain` up to its hardware check, which sends the
      relink to `FalloutNVLauncher.exe` (the original passes it; erratum: that run of the original never left its
      Steam stub, findings §14): the first lead for milestone 2. Not yet: the layout
      (`/ORDER`), and booting (milestone 2).
- [x] **Milestone 2 (boots)**: the relink reaches the main menu with the owner's own game data (nothing copied,
      nothing shipped). First lead, launch 11 in `docs/link.md`: `FUN_004da570` compares the adapter named in the
      settings (`sD3DDevice`) with the one Direct3D reports and sends the relink to `FalloutNVLauncher.exe`; the
      original passes (erratum: see below). Work it with `tools/launch_probe.py --break <name>`; every failure becomes a rule in
      `tools/link.py`, a source patch in `patches/` (on a branch of the clone, touched units re-matched), or a
      documented code island; keep the "Launches" and debt tables in `docs/link.md` current and add findings
      section 14. Hazards to expect are listed in `docs/link.md` (RTTI class identity, code reached only by name,
      initialiser order, TLS, traps, missing imports).
      Done 2026-11-03, launch 40: **the relink boots to the main menu** (the title screen with Continue, New, Load,
      Settings, Credits, Downloadable Content and Quit) on the owner's installed data, run in a window for the
      screenshot. Forty launches, each stop a binding the matcher cannot see, each fixed by a general rule: the
      hardware check was `_stricmp` running `_wcscoll` (A1.3 now chooses same-bytes runtime functions by evidence);
      read-only constants, pointers inside an item, RTTI records, static variables, the original's class hierarchy for
      every placed class (option A, decided by the manager; the per-class work list of declarations the decomp gets
      wrong is `tools/out/rtti_worklist.json`), aliases at copied descriptors. `docs/link.md` has the launches, the
      debt and the hazards, findings §14 the lessons. Not yet: loading a save and starting a game (the milestone list
      above names a save too), and runs outside the debugger (the game asks `IsDebuggerPresent`).
- [x] **Milestone 2, part 2 (plays)**: the milestone list defines milestone 2 as the menu plus a save, and the item
      above covered the menu only. Done when the relink runs with no debugger attached, starts a new game, reaches an
      exterior cell with actors and physics (Goodsprings) and plays there, writes a save, and loads that save after a
      relaunch through the Load menu; the same sequence on your original image, compared; all on your installed data,
      nothing copied, nothing shipped, your settings and saves exactly as they were.
      Done 2026-11-03, launches 42-73, all without a debugger:
      - the main menu (42);
      - a new game in Goodsprings by `coc` from the main menu (58);
      - 60 s of walking among the town's actors, `save`, and the game's own quit with exit code 0 (66);
      - that save loaded through the Load menu after a relaunch, 30 s of play, exit code 0 (68).

      Your original went through the same scripts (69-71), and it loads the relink's save to the same view. Four
      link rules got there: descriptors at their address, external COMDAT variables, vftables under other names,
      whole vftable runs. The probe now runs the game without a debugger, drives it (`tools/game_input.py`,
      `tools/play/`), samples its threads, attaches late, and sends the game's saves to a folder of the run's own.
      Your Saves folder (OneDrive and Steam Cloud) and INIs were verified unchanged after every run. Open: one crash
      while walking in five debugger-free runs (launch 62, an access violation with no faulting address recorded);
      not seen under the debugger nor in two runs with one attached after start-up (72, 73). Details:
      `docs/link.md` launches 42-73 and its hazards; findings §14, "Playing".
- [ ] **Static check of the relink against the original** (the owner's request, 2026-11-03/04): several workers independently (five, three more proposed), each by a different method (the two relocation tables, the declared sizes, a fresh Ghidra analysis, the link's own records, bytes from the objects' side; proposed: runtime state and saves, PE/exception/start-up tables, reachability), same universe, same output format, same acceptance tests (the four known stops OK, the known debts flagged, a calibration per method), then a compile step that lays their verdicts side by side. Spec: `docs/image_diff/spec.md`; results `docs/image_diff/<method>.md` and `compiled.md`. The workers apply nothing; findings become link rules afterwards.
      compiled, see docs/image_diff/compiled.md
- [ ] Triage mismatches in order: section alignment/padding, thunk ordering, string pooling
      (`/GF`), COMDAT folding (`/OPT:ICF`), then individual units.
- [x] Milestone: byte-identical relink. Only now does a *modified* build mean anything.
      Planned 2026-11-04: `docs/milestone3_plan.md` (the gap measured, the linker's mechanisms tested on trial links,
      what cannot match, and eight stages 3a-3f, each one worker session with raw-byte acceptance; the measurement
      tool is `tools/layout_diff.py`). Stage 3a done 2026-11-04 (the original's link options, the kept set by original
      address, seven binding rules, launches 107 and 108; `docs/milestone3_plan.md` section 3a, `docs/link.md` step 5).
      Stage 3b1 done 2026-11-04 (every kept code section keyed by original address, the code at original + K with
      14 placeholders for stage 3b2's pieces, launches 109 and 110; `docs/link.md` step 6). Stage 3b2 done 2026-11-04
      (the runtime from the user's own libraries at its original addresses, the import table generated, K = 0: `.text`
      equal to the original's outside the relocated pointers; launches 111 and 112; `docs/link.md` step 7). Stage 3c1 done
      2026-11-05 (read-only data at its original addresses: `.rdata` the original's size at its address, every piece in
      place, equal outside relocated pointers and the three known values; launches 114 to 117, launch 113 the midpoint's
      failure; `docs/link.md` step 8; one open item for 3d). Stage 3c2 done 2026-11-05 (every import hint the
      original's, the import directory equal byte for byte; `CONST` the original's 31 writable bytes, its address with
      3d; launches 118 and 119; `docs/link.md` step 9). Stage 3d done 2026-11-05 (the writable data at its original
      addresses with the runtime's state at one storage: `.text`, `.data`, `.tls` and `CONST` equal raw, `.rdata` but for
      the two debug values, the relocation sets equal; launches 120 and 121; `docs/link.md` step 10). Stage 3e done
      2026-11-05 (the PE header at the original's offset, `.rsrc` equal raw, every header field and directory equal but the
      known differences by cause; the file 16,002,821 of 16,549,704 bytes equal at the same offset; launches 122 and 123;
      `docs/link.md` step 11). Stage 3f done 2026-11-05 (one whole-image checkpoint, equal for the relink and the plain
      image, `8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490`; launches 124 to 126, the last the save
      loaded after a relaunch; `docs/link.md` step 12). **Milestone 3 done 2026-11-05**: the relink is the owner's plain
      image but for the known differences (`docs/link.md`, "Checks of the executable": the wrapper's, the resource
      updater's, the link's own stamps, `.reloc`'s size), each with its cause. What remains of it is the debt
      (`docs/link.md`, "The debt": the image's bytes that source should replace), the inventory follow-ups named in
      `docs/milestone3_plan.md` (3b2, 3d), and a kit re-trial from a clean folder with step 7's new command (done
      2026-11-05, `docs/kit_trial_2026-11-05.md`: from a fresh clone and root every checkpoint came out the project's,
      launches 127 to 129; left as follow-ups: the RTTI work list's link at today's `link.py` (F30) and W2/W4 on
      today's records (F31)).

- [x] Rebase onto upstream `091be58e` (2026-12-10, 53 commits past `87eb937`): done 2026-12-20, the relink
      byte-identical again (`8dcc6278...`). Patch 0001 ported (`tools/port_import_names.py`), six new link rules
      for what upstream's names and edits changed (`docs/rebase_091be58e.md`). Open on the new tree: a launch, a kit
      trial, and porting the A3 patches (`patches/a3` are against `87eb937`).

### A3. Make the source semantically correct, not just byte-correct
- [x] Boot the identical relink (sanity). Done: launches 124 to 129 (milestone 3's close and the kit re-trial).
- [x] Make one harmless change (add a `Warning()` in `OnActorValueStageChange`, the radiation-stage callback at
      0x8c5350; JohnnyGuitar overwrites four operands inside it when JIP LN is loaded, so the test matrix is
      plugin-free, then xNVSE + JIP LN, then with JohnnyGuitar: `docs/scout/nvse_layout_survey_verified_2026-11-06.md`,
      row 3) and relink. Boot.
      Everything that breaks is a hidden hardcoded assumption (raw offsets like `((int*)p)[1]`, fixed
      sizes, `unkXX` padding). Fix them unit by unit; keep each fix as a patch in `patches/`.
      Done 2026-11-06 (`docs/a3_modified_build.md`): a UI message added to the callback (`patches/a3/`, not applied by
      the plain rebuild). The one hidden assumption was in `tools/link.py` (a changed function's relocations were
      bound by the original's pointers; four rules, each a no-op on the plain build, whose checkpoint stays). The
      function grew in place and 54,694 code pieces after it moved by 32 bytes, which NVSE's loader and every
      address hook would break on: the locked track needs the other policy, changed code appended after the
      original pieces with their extents held. Launches 130 to 133: the call traced, the message on the HUD.
      That policy, append and hold, is link.py's default since 2026-11-06 (`--placement append|grow`;
      `docs/a3_linker_pass2.md`, Part A): the changed function's name stays at its address on a generated jump
      stub, its new code goes after every original piece, nothing else moves (the hold report: 75,880 code keys
      and 16,230 data keys in place, the CRT's `call WinMain` intact). Launches 134 to 136: boots, the call traced
      from the new copy, the save loads. The plain rebuild is the same under both policies.
- [ ] The second change: one four-byte field appended to `TESObjectREFR` (at +0x68, so its size goes from 0x68 to
      0x6c and nothing inside it moves). The decomp fixes this layout by number, unit by unit: the pre-flight scan of
      2026-11-06 (`docs/scout/a3_preflight_scan_answer_2026-11-06.md`) counts 26 private declarations of the class,
      515 layouts placed by number past 0x68 in 179 files, 1,691 compile-time checks that fail until edited, 45
      `new`s of a family object (40 by a number), 265 raw offsets on family-typed pointers, 19 save and load sites by
      raw offset, 33 constructors and destructors placed by number: 2,232 edits in 248 files, listed by file and
      line in `docs/scout/a3_preflight_scan_hits_2026-11-06.md` for a script to apply and a reviewer to check.
      Apply the list, relink, boot, play; everything that still breaks is a rule for the rewrite. Under NVSE
      every plugin's size assert on the class fails (expected: `docs/findings.md` section 15). The first rule is
      already visible: one declaration per class instead of a private copy per unit (header unification, a
      byte-preserving refactor upstream can accept) would make every later layout change cheap.
      What it inherits from the linker's second pass (2026-11-06, `docs/a3_linker_pass2.md`): append and hold,
      rules a to d (a changed function's EH pieces, a changed data item of the original's size, the standalone
      survey, the hold report), proved by launches 134 to 139. From the third pass (2026-11-06,
      `docs/a3_linker_pass3.md`, "What the second change inherits now"): the new image sections `.fnvx` and
      `.fnvd` after `CONST` with the order object (`--appended-section auto|always|never`), rule 1 (a changed
      function's `$SG` literals bound by their bytes), rule b on the plain object (`--plain-objs`), rule 3 (a data
      item of another size), rule a with try blocks, the hold report's new rows and the probe's chains in any
      executable section, proved by launches 140 to 150 on the synthetic build 1c. From the fourth pass
      (2026-11-10, `docs/a3_linker_pass4.md`, "What the second change inherits"): `.fnvr` for new read-only data
      past `.rdata`'s slack and `.fnvu` for new uninitialised data (merged at `.fnvd`'s tail); a changed function
      of the original's shape kept at its address (`--in-place auto|never`); the binding rule (a changed piece
      binds a reference as its plain piece binds it in the image) and its gate, which refuses a build on any
      drift; K4 (a changed copy of a listed function that is not the function at the address is refused) and K6
      (a changed function's EH is used only where the plain build proves it the original's); proved by the
      synthetic builds 1d and 1e and the scale build S1c (360 changed functions in 156 objects), launches 177 to
      187. To do first: fix the source's EH of the nine K6 functions the change edits (0x0080feb0, 0x00812220,
      0x00813f30, 0x008c4e10, 0x0095f930, 0x009614b0, 0x00962de0, 0x009ae280, 0x00bb3f10; the tree's debt is 510
      functions, `docs/scout/a3_k6_debt_2026-11-10.md`), or K6 refuses the build. Unmeasured: the in-place rule's
      declined paths (the function is appended instead), `.fnvu` and in place under `--placement grow`, the 217
      of S1c's 360 copies its play did not reach. Finding: 1c's exit
      after a load faults now and then inside the game's own Ogg Vorbis decoder (`libvorbis.dll`, `_vds_shared_init`)
      during the audio shutdown, 3 of 16 loads against the plain relink's 0 of 13 (launches 142 to 176; in the
      fourth pass 1d 0 of 2, S1c 0 of 2, the plain relink 0 of 14, launches 177 to 187), with none of
      our code on the path (`docs/a3_linker_pass3.md`, "Finding"); every load test of a modified build runs at least
      twice with the probe's `--wer`, and a plain load now and then grows the baseline.
- [ ] Add a debug build configuration (`/Od /Zi`) — the first time this engine has ever had one.

## Track B — spellcasting & spellcrafting

### B1. Data only (GECK + NVSE scripts), proves the pipeline — do this first
- [ ] Pick 6–10 archetypes to test: Paralysis, Frenzy, Calm, Invisibility, Light, Detect Life,
      Damage Health (value modifier), Telekinesis, Summon Creature, Reanimate. Make a SPEL for each with
      Target delivery and a projectile form using `MagicBoltProjectile`-style settings.
- [ ] Hotkey casting via an NVSE script: `Cast <spell> <crosshairRef>` / `CastImmediateOnSelf`.
- [ ] Spare actor value as Magicka with a regen script; cost deducted on cast.
- [ ] Record which dormant archetypes work, half-work, or crash → `docs/archetypes.md`.
- [ ] Lore wrapper decision: psykers / Big MT tech / holograms.

### B2. Native casting (NVSE plugin, `plugin/`)
- [ ] Hook a keybind → `MagicCaster::CastMagicItem(spell, ..., target, ...)` (the general cast, vtable slot 3;
      `CastSpellAtTarget` casts only diseases: verified 2026-11-06, `docs/findings.md` section 15) using the signatures and
      `SpellItem`/`MagicTarget` layouts from `fnv_decomp/include/`.
- [ ] Magicka cost in the same call; placeholder animation (grenade throw).
- [ ] Expose `CalcEffectCost` to scripts (call 0x6490b0 directly) so the GECK side can price spells.

### B3. Spellmaking menu
- [ ] New menu class modeled on `statsmenu.cpp` / `caravanmenu.cpp`; XML layout in `data/menus/`.
- [ ] Known-effects list (effects the player has used), magnitude/area/duration sliders, live cost from
      `CalcEffectCost`, Create → runtime SPEL form added to the player.
- [ ] Wire `SHOW_SPELLMAKING_MENU` (opcode 4330) to open it. As a plugin this is a command-table patch;
      under Track A it is a real implementation.

### B4. Polish (mostly needs Track A)
- [ ] Casting animations in the player graph; a Magic skill or reuse of Science.
- [ ] Resurrect archetypes that failed in B1.
- [ ] Companion casters via the fixed perk dispatcher / NPC `MagicCaster`.

## Side quests worth doing when blocked
- Save-file inspector in Python (`tools/fos_inspect.py`) from the format in findings §4 — useful on its
  own and the groundwork for the bloat GC.
- Symbol table export (`@fnv` address, signature, struct layout) for xNVSE developers.
- Fuzz harness against `BGSSaveLoadGame::LoadGame` once Track A has a debug build.

## Distribution rules (from CLAUDE.md, repeated because they matter)
Ship: our plugin, our data, our tools, patches, a build script requiring the user's own game.
Never ship: the executable, object files, game data, or any bytes of the original.
