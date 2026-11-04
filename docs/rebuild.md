# Rebuilding Fallout: New Vegas from the decomp (the kit, draft)

> **Draft for milestone 4 ("shareable"), not yet reviewed by the owner.** It describes how someone with their own
> legal copy of the game repeats this project's rebuild: from the decompilation's sources, through the project's link
> recipe, to an executable that boots and plays. It is written for a reader who has never seen this repository.

**How to read the marks.** A statement with no mark was checked for this draft: measured in the author's own runs on
the project's machine, or read in the code or files named. A statement marked **†** comes from the document named after
it (or another worker's report) and was not re-checked for this draft.

## 0. Where this stands

| | |
|---|---|
| Works | The rebuild links with no unresolved symbol (†`docs/link.md`). It boots to the main menu, starts a new game in Goodsprings, walks among the town's actors, saves, quits with exit code 0, and loads that save after a relaunch, all without a debugger (†`docs/plan.md`, launches 42-73). This draft's author reproduced the load of a save with a save after it, and a new game with a walk, a save and the game's own quit, under the probe. |
| Does not work yet | Not byte-identical to your executable (milestone 3), so nothing is at its original address. One crash while walking in five runs without a debugger (launch 62, †`docs/link.md`). Every save of the rebuild carries extra change records (measured; section 7). Part of the program still comes from your own executable at link time (the debt, section 1). |
| For whom | Someone with Fallout: New Vegas 1.4.0.525 on Windows who wants the plain game rebuilt from source, to study the engine or to build changes on. Not for playing. Nothing here changes the game yet: spellcasting (Track B) comes later, as patches on top of this. |

## 1. What you get, and what you do not get

**You get** this repository's own work, and only that:

- the tools: `tools/*.py`, `tools/*.ps1`, `setup.ps1`;
- the source patches against the decomp: `patches/*.patch`;
- the play scripts that drive the game for a test: `tools/play/*.txt`;
- these documents.

**You do not get** any byte of the game. There is no executable, no object file built from the decomp, no game
data, and no `globals.obj`, `code.obj` or `.res`. You make every one of those yourself, from your own copy. They are
written outside the repository (under `C:\fnv-toolchain\`, section 8) and must never be shared.

**What your link copies from your own executable.** The decomp does not yet provide everything a whole program needs.
At link time `tools/link.py` takes the rest from your plain image and writes it into two generated objects:
`code.obj` and `globals.obj`. It also writes a resource file rebuilt from your image's 17 resources (†`docs/link.md`,
link options). This is "the debt"; each row is a place where source should one day replace your bytes
(†`docs/link.md`, "The debt"):

| what | where | count | bytes |
|---|---|---:|---:|
| unlisted game functions | `code.obj` | 89 | 4,250 |
| NVAPI stubs and loader | `code.obj` | 4 | 172 |
| dynamic initialisers no unit lists | `code.obj` | 534 | 51,682 |
| atexit destructors they register | `code.obj` | 286 | 14,709 |
| exception-handling pieces of those | `code.obj` | 476 | 7,262 |
| exception-handling tails of listed functions whose compiled version differs | `code.obj` | 604 | 9,902 |
| the C++ initialiser table (51,144 slots) | `code.obj` | 17,725 entries | |
| runtime-name thunks | `code.obj` | 14 | 70 |
| data no object defines | `globals.obj` | 36,715 names | about 0.5 MB in all |
| data added for the link (the original's vftables, exception tables, throw infos, literals' targets, constants, item tails, RTTI records objects define with other bytes) | `globals.obj` | 6,145 names | |
| writable variables in the original's layout (6,390 in `.bss`, zeros, none of your bytes) and 486 statics | `globals.obj` | 6,881 names | |
| aliases at a short vftable, given the original's bytes | `globals.obj` | 1,081 names | |
| external COMDAT variables in the original's layout (36 zeros, 1 with your bytes), and 5 vftables the decomp declares as plain data | `globals.obj` | 37 + 5 names | 16 + 124 |
| the original's RTTI records of every placed class (2,182 locators, 2,015 hierarchies and base-class arrays, 2,389 base descriptors) and 1,850 type descriptors | `globals.obj` | 8,601 records | about 180 KB |
| your executable's 17 resources, rebuilt (the manifest with them) | `original.res` | 17 | |

## 2. Prerequisites

| what | exact version | how this project got it |
|---|---|---|
| Windows | tested on Windows 11 Home only | |
| the game | Fallout: New Vegas PC **1.4.0.525**, Steam (app 22380). A GOG copy was not tested; †`docs/plan.md` expects its executable to be usable directly, since it carries no Steam stub | Steam |
| Python | **3.8.2**. The probe and the runtime check ran on it for this draft. Python on the project's machine is 3.8.2, so the build and link results of `docs/plan.md` and `docs/link.md` came from it too (†`docs/plan.md`, A0 notes). `setup.ps1` still warns "3.10+", which is out of date | |
| git, 7-Zip | any recent; `tools/get_compilers.ps1` uses 7-Zip | |
| Visual C++ 2008 Express **SP1** | `cl` 15.00.30729.01, builds 2,713 units | `tools/get_compilers.ps1` |
| Visual C++ 2008 Express **RTM** | `cl` 15.00.21022.08, builds 274 units | `tools/get_compilers.ps1` |
| Visual C++ 2005 **SP1** (from the Feb 2007 Vista SDK) | `cl` 14.00.50727.762, builds 1 unit | `tools/get_compilers.ps1` |
| the decomp | `momusdigital/fnv_decomp` at upstream **`87eb937`** (2026-11-02), with this project's `patches/` applied | `setup.ps1` |
| your plain executable | made from your running game | `tools/dump_image.py` |
| Ghidra (optional) | 12.1.4 with a portable JDK 21, only for the Ghidra check of section 5 | `tools/get_ghidra.ps1` (†`docs/plan.md`) |

**The compilers.** `tools/get_compilers.ps1` downloads Microsoft's three ISOs from Microsoft's servers. It checks
each against the SHA-256 that the decomp pins in `fnv_decomp/.github/ci/compilers.sh`:

- SP1: `6d3b5eedfa461969c5d645871b53002d162a2e238486900d2fdf71774d53fb91`
- RTM: `632318ef0df5bad58fcb99852bd251243610e7a4d84213c45b4f693605a13ead`
- Feb 2007 SDK: `f544c8ec782921a64ffed4b41206aa3d6e16d0cf47c78a5bc26308ae0c2251ea`

It then unpacks them without installing anything: 7-Zip plus `msiexec /a`, an administrative install that only
extracts files. It checks the unpacked trees against the digests the decomp's CI pins, so a tree that passes is
exactly what CI builds with. On the project's machine all three trees reproduced CI's digests (†`docs/plan.md`, A0).
The ISOs are about 785 MB, 938 MB and 1.24 GB (†`docs/plan.md`).

**How the decomp finds them.** `fnv_decomp/tools/msvc.py` reads three environment variables:

- `FNV_MSVC9_ROOT` for SP1, the default;
- `FNV_MSVC9_RTM_ROOT` for RTM;
- `FNV_MSVC8_ROOT` for VC 2005.

Each must point at a folder with `VC\bin\cl.exe`. On Windows it runs the compiler directly; elsewhere it runs it
under Wine, in the prefix `FNV_MSVC9_PREFIX`. Set the variables with `. tools\toolchain_env.ps1`; add `-Persist` to
store them for your user. A program started before you stored them does not see them, so open a new terminal († not
verified for this draft; from the project's working notes).

**Your plain executable.** The Steam build keeps its code section (`.text`) encrypted on disk. A stub in an extra
`.bind` section decrypts it in memory at each launch, after checking in with Steam. So the decomp's fingerprint
check (16 probes) fails on the installed file. `tools/dump_image.py` makes the plain image the build needs, and
only reads, never writes, the game folder and the process:

1. It waits for your running game. Start it through Steam; the main menu is far enough.
2. It reads the 16 probes from the process until at least 12 match, which proves the stub has decrypted `.text`.
3. It copies the decrypted `.text` into a copy of your file, written outside the repository.
4. It re-runs the fingerprint check on the written file.

It refuses to write inside this repository. Exit 0 means the image was written and passes. The result is a copy of
your own game executable: keep it out of every repository and never share it.

## 3. The steps

Each step gives the command, the time it took on the project's machine (16 threads), and what success looks like.
Paths are this project's defaults; pass your own where yours differ (your game folder in particular).

1. **Get the decomp.** `powershell -File setup.ps1`. It clones `https://github.com/momusdigital/fnv_decomp` into
   `fnv_decomp\` (depth 50), lists the compiler variables as `[OK]` or `MISSING`, and prints the upstream HEAD. Then
   pin the commit this kit was made against:

   ```
   git -C fnv_decomp checkout -b fnv-spellcraft/a2.1-import-names 87eb937
   ```

   A depth-50 clone holds `87eb937` only while upstream is within 50 commits of it. If the checkout cannot find the
   commit, fetch the whole history first: `git -C fnv_decomp fetch --unshallow`.

2. **Get the compilers.** `powershell -File tools\get_compilers.ps1`, then `. tools\toolchain_env.ps1 -Persist`.
   Success: the three trees under `C:\fnv-toolchain\{sp1,rtm,vc8}`, and `setup.ps1` shows all three `[OK]`.

3. **Capture your plain executable.** Start the game through Steam to the main menu, then:

   ```
   python tools/dump_image.py --game "<your game folder>/FalloutNV.exe"
   ```

   The default output is `C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe`. Success: exit 0 and the
   fingerprint check passing. Then quit the game.

4. **Apply this project's patches** to the clone, on that branch:

   ```
   git -C fnv_decomp am ../patches/0001-Call-the-API-each-IAT-slot-imports-12-imports-were-c.patch
   ```

   With `-C`, git reads that path from inside `fnv_decomp`, so `../patches/` is this repository's folder. Today
   there is one patch: 12 imports the decomp called under another API's name, in 14 units and `build/units.json`. On
   the project's machine the branch then holds one commit on top of `87eb937`. Never commit changes to `fnv_decomp`
   for your own features: keep them as patches (`CLAUDE.md`).

5. **Build and match every unit** (about 3 minutes, †`docs/plan.md`):

   ```
   python fnv_decomp/tools/build_and_match.py --image C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe --out C:/fnv-toolchain/results/full.json
   ```

   Success: exit 0; 2,988 units ok, functions 68,667 of 68,667, bytes 11,458,254 of 11,458,254, exception-handling
   tails 1,954 of 1,954 (†`docs/plan.md`, A0; the patch's 14 units still match, †`docs/plan.md`, A2). A quick
   first check is `--only miscstats`: 5 of 5 functions match (†`docs/plan.md`, A0).

6. **Build the objects for the link** (about 2 minutes, †`docs/link.md`): `python tools/build_objs.py` writes the
   2,988 objects to `C:\fnv-toolchain\obj`. Then `python tools/undefined_symbols.py` writes
   `tools/out/undefined.json`.

7. **Link** (about 2 minutes, †`docs/link.md`):

   ```
   python tools/link.py
   ```

   Output: `C:\fnv-toolchain\link\FalloutNV_relink.exe` and its `.map`, plus the generated `globals.obj`,
   `code.obj` and `original.res` (your bytes), all outside the repository. Success: link.exe exits 0 with
   **0 unresolved externals and 0 duplicate definitions** (†`docs/link.md`, "Measured, step by step", step
   `final`). Then:

   ```
   python tools/check_inittab.py
   ```

   It checks that every entry of the initialiser tables is the start of a function (†`docs/link.md`).
   `tools/out/link.json` holds
   the link's own checks against your image: headers, entry point, imports, sections (†`docs/link.md`, "Checks of
   the executable").

8. **First run, through the probe:**

   ```
   python tools/launch_probe.py --no-debugger --windowed --seconds 120 --game "<your game folder>"
   ```

   It runs the relink from where it is, with your game folder as the working folder, and `SteamAppId=22380` set so
   that Steam's API starts. It protects your settings and saves (section 4). Success: the run ends with **"your files:
   as they were"**; the report names the game's window and says whether it was alive at the end.

   *Why not by double-click:* a double-click gives the relink your real Saves folder and INIs to write to, with
   nothing backed up or checked, and no `SteamAppId`. If you must, back up `Documents\My Games\FalloutNV` and
   `%LOCALAPPDATA%\FalloutNV` first, and point `sLocalSavePath` in both INIs at a scratch folder.

9. **The play test** (milestone 2's sequence):

   ```
   python tools/launch_probe.py --no-debugger --windowed --seconds 330 --play tools/play/goodsprings_save.txt --game "<your game folder>"
   ```

   The script starts a new game in Goodsprings by `coc` from the main menu, takes the DLC message boxes, walks for
   about 60 s among the town's actors, saves (`fnvrelink01`), and quits through the game's own `qqq`. Success: exit
   code 0 (†`docs/plan.md`, launch 66), the save in the run's own folder `C:\fnv-toolchain\link\saves\<time>\`,
   pictures in
   `C:\fnv-toolchain\link\shots\`, and "your files: as they were".

   `tools/play/load_save.txt` loads a save through the Load menu, plays 30 s and quits; `--place-save <file>` copies
   a save into the run's folder first (†`docs/link.md`, launches 66-68). Run the same scripts on your own image for
   comparison: `--exe C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe`. The probe then runs a copy whose entry
   point skips the Steam stub, `<image>_oep.exe`, made once next to the image. `--attach 60` starts without a
   debugger and attaches one at 60 s, which records where a failure happens.

## 4. The environment: what can bite, and what to do

| hazard | what happens | what to do |
|---|---|---|
| **A compatibility layer keyed on the executable's path** | On the project's machine, Windows held a `HIGHDPIAWARE` layer (`HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers`) for the relink's path in `C:\fnv-toolchain\link\` and for the original's `_oep.exe`, not for other paths. Run from another folder, the same relink bytes got DPI virtualisation: a client size of 1934x1071 against 1920x1069, and `apphelp.dll` shims of `DestroyWindow` and `EnumDisplayDevicesA`. That changed 6 to 17 items of its writable data (`docs/image_diff/runtime.md`, "The environment"). | Look up both executables' paths under that key and give both programs the same treatment (both or neither). The probe changes no registry setting. |
| **The executable's name** | The NVIDIA driver keeps its profile for the game under the executable's name; `FalloutNV_relink.exe` does not get the profile `FalloutNV.exe` gets († not verified for this draft; from the project's working notes). | Compare like with like: the same name, or the same driver profile, for both programs. |
| **Steam Auto-Cloud's exit sync** | Each time the game exits, whichever program it was, Steam syncs `Documents\My Games\FalloutNV\Saves\*.fos`. It reads every save; in this project's runs it uploaded and downloaded nothing and wrote nothing to the folder. Steam logs it in `<SteamPath>\logs\cloud_log.txt` (`SteamPath` in `HKCU\Software\Valve\Steam`): a sync opens with `Starting sync (up,AC Exit,)` and closes with `YldWriteCacheDirectoryToFile`. | Keep test saves out of that folder (next row). Expect the folder to look different for a moment at each exit; the probe waits for the sync's closing line, at most 5 s, before checking it. Search your cloud log for "over quota": those saves have no copy in Steam Cloud. On the project's machine, 14 of the owner's saves had been over the quota since the install. |
| **Saves in a synced folder** | Documents can be redirected into OneDrive (it is on the project's machine), so the Saves folder is synced by OneDrive as well as Steam. A rebuild with a bug could write anything there. | The probe's default: for each run, `sLocalSavePath` in `Fallout.ini` and `FalloutPrefs.ini` points at `C:\fnv-toolchain\link\saves\<time>\`, so the game never opens your Saves folder. One verified copy of your Saves folder is kept in `C:\fnv-toolchain\link\owner_saves\`. To test with one of your saves, `--place-save` copies it into the run's folder; never move it. |
| **Your INIs** | The game writes `Fallout.ini`, `FalloutPrefs.ini` and `RendererInfo.txt` in `Documents\My Games\FalloutNV`, and `plugins.txt` in `%LOCALAPPDATA%\FalloutNV`. The probe itself overrides `bFull Screen` (with `--windowed`) and `sLocalSavePath` for the run. A `Fallout.ini` kept read-only must stay read-only. | The probe backs up both folders per run (`C:\fnv-toolchain\link\prefs_backup\<time>\`), puts every changed file back, and keeps the run's versions under `after\`. Its digests include the read-only, hidden and system bits. |
| **What the probe checks after a run** | It compares every file of those three folders with the digests taken before the run: size, time, attribute bits, SHA-256. It prints **"your files: as they were"** or "NOT as they were". On a mismatch it logs what the listing showed, lists again after 2 s, and logs that listing too if it still differs. If it is killed before that (a shell timeout), it leaves `prefs_backup\pending.json`, and the next run refuses to start. | Read the line at the end of every run. If it says NOT: stop, look at the logged listings, and compare by hand before anything else. After a killed run: `python tools/launch_probe.py --restore`. |
| **The Steam stub in your plain image** | Started directly, your plain image's `.bind` stub never hands over: nothing of the game runs. | The probe runs `<image>_oep.exe`, a copy differing only in the header's entry point (`0x00ecc4db`, the runtime's real one). Outside the repository, made once. |
| **A debugger changes the run** | Under a debugger Windows gives the process its debug heap (unless `_NO_DEBUG_HEAP=1`, the probe's `--no-debug-heap`), timing changes, and an invalid handle raises an exception. The game asks `IsDebuggerPresent` only on fatal paths (†`docs/link.md`, "Hazards"). | Test without a debugger (`--no-debugger`), or attach late (`--attach 60`) to get a double-click's start-up and heap with the debugger's records. |
| **Programs the game starts** | The game can start its launcher (`FalloutNVLauncher.exe`), for example when its hardware check fails (†`docs/link.md`, launch 11). | The probe closes any program of the game folder that the run started, and names it in the report. |

## 5. How to verify a rebuild

**Eight checks, one snapshot.** The project compares the relink with your executable item by item, in eight
independent checks, each by a different method (`docs/image_diff/spec.md`). All eight read one frozen snapshot:
`C:\fnv-toolchain\image_diff\snapshot\`. It holds:

- the relink, its map, `code.obj`, `globals.obj`, `aliases.obj`;
- the link's JSON;
- `SNAPSHOT.txt`, with the commit and the relink's SHA-256.

Every item they look at gets a class:

| class | meaning |
|---|---|
| A | extent or layout |
| B | content |
| C | identity: an address reaches a different storage |
| D | empty or trapped |
| E | runtime: a different value at the same moment, or saves that differ |
| F | reach: the original reaches it, the relink does not have it |
| OK | the item matches |

Each finding also gets a severity: stop, debt (known) or note. The four checks that run against the snapshot alone:

| check | report | command (the report's "Running it") | time |
|---|---|---|---|
| W1 relocations | `docs/image_diff/reloc.md` | `python tools/image_diff/reloc.py` | not stated |
| W2 declared sizes | `docs/image_diff/symbols.md` | `python tools/image_diff/symbols.py` | not stated |
| W4 the link's own records | `docs/image_diff/linkrecords.md` | `python tools/image_diff/linkrecords.py` | not stated |
| W5 bytes from the objects' side | `docs/image_diff/bytes.md` | `python tools/image_diff/bytes.py` | about 1 min † |

Three more need something besides the snapshot:

| check | report | command | time and needs |
|---|---|---|---|
| W3 a fresh Ghidra analysis | `docs/image_diff/ghidra.md` | `python tools/image_diff/ghidra_run.py analyze relink`, then `… original`, `… export relink`, `… export original`, `ghidra_eh.py`, `ghidra_compare.py compare` | about 20 min per analysis; Ghidra † |
| W7 PE structure, exception and start-up tables | `docs/image_diff/pe.md` | `python tools/image_diff/pe.py` | about 30 s † |
| W8 reachability | `docs/image_diff/reach.md` | `python tools/image_diff/reach.py`, then `reach_records.py` | about 1 min † |

The eighth, W6 runtime state and saves (`docs/image_diff/runtime.md`), runs the game through the probe. Its commands
are in that report's "Files and how to repeat it": runs of each program, then `runtime.py compare`; saves by
structure with `fos_diff.py`. Each check writes `tools/out/image_diff_<method>.json`, addresses and names only. A
compile step lays the eight side by side; it is not merged yet, so no common count exists.

**The counts today** (each report on the snapshot of 2026-11-04, as it states them; the units differ between
methods, so compare a row only with itself). The empty column is for the same check after the link rules the
reports suggest are applied:

| check | what it counts | stop | debt | note | OK | after rules |
|---|---|---:|---:|---:|---:|---|
| W1 reloc | items with a finding (functions and data items) | 1,088 † | 279 † | the rest † | not stated | |
| W2 symbols | the 18,152 addresses objects declare | 17 † | | not summed | 16,839 † | |
| W3 ghidra | items, by rule (stops: 210 vftable locators, 5 vftable references, 10 bindings, 9 address fields, 4 descriptors, …) | see `ghidra.md` † | | | | |
| W4 linkrecords | items | 55 † | 209 † | 107 † | 175,643 † | |
| W5 bytes | 173,131 items, one per original address | 307 † | 12 † | 9,306 † | 163,506 † | |
| W6 runtime | writable-data items at five moments, and save elements | 13 | 9 (import slots, class D) | 108 (87 data items, 21 save elements) | 31,064 | |
| W7 pe | 48,698 items | 55 † | 10 † | not summed | 47,886 † | |
| W8 reach | 85,684 rows | 32 † | 146 † | not summed | 85,144 † | |

**Play, as milestone 2 did** (†`docs/plan.md`, launches 42-73):

1. the main menu with no debugger;
2. a new game in Goodsprings by `coc`;
3. 60 s of walking, `save`, and the game's own quit with exit code 0;
4. that save loaded through the Load menu after a relaunch, 30 s, exit code 0.

Then your own image through the same scripts. The project's original also loaded the relink's save to the same
view (†launch 71). To compare two saves by structure, never byte for byte:

```
python tools/image_diff/fos_diff.py A.fos B.fos
```

It lists the header, plugins, global data, change forms by type and flag, and the form ID arrays.

## 6. The licence, in plain words

The decomp's licence grants no rights. So this project hands out only what is its own:

- its code: tools, the later plugin, data files;
- its patches;
- build scripts that need your own copy of the game.

It never hands out the game's executable or any bytes of it, objects built from the decomp, game data, or a rebuilt
executable. Your plain image, your objects, `globals.obj`, `code.obj` and your relink are copies of, or built from,
your own game: they stay on your machine. The decomp's fingerprint check reads your copy at build time, and the
project keeps it that way. Changes to the decomp itself go upstream only as byte-preserving improvements; this
project's engine changes stay patches (`CLAUDE.md`, "Hard rules"). Drafts of what this project found for upstream are
in `docs/upstream/`, owner review pending.

## 7. Known limits

- **Not byte-identical (milestone 3 not reached).** Nothing sits at its original address; for example the function
  the original has at `0x0069be00` is at `0x00ca1ea0` in the relink. Anything that relies on fixed addresses
  therefore will not work with the relink until then (†`docs/link.md`, "Hazards", Layout). That includes NVSE and
  its plugins, and scripts with hard-coded addresses.
- **An open crash.** One access violation while walking without a debugger, in five such runs (launch 62); not seen
  under a debugger, nor with one attached after start-up (†`docs/link.md`, "Hazards"). The project's manager rates the
  following the strongest candidate: a candidate, not a cause. `hkpBvTreeStreamAgent`'s destructor stores a 4-slot
  vftable where the original stores a 14-slot one. The runtime check measured it running 73 times in one Goodsprings
  play, 51 of them while walking (`docs/image_diff/runtime.md`).
- **Extra change records in every save.** The relink records flag changes of placed references that the original
  does not: 390 on a load-and-save of a save, 2,071 in a new Goodsprings save. The original still loads those saves
  (†launch 71). The cause is measured: the per-thread "changes not allowed" word is written and read through
  different copies in the relink (`docs/image_diff/runtime.md`, "Where the changed forms part").
- **The debt** of section 1: code and data from your own executable.
- **Tested on one machine only:** Windows 11, one GPU and driver, the Steam copy with ten plugins installed. Other
  setups are untested.

## 8. Files and where everything goes

| path | what | in the repository? |
|---|---|---|
| `tools/`, `patches/`, `tools/play/`, `docs/`, `setup.ps1` | this project's own work | yes |
| `fnv_decomp/` | the upstream clone, on its patch branch | no (cloned by `setup.ps1`, ignored by git) |
| `tools/out/` | JSON the tools write: addresses, names and counts only | no (ignored by git) |
| `C:\fnv-toolchain\iso`, `sp1`, `rtm`, `vc8` | the compiler ISOs and unpacked trees | no |
| `C:\fnv-toolchain\image\` | your plain executable and its `_oep.exe` copy | no, never |
| `C:\fnv-toolchain\obj\` | the 2,988 objects | no, never |
| `C:\fnv-toolchain\link\` | the relink, its map, `globals.obj`, `code.obj`, `original.res`; the probe's `prefs_backup\`, `owner_saves\`, `saves\` and `shots\` | no, never |
| `C:\fnv-toolchain\results\` | build-and-match results | no |
| `C:\fnv-toolchain\image_diff\` | the checks' snapshot and the runtime check's dumps | no, never |

`.gitignore` excludes `*.exe`, `*.obj`, `*.pdb`, `*.esm` and `*.bsa` as a second line of defence. Before every commit,
the project runs a check that no tracked file has one of the game's or a build's extensions.
