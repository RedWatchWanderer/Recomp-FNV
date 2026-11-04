# Rebuilding Fallout: New Vegas from the decomp: the kit (milestone 4, draft)

Draft of 2026-11-04. This page is for someone who owns Fallout: New Vegas on PC (version 1.4.0.525) and has never
seen this repository. It covers what the kit gives you, what you need, each step with what success looks like, how to
keep your own saves and settings safe while you test, how to check the result, and what is not done yet.

**Where it stands.** On one machine, the owner's, the rebuilt executable links (milestone 1) and plays (milestone 2):
it reaches the main menu, starts a new game in Goodsprings, saves, and loads that save after a restart, with no
debugger attached [unverified: docs/plan.md, A2; docs/link.md, launches 1-73]. Nobody else has run these steps yet.
The rebuild is not byte-identical to the original executable (milestone 3, not started), and a single kit script does
not exist yet: the steps below are separate commands.

**How to read the markers.** A statement without a marker was checked when this page was written: against the tools'
code and `--help`, the files named, or by running a tool's version banner. `[unverified: <where>]` marks a statement
taken from that document and not re-checked here; most numbers from earlier runs are of this kind, because writing
this page ran no build, link or game. `[not measured]` marks something its source says nobody measured.

## 1. What you get, and what you do not

You get, in this repository:

- `tools/`: Python scripts (Python 3.8, standard library) and PowerShell scripts that fetch the compilers and Ghidra from
  their publishers, capture the plain code of your own game from its running process, build, link, run and check;
- `patches/`: source patches to apply to the decomp before building. Today there is one, `0001-*`: 12 imports the
  decomp called under the name of another API, in 14 units, which still match byte for byte after it [unverified: the
  patch's own message];
- `docs/`: what was learned (`findings.md`), how the link works (`link.md`), the plan (`plan.md`), the static checks
  (`image_diff/`), drafts of reports to the decomp's authors (`upstream/`), and this page.

You do not get, and this project never ships: the game's executable or any byte of it, object files built from the
decomp, game data, saves or screenshots. `.gitignore` excludes `*.exe *.dll *.obj *.pdb *.esm *.bsa *.fos` and more,
`tools/link.py` refuses an output folder inside the repository, and `tools/dump_image.py` refuses to write inside it.
The decomp itself is not part of this repository either: you clone it from its authors.

### What the link copies from your copy of the game

The decomp does not yet provide everything an executable needs, so every link copies some code and much data from
your plain image into generated files outside the repository (`C:\fnv-toolchain\link\`). This is the project's
"debt": each item is a place where source should one day replace your image's bytes. From `docs/link.md`, "The debt"
[unverified: docs/link.md]:

| what | file | count | bytes |
|---|---|---:|---:|
| game functions no unit lists | `code.obj` | 89 | 4,250 |
| NVAPI stubs and their loader | `code.obj` | 4 | 172 |
| dynamic initialisers no unit lists | `code.obj` | 534 | 51,682 |
| the atexit destructors they register | `code.obj` | 286 | 14,709 |
| exception-handling pieces of those | `code.obj` | 476 | 7,262 |
| exception-handling tails of listed functions whose compiled version differs | `code.obj` | 604 | 9,902 |
| the C++ initialiser table, slot for slot | `code.obj` | 17,725 entries in 51,144 slots | |
| thunks for runtime names the original took from game code | `code.obj` | 14 | 70 |
| data no object defines | `globals.obj` | 36,715 names | about 0.5 MB |
| the original's vftables, exception tables, throw infos, literal targets, constants, item tails and RTTI records that objects define with other bytes | `globals.obj` | 6,145 names | |
| writable variables given the original's layout (6,390 in `.bss`: zeros, none of your bytes) and 486 statics | `globals.obj` | 6,881 names | |
| names at a short vftable, given the original's bytes | `globals.obj` | 1,081 names | |
| variables of inline functions and templates (36 zero, 1 from your image: `magicQuad`) and 5 vftables declared as plain data | `globals.obj` | 37 + 5 names | 16 + 124 |
| the original's RTTI for every class the link places | `globals.obj` | 8,601 records, 1,850 type descriptors | about 180 KB |

Also copied: the 17 resources of your executable (the icons, a bitmap, the version information, the manifest and one
RCDATA item), rebuilt into `original.res` at each link [unverified: docs/link.md; findings section 10 for the list].
In total, on the snapshot the static checks compared, `code.obj` places 1,384 islands holding 87,977 bytes of code
[unverified: docs/image_diff/bytes.md, stage 1] and `globals.obj` 3,454 islands, 1.85 MB [unverified: bytes.md, stage 2]
(at milestone 1, before the milestone 2 rules, `globals.obj` held 522 KB of `.rdata`, 142 KB of `.data` and 597 KB of
zero fill [unverified: findings section 12]). The two files on that snapshot are 1,829,516 and 7,470,381 bytes, symbol
tables and relocations included. Several counts above are older than that snapshot; its own link record says 8,615
RTTI records (2,187 locators, 2,018 hierarchies, 2,018 base class arrays, 2,392 base descriptors), 1,853 copied
descriptors, 1,444 names at a short vftable and 51,142 initialiser slots [unverified: docs/image_diff/linkrecords.md,
"Where the snapshot differs"].

Why copy rather than ship: the decomp's fingerprint check already works this way (it reads your copy at build time),
and the copies are made fresh from your own file on your own machine, so nothing of the game travels with the kit.

## 2. Prerequisites

| what | exact version | where the tools look for it |
|---|---|---|
| Windows | built and tested on Windows 11 Home (build 26300), 64-bit; other versions [unverified] | |
| your game | Fallout: New Vegas PC 1.4.0.525, the Steam build (app 22380); the GOG build is untested [unverified: plan.md's milestone 4 names it, nobody has tried it] | `--game`, default `E:\SteamLibrary\steamapps\common\Fallout New Vegas` |
| Steam | running and logged in while you capture and while you test [unverified: docs/link.md says Steam was running for every launch; a run without it was not tried] | the probe sets `SteamAppId=22380` for the game |
| Python | 3.8 (3.8.2 used), standard library | `python` on `PATH` |
| git | any recent (2.41 used) | `PATH` |
| 7-Zip | at `C:\Program Files\7-Zip\7z.exe` (the script hard-codes the path) | `tools/get_compilers.ps1` |
| the three compilers | below | three environment variables |
| the decomp | `momusdigital/fnv_decomp` at commit `87eb937`, plus `patches/` | `fnv_decomp\` next to `tools\` |
| disk | about 3 GB of compiler ISOs (785 MB, 938 MB and 1.24 GB) [unverified: plan.md, A0 notes], plus the unpacked compilers, 2,988 objects and the link folder [not measured as a total] | `C:\fnv-toolchain\` |
| Ghidra (optional) | 12.1.4 with a portable Temurin JDK 21.0.13, two zips that `tools/get_ghidra.ps1` downloads, checks against pinned SHA-256s and unpacks into `%USERPROFILE%` (it also writes `tools\ghidra_env.ps1`) | `tools\ghidra\analyze_image.ps1` makes the function list `tools/out_of_scope.py` reads when present; the W3 static check needs Ghidra, W2, W4 and W8 read W3's export when present |

`setup.ps1` warns that "Python 3.10+ is required by fnv_decomp/tools". On the owner's machine everything ran on 3.8.2
[unverified: plan.md, A0 notes]; the warning is stale.

### The three compilers

The decomp is built with the exact compilers its authors matched it with. `fnv_decomp/tools/msvc.py --compiler
sp1|rtm|vc8` finds each through an environment variable naming a folder that holds `VC\bin\cl.exe`, `VC\include`,
`VC\lib`, `SDK\Include` and `SDK\Lib`; it sets `INCLUDE`, `LIB` and `PATH` from them and runs `cl.exe` directly.

| variable | compiler | `cl` reports | units | ISO and its SHA-256, pinned in `tools/get_compilers.ps1` | unpacked tree's digest (fnv_decomp's CI) |
|---|---|---|---:|---|---|
| `FNV_MSVC9_ROOT` | Visual C++ 2008 Express SP1 | 15.00.30729.01 | 2,713 | `VS2008ExpressWithSP1ENUX1504728.iso`, `6d3b5eed…` | `8d83bb2b…` |
| `FNV_MSVC9_RTM_ROOT` | Visual C++ 2008 Express RTM | 15.00.21022.08 | 274 | `VS2008ExpressENUX1397868.iso`, `632318ef…` | `3ac1c851…` |
| `FNV_MSVC8_ROOT` | Visual C++ 2005 SP1 (the Windows SDK for Vista, February 2007) | 14.00.50727.762 | 1 | `6.1.6000.16384.10.WindowsSDK_Vista_Feb2007Update_rtm.DVD.Rel.iso`, `f544c8ec…` | `53f5254e…` |

The link uses `link.exe` 9.00.30729.01 from the SP1 folder, with the original's options (`/SUBSYSTEM:WINDOWS
/BASE:0x400000 /FIXED:NO /DYNAMICBASE:NO /NXCOMPAT:NO /LARGEADDRESSAWARE:NO /ENTRY:WinMainCRTStartup /SAFESEH:NO
/INCREMENTAL:NO /OPT:REF /OPT:ICF /RELEASE /MANIFEST:NO`) and the SP1 runtime libraries `libcmt.lib`, `libcpmt.lib`,
`oldnames.lib`. The unit counts are the ones `setup.ps1` and `tools/toolchain_env.ps1` print.

### Your plain image

The Steam executable keeps its code section encrypted on disk; a stub decrypts it in memory at every launch, after
checking in with Steam. So the decomp's fingerprint check (16 SHA-256 probes over functions at fixed addresses in
`fnv_decomp/build/image_check.json`, of which 12 must match) fails on the installed file, and every tool here works
from a plain image: your own file with its code section replaced by what your running game holds once the stub has
finished. `tools/dump_image.py` makes it (step 3.3). The installed file failed 0 of 16 probes on the owner's machine
and the captured image passed 16 of 16 [unverified: plan.md, A0].

To run the original for comparison, the probe also makes `<image>_oep.exe` next to your image: the same file with the
header's entry point set to the real one (0x00ecc4db, the C runtime's `_WinMainCRTStartup`), because started outside
Steam the stub never hands over [unverified: findings section 14 for the stub's behaviour].

## 3. The steps

### 3.0 The folders the tools assume

The tools default to `C:\fnv-toolchain\` with `sp1\`, `rtm\`, `vc8\` (the compilers), `iso\`, `image\` (your plain
image), `obj\` (the built objects), `link\` (the link's outputs, the test runs' saves, backups and pictures) and
`image_diff\snapshot\` (the static checks' input), and your game at `E:\SteamLibrary\steamapps\common\Fallout New
Vegas`. Many tools take flags for these (`--image`, `--objs`, `--out-dir`, `--msvc-root`, `--game`, `--out`); some
paths are constants: the toolchain root and the image path in `tools/undefined_symbols.py`, which `tools/link.py` and
others import, the probe's `owner_saves`, `saves` and `shots` folders under `C:\fnv-toolchain\link\`, and the static
checks' snapshot folder. The simplest course is to use exactly these paths, and to pass `--game` to `dump_image.py`
and `launch_probe.py` when your game is installed elsewhere. Run every command from the repository's root folder:
several tools take relative default paths (`tools\out\...`). A fresh clone has no `tools\out\` (git ignores it); the
first tool that writes there (step 3.6) creates it.

### 3.1 Clone the decomp at the recorded commit, apply the patches

```powershell
powershell -File setup.ps1
```

It clones `https://github.com/momusdigital/fnv_decomp` into `fnv_decomp\` (the 50 latest commits of its default
branch) and lists which compiler variables are missing. Then pin the commit this kit was made against and apply the
patches on a branch of your own [unverified: these two commands were not run for this page; the patch file is, byte
for byte, the diff of the owner's clone's commit `269ce01`, whose parent is `87eb937`]:

```powershell
git -C fnv_decomp checkout -b fnv-spellcraft 87eb937
git -C fnv_decomp am ((Resolve-Path patches\*.patch).Path)
```

If `checkout` cannot find `87eb937`, upstream has moved more than 50 commits since: run `git -C fnv_decomp fetch
--unshallow` first. `git am` needs a committer name and e-mail; add `-c user.name="..." -c user.email="..."` after
`git` if the clone has none. Success: `git -C fnv_decomp log --oneline -2` shows the patch's commit on top of
`87eb937` (on the owner's clone: `269ce01`, "Call the API each IAT slot imports").

Why pin: the recipe (`build/units.json`) and the source change upstream, and every tool and count here was made
against this commit.

### 3.2 The compilers

```powershell
powershell -File tools\get_compilers.ps1
. .\tools\toolchain_env.ps1 -Persist
```

`get_compilers.ps1` downloads the three ISOs from `download.microsoft.com`, checks each against its pinned SHA-256
before opening it, and unpacks with 7-Zip and `msiexec /a` (an administrative install only extracts files; nothing
is installed). Success: for each tree it prints `digest … MATCHES fnv_decomp CI`. `toolchain_env.ps1` sets the three
variables for this shell and, with `-Persist`, as user variables for new ones. Each `cl.exe` then prints its version
banner as in the table above (checked on the owner's machine for this page).

### 3.3 Capture your plain image

Start the game through Steam and let it reach the main menu, then:

```powershell
python tools\dump_image.py
```

It only reads: it waits for the running `FalloutNV.exe` whose image is your installed file, reads the 16 fingerprint
probes from the process until at least 12 match (proof that the stub has decrypted the code), splices the code
section into a copy of your file at `C:\fnv-toolchain\image\FalloutNV_1.4.0.525_plain.exe` (`--out` for another
place outside the repository), and re-runs the fingerprint check on the copy. Success: exit code 0. (2: no process
in time, a relocated image, unreadable memory, or the copy still fails the check; 1: an argument or environment
error.) Quit the game.

A first check of image and compilers together:

```powershell
python fnv_decomp\tools\build_and_match.py --image C:\fnv-toolchain\image\FalloutNV_1.4.0.525_plain.exe --only miscstats
```

Success: every function of `miscstats` matches (5 of 5, 496 bytes on the owner's machine [unverified: plan.md, A0]).

### 3.4 Build and match every unit

```powershell
New-Item -ItemType Directory -Force C:\fnv-toolchain\results | Out-Null
python fnv_decomp\tools\build_and_match.py --image C:\fnv-toolchain\image\FalloutNV_1.4.0.525_plain.exe --out C:\fnv-toolchain\results\full.json
```

The first line matters: the matcher writes `--out` at the very end without creating its folder. It compiles each
unit in a temporary folder, compares every listed function with your image and deletes the objects. Success: exit code 0; 2,988 units; functions 68,667 of 68,667; bytes 11,458,254 of 11,458,254; exception
tails 1,954 of 1,954; about 170 s with 8 jobs on a 16-thread machine [unverified: plan.md, A0: measured at `87eb937`
before patch 0001; with the patch its 14 units were matched again, and a full run on the patched tree is not
recorded].

### 3.5 Build the objects the link uses

```powershell
python tools\build_objs.py
```

The matcher's exact command for every unit, keeping each object in `C:\fnv-toolchain\obj\` with a manifest
`objs.json`. Success: every unit `ok` in the manifest; about 2 minutes [unverified: docs/link.md; plan.md, A1.4 says
130 s]. The objects come from the decomp's source alone, but they are the game's code rebuilt: never share them.

### 3.6 The inventory of the original's runtime code (A1.3)

```powershell
python tools\out_of_scope.py
```

It finds what your image holds beyond the decomp's functions: the C and C++ runtime (matched against the SP1
libraries byte for byte, relocations included), import thunks, NVAPI's and DirectInput's static code, exception
handling, initialisers. Output: `tools\out\out_of_scope.json`, names and addresses only. It reads Ghidra's function
list (`tools\out\ghidra_functions.json`, from `tools\ghidra\analyze_image.ps1`) when present and runs without it;
whether the inventory, and so the link, comes out the same without Ghidra was not tested [unverified]. Do not pass
`--doc`: it rewrites part of `docs/out_of_scope.md`.

### 3.7 The undefined-symbol survey (A1.4)

```powershell
python tools\undefined_symbols.py
```

It reads the objects, the runtime libraries, the import libraries and your image's tables, and classes every name the
objects reference that nothing defines. Output: `tools\out\undefined.json`. It needs step 3.6's inventory and stops
if that inventory does not match the libraries. `docs/link.md` lists this step as run once and says `link.py`
re-derives what it needs [unverified: docs/link.md].

### 3.8 Link

```powershell
python tools\link.py
```

Output: `C:\fnv-toolchain\link\FalloutNV_relink.exe` and its `.map`, with the edited objects, `globals.obj`,
`code.obj`, `aliases.obj`, `original.res` and generated import libraries beside it; the record
`tools\out\link.json` (names, addresses and counts only). How it works, in short: the decomp is checked by
address (each unit's map says which original address every name it uses stands for), but a linker binds names, and
the units disagree about names; `link.py` rewrites copies of the objects so that the linker's by-name resolution
lands where the original's code went, and fills the gaps from your image (`docs/link.md` explains each rule).

Success: about 2 minutes; `link.exe` exit code 0 and, in `tools\out\link.json` under `final`, `unresolved` 0,
`lnk2005` 0 [unverified: docs/link.md, "Measured"]. Before it links, `link.py` checks that `globals.obj` reproduces
your image byte for byte at the original addresses and stops otherwise; after it, it compares headers, imports, TLS
and the entry point with your image (`checks`).

### 3.9 Check the initialiser tables

```powershell
python tools\check_inittab.py
```

Every C and C++ initialiser runs before `WinMain`; an entry that points anywhere but at the start of a function is a
crash before the first frame. Success: exit code 0 and "0 entries that are not the start of a function"; on the
owner's link, 61,684 slots holding 17,741 C++ entries and 8 C entries [unverified: docs/link.md, "Checks"].

### 3.10 Run it

Run the rebuild through the probe, which takes care of your files (section 4):

```powershell
python tools\launch_probe.py --no-debugger --windowed --seconds 90 --shot 30 --shot 60
```

`--no-debugger` starts the game as a double-click does; `--windowed` sets `bFull Screen=0` for this run only, so the
pictures can be taken (`C:\fnv-toolchain\link\shots\`). The probe starts the executable from where it is, with your
game folder as the working directory (the game finds `Data\` and its DLLs there; nothing is copied into it). Success
on the owner's machine: Obsidian's logo at about 30 s, "PLEASE STAND BY" at 45 s, the title screen (Continue, New, Load,
Settings, Credits, Downloadable Content, Quit) at 60 s, the process alive at the end [unverified: docs/link.md, launch
42]. The run's record is `tools\out\launch.json`.

Without `--no-debugger` the probe runs the game under a minimal debugger and records the first unhandled exception
with its call chain; `--break`, `--trace`, `--dump` and `--watch` are for finding a fault (`docs/link.md`, "Launches").

**By hand.** You can double-click the rebuild, but then nothing of section 4 happens: its saves go to your real Saves
folder, it can change your INIs, and it needs the game folder as its working directory and Steam to accept it (the
probe sets `SteamAppId`). No run by hand is recorded [unverified]; if you do it, back up `Documents\My Games\FalloutNV`
and `%LOCALAPPDATA%\FalloutNV` first and point `sLocalSavePath` elsewhere yourself.

### 3.11 The play test (milestone 2)

```powershell
python tools\launch_probe.py --no-debugger --windowed --play tools\play\goodsprings_save.txt --seconds 330
python tools\launch_probe.py --no-debugger --windowed --play tools\play\load_save.txt --place-save C:\fnv-toolchain\link\saves\<the first run's time>\fnvrelink01.fos --seconds 240
```

The first script waits for the main menu, opens the console and starts a game with `coc Goodsprings`, takes the
pre-order and DLC message boxes, walks and looks around for about a minute, saves with `save fnvrelink01`, and quits
with `qqq`. The save lands in that run's own folder, `C:\fnv-toolchain\link\saves\<time>\fnvrelink01.fos`. The second
places that save in a new run's folder, opens Load from the main menu, loads it, walks for about 30 s and quits. Keys
go to the game only while its window is in front; a step fails rather than type into another window. The `--seconds`
values here are this page's estimate of the scripts' length plus margin [unverified: the values of launches 66-68 are
not recorded; W6's play runs use 330].

Success on the owner's machine: new game, boxes, walk, a 1.6 MB save and exit code 0; the save listed as "#0001
fnvrelink01" (level 1, Drifter), loaded to the saved view, exit code 0 [unverified: docs/link.md, launches 66-68]. To
compare with the original, run the same two scripts with `--exe C:\fnv-toolchain\image\FalloutNV_1.4.0.525_plain.exe`
(the probe makes and runs the `_oep` copy). On the owner's machine the original went through the same steps at the
same times, and loaded the rebuild's save to the same view [unverified: docs/link.md, launches 69-71].

## 4. Your files and your machine: the hazards, and what to do about each

A rebuilt executable is untested code with your game's rights: it can write your settings, your saves, and start
other programs. The probe was built so that a test leaves no trace. Each hazard below is one the project met.

### 4.1 Saves under a synced folder: the redirect, on by default

The game keeps its saves in `Documents\My Games\FalloutNV\Saves\`. Documents may be redirected into OneDrive, and
Steam Auto-Cloud syncs that Saves folder for this game; on the owner's machine both were true, with 72 saves of a
2025 playthrough [unverified: docs/link.md, "Launches"; runtime.md]. A test that saved there would put an untested
program's saves into both clouds.

So every probe run points the game's saves at a folder of the run's own. The game builds every save path as `My
Games\FalloutNV\` + `sLocalSavePath` + the name, by plain concatenation, creating only the last folder level
[unverified: docs/link.md, from the save functions at 0x00857370 and 0x0085f900]. For the run, the probe sets
`sLocalSavePath` in `Fallout.ini` and `FalloutPrefs.ini` to a relative path with `..\` steps to
`C:\fnv-toolchain\link\saves\<time>\`, clearing a read-only bit for the run and restoring it after; the game then never
opens your Saves folder, autosaves included, and its Load menu lists only the run's folder [unverified: docs/link.md,
launch 43 checked the listing]. It asks Windows where Documents is, so a redirected Documents folder is found. It
refuses a save folder whose path would be too long for the game. `--saves DIR` chooses the folder; `--place-save FILE`
copies a save into it first. This is the default because there is no safe way to test a rebuild against your real
Saves folder.

### 4.2 Steam's exit sync

Each time the game exits, whichever executable it was, Steam Auto-Cloud syncs the Saves folder: Steam's
`logs\cloud_log.txt` showed a sync seconds after every run on the owner's machine, reading all saves [unverified:
docs/image_diff/runtime.md, "The environment"]. It is harmless to the redirected saves, but a check of your folder
taken during the sync can see a passing state. The probe therefore notes the cloud log's length before the run, and
afterwards waits up to 5 s for that sync's last line (`[AppID 22380] YldWriteCacheDirectoryToFile`) before listing your
folders; on a mismatch it lists again 2 s later and logs both listings.

A side finding worth knowing: Steam's per-game cloud quota had already left 14 of the owner's saves without a cloud
copy ("over quota") before any test [unverified: runtime.md]. That is Steam's doing; look at your own cloud log if your
saves matter to you.

### 4.3 Your INIs and the other files the game writes

The game writes `Fallout.ini` and `FalloutPrefs.ini` (on exit), `RendererInfo.txt` (on every start, both executables),
its saves, and `%LOCALAPPDATA%\FalloutNV\plugins.txt`; its launcher writes the INIs too [unverified: docs/link.md,
"Launches"]. Before each run the probe copies `Documents\My Games\FalloutNV` (without Saves) and
`%LOCALAPPDATA%\FalloutNV` to `C:\fnv-toolchain\link\prefs_backup\<time>\`, and your Saves folder once to
`C:\fnv-toolchain\link\owner_saves\` (the copy is compared with the originals' digests, then kept in step by copying
only what changed). Its only edits for a run are `sLocalSavePath` and, with `--windowed`, `bFull Screen=0`.

### 4.4 The compatibility layer keyed on the executable's path

Windows keeps per-program compatibility settings in the registry key
`HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers`, one value per executable, named by the
executable's full path. On the owner's machine both test executables
(`C:\fnv-toolchain\link\FalloutNV_relink.exe` and the original's `_oep.exe`) carried `HIGHDPIAWARE` there and a copy of
the rebuild in another folder did not; how the entries got there is not recorded [unverified: runtime.md]. The layer
alone changed the window's client size (1934x1071 against 1920x1069), routed two user32 functions through
`apphelp.dll`, and changed a few dozen values in the game's data at the measured moments [unverified: runtime.md, the
A/B of "The environment"].

What to do: look before you compare, read-only:

```powershell
reg query "HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
```

Give both executables the same treatment, the layer on both or on neither, or a comparison measures Windows rather
than the rebuild. A link into another folder is another path and starts without an entry. The entries can be changed
in the executable's Properties, Compatibility tab, under the high-DPI settings [unverified: which option writes
`HIGHDPIAWARE`].

### 4.5 The executable's name and the graphics driver's profile

The rebuild is `FalloutNV_relink.exe` and the original runs as `FalloutNV_1.4.0.525_plain_oep.exe`; neither is called
`FalloutNV.exe` and neither sits in the game folder. Graphics drivers choose per-game profiles by the executable's file
name (NVIDIA's for `FalloutNV.exe`), so neither test executable gets the game's profile: both get the driver's defaults,
alike [not measured: runtime.md, worked example 1]. Both still load NVIDIA's `nvapi_impl.dll` and run the game's NVAPI
loader from the same place [unverified: runtime.md]. Never copy the rebuild into the game folder or name it
`FalloutNV.exe` there: it would replace your game's executable, and Steam would see a changed file.

### 4.6 Programs the game starts, and dialogs

The game can start its launcher, `FalloutNVLauncher.exe`; the rebuild did once, at milestone 1, before its hardware
check was fixed [unverified: docs/link.md, launch 11]. The probe refuses to start while a game process is running,
closes any program of the game folder that the run started and names it in its report, and turns off Windows' crash
and error dialogs for the run, so a crash ends the run instead of waiting for a click.

### 4.7 What the probe puts back and checks, and when to stop

After every run the probe puts back every file the run changed or deleted in those three folders, from the copies
made before (the run's versions go to `prefs_backup\<time>\after\` for a look), removes folders the run created, and
compares every file's size, modification time, attributes (read-only, hidden, system) and SHA-256 with the digests
taken before. If the probe is killed before it can do this, it leaves `prefs_backup\pending.json`, and the next run
refuses to start until you run:

```powershell
python tools\launch_probe.py --restore
```

The project's rule: a digest that differs after a run, an unexpected change to `Saves\steam_autocloud.vdf`, or a Steam
Cloud conflict dialog stops all launches until you have looked [unverified: docs/link.md, the manager's rule of
2026-11-03]. One mismatch on the owner's machine was such a passing state during Steam's exit sync, which the probe now
waits for (4.2) [unverified: runtime.md].

## 5. Verifying a rebuild

### 5.1 What the link checks itself

Steps 3.8 and 3.9: `globals.obj` against your image, the headers (subsystem, image base, DLL characteristics, versions,
alignments, stack and heap, linker version), the entry point, the imports per DLL, TLS and the initialiser tables.
Expected differences that are known: the rebuild imports 271 of the original's 280 functions; the 9 it lacks
(`kernel32` `CreateFileW` and `GlobalMemoryStatus`; `user32` `CallNextHookEx`, `EnumChildWindows`, `GetClassNameA`,
`GetWindowTextA`, `SetWindowsHookExA`, `UnhookWindowsHookEx`; `wsock32` #12) are called only by code neither program
reaches [unverified: docs/image_diff/pe.md, reach.md, reloc.md, bytes.md; `docs/link.md` still says 272, with a
`GetFullPathNameW` the current link no longer imports]. The rebuild has no `.bind` section (Steam's) and no `CONST`
section (NVAPI's 31 bytes of strings) [unverified: docs/link.md, "Checks"; pe.md, stage 1].

### 5.2 The static checks, from a snapshot

Eight independent checks compare one frozen copy of a rebuild with your image, each by its own method, and class every
difference: A extent or layout, B content, C identity (an address field reaches another storage), D empty or trapped,
E differs at run time, F reached by the original and missing from the rebuild; severity stop, debt or note
(`docs/image_diff/spec.md`). The checks apply nothing; their findings become link rules.

**Making a snapshot.** No tool makes it; it is a copy, read-only afterwards, so that every check compares the same
rebuild. Into `C:\fnv-toolchain\image_diff\snapshot\` go `FalloutNV_relink.exe`, `FalloutNV_relink.map`, `code.obj`,
`globals.obj` and `aliases.obj` from `C:\fnv-toolchain\link\`, and into its `tools_out\` the files `link.json`,
`link_globals_map.json`, `code_islands.json`, `rtti_worklist.json` and `out_of_scope.json` from `tools\out\`, plus a
`SNAPSHOT.txt`. That file is plain text; the owner's names the commit, the files and both SHA-256s:

```text
tools/link.py last changed in commit: cbecb92 (...)
sha256 relink: <64 hex digits of FalloutNV_relink.exe>
sha256 original C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe: <64 hex digits>
```

`tools/image_diff/pe.py` finds the two digests with a pattern (the key `sha256 relink` or `sha256 original`, then on
the same line `: ` and 64 lowercase hex digits) and refuses to run when a file's SHA-256 differs; `reloc.py` reads the
commit after `last changed in commit: `. Each of the other checks reads the file too; what each needs beyond these
lines was not checked [unverified].

`rtti_worklist.json` comes from a second link, made without the original's RTTI, and must be made before the normal
link, because both links write `tools\out\link_globals_map.json`, which `rtti_classes.py` reads to translate
addresses [unverified: the order is derived from the tools' defaults; the second command is `docs/link.md`'s]:

```powershell
python tools\link.py --no-original-rtti --out-dir C:\fnv-toolchain\link_nortti
python tools\rtti_classes.py --exe C:\fnv-toolchain\link_nortti\FalloutNV_relink.exe --out tools\out\rtti_worklist.json
python tools\link.py
```

**Running the checks** (each report's own commands; each writes `tools\out\image_diff_<method>.json`, names and
addresses only):

| check | commands | needs | time (owner's machine) |
|---|---|---|---|
| W1 reloc: both relocation tables | `python tools/image_diff/reloc.py` | standard library | 40 s |
| W2 symbols: declarations against the original's items | `python tools/image_diff/symbols.py` (`--ghidra ""` without W3's export) | the objects in `C:\fnv-toolchain\obj` | 45 s |
| W3 ghidra: two fresh Ghidra analyses | `python tools/image_diff/ghidra_run.py analyze relink`, the same with `original`, `... export relink`, `... export original`, `python tools/image_diff/ghidra_eh.py`, `python tools/image_diff/ghidra_compare.py gate`, then `compare` | Ghidra 12.1.4, JDK 21 | about 20 min per analysis, 5 min to compare |
| W4 linkrecords: the link's own records | `python tools/image_diff/linkrecords.py` | standard library | 45 s |
| W5 bytes: from the objects' side | `python tools/image_diff/bytes.py`, `python tools/image_diff/bytes_calls.py` | `bytes_calls.py` needs capstone 5.0.9 (`python -m pip install --user capstone`) | about 1 min |
| W6 runtime: both programs run to the same moments, and their saves | `python tools/image_diff/runtime.py run --image original\|relink --mode p1\|play\|owner --label <name>`, then `mask`, `compare`, `ab`; `python tools/image_diff/fos_diff.py A.fos B.fos` | runs the game through the probe, many times; the relink must be the snapshot's bytes at `C:\fnv-toolchain\link\` | 1 to 4 min per run |
| W7 pe: headers, exception tables, start-up order | `python tools/image_diff/pe.py` (`--stage 1` for the gate) | standard library; the optional cross-check `pe_crosscheck.py` needs pefile 2024.8.26 and capstone 5.0.7 in a virtual environment | about 30 s |
| W8 reach: what the original reaches and the rebuild does not | `python tools/image_diff/reach.py`, `python tools/image_diff/reach_records.py` | standard library; W3's export when present | about 1 min |

[unverified: every command, requirement and time in this table is from that check's own report, `docs/image_diff/<method>.md`.]

A compile step that lays the eight side by side (`tools/image_diff/compile.py`, into `docs/image_diff/compiled.md`)
is being written in another session [unverified: not merged at the time of writing].

### 5.3 The counts on the current snapshot

Each method counts in its own universe and units (an address, an item, a reference, a field), so a row is not
comparable with another row; compare a row with itself after a change. The "after rules" column is for the same
check run on a snapshot linked once the link rules now being written are in.

| check | items | A | B | C | D | E | F | OK | stops | after rules |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| W1 reloc | 148,580 | 1 | 1 | 1,304 | 485 | | 8,350 | 138,439 | 1,088 | |
| W2 symbols | 18,234 | 40 | 2 | 828 | 117 | | 335 | 16,912 | 17 | |
| W3 ghidra | 143,304 | 17 | 16 | 158 | 600 | 0 | 4,331 | 138,182 | 245 | |
| W4 linkrecords | 176,014 | 10 | 23 | 120 | 209 | | 9 | 175,643 | 55 | |
| W5 bytes | 173,131 | 1,119 | 7 | 1,396 | 218 | | 6,885 | 163,506 | 307 | |
| W6 runtime | 31,194 | 0 | | | 9 | 121 | | 31,064 | 13 | |
| W7 pe | 48,698 | 234 | 335 | 98 | 11 | | 134 | 47,886 | 55 | |
| W8 reach | 85,684 | 29 | 0 | 242 | 147 | | 122 | 85,144 | 32 | |

[unverified: each row from that check's report: reloc.md "Findings"; symbols.md "Stage 2"; ghidra.md "Stage 2"; the
results tables of linkrecords.md, bytes.md, pe.md and reach.md; runtime.md "Stage 2" (100 data items and 21 save
elements in E; its 13 stops are of the 100). Item totals for W2, W4 and W6 are the sums of their classes.] W1 counts
stops per function and item (its 818 TLS functions among them), which is why its number is so much larger.

### 5.4 The play sequence, and the comparison with the original

Step 3.11 is the milestone's own test. What to look at after each run: the exit code and the windows the probe
recorded (`tools\out\launch.json`), the pictures in `C:\fnv-toolchain\link\shots\` (named `<run start>_<seconds>s.png`,
or `<run start>_<seconds>s_<label>.png` for a play script's `shot <label>`), the save in the run's folder, and the
probe's verdict on your files. Run the original through the same scripts and
compare the moments (menu, Goodsprings, the boxes, the save, the exit); where a walk ends differs from run to run in
both programs, since frame timing and collisions are not the same [unverified: docs/link.md, "Compared with your
original"].

### 5.5 Saves

```powershell
python tools\image_diff\fos_diff.py A.fos B.fos
```

It reads two saves by the writer's own layout and compares their structure (header, plugin list, each global data
table by size, the change forms by type and flags, the form ID arrays, the size), never their bytes. Expect the
rebuild's saves to hold more changed forms than the original's (section 7); the original still loads them
[unverified: runtime.md, "Stage 3"; docs/link.md, launch 71].

## 6. The licence, in plain words

- The decomp's `LICENSE` grants no rights. This project does not redistribute the decomp; you clone it yourself from
  its authors.
- What this project distributes is its own work: the tools, the documents, patches (differences against the decomp's
  source) and scripts that only work with your own copy of the game.
- It never distributes the rebuilt executable, object files built from the decomp, your plain image or any byte of
  it, game data, saves or screenshots. Everything made from your copy stays on your machine, outside the repository
  (section 8). Please do the same: do not share what the steps produce.
- The decomp's authors accept only changes that keep every byte of the matched build; this project's engine changes
  will never do that, so they stay patches here. Reports of errors the matching cannot see are drafted in
  `docs/upstream/`.

This is the project's rule (`CLAUDE.md`, "Hard rules"), not legal advice.

## 7. Known limits

- **Not byte-identical** (milestone 3 not reached). Almost nothing sits at its original address, so anything that
  relies on addresses (NVSE and its plugins, tools or scripts with hard-coded addresses) will not work, and a
  modified rebuild cannot yet be told apart from the original by a byte comparison [unverified: docs/link.md,
  "Hazards", Layout; plan.md, milestone 3].
- **The debt** of section 1: code and data come from your image at each link.
- **One open crash.** One access violation while walking, in one of five runs without a debugger (launch 62), not seen
  since; no faulting address was recorded [unverified: docs/link.md, "Hazards"].
- **Faults the static checks found and the link does not fix yet** (stops; a link-rules session is turning them into
  rules):
  - *the per-thread variables*: 21 of the 30 thread-local variables the matched code uses have several copies in the rebuild, so
    a value one unit sets is not the value another reads [unverified: pe.md, reloc.md rule 1]. Its visible effect: the
    rebuild's saves record changes the original refuses to record, 390 more change forms on a load-and-save of one
    save, 2,071 in a fresh Goodsprings save [unverified: runtime.md, "Where the changed forms part"]. Your test saves
    will be larger than the original's;
  - *vftables shorter than the original's, stored by verified code*: `hkpBvTreeStreamAgent`'s destructor stores the
    decomp's own array, whose first 4 slots agree with the original's 14 (73 times in one play, no fault), and a
    constructor of `bhkMultiSphereShape` stores arrays of 1 to 3 slots where the original's vftables have 56 (no
    launch has met it) [unverified: reach.md; symbols.md; ghidra.md; runtime.md];
  - *vftables without their RTTI locator*: 205 to 210 vftables (the count depends on the check) that the decomp
    declares as plain data have 0 or another item's pointer where the original has a locator, so `dynamic_cast` or
    `typeid` on such an object reads a null or a wrong class [unverified: bytes.md; reloc.md rule 5; ghidra.md];
  - *NVIDIA's NVAPI table*: every NvAPI call after the first reaches the stub and gets a status back instead of the
    driver's function [unverified: runtime.md, worked example 1];
  - *shader and lighting constant blocks* the decomp declares smaller than the code uses, read and written past their
    end in 21 functions [unverified: reach.md];
  - *four source errors of the decomp* (`docs/upstream/`): a string hash calling `_tolower`; a dialogue line's perk
    reference that the rebuild resolves to NULL (derived from the linked bytes, not seen in play); path bounds starting
    at 0.0 instead of -FLT_MAX; 29 SpeedTree handlers catching private exception classes.
- **Not in the rebuild**: 2,860 functions the decomp lists; the original cannot reach 2,799 of them either, and of the
  61 it can, 25 are present under another name and 36 are missing [unverified: reach.md, stage 1].
- **Start-up and threads**: the C++ library's own initialisers run in another order than the original's, and every
  thread copies a 106,560-byte thread-local template where the original's copies 708 bytes [unverified: pe.md].
- **One machine, one setup**: Windows 11, an NVIDIA GeForce RTX 3080 [unverified: docs/link.md, launch 12], the Steam
  build with the owner's installed plugins. Untested: the GOG build, other graphics cards, other Windows versions, any
  machine but the owner's.
- **The paths** of section 3.0 are partly hard-coded.
- **No single script** runs the steps, and running the rebuild by hand is untested (3.10).

## 8. Where everything lands

| what | where | holds bytes of the game |
|---|---|---|
| your plain image and its `_oep` copy | `C:\fnv-toolchain\image\` | yes |
| the compilers and their ISOs | `C:\fnv-toolchain\{sp1,rtm,vc8,iso}\` | no (Microsoft's) |
| the matcher's results (`--out`) | `C:\fnv-toolchain\results\` | no: addresses and counts |
| the built objects | `C:\fnv-toolchain\obj\` | the game's code, rebuilt from the decomp |
| the rebuild, its map, the edited objects, `globals.obj`, `code.obj`, `aliases.obj`, `original.res`, import libraries | `C:\fnv-toolchain\link\` (and `link_nortti\` for the work list's link) | yes |
| test saves; backups of your settings and saves; pictures | `C:\fnv-toolchain\link\{saves,prefs_backup,owner_saves,shots}\` | saves and screenshots of the game |
| the static checks' snapshot, run dumps, Ghidra projects | `C:\fnv-toolchain\image_diff\`, `C:\fnv-toolchain\ghidra_relink\` | yes |
| records of the tools: `link.json`, `code_islands.json`, `link_globals_map.json`, `link_rtti.json`, `out_of_scope.json`, `undefined.json`, `launch.json`, `image_diff_*.json` | `tools\out\` (ignored by git) | no: names, addresses and counts only |

Before you commit anything to a fork, check that nothing of the game is tracked; the project runs this before every
commit, and it must print nothing (the first form in Git Bash, the second in PowerShell):

```bash
git ls-files | grep -iE '\.(exe|obj|pdb|esm|esp|bsa|fos|png|jpg|bmp|ini)$'
```

```powershell
git ls-files | Select-String -Pattern '\.(exe|obj|pdb|esm|esp|bsa|fos|png|jpg|bmp|ini)$'
```
