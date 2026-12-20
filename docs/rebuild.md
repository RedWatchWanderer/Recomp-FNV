# Rebuilding Fallout: New Vegas from the decomp (the kit, draft)

> **Draft for milestone 4 ("shareable"), not yet reviewed by the owner.** It describes how someone with their own
> legal copy of the game repeats this project's rebuild: from the decompilation's sources, through the project's link
> recipe, to an executable that boots and plays. It is written for a reader who has never seen this repository. It
> was followed twice from scratch, by the kit trial of 2026-11-04 (`docs/kit_trial_2026-11-04.md`) and, after
> milestone 3, by the re-trial of 2026-11-05 (`docs/kit_trial_2026-11-05.md`), and corrected from what each found.

**How to read the marks.** A statement with no mark was checked for this revision: read in the code, the `--help` or
the files named, measured in the project's snapshot, seen in a tool's version banner, or measured by the kit trials,
which ran every step of section 3 from a fresh clone in another folder of the project's machine (the first trial on
another drive, the re-trial on the drive of the Documents folder). "The kit trial" is the first; "the re-trial" the
second. `[unverified: <where>]` marks a statement taken from that document, or from earlier runs, and not re-checked.
`[not measured]` marks something its source says nobody measured.

## 0. Where this stands

> **Rebased 2026-12-20 onto upstream `091be58e`** (2026-12-10; `docs/rebase_091be58e.md`). The relink from that tree is
> byte-identical again: its whole-image checkpoint is milestone 3's `8dcc6278...`, equal to the plain image. The steps
> below name the new commit, the new counts and the new checkpoints of steps 6 and 7. Their times, and the launches and
> kit trials this section cites, were measured on the old base `87eb937`: no launch and no kit trial has been run on the
> rebased tree yet.

| | |
|---|---|
| Works | The rebuild links with no unresolved symbol. It boots to the main menu, starts a new game in Goodsprings, walks among the town's actors, saves, quits with exit code 0, and loads that save after a relaunch, all without a debugger (launches 42-73 of `docs/link.md`, and the kit trial below); milestone 3's relink did the same at every stage, byte-identical to your executable but for the listed differences by its end (launches 107 to 126, the last three on the final relink: the boot, the play with its save, and that save loaded); after link rules 1-7 the same sequence again, and five more walks (launches 77-93 of `docs/link.md`). The runtime check repeated a new game with a save, and the load and save of an existing save, under the probe [unverified: `docs/image_diff/runtime.md`]. The kit trial, following this document from a fresh clone, rebuilt the project's current relink byte for byte apart from the link's time stamp, and booted it, played the Goodsprings test, saved, and loaded that save, each run ending with exit code 0 and your files as they were; without Ghidra it rebuilt another relink, which booted, played and saved the same way (section 3, step 6). The re-trial, after milestone 3, followed it from a fresh clone again, with Ghidra installed by `tools/get_ghidra.ps1`: every checkpoint of steps 6 and 7 came out the project's, the whole-image checkpoint equal for its relink and your image in each of three links, and that relink booted, played the Goodsprings test, saved and loaded that save (launches 127 to 129 of `docs/link.md`), each run ending with exit code 0 and your files as they were; section 5's four checks on it gave milestone 3's numbers, item for item. |
| Does not work yet | The rebuild is byte-identical to your executable but for the listed differences (milestone 3, done 2026-11-05: section 3, step 7, whose checkpoint comes out equal for both files). Each has its cause: Steam's wrapper (its `.bind` section and signature, its header fields, the bytes 0x40..0x120 it rewrote), Windows' resource updater (its rewrite of SizeOfInitializedData), the link's own stamps (time stamps, checksum, the PDB's GUID and age), and `.reloc`'s size, link.exe's estimate (section 7). So anything that relies on addresses meets the original's layout, but no plugin (NVSE or another) has been run on the relink yet. One crash while walking in five runs without a debugger (launch 62), not seen in 12 walks since link rules 1 and 2 (section 7). The snapshot's relink wrote extra change records into every save and had seven casts testing the wrong class; link rules 1 and 3 fixed both (section 7). Part of the program still comes from your own executable at link time (the debt, section 1). |
| For whom | Someone with Fallout: New Vegas 1.4.0.525 on Windows who wants the plain game rebuilt from source, to study the engine or to build changes on. Not for playing. Nothing here changes the game yet: spellcasting (Track B) comes later, as patches on top of this. |

## 1. What you get, and what you do not get

**You get** this repository's own work, and only that:

- the tools: `tools/*.py`, `tools/*.ps1`, `tools/image_diff/`, `setup.ps1`;
- the source patches against the decomp: `patches/*.patch`;
- the play scripts that drive the game for a test: `tools/play/*.txt`;
- these documents, and drafts of reports to the decomp's authors (`docs/upstream/`).

**You do not get** any byte of the game. There is no executable, no object file built from the decomp, no game
data, and no `globals.obj`, `code.obj` or `.res`. You make every one of those yourself, from your own copy. They are
written outside the repository (under the toolchain root, `C:\fnv-toolchain\` unless you set `FNV_TOOLCHAIN`,
section 3) and must never be shared. `tools/link.py`
refuses an output folder inside the repository, and `tools/dump_image.py` refuses to write inside it.

**What your link copies from your own executable.** The decomp does not yet provide everything a whole program needs.
At link time `tools/link.py` takes the rest from your plain image and writes it into generated objects: `code.obj` and
`globals.obj`, and since milestone 3 `imports.obj` (the import table) and `rsrc.obj` (your image's 17 resources,
rebuilt). This is "the debt"; each row is a place where source should one day replace your bytes. The re-trial
counted the `code.obj` rows in its own link's `tools/out/code_islands.json` (milestone 3's link, the project's file
byte for byte): the items and bytes of the first seven rows, the two rows of unlisted game code by their sum (91
items, 4,127 bytes) and the two exception-handling rows by theirs (1,074 items, 17,104 bytes), the initialiser table's
17,728 entries and no thunks; its link record gave the import table's row. The splits of those sums, the table's slots, and the rest are
[unverified: `docs/link.md`, "The debt" and the link options]:

| what | where | count | bytes |
|---|---|---:|---:|
| unlisted game functions (92 and 4,194 before milestone 3's stage 3b1, which gave 4 to the objects whose verified code holds them; 89 and 4,250 before the switch to the redone Ghidra analysis) | `code.obj` | 88 | 4,124 |
| unlisted game functions nothing references, kept for byte identity (three 1-byte functions) | `code.obj` | 3 | 3 |
| NVAPI's loader (since stage 3b2 its 358 stubs are generated, none of your bytes: 4 items and 172 bytes before) | `code.obj` | 1 | 154 |
| dynamic initialisers no unit lists | `code.obj` | 534 | 51,682 |
| atexit destructors they register (14,709 bytes before stage 3b1) | `code.obj` | 286 | 14,636 |
| exception-handling pieces of those | `code.obj` | 476 | 7,262 |
| exception-handling tails of listed functions whose compiled version differs (604 and 9,902 before stage 3b1) | `code.obj` | 598 | 9,842 |
| the C++ initialiser table (51,142 slots between the original's `__xc_a` and `__xc_z`) | `code.obj` | 17,725 entries, and the runtime's 3 by name | |
| runtime-name thunks (none since stage 3b2, which links the runtime's own members: 14 and 70 bytes before) | `code.obj` | 0 | 0 |
| the import table: the DLLs' names, the imported names and ordinals and their orders, read from your image; the hints from your import libraries (204), the DLLs' export name tables (44) or your image's record (8) | `imports.obj` | 17 DLLs, 280 imports | 5,140 (names) |
| data no object defines | `globals.obj` | 36,715 names | about 0.5 MB in all |
| data added for the link (the original's vftables, exception tables, throw infos, literals' targets, constants, item tails, RTTI records objects define with other bytes) | `globals.obj` | 6,145 names | |
| writable variables in the original's layout (6,390 in `.bss`, zeros, none of your bytes) and 486 statics | `globals.obj` | 6,881 names | |
| aliases at a short vftable, given the original's bytes | `globals.obj` | 1,081 names | |
| external COMDAT variables in the original's layout (36 zeros, 1 with your bytes), and 5 vftables the decomp declares as plain data | `globals.obj` | 37 + 5 names | 16 + 124 |
| the original's RTTI records of every placed class (2,182 locators, 2,015 hierarchies and base-class arrays, 2,389 base descriptors) and 1,850 type descriptors | `globals.obj` | 8,601 records | about 180 KB |
| your executable's 17 resources, rebuilt (the manifest with them); since milestone 3's stage 3e laid out by `rsrc.obj` as Windows' resource updater laid out the original's | `rsrc.obj` (`original.res` before stage 3e) | 17 | |

Several counts in this table are older than the snapshot the static checks compared, whose own link record says 8,615
RTTI records (2,187 locators, 2,018 hierarchies, 2,018 base class arrays, 2,392 base descriptors), 1,853 copied
descriptors, 1,444 aliases at a short vftable and 51,142 initialiser slots [unverified:
`docs/image_diff/linkrecords.md`, "Where the snapshot differs"]. On that snapshot `code.obj` places 1,384 islands,
87,977 bytes of code, and `globals.obj` 3,454 islands, 1.85 MB [unverified: `docs/image_diff/bytes.md`, stages 1 and
2]. Link rules 1-7 moved some of these counts again: rule 1 puts the original's 708-byte thread-local template in
`globals.obj`, rule 2 makes `globals.obj`'s copies the single owners of 2,925 vftables (most of them copies already),
each beginning at its locator slot, and rules 4, 6 and 7 add whole items and the original's read-only bytes; after
them `globals.obj` held 737,610 bytes of your image in 2,033 islands, and milestone 3 moved its rows once more
(`docs/link.md`, "The debt", has them all as they stand). The relink this document makes today (milestone 3's) places
1,382 islands of 1,986 items, 87,703 bytes, in a `code.obj` of 1,885,052 bytes beside a `globals.obj` of 7,436,990
bytes, symbol tables included, and `globals.obj` holds 732,375 bytes of your image (the re-trial's links, each
generated object the project's byte for byte; `tools/out/link.json`, `globals`).

## 2. Prerequisites

| what | exact version | how this project got it |
|---|---|---|
| Windows | tested on Windows 11 Home (build 26300) only | |
| the game | Fallout: New Vegas PC **1.4.0.525**, Steam (app 22380). A GOG copy was not tested: `docs/plan.md` names a GOG executable as an alternative to the capture, and nobody has checked one against the fingerprint check [unverified] | Steam |
| Python | **3.10 or newer**, standard library: upstream's tools need 3.10 since its November changes, and the rebase ran every step on 3.10 (the kit trials, on the old base, ran on 3.8.2). `setup.ps1` checks for 3.10 or later | |
| git | any recent (2.41 on the project's machine) | |
| 7-Zip | at `C:\Program Files\7-Zip\7z.exe`: `tools/get_compilers.ps1` and `tools/get_ghidra.ps1` use that path | |
| Visual C++ 2008 Express **SP1** | `cl` 15.00.30729.01, builds 2,714 units | `tools/get_compilers.ps1` |
| Visual C++ 2008 Express **RTM** | `cl` 15.00.21022.08, builds 274 units | `tools/get_compilers.ps1` |
| Visual C++ 2005 **SP1** (from the Feb 2007 Vista SDK) | `cl` 14.00.50727.762, builds 1 unit | `tools/get_compilers.ps1` |
| the decomp | `momusdigital/fnv_decomp` at upstream **`091be58e`** (2026-12-10), with this project's `patches/` applied (until 2026-12-20: `87eb937`, 2026-11-02) | `setup.ps1` |
| your plain executable | made from your running game; for the Steam 1.4.0.525 it is 16,549,704 bytes with SHA-256 `826949ea2e94e5c7f02f47cd1fdb7edf305ac1c55d02119d64b543ecb486e672` (the project's capture and the kit trial's were this file) | `tools/dump_image.py` |
| Ghidra | **required to rebuild the project's relink** (step 6): 12.1.4 with a portable Temurin JDK 21.0.13 | `tools/get_ghidra.ps1`: two zips from GitHub (570 MB and 205 MB), each checked against a pinned SHA-256, unpacked into `%USERPROFILE%`, or into `-HomeDir`, which it makes when missing; `-Downloads` (by default `%USERPROFILE%\Downloads\_ghidra_dl`) keeps the zips. The re-trial ran it with both folders under its own root, since the defaults held the project's installation (60 s): the two trees came out the project's installation file for file. It also writes `tools\ghidra_env.ps1`, which is per machine and not in the repository; with Ghidra installed another way, write that file yourself (below). Used by `tools/ghidra/analyze_image.ps1`, which writes the function list `tools/out_of_scope.py` reads (`tools/out/ghidra_functions.json`), and by the Ghidra check of section 5 (three other checks read its export when present). The first analysis with a newly unpacked JDK raises Windows Firewall's prompt (section 4) |
| disk | about 8 GB under the toolchain root: the ISOs 2.8 GB and the unpacking scratch `work\` 2.5 GB (both can go once the digests match), the three compilers 0.75 GB, Ghidra's project 0.4 GB, your image, the objects, the links and the checks' snapshot 0.5 GB, and the probe's copy of your Saves folder (516 MB on the trials' machine); the clone with the decomp 0.5 GB beside it. Ghidra and its JDK take 1.25 GB more, in `%USERPROFILE%` unless you pass `-HomeDir`, and their zips 0.78 GB, which can go once the install is checked | the kit trials' roots |

The unit counts are the ones `setup.ps1` and `tools/toolchain_env.ps1` print; the three `cl` versions and `link.exe`
9.00.30729.01 were read from the tools' banners, on the project's machine and on the kit trial's own trees.

**`tools\ghidra_env.ps1` by hand.** `tools/get_ghidra.ps1` writes it; with Ghidra 12.1.4 and a JDK 21 installed
another way, write these three lines into it, your own folders in place of the project's (the kit trial copied the
project's file; the re-trial's was written by `tools/get_ghidra.ps1`). Without it, `analyze_image.ps1` stops at once
and names the script:

```
$env:JAVA_HOME = 'C:\Users\<you>\jdk-21'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
$env:GHIDRA_HOME = 'C:\Users\<you>\ghidra_12.1.4_PUBLIC'
```

**The compilers.** `tools/get_compilers.ps1` downloads Microsoft's three ISOs from Microsoft's servers: 785 MB,
938 MB and 1.24 GB (749, 895 and 1,180 MiB; about 55 s at the trials' 50 MB/s). It checks each against the SHA-256
that the decomp pins in `fnv_decomp/.github/ci/compilers.sh`:

- SP1: `6d3b5eedfa461969c5d645871b53002d162a2e238486900d2fdf71774d53fb91`
- RTM: `632318ef0df5bad58fcb99852bd251243610e7a4d84213c45b4f693605a13ead`
- Feb 2007 SDK: `f544c8ec782921a64ffed4b41206aa3d6e16d0cf47c78a5bc26308ae0c2251ea`

It then unpacks them without installing anything: 7-Zip plus `msiexec /a`, an administrative install that only
extracts files. It checks the unpacked trees against the digests the decomp's CI pins, so a tree that passes is
exactly what CI builds with, and prints `MATCHES fnv_decomp CI` for each. On the project's machine and in both kit
trials all three trees reproduced CI's digests (`8d83bb2b...`, `3ac1c851...`, `53f5254e...`); along the way msiexec's
error 1308 came up, and was handled, for `vcredist_x86.exe` (SP1) and `vcredistmin_x86.exe` (RTM).

**How the decomp finds them.** `fnv_decomp/tools/msvc.py` reads three environment variables:

- `FNV_MSVC9_ROOT` for SP1, the default;
- `FNV_MSVC9_RTM_ROOT` for RTM;
- `FNV_MSVC8_ROOT` for VC 2005.

Each must point at a folder with `VC\bin\cl.exe` (and `VC\include`, `VC\lib`, `SDK\Include`, `SDK\Lib`). On Windows
it runs the compiler directly; elsewhere it runs it under Wine, in the prefix `FNV_MSVC9_PREFIX` (`FNV_MSVC8_PREFIX` for
VC 2005). Set the variables with `. tools\toolchain_env.ps1`, which also sets `FNV_TOOLCHAIN` (section 3); in a
PowerShell you opened yourself, run `Set-ExecutionPolicy -Scope Process Bypass` first (section 4); without it the
dot-source stops with "running scripts is disabled on this system" (the re-trial, in a fresh PowerShell under this
machine's own policy). Both kit trials dot-sourced it in every PowerShell command that built anything. `-Persist`
stores the four variables for your user, and a program started before you stored them does not see them, so open a
new terminal, or dot-source the script in the one you use [unverified: the project's working notes; neither trial
stored them].

**Your plain executable.** The Steam build keeps its code section (`.text`) encrypted on disk. A stub in an extra
`.bind` section decrypts it in memory at each launch, after checking in with Steam. So the decomp's fingerprint
check (16 SHA-256 probes in `fnv_decomp/build/image_check.json`, 12 of which must match) fails on the installed file.
`tools/dump_image.py` makes the plain image the build needs, and only reads, never writes, the game folder and the
process:

1. It waits for your running game. Start it through Steam; the main menu is far enough.
2. It reads the 16 probes from the process until at least 12 match, which proves the stub has decrypted `.text`.
3. It copies the decrypted `.text` into a copy of your file, written outside the repository.
4. It re-runs the fingerprint check on the written file.

Exit 0 means the image was written and passes; 2 means it could not (no process in time, a relocated image, unreadable
memory, or a copy that still fails the check); 1 is an argument or environment error. The result is a copy of your own
game executable: keep it out of every repository and never share it. In the kit trial, with the game already at the
main menu, it took 2.3 s (0 of 16 probes on disk, 16 of 16 in memory), and the image was the project's, byte for
byte, with the SHA-256 above.

## 3. The steps

Each step gives the command, the time it took in the kit trial (the project's machine: 16 threads, an NVMe drive, a
50 MB/s line), and the re-trial's where it differed, and what success looks like. Paths are this project's defaults; pass your own where yours differ (your
game folder in particular). Run every command from the repository's root folder: several tools take relative default
paths (`tools/out/...`). A fresh clone has no `tools/out/` (git ignores it); the first tool that writes there creates
it.

**The toolchain root.** Every default path outside the repository (the compilers, your image, the objects, the link,
the probe's folders, the static checks' snapshot) lies under one folder: the environment variable `FNV_TOOLCHAIN` when
it is set, `C:\fnv-toolchain` when it is not (section 8). The steps below write the default. To use another root, set
the variable in the shell you run the tools from: `$env:FNV_TOOLCHAIN = 'D:\fnv-toolchain'` in PowerShell,
`set FNV_TOOLCHAIN=D:\fnv-toolchain` in cmd, `export FNV_TOOLCHAIN=D:/fnv-toolchain` in Git Bash. Dot-sourcing
`tools\toolchain_env.ps1 -Root D:\fnv-toolchain` sets it together with the three compiler variables, and `-Persist`
stores all four for your user. An option you pass still wins over the root (`--image`, `--objs`, `--out-dir`, `--exe`,
`--backup-dir` and the others). The usage lines that `--help` prints name the default root. The kit trial ran with its
root at `E:\fnv-kit-trial\toolchain`; a root on another drive than your Documents folder needs `--saves` in steps 8
and 9. The re-trial's root, `C:\fnv-kit-trial2\toolchain`, was on the Documents drive, and steps 8 and 9 ran there with
the probe's default save folder. A few commands below name `C:\fnv-toolchain` in paths that no tool reads from the
root (steps 5 and 7): under another root, write yours in those paths.

**PowerShell's execution policy.** Windows PowerShell runs no script under its default policy: "cannot be loaded
because running scripts is disabled on this system" (the trial's machine sets no policy, which is that default). So
every `powershell -File` below carries `-ExecutionPolicy Bypass`, which holds for that one run and stores nothing. To
dot-source `tools\toolchain_env.ps1` in a PowerShell you opened yourself, first run
`Set-ExecutionPolicy -Scope Process Bypass` in it: it lasts until you close that window. Change no other setting.

1. **Get the decomp** (11 s; 14 s in the re-trial).

   ```
   powershell -ExecutionPolicy Bypass -File setup.ps1
   git -C fnv_decomp checkout -b fnv-spellcraft/rebase-091be58e 091be58e
   ```

   `setup.ps1` clones `https://github.com/momusdigital/fnv_decomp` into `fnv_decomp\` (depth 50), checks for Python 3.10
   or later, reports the toolchain root and the compiler variables as `[OK]` or `[MISSING]`, and prints upstream's
   HEAD. The `git` command pins the commit this kit was made against. A depth-50 clone holds `091be58e` only while
   upstream is within 50 commits of it (two on 2026-11-04 and on 2026-11-05). If the checkout cannot find the commit,
   fetch the whole history first: `git -C fnv_decomp fetch --unshallow`.

2. **Get the compilers** (190 s, the downloads about 55 s of it; 202 s in the re-trial).

   ```
   powershell -ExecutionPolicy Bypass -File tools\get_compilers.ps1
   . tools\toolchain_env.ps1
   ```

   Success: the three trees under `C:\fnv-toolchain\{sp1,rtm,vc8}`, each reported `MATCHES fnv_decomp CI`, and
   `setup.ps1` run again shows all three `[OK]`. With `FNV_TOOLCHAIN` set, `get_compilers.ps1` unpacks under that root
   and `toolchain_env.ps1` takes it as its `-Root` (the re-trial's run). Dot-source `toolchain_env.ps1` in every
   PowerShell you build from, or add `-Persist` once to store the variables for your user [unverified: neither trial
   stored them]. The unpacking scratch `C:\fnv-toolchain\work` (2.5 GB) is not needed once the digests match.

3. **Capture your plain executable** (2.3 s). Start the game through Steam to the main menu, then:

   ```
   python tools/dump_image.py --game "<your game folder>/FalloutNV.exe"
   ```

   The default output is `C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe`; the tool makes the folder. Success:
   exit 0 and "IMAGE CHECK on the written file: 16 of 16 probes match -> OK". Then quit the game. **Checkpoint:** the
   image's SHA-256 is `826949ea2e94e5c7f02f47cd1fdb7edf305ac1c55d02119d64b543ecb486e672` for the Steam 1.4.0.525
   (section 2). This is the one run of your real game outside the probe, with your settings and saves; in the trial,
   with the game already at the main menu when the digests were taken, its exit changed only `FalloutPrefs.ini`'s
   time, nothing under `Saves`. The re-trial did not repeat the capture: it worked from a copy of the project's image,
   this file.

4. **Apply this project's patches** to the clone, on that branch:

   ```
   git -c user.name="<your name>" -c user.email="<your e-mail>" -C fnv_decomp am ../patches/0001-Call-the-API-each-IAT-slot-imports-12-imports-were-c.patch
   ```

   With `-C`, git reads that path from inside `fnv_decomp`, so `../patches/` is this repository's folder. `git am`
   records a committer; with no identity configured it stops with "Committer identity unknown" (exit 128) and applies
   nothing, and the two `-c` give it one for this command only. Today there is one patch: 12 imports the decomp called
   under another API's name, in 14 units and `build/units.json`. The branch then holds one commit on top of `091be58e`,
   whose tree is the project's (`17c852be1140...`, the tree of the project's clone's `83962616`). Never commit changes
   to `fnv_decomp` for your own features: keep them as patches (`CLAUDE.md`).

5. **Build and match every unit** (188 s; 179 s in the re-trial; the project's run 170 s). The matcher writes `--out` at
   the very end without creating its folder, so create the folder first. `build_and_match.py` is the decomp's own tool
   and reads no `FNV_TOOLCHAIN`: under another root, write yours in these three paths (the re-trial wrote
   `C:\fnv-kit-trial2\toolchain`):

   ```
   New-Item -ItemType Directory -Force C:\fnv-toolchain\results
   python fnv_decomp/tools/build_and_match.py --image C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe --out C:/fnv-toolchain/results/full.json
   ```

   Success: exit 0; 2,989 units ok, functions 68,667 of 68,667, bytes 11,458,254 of 11,458,254, exception-handling
   tails 1,954 of 1,954 (138,526 bytes; 418 through 686 names bound from the original, 0 conflicting). These are the
   rebase's numbers on `091be58e`, before and after the patch (its 15 compiled units checked one by one after it); on
   `87eb937` both kit trials gave the same counts with 525 through 1,001 names bound. A quick first check is `--only miscstats`: 5 of 5 functions, 496 of 496 bytes, in a second.

6. **Build the objects and the inventories for the link** (about 22 minutes, 17 of them Ghidra's; 26 minutes in the
   re-trial, 20 of them Ghidra's):

   ```
   python tools/build_objs.py
   powershell -ExecutionPolicy Bypass -File tools\get_ghidra.ps1
   powershell -ExecutionPolicy Bypass -File tools\ghidra\analyze_image.ps1
   python tools/out_of_scope.py
   python tools/eh_check.py
   python tools/out_of_scope.py
   python tools/undefined_symbols.py
   ```

   - `build_objs.py` writes the 2,989 objects to `C:\fnv-toolchain\obj` (137 s; 150 s in the re-trial). Each object
     records its own path in its `.debug$S` section, which never reaches the executable (since milestone 3's stage
     3c1 the link runs `/DEBUG`, and the PDB holds it): your objects differ from the project's there and in their time
     stamps, and in one name. `bsrandom.obj`, the one object with an anonymous namespace, carries a hash in that
     namespace's decorated name which the compiler makes for each compile; its one function, kept only so that the
     compiler emits the helpers it calls, is removed by the link (the re-trial's 2,988 objects against the project's,
     section by section and symbol by symbol).
   - `get_ghidra.ps1` installs Ghidra 12.1.4 and its JDK, once per machine, and writes `tools\ghidra_env.ps1`
     (section 2; 60 s in the re-trial). Skip it when Ghidra came another way and you wrote that file yourself.
   - `analyze_image.ps1` imports your image into a Ghidra project, `C:\fnv-toolchain\ghidra_v2`, analyses it in two
     headless runs with the Microsoft analyzers, and writes Ghidra's function list to `tools/out/ghidra_functions.json`
     (1,035 s on 12 cores, 986 s of it the analysis; 1,215 s in the re-trial, 1,168 s of it the analysis; 79,112
     functions). It needs `tools\ghidra_env.ps1` (section 2) and stops at once, naming `get_ghidra.ps1`, without it.
     Its first run with a newly unpacked JDK raises Windows Firewall's prompt for Java: a security question for you
     to answer yourself, since the analysis finishes either way. Answer it before steps 8 and 9, which need the game's
     window in front (section 4).
   - `out_of_scope.py` writes `tools/out/out_of_scope.json`: what your image holds besides the decomp's functions (the
     C and C++ runtime, matched byte for byte against the SP1 libraries; import thunks; NVAPI's and DirectInput's
     static code; exception handling; initialisers). It cuts the code no unit compiles at Ghidra's function starts
     (40 s; 42 s in the re-trial).
   - `eh_check.py` compiles the 470 units that own the parents of unlisted exception-handling code and records which
     pieces their objects already hold (32 s; 34 s); `out_of_scope.py`, run again, marks each piece by that. Without
     this pair the link comes out the same, but the inventory's records do not.
   - `undefined_symbols.py` writes `tools/out/undefined.json` (16 s; 32 s in the re-trial). It and `link.py` open the
     inventory and stop without it. Pass neither tool `--doc`: it rewrites part of a tracked document.

   **Checkpoints.** These files hold no byte of your game, and with the image of step 3 they come out the same for
   every reader: `tools/out/out_of_scope.json`
   `78472b1ce4ca5952d53c309130baf2fda903afecb575912da61eaf25b84b3be9`, `tools/out/eh_check.json`
   `3f3d30c7cac1bc86b3917698ab374072694d91e387d1c4ad6b0941be0971ae70` (the rebase's values on `091be58e`; on `87eb937`
   both kit trials gave `0b7e545d...` and `a5df44be...`). Ghidra's export is
   no checkpoint: a fresh analysis may differ in details that never reach the inventory. The trial's did, in one
   listed function's switch tables (`TickPlayer` at `0x0093e860`: 2 ranges of 22,971 bytes against 5 of 22,603, and 48
   more case labels), and its inventory was still the project's byte for byte; the re-trial's export came out the
   project's file byte for byte.

   **Without Ghidra**, `out_of_scope.py` runs without the function list, and you get another inventory and another
   link: in the trial, 54 pieces of unlisted code stayed merged with a neighbour, and the link placed 32 islands
   fewer, copied 572 more bytes of your image and named 14 more data items. That relink booted, played and saved
   through steps 8 and 9 like the project's (section 0), but none of the checkpoints here holds for it, and its
   relink gives step 7's other value.

7. **Link** (about 4 minutes: 236 to 256 s measured at milestone 3's stage 3f, link.exe 42 to 47 s of it, and 252 to
   258 s in the re-trial's three links, link.exe 45 s; 216 to 236 s at stage 3c1, 200 to 211 s at stage 3b2, 181 to
   195 s at stage 3b1, 135 s before milestone 3):

   ```
   python tools/link.py --game "<your game folder>"
   python tools/check_inittab.py
   ```

   Output: `C:\fnv-toolchain\link\FalloutNV_relink.exe` and its `.map`, plus the generated `globals.obj`,
   `code.obj`, `aliases.obj`, `imports.obj` and `rsrc.obj` (your bytes), all outside the repository. Since milestone
   3's stage 3c1 the link runs `/DEBUG`, as the original was linked, and also writes `FalloutNV_relink.pdb` there: the
   program database stays in the link folder, never in the repository. The executable's CodeView record names the
   original's PDB path, which `link.py` reads from your image's own record at link time (`/PDBALTPATH`).

   Since stage 3e, `rsrc.obj` holds your resources laid out the way Windows' resource updater laid out the original's
   section after its link; it replaces `original.res`. `stub.bin` is link.exe's own default stub, padded to the length
   that puts the PE header at your image's e_lfanew (0x120). `link.py` computes that length from a probe link in
   `stub_probe\`, and the file holds no byte of your image. After link.exe, `link.py` fills the resource section's
   slack as the updater did and recomputes the CheckSum.

   The out-dir's `rt\libcmt.lib` and `rt\libcpmt.lib` are link.py's edited extractions of your runtime members (your
   toolchain's code, copied out of your SP1 libraries at link time). Your own libraries follow them on the line, and
   the pulls from your libraries are measured per library path and must be 0 (`tools/out/link.json`, `final`,
   `library members loaded`).

   Before it runs link.exe, `link.py` checks that `globals.obj` reproduces your image byte for byte at the original
   addresses, and stops if not.

   The hints of the imports your toolchain has no import library for come from the DLLs' own export name tables, which
   `link.py` only reads: `binkw32.dll`, `libvorbisfile.dll` and `steam_api.dll` in your game folder (`--game "<your game
   folder>"`, as the command above passes it; its default is this project's), `d3dx9_38.dll` and `dinput8.dll` in
   Windows' 32-bit system folder (`--system-dlls`); it stops when one is missing, late in the link, with a message that
   names both options, unless `--hints-without-source`, which writes 0 for those hints and so gives another checkpoint.

   Success: link.exe exits 0 with **0 unresolved externals and 0 duplicate definitions** (`tools/out/link.json`,
   `final`: `unresolved` 0, `lnk2005` 0), and four warnings LNK4078 ("multiple sections found with different
   attributes"), all for `.fnvrm`. Since stage 3c1 the sections the kept set removes (`IMAGE_SCN_LNK_REMOVE`, alignment
   1) carry that name of their own, so link.exe meets them apart from the image's sections. Before stage 3c1 there were
   seven, one for each section name under which it met them (`.rdata`, `.data`, `.text`, `.bss`, `.xdata`, `.debug`)
   and one for `.tls`; before stage 3b2 eight, the eighth `.CRT`.

   Then `check_inittab.py` checks that every entry of the initialiser tables is the start of a function, and exits 0
   when all are. It prints `___xi_a..___xi_z: 8 slots, 8 entries`, `___xc_a..___xc_z: 51142 slots, 17728 entries`
   (the original's 17,728 entries) and `0 entries that are not the start of a function in .text`.
   `tools/out/link.json` also holds the link's own checks against your image: headers, entry point, imports, sections.
   The re-trial's held the values of `docs/link.md`, "Checks of the executable": the seven sections at the original's
   sizes (`.text` 12,440,971 bytes, `.rdata` 1,716,300, `.data` 977,564, `.tls` 709, `CONST` 31, `.rsrc` 834,184, and
   `.reloc` 745,156, link.exe's estimate), the entry point `_WinMainCRTStartup` at 0x00ecc4db, 280 imports from 17
   DLLs, the PE header at 0x120. Its whole record equals milestone 3's but for the link's own checksums and one name
   among the removed sections (step 6's `bsrandom.obj`).

   **Checkpoints.** `tools/out/code_islands.json`
   `003f4344adf5e65585d31068c591fb7856fbb5f55538be02a1f9fd55c8c685b7` (the rebase's, on `091be58e`; `75e3d977...` on
   `87eb937`), and the relink itself, by its whole-image
   checkpoint (milestone 3's stage 3f), the same command on the relink and on your plain image (under another root,
   write yours in the two paths):

   ```
   python tools/layout_diff.py --checkpoint C:/fnv-toolchain/link/FalloutNV_relink.exe C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe
   ```

   It prints one value per file. **The two must be equal, and equal the project's,
   `8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490`.** The command hashes each file up to the end of
   its base relocation directory, with the known differences set to zero, each found through the file's own headers
   (`docs/link.md`, "Checks of the executable", "Known differences, by file offset"): the bytes 0x40..0x120 and the
   header fields, section and signature of Steam's wrapper; SizeOfInitializedData, which Windows' resource updater
   rewrote after the original's link; the link's own time stamps, checksum and PDB GUID and age; `.reloc`'s size,
   link.exe's estimate. So your plain image gives the same value as a relink that differs from it by those alone, and a
   hash holds no byte of your game. The end of the base relocation directory is the one offset inside `.reloc` that both files'
   headers give (`.reloc`'s sizes are themselves known differences). Past it the command requires the rest of
   `.reloc` to be zeros and the file to reach `.reloc`'s raw end, and refuses otherwise, so every byte of the relink is
   hashed, zeroed as a listed difference, or checked to be zero. One flipped bit in the code, the PDB path or the
   relocation directory changes the value (tested on copies in memory).

   When the two values differ, the command prints every run that still differs, by file offset, size and what it is in
   the first file (a header field, a section). `link.py` prints the same as its last lines after every link and
   records it in `tools/out/link.json` (`checks`, `checkpoint`): a check, not a gate. The one cause the kit knows for a
   legitimate mismatch is the import hints (`docs/link.md`, step 9): `link.py` reads them from the export name tables
   of `steam_api.dll`, `libvorbisfile.dll` and `binkw32.dll` in your game folder and of `d3dx9_38.dll` and
   `dinput8.dll` in Windows' 32-bit system folder, so other copies of those DLLs (another build of the game, a replaced
   `steam_api.dll`) give other hints in `.rdata`'s import table, and another value against the same image, as
   `--hints-without-source` does.

   The stages before 3f were checked with a five-field checkpoint, which hashes the whole relink with the link's own
   fields zeroed: the header's time stamp and checksum (4 bytes each at `e_lfanew + 8` and `+ 88`, so 0x128 and 0x178
   since stage 3e's stub put e_lfanew at the original's 0x120: `0xf0` since stage 3c1b, `0xe0` for the stage 3b2 relink,
   `0x100` for stage 3a's, `0x108` before it), the debug directory's time stamp (4), and the CodeView record's GUID (16)
   and age (4), both found through the debug directory. `python tools/layout_diff.py --checkpoint-five <relink>` prints
   it; so does the one-line command step 7 gave until stage 3f (pasted into PowerShell as printed, it gave the re-trial
   the same value):

   ```
   python -c "import hashlib,struct,sys; b=bytearray(open(sys.argv[1],'rb').read()); p=struct.unpack_from('<I',b,0x3c)[0]; b[p+8:p+12]=b[p+88:p+92]=bytes(4); S=[struct.unpack_from('<8sIIII',b,p+24+struct.unpack_from('<H',b,p+20)[0]+40*i) for i in range(struct.unpack_from('<H',b,p+6)[0])]; o=lambda r:[x[4]+r-x[2] for x in S if x[2]<=r<x[2]+max(x[1],x[3])][0]; r,n=struct.unpack_from('<II',b,p+24+96+48); e=o(r); q=struct.unpack_from('<I',b,e+24)[0]; b[e+4:e+8]=bytes(4); b[q+4:q+24]=bytes(20); print(hashlib.sha256(b).hexdigest())" C:/fnv-toolchain/link/FalloutNV_relink.exe
   ```

   Which value you get tells you which relink you made:

   | the value | your relink |
   |---|---|
   | whole image `8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490`, equal to your image's | **the project's**: the checkpoint (milestone 3, stage 3f). The stage's relink, a second link of the same code and the link into the link folder gave it, with `code_islands.json` and the generated objects byte-identical (`globals.obj`, `code.obj`, `aliases.obj`, `imports.obj`, `rsrc.obj` and `stub.bin` also stage 3e's), and the link folder's relink booted, played, saved and loaded that save (launches 124 to 126 of `docs/link.md`). Stage 3e's relink gives it too: stage 3f changes no byte. So did the re-trial's three links, from a fresh clone: their generated objects stage 3f's byte for byte, the executables apart from each other in the link's own fields only (22 bytes in 4 runs: the two time stamps, the checksum, the GUID), and the first booted, played, saved and loaded that save (launches 127 to 129) |
   | five fields `23c1fa3bdeb144ba92c97eea09dbdaa92fea61f9a22f774a2e22ab86c411311b` | the project's relink by the five-field command, the stage 3e relink and stage 3f's (which changes no byte of it), and the re-trial's. Stage 3d's was `268391f62df8be3a3887fa576cf86a79ebd7e8274704d23279ae31e9e45c4d45`, stage 3c2's `b7b55a837f5e409eece990bfd6fb16b7412326636895bfca7481e2fe08a5a19c`, stage 3c1's `8dc71410fb993e16c1b95470c6d2d82ff8805785e2cba51bd1655049bf357653` and stage 3c1a's end `b4935dfbd18b965124e3615411323ba2cfe46bb947c1dd3ea551e570e53c08cf`. With the two-stamp command of the stages before: stage 3b2's was `bd358f91311a95ea6592740d46f0db97ada604ee08fdbc4ccb14b1326b647def`, stage 3b1's `97d47c4610bc616f016572ba8855d45203d7b494c0a8dabd458b4be1c497d8a8`, stage 3a's `38013e8561643f09d500ce0373591f761c5010d3d4416aafb211de0864b5d4c3`, before it `13786611ffda2ba5f65344d80bb74d03ec6e105260b17513a2adac55a5be1621` |
   | five fields `e65c79d1610367a81ffd4d2fa7e1aa9733ff4c47f8daa9adb87968622b7f9ba6` | the relink of step 6 without Ghidra, as the code stood before stage 3a (the kit trial's, with or without `eh_check.py`); not re-measured since: the stage's link gives that relink another value |
   | anything else | another inventory, other objects, another image, or other copies of the DLLs the hints are read from: compare the checkpoints of steps 3 and 6 first, then read the runs the command prints |

   Nothing else in the file depends on when or where you link: links of the same inputs on two drives, four hours apart,
   differed in the link's own fields only, and so did the re-trial's links against the project's. The map differs in
   its time stamp line and, when your objects sit in another folder, in the order of names that share an address (the
   re-trial's maps: equal to the project's as a multiset of lines, but that one).

8. **First run, through the probe** (129 s; 130 s in the re-trial). Before it, answer any Windows dialog that holds the
   screen (step 6's firewall prompt among them), since a play needs the game's window in front (section 4):

   ```
   python tools/launch_probe.py --no-debugger --windowed --seconds 120 --game "<your game folder>"
   ```

   It runs the relink from where it is, with your game folder as the working folder, and `SteamAppId=22380` set so
   that Steam's API starts. It protects your settings and saves (section 4). The run's own save folder,
   `C:\fnv-toolchain\link\saves\<time>\` by default, must be on the drive of your Documents folder, because the game
   appends it to `Documents\My Games\FalloutNV`: with a root on another drive the probe refuses before it makes
   anything, and you pass `--saves <a folder on that drive>` (the trial passed `--saves C:\fnv-kit-trial\saves\<run>`;
   the re-trial, its root on the Documents drive, passed none, and the probe took its default folder). It also refuses
   a `--game` folder without `FalloutNV.exe` (its default is this project's game folder). Success: the run ends with
   **"your files: as they were"**; the report names the game's window and says whether it was alive at the end. In the
   trial: alive at 120 s, the window in the foreground, 0 exceptions, both relinks. In the re-trial (launch 127): alive
   at 120 s, 0 exceptions, the window behind the firewall prompt of step 6, which still stood. On the project's machine
   the main menu showed at about 60 s [unverified: `docs/link.md`, launch 42].

   *Why not by double-click:* a double-click gives the relink your real Saves folder and INIs to write to, with
   nothing backed up or checked, and no `SteamAppId`. If you must, back up `Documents\My Games\FalloutNV` and
   `%LOCALAPPDATA%\FalloutNV` first, and point `sLocalSavePath` in both INIs at a scratch folder. No run by hand is
   recorded [unverified].

9. **The play test** (198 s; 202 s in the re-trial; milestone 2's sequence):

   ```
   python tools/launch_probe.py --no-debugger --windowed --seconds 330 --play tools/play/goodsprings_save.txt --game "<your game folder>"
   ```

   The script waits 64 s for the main menu, starts a new game in Goodsprings by `coc`, takes the DLC message boxes,
   walks for about 60 s among the town's actors, saves (`fnvrelink01`), and quits through the game's own `qqq`.
   Success: exit code 0, the save `fnvrelink01.fos` (about 1.5 MB) in the run's own folder, and "your files: as they
   were". In the trial, on both relinks: loaded at 94 s, the save written at 186 s, the game's own exit with code 0 at
   192 s; in the re-trial (launch 128) the same to the second, the save 1,548,648 bytes. While another window holds the
   focus the script stops at its first key, "Windows refused to bring the game to the front; nothing sent", and the
   run ends with your files put back (the re-trial's first launch 128, behind step 6's firewall prompt). Its pictures go
   to `C:\fnv-toolchain\link\shots\`, and may be black (section 4). The 330 s are the runtime check's limit for its own
   plays.

   `tools/play/load_save.txt` loads a save through the Load menu, plays 30 s and quits; `--place-save <file>` copies
   a save into the run's folder first. In the trial, the relink loaded its own step 9 save this way: exit 0 in 151 s,
   loaded by 102 s, the game's own exit with code 0; in the re-trial (launch 129) exit 0 in 152 s, loaded at 102 s,
   the game's own exit with code 0, the placed save unchanged. Run the same scripts on your own image for comparison:
   `--exe C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe`. The probe then runs a copy whose entry point skips the
   Steam stub, `<image>_oep.exe`, made once next to the image (section 5 makes it without a run); the trial did not
   run your image [unverified]. `--attach 60` starts without a debugger and attaches one at 60 s, which records where
   a failure happens.

## 4. The environment: what can bite, and what to do

**Never put the relink into the game folder under the game's name (`FalloutNV.exe`): it would replace your game's
executable.** The probe runs it from where it is, with the game folder as its working folder; nothing needs copying.

| hazard | what happens | what to do |
|---|---|---|
| **PowerShell's execution policy** | Windows PowerShell's default policy runs no script: `powershell -File <script>` and dot-sourcing stop with "running scripts is disabled on this system". The kit trial's machine had no policy set, and a fresh `powershell -File tools\toolchain_env.ps1` stopped so; only shells started with a bypass ran the scripts. In the re-trial a fresh PowerShell reported `Restricted`, ran every script of section 3 with `-ExecutionPolicy Bypass -File`, and dot-sourced `toolchain_env.ps1` only after the process-scope bypass. | `powershell -ExecutionPolicy Bypass -File ...` for each script (section 3 writes them so), and `Set-ExecutionPolicy -Scope Process Bypass` in a PowerShell window of your own before dot-sourcing: both last for that run or that window and store nothing. |
| **A compatibility layer keyed on the executable's path** | On the project's machine, Windows holds a `HIGHDPIAWARE` layer (`HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers`) for the relink's path in `C:\fnv-toolchain\link\`, for the original's `_oep.exe`, and for the installed game's own `FalloutNV.exe`; how the entries got there is not recorded. A relink at any other path has none and runs DPI-virtualised: a client size of 1934x1071 against 1920x1069, and `apphelp.dll` shims of `DestroyWindow` and `EnumDisplayDevicesA`, which changed 6 to 17 items of its writable data [unverified: `docs/image_diff/runtime.md`, "The environment"]. In the kit trial (its relinks under `E:\fnv-kit-trial\`) the window was 1934x1071 and the probe's pictures came out black, or with only their top-left quarter drawn; the boot and the plays were not affected. The re-trial's relink, under `C:\fnv-kit-trial2\`, the same: 1934x1071 at the start, pictures black or a quarter drawn. | Look before you compare, read-only: `reg query "HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"`. Give both programs the same treatment (both or neither); a link into another folder is another path. For pictures, give your relink the layer yourself: its file's Properties, Compatibility, the high-DPI setting. The probe reads the registry only for Steam's folder and changes no setting; what shows a play then is its record (the save written, the game's own exit code). |
| **The executable's name** | The relink runs as `FalloutNV_relink.exe` and the original as `FalloutNV_1.4.0.525_plain_oep.exe`; a graphics driver keeps its profile for the game under `FalloutNV.exe`, so neither gets it [not measured: `runtime.md` says the driver's profile is outside what it measured]. | Compare like with like: both programs get the same (default) profile this way. Never rename the relink to `FalloutNV.exe` inside the game folder (above). |
| **Steam Auto-Cloud's exit sync** | Each time the game exits, whichever program it was, Steam syncs `Documents\My Games\FalloutNV\Saves\*.fos`. It reads every save; in the project's runs it uploaded and downloaded nothing and wrote nothing to the folder [unverified: `runtime.md`]. Steam logs it in `<SteamPath>\logs\cloud_log.txt` (`SteamPath` in `HKCU\Software\Valve\Steam`): a sync opens with `Starting sync (up,AC Exit,)` and closes with `YldWriteCacheDirectoryToFile`. At about 1 MiB Steam renames the log to `cloud_log.previous.txt` and starts a new one, and a sync can begin in the old file and end in the new (it did at the kit trial's capture). | Keep test saves out of that folder (next row). Expect the folder to look different for a moment at each exit: the probe waits for the sync's closing line, at most 5 s, before checking it, and lists the folder again 2 s later on a mismatch. Search your cloud log for "over quota": those saves have no copy in Steam Cloud. On the project's machine, 14 of the owner's saves have been over the quota since the install; the kit trial's capture saw the same 14 and nothing uploaded or downloaded, and so did the re-trial's exit syncs. To check a sync by hand, read both logs. |
| **Saves in a synced folder** | Documents can be redirected into OneDrive (it is on the project's machine), so the Saves folder is synced by OneDrive as well as Steam [unverified: `docs/link.md`]. A rebuild with a bug could write anything there. | The probe's default: for each run, `sLocalSavePath` in `Fallout.ini` and `FalloutPrefs.ini` points at `C:\fnv-toolchain\link\saves\<time>\`, so the game never opens your Saves folder (the game builds save paths by plain concatenation [unverified: `docs/link.md`]). The probe asks Windows where Documents is, so a redirected Documents is found. It gives the folder as a path relative to `Documents\My Games\FalloutNV`, so the run's folder must be on the same drive: with a toolchain root elsewhere, pass `--saves <a folder on the Documents drive>`; the probe refuses otherwise, before it makes anything (the kit trial, its root on `E:` and Documents on `C:`). With the root on the Documents drive the default folder works (the re-trial's runs). One verified copy of your Saves folder is kept in `C:\fnv-toolchain\link\owner_saves\`. To test with one of your saves, `--place-save` copies it into the run's folder; never move it. |
| **Your INIs** | The game writes `Fallout.ini`, `FalloutPrefs.ini` and `RendererInfo.txt` in `Documents\My Games\FalloutNV`, and `plugins.txt` in `%LOCALAPPDATA%\FalloutNV` [unverified: `docs/link.md`]. The probe itself overrides `bFull Screen` (with `--windowed`) and `sLocalSavePath` for the run, and nothing else. A `Fallout.ini` kept read-only must stay read-only. | The probe backs up both folders per run (`C:\fnv-toolchain\link\prefs_backup\<time>\`), puts every changed file back, and keeps the run's versions under `after\`. Its digests include the read-only, hidden and system bits. In each run of both kit trials it put back `Fallout.ini`, `FalloutPrefs.ini` and `RendererInfo.txt`, equal to the backup. |
| **What the game writes in its own folder** | At each exit the game writes `ExitData.mhd` (0 bytes; in the decomp `.mhd` is the extension of the engine's memory-statistics outputs, `OutputMemStats.mhd` among them) into its working folder, your game folder, which the probe does not guard. The re-trial listed the game folder before and after its runs: that file's time was the only change. | Nothing to do: expect its time to move at every exit. |
| **A window that holds the focus** | The play scripts send keys with `SendInput`, which go to the foreground window, so before each key the probe makes the game's window the foreground window. While another program's window holds the focus Windows refuses, and the script stops at its first key with "Windows refused to bring the game to the front; nothing sent": the run ends with your files put back and no save. The first run of a newly unpacked program that opens a listening socket raises Windows Firewall's prompt ("Windows Security", from `PickerHost.exe`): in the re-trial step 6's first analysis raised it for the kit's new JDK, and while it stood the boot's window stayed behind it (launch 127) and the play failed at its first key (the first launch 128). | Answer the prompt yourself before steps 8 and 9 (a security question: the analysis finishes either way), close other dialogs, and keep off the keyboard and the mouse while a play runs. The probe's record (`tools/out/launch.json`, `play`) names the step that stopped. |
| **What the probe checks after a run** | It compares every file of those three folders with the digests taken before the run: size, time, attribute bits, SHA-256. It prints **"your files: as they were"** or "NOT as they were". On a mismatch it logs what the listing showed, lists again after 2 s, and logs that listing too if it still differs. If it is killed before that (a shell timeout), it leaves `prefs_backup\pending.json`, and the next run refuses to start. | Read the line at the end of every run. If it says NOT: stop, look at the logged listings, and compare by hand before anything else. The project's rule also stops on an unexpected change to `Saves\steam_autocloud.vdf` or a Steam Cloud conflict dialog [unverified: `docs/link.md`]. After a killed run: `python tools/launch_probe.py --restore`. A difference the second listing does not repeat is no change: in the re-trial's launch 128 one of the owner's saves read once with another SHA-256 (size, time and bits equal), and equal on the listing 2 s later and on three reads after it. The project's machine has flipped single bits before, in files and now in one read; a property of that machine, not of the kit. |
| **The Steam stub in your plain image** | Started directly, your plain image's `.bind` stub never hands over: nothing of the game runs [unverified: findings section 14]. | The probe runs `<image>_oep.exe`, a copy differing only in the header's entry point (`0x00ecc4db`, the runtime's real one). Outside the repository, made once. |
| **A debugger changes the run** | Under a debugger Windows gives the process its debug heap (unless `_NO_DEBUG_HEAP=1`, the probe's `--no-debug-heap`), timing changes, and an invalid handle raises an exception. The game asks `IsDebuggerPresent` only on fatal paths [unverified: `docs/link.md`, "Hazards"]. | Test without a debugger (`--no-debugger`), or attach late (`--attach 60`) to get a double-click's start-up and heap with the debugger's records. |
| **Programs the game starts** | The game can start its launcher (`FalloutNVLauncher.exe`), for example when its hardware check fails [unverified: `docs/link.md`, launch 11]. | The probe refuses to start while a game process runs, closes any program of the game folder that the run started and names it in the report, and turns off Windows' crash dialogs for the run. |

## 5. How to verify a rebuild

**Eight checks, one snapshot.** The project compares the relink with your executable item by item, in eight
independent checks, each by a different method (`docs/image_diff/spec.md`). All eight read one frozen snapshot,
`C:\fnv-toolchain\image_diff\snapshot\` (under your toolchain root), which no tool makes: it is a copy, read-only
afterwards. It holds:

- the relink, its map, `code.obj`, `globals.obj`, `aliases.obj` (from `C:\fnv-toolchain\link\`; milestone 3's snapshots
  also hold `imports.obj`, which no check of the re-trial missed);
- `tools_out\`: `link.json`, `link_globals_map.json`, `code_islands.json`, `rtti_worklist.json` and `out_of_scope.json`
  (from `tools/out/`);
- `SNAPSHOT.txt`, written by hand. The checks find three lines in it by pattern: `reloc.py`, `bytes.py`,
  `linkrecords.py`, `symbols.py`, `reach.py` and `runtime.py` read the commit after `last changed in commit: `;
  `pe.py`, `symbols.py`, `reach.py`, `runtime.py` and `ghidra_compare.py` read `sha256 relink: ` and
  `sha256 original <path>: `, each followed by 64 lowercase hex digits, and `pe.py` refuses to run when a file
  differs. These three lines are what the checks need (the kit trial's file held them among lines of free text, the
  re-trial's these three alone):

  ```
  tools/link.py last changed in commit: b3c3fdd
  sha256 relink: <the SHA-256 of the snapshot's FalloutNV_relink.exe>
  sha256 original C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe: <the SHA-256 of your plain image>
  ```

  The commit is `git log -1 --format=%h -- tools/link.py`.

`rtti_worklist.json` comes from a second link made without the original's RTTI, made before the normal link, because
both links write `tools/out/link_globals_map.json`, which `rtti_classes.py` reads. Under another root, write yours in
these paths (the kit trial ran the three on the code before milestone 3, 131 s, 12 s and 133 s):

```
python tools/link.py --no-original-rtti --out-dir C:/fnv-toolchain/link_nortti --game "<your game folder>"
python tools/rtti_classes.py --exe C:/fnv-toolchain/link_nortti/FalloutNV_relink.exe --out tools/out/rtti_worklist.json
python tools/link.py --game "<your game folder>"
```

**The list cannot be remade with today's `link.py`.** The first command stops, exit 1 after about 150 s, with
"link.py: src/bssystem/archive.obj #273 trimmed to [0, 16) is not the original's at 0x0111ce9c": `tools/link.py:6331`,
the check that a section trimmed to the original's item has that item's structure, part of milestone 3's data
placement, which the section fails with the decomp's own RTTI kept (the re-trial, twice at the same place). It also
leaves `tools/out/code_islands.json`, `link_globals_map.json` and `link_places.json` its own; the third command makes
them again. Milestone 3's snapshots carried the first snapshot's list from one to the next, so a reader who needs the
checks copies that list into `tools/out/rtti_worklist.json` as the re-trial did (the project's, from `snapshot_3f`)
and runs the third command. Making the RTTI-kept link work again is a follow-up.

The list the kit trial made differed in detail from the one in the project's snapshots, which came from an early
relink: the same 2,328 classes, 2,154 wrong declarations and 10 unreadable records, but 2,123 class records name other
relink addresses. W1, W4 and W8, which read it, came out with the project's numbers in that trial.

W7 also reads your image's `_oep.exe` (section 4), which the probe makes when it runs your image. Without such a run,
make it with the probe's own function (0.2 s in the re-trial, the copy the project's byte for byte):

```
python -c "import sys; sys.path.insert(0, 'tools'); import launch_probe as p; from pe_info import Image; i = p.TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'; print(p.real_entry_copy(i, Image(i), p.STEAM_REAL_ENTRY))"
```

Every item the checks look at gets a class:

| class | meaning |
|---|---|
| A | extent or layout |
| B | content |
| C | identity: an address reaches a different storage |
| D | empty or trapped |
| E | runtime: a different value at the same moment, or saves that differ |
| F | reach: the original reaches it, the relink does not have it |
| OK | the item matches |

Each finding also gets a severity: stop, debt (known) or note. Four checks read the snapshot, and two of them the
built objects too. The commands are at the top of each report; the times are the re-trial's, on milestone 3's relink
(the kit trial's in brackets):

| check | report | command | time |
|---|---|---|---|
| W1 relocations | `docs/image_diff/reloc.md` | `python tools/image_diff/reloc.py` | 32 s [31 s] |
| W2 declared sizes | `docs/image_diff/symbols.md` | `python tools/image_diff/symbols.py` (reads the objects; `--ghidra=` without W3's export: Windows PowerShell drops an empty `""`). **Stops on today's records**: `KeyError: 'text'` at `symbols.py:810`, since `link_globals_map.json` has islands of kind `text`, which its table of section names lacks; its update is a follow-up | stops after 16 s [24 s] |
| W4 the link's own records | `docs/image_diff/linkrecords.md` | `python tools/image_diff/linkrecords.py`. **Stops on today's records**: `KeyError: 'thunks'` at `linkrecords.py:1027`, since `code_islands.json`'s summary no longer counts the thunks (there are none since stage 3b2); its update is a follow-up | stops after 14 s [30 s] |
| W5 bytes from the objects' side | `docs/image_diff/bytes.md` | `python tools/image_diff/bytes.py`; `bytes_calls.py` for the evidence needs capstone 5.0.9 | 52 s [48 s] |

Three more need something besides the snapshot:

| check | report | command | time and needs |
|---|---|---|---|
| W3 a fresh Ghidra analysis | `docs/image_diff/ghidra.md` | `python tools/image_diff/ghidra_run.py analyze relink`, then `… original`, `… export relink`, `… export original`, `ghidra_eh.py`, `ghidra_compare.py compare` | about 20 min per analysis; Ghidra |
| W7 PE structure, exception and start-up tables | `docs/image_diff/pe.md` | `python tools/image_diff/pe.py` | 18 s [22 s]; your image's `_oep.exe` (above); the optional cross-check needs pefile 2024.8.26 and capstone 5.0.7 |
| W8 reachability | `docs/image_diff/reach.md` | `python tools/image_diff/reach.py`, then `reach_records.py`; `--coarse` for its second variant | 35 s and 14 s [32 s and 13 s], coarse 29 s; W3's export when present, else `tools/out/ghidra_functions.json`, step 6's (which its record still labels "A1.3") |

The two optional helpers name their own library versions: the project's machine has capstone 5.0.7, which W7's
cross-check names, and no pefile, so the re-trial ran neither `bytes_calls.py` (5.0.9) nor the cross-check.

The eighth, W6 runtime state and saves (`docs/image_diff/runtime.md`), runs the game through the probe. Its commands
are in that report's "Files and how to repeat it": runs of each program, then `runtime.py compare`; saves by
structure with `fos_diff.py`. Each check writes `tools/out/image_diff_<method>.json`, addresses and names only. The
kit trial ran W1, W2, W4, W5, W7 and W8 as these tables give them, on the code before milestone 3; the re-trial ran
W1, W5, W7 and W8 (both variants) on milestone 3's relink, and met W2 and W4's stops; W3, W6, `bytes_calls.py` and the
cross-check [unverified: from those checks' reports].

A compile step lays the eight checks side by side; its report, with the list of link rules, is
[`docs/image_diff/compiled.md`](image_diff/compiled.md) [unverified for its content: not re-checked for this
revision].

**The counts today** (each report on the snapshot of 2026-11-04, as it states them; the units differ between
methods, so compare a row only with itself). The "after rules" column is the same check run again on the final relink
of link rules 1-7 (`C:\fnv-toolchain\image_diff\snapshot_rules\`, taken 2026-11-04 04:59 with a `SNAPSHOT.txt` like
the first's): stop, debt, note and OK in the columns' order, counted over the JSONs that `compile.py` merged:

| check | what it counts | stop | debt | note | OK | after rules: stop, debt, note, OK |
|---|---|---:|---:|---:|---:|---|
| W1 reloc | 148,580 items (functions and data items) | 1,088 | 279 | 8,774 | 138,439 | 4, 279, 7,642, 140,651 |
| W2 symbols | the 18,152 addresses objects declare | 17 | 115 | 1,181 | 16,839 | 1, 115, 1,179, 16,857 |
| W3 ghidra | 143,304 items, by rule | 245 | 179 | 4,698 | 138,182 | 13, 180, 3,520, 139,797 |
| W4 linkrecords | 176,014 items | 55 | 209 | 107 | 175,643 | 33, 210, 114, 176,628 |
| W5 bytes | 173,131 items, one per original address | 307 | 12 | 9,306 | 163,506 | 6, 12, 6,948, 167,320 |
| W6 runtime | writable-data items at five moments, and save elements | 13 | 9 (import slots, class D) | 108 (87 data items, 21 save elements) | 31,064 | 0, 9, 19, 31,593 (p1 only) |
| W7 pe | 48,698 items | 55 | 10 | 747 | 47,886 | 3, 10, 711, 47,945 |
| W8 reach | 85,684 rows | 32 | 146 | 362 | 85,144 | 0, 146, 250, 85,288 |

Milestone 3 (2026-11-05) reran four of these checks at every stage, each on that stage's snapshot; on the final relink
(`C:\fnv-toolchain\image_diff\snapshot_3f`): W1 1, 270, 4,136, 144,739; W5 1, 0, 1,110, 171,744; W7 0, 0, 74, 49,276;
W8 0, 146, 82, 85,460 (coarse 0, 146, 85, 85,291): stop, debt, note, OK (`docs/link.md`, "Checks of the executable").
The re-trial ran the same four on its own relink and snapshot, with the project's work list (above), and got these
numbers item for item (W8 by address, kind, class and severity: 51 and 50 of its items carry another of their
address's names, a pick that varies between runs), W8 reading step 6's Ghidra export where milestone 3's read W3's.
W2, W3, W4 and W6 were not rerun after the link rules; W2 and W4 stop on today's records (above).

[unverified: each row from that check's report. Where a report gives stop and debt and not the notes, the notes here
are its findings minus the two: W1 8,774 (its "the rest"), W3 4,698, W7 747, W8 362. W2's row is over its 18,152
addresses, without its 82 interior slots, and leaves out that it rates 8,763 of its OK items as debt.]

The "after rules" column was measured for this revision: each check by its own command with the snapshot pointed at
`snapshot_rules` (the tools unchanged). W2 again without its 82 interior slots (73 OK, 9 notes, as before). W3 is a
new Ghidra analysis of the final relink, in a project of its own, compared with W3's published analysis of your
image. W4's second column reads that new analysis. W6 ran at p1 only (one run of each program to `InitStartMenu`, no
play): its noise mask is W6's four runs of your image plus the new one, and the six blocks of runtime-library storage
that `runtime.py` names by addresses of the first snapshot's relink were paired to the final relink's by the same
library code's references; its p2, p3 and save rows (five of the first column's 13 stops among them) were not run.
Merged by `compile.py` (its tables written to a scratch copy, so `compiled.md` stays the first snapshot's report),
52 original addresses keep a stop in some check, against 1,235 on the first snapshot; by the compile step's rules:
R1 842 -> 28 (all 28 are W4 reading the thread-local template one byte off: the island starts at its own byte, not
on 16), R2 80 -> 6 (two SpeedTree catch clauses with a `const` the original lacks, a source residual), R3 41 -> 7,
R4 22 -> 2, R5 229 -> 1, R6 6 -> 3, R7 7 -> 4, R8 1 -> 1 (left as analysed), R9 7 -> 0. W3's 13 stops are its first
run's 11, which `compiled.md` explains, and slot 0 of `hkpCollisionFilterList`'s vftable, whose owner rule 2 took
from another object: the same `sub ecx, 8; jmp` thunk as the original's, which W3 judges by name. Every stop left
is explained in `docs/link.md` ("What link.py does", after the seven rules).

**The relink this document makes today** is milestone 3's (`C:\fnv-toolchain\image_diff\snapshot_3f\` on the
project's machine). Its counts, stop, debt, note and OK:

| check | the relink of today | measured |
|---|---|---|
| W1 reloc | 1, 270, 4,136, 144,739 | on `snapshot_3f` by milestone 3, and by the re-trial on its own relink, item for item the same |
| W2 symbols | stops (`KeyError: 'text'`, above) | by the re-trial |
| W4 linkrecords | stops (`KeyError: 'thunks'`, above) | by the re-trial |
| W5 bytes | 1, 0, 1,110, 171,744 | as W1 |
| W7 pe | 0, 0, 74, 49,276 | as W1 |
| W8 reach | 0, 146, 82, 85,460; coarse 0, 146, 85, 85,291 | as W1, by address, kind, class and severity, with W3's export (milestone 3) and with step 6's (the re-trial); the name an item carries can be another of its address's names, which varies between runs |

W3 and W6 were not run on it: their "after rules" numbers describe the relink of link rules 1-7 only. The relink of
before milestone 3 (link rules 1-7 on the redone analysis's inventory, `snapshot_v2`) gave W1 4, 279, 7,642, 140,654;
W2 1, 115, 1,179, 16,857; W4 33, 210, 114, 176,628; W5 6, 12, 6,946, 167,327; W7 3, 10, 711, 47,945; W8 0, 146, 248,
85,295 (the kit trial's).

**Play, as milestone 2 did** (launches 42-73 of `docs/link.md`; the kit trial):

1. the main menu with no debugger;
2. a new game in Goodsprings by `coc`;
3. 60 s of walking, `save`, and the game's own quit with exit code 0;
4. that save loaded through the Load menu after a relaunch, 30 s, exit code 0.

The kit trial ran all four on its relink with Ghidra (steps 8 and 9, and the load test of step 9), and the first three
on its relink without Ghidra; the re-trial all four on milestone 3's relink (launches 127 to 129). Then your own image
through the same scripts [unverified: neither trial ran it]. The
project's original also loaded the relink's save to the same view [unverified: launch 71]. To compare two saves by
structure, never byte for byte:

```
python tools/image_diff/fos_diff.py A.fos B.fos
```

It lists the header, plugins, global data, change forms by type and flag, and the form ID arrays (in a second, no
game needed). The trial's saves of its two relinks and a save of the project's final relink parsed to the last byte,
the same header, plugins and record types, with the spread of three plays between them (3,578 to 3,582 change forms);
the re-trial's save against stage 3f's launch 125 save the same way, 3,603 change forms against 3,582.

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
in `docs/upstream/`, owner review pending. This is the project's rule, not legal advice.

## 7. Known limits

- **Byte-identical but for the listed differences (milestone 3, done 2026-11-05).** "Identical" means equal to the
  executable the developers' link produced before Steam's wrapper rewrote its header area, appended its `.bind`
  section and signed it, but for what the link itself writes differently (its time stamps, GUID, age, checksum,
  Rich header and `.reloc` size), all on the list: a reader who compares the relink with the Steam executable on
  disk sees the wrapper's deltas and the link's own, which are expected, and the checkpoint of step 7 sets them
  aside. Every byte of the relink equals
  your plain image's at the same offset but for the known differences (`docs/link.md`, "Checks of the executable",
  "Known differences, by file offset"), each with its cause:
  - Steam's wrapper: the bytes 0x40..0x120, NumberOfSections, AddressOfEntryPoint, SizeOfImage (`.reloc`'s size
    too), the security entry, the `.bind` section with its header, and the signature;
  - Windows' resource updater, which rewrote SizeOfInitializedData after the original's link;
  - the link's own: the time stamps, the checksum, and the PDB's GUID and age;
  - `.reloc`'s size, link.exe's estimate (the base relocation directory itself is equal).

  Step 7's checkpoint states it as one value, equal for both files. So anything that relies on addresses meets the
  original's layout: the code and all the data at their original addresses, and the original's base relocations,
  imports and resources (`docs/link.md`, "Hazards", Layout). That includes NVSE and its plugins, and scripts with
  hard-coded addresses, but no plugin has been run on the relink yet.
- **Launch 62's crash, not seen since link rules 1 and 2.** One access violation while walking without a debugger,
  in five such runs (launch 62). Not seen in 12 debugger-free walks plus 2 loads since (launches 77-93 of
  `docs/link.md`). Both candidates on record were fixed before the first of those walks: rule 1 gives every
  per-thread variable one storage (the allocation context at +0x2b4 had 51 copies, 44 of them starting at 0 where the
  original's starts at 0x3b), and with rule 2 `hkpBvTreeStreamAgent`'s destructor stores the 14-slot vftable (59 of 59
  stores, launch 76). So the runs cannot say which one it was, and at the old rate of 1 in 5, 12 clean walks in a row
  would come up about 7% of the time (0.8^12): that points to the crash being gone; it does not prove it.
- **Change records in saves: the original's since link rule 1.** The snapshot's relink recorded flag changes of
  placed references that the original does not: 390 on a load-and-save of a save, 2,071 in a new Goodsprings save
  [unverified: `docs/image_diff/runtime.md`, "Where the changed forms part"]. The cause: the per-thread "changes not
  allowed" word was written and read through different copies. Rule 1 puts every per-thread variable in the
  original's 708-byte template. Since then a new Goodsprings save adds no such record against either of the original's
  two saves (launch 74), and the load-and-save of your autosave equals the original's record for record, 3,893 change
  forms (launch 75 of `docs/link.md`).
- **Casts to the wrong class in the snapshot's relink; bound right since link rule 3.** Seven `dynamic_cast` sites in
  verified code tested another class than the original's, because the decomp's symbols maps bind a class's descriptor
  name to another class's descriptor; read in the snapshot's linked bytes, each pushes the other class's descriptor.
  So, by the code, in that relink `BipedAnim::QueueBipedObjectLoads` queued nothing for an NPC,
  `LowProcess::ResolvePackageTarget` never resolved an NPC owner, five functions that load idle forms (an idle
  collection, a package event, a saved idle, an animated object's idle, the idle parent path) found none, and
  `TESTopicInfo::InitItem` tested `ActorValueInfo` at both of its two sites, so a dialogue line's perk would resolve to
  NULL [all not measured in play]. Rule 3 binds every descriptor site of verified code by the original's own pointer:
  on the final snapshot W1 rates all seven functions, and `TESTopicInfo::InitItem`, OK where each was a stop (a
  descriptor of another class); no play has measured the difference. The decomp-side fixes stay drafted in
  `docs/upstream/02`, `05` and `06`, since the source still names the other classes.
- **The stops the static checks still report** after link rules 1-7 (section 5, "after rules") are each explained in
  `docs/link.md` ("What link.py does", after the seven rules): two SpeedTree catch clauses with a `const` the original
  lacks (a source residual), RayMask's loop bounds (a false positive), the codecvt id (rule R8, left as analysed), and
  a few items one check's method reads differently.
- **The debt** of section 1: code and data from your own executable.
- **Tested on one machine only:** Windows 11, one GPU and driver (an NVIDIA GeForce RTX 3080 [unverified:
  `docs/link.md`, launch 12]), the Steam copy with ten plugins installed [unverified: `runtime.md`]. Both kit trials
  followed this document from a fresh clone, the first with a toolchain root on another drive, the re-trial with its
  root on the Documents drive and Ghidra installed by `tools/get_ghidra.ps1`, but on the same machine, Windows and
  GPU, with the same game. Other setups are untested, and so are a run of the relink by hand, a GOG copy, and
  `get_ghidra.ps1` into its default folders (the re-trial passed its own: the project's installation sat in the
  defaults).
- **Section 5 is partly out of reach today.** Its RTTI work list cannot be remade with today's `link.py`, and W2 and
  W4 stop on today's link records; both are follow-ups (section 5). W1, W5, W7 and W8 run, with the work list
  milestone 3's snapshots carry.
- **Without Ghidra, another relink.** Step 6 without Ghidra's function list gives a relink that boots, plays and saves
  (the kit trial's), but not the project's: none of the checkpoints of steps 6 and 7 holds for it, and the static
  checks' numbers of section 5 describe the project's.
- **`patches\a3\` is not part of this rebuild.** It holds the first modified build of plan item A3
  (`docs/a3_modified_build.md`): one call added to the radiation-stage callback, which shows a HUD message when a
  radiation stage changes. Step 4 applies `patches\0001-...` only, and step 7's checkpoint is the plain rebuild's. To make
  the modified build, apply the patch on a branch of its own on top of step 4's, then build and link into folders of
  their own, so that the plain objects and relink stay as they are:

  ```
  git -C fnv_decomp checkout -b fnv-spellcraft/a3-change-1
  git -c user.name="<your name>" -c user.email="<your e-mail>" -C fnv_decomp am ../patches/a3/0001-A3-change-1-a-UI-message-in-the-radiation-stage-call.patch
  python tools/build_objs.py --out C:/fnv-toolchain/obj_a3
  python tools/link.py --objs C:/fnv-toolchain/obj_a3 --out-dir C:/fnv-toolchain/link_a3 --game "<your game folder>"
  ```

  The project's whole-image checkpoint of that relink, against your image, is
  `445dc114ceedd3cf7a4c213333c34fabc0f6d531520091b815b32c9e66841bf4` (measured from the project's own clone, not by a
  trial from scratch), not step 7's: the change moves code by design. `git -C fnv_decomp checkout
  fnv-spellcraft/a2.1-import-names` returns to the plain source. Its `0002-...` and `0003-...` add the synthetic
  build 1b on top of it (`docs/a3_linker_pass2.md`, Part B): a test of `link.py`'s rules for a changed function with
  EH pieces and a changed data item, applied after 0001 the same way; the project's checkpoint of 1b's relink under
  `append` is `58f61d2322af36135d5e0e185f77e7cd9aa1ab4c302e0e146aec39a7bf7c2166`.
- **`link.py --placement` decides where a modified build's changed code goes** (`docs/a3_linker_pass2.md`). `append`,
  the default, keeps every original piece of the game at its address with its bytes and puts the changed code after
  all of it, a jump to the new copy standing where the changed function was, so that NVSE and plugins that patch the
  game by address still find it where they expect; `grow` lets the changed function grow in place, which moves
  everything after it, NVSE's start-up hook among it. Since `append` became the default, the command above gives
  `b72b534c62da33b9336f30645a189bec0289cfaeec3b08dc9ca9de79eec90b6d`; `445dc114...` is the same command with
  `--placement grow`, and the plain rebuild is the same under both.
- **`link.py --appended-section` decides where a modified build's appended code goes when `.text` runs out of room**
  (`docs/a3_linker_pass3.md`).
  - `auto`, the default, keeps that code in `.text`'s free space while all of it fits there. Otherwise it puts all of
    it in a new section, `.fnvx`, after the game's data, and any new writable data in `.fnvd` after it. Only the
    resources and the relocations move, and nothing addresses those by number.
  - `always` uses the new sections for any appended code, and `never` refuses instead.
  - The plain rebuild has no appended code, so every value gives step 7's checkpoint.

  `patches\a3\0004-...` to `0007-...` add the synthetic build 1c on top of 1b: a function with try blocks, SaveGame with
  a new message, two strings of another size, and a variable with a new initial value. Applied after `0003-...` the same
  way and linked with the defaults, it gives the project's checkpoint
  `ff6c58735cbd61d2e53cf69d1417ce6b130098820ce86686a5bc96890c68d0c9` (measured from the project's own clone). Now and
  then its exit after loading a save faults inside the game's own Ogg Vorbis decoder (`libvorbis.dll`) during the audio
  shutdown. That happened in 3 of 16 test loads, against 0 of 13 for the plain rebuild, with none of our code on the
  path (`docs/a3_linker_pass3.md`, "Finding"). It is a test of the linker, not a build to play.
- **`link.py --in-place` keeps a changed function at its address when its change leaves the instruction shapes alone**
  (a size or an offset changed, the instructions the same: `docs/a3_linker_pass4.md`). `auto`, the default, does so,
  and new read-only and uninitialised data past the game's free space go to `.fnvr` and `.fnvu` as appended code goes
  to `.fnvx`; `never` appends every changed function. The linker also refuses a build whose changed code would reach
  another target than the game's, or whose exception tables the plain build does not prove the original's (the list:
  `docs/scout/a3_k6_debt_2026-11-10.md`). The plain rebuild gives step 7's checkpoint under every value.
  `patches\a3\0008-...` to `0013-...` add the synthetic builds 1d and 1e on top of 1c (applied after `0007-...` the same
  way); with the defaults 1d gives the project's checkpoint
  `aa100f5e135e68a990b49db04fbb9a49c56453dad156d85207f535df1e8a6d0f`. They are tests of the linker, not builds to play.

## 8. Files and where everything goes

| path | what | in the repository? |
|---|---|---|
| `tools/`, `patches/`, `tools/play/`, `docs/`, `setup.ps1` | this project's own work | yes |
| `fnv_decomp/` | the upstream clone, on its patch branch | no (cloned by `setup.ps1`, ignored by git) |
| `tools/out/` | JSON the tools write: addresses, names and counts only | no (ignored by git) |
| `FNV_TOOLCHAIN` (an environment variable) | the toolchain root: every folder below lies under it; when it is not set, the root is `C:\fnv-toolchain`, the one the rows name (section 3) | no (set per shell, or stored by `toolchain_env.ps1 -Persist`) |
| `C:\fnv-toolchain\iso`, `sp1`, `rtm`, `vc8` | the compiler ISOs (2.8 GB) and unpacked trees (0.75 GB) | no |
| `C:\fnv-toolchain\work\` | `get_compilers.ps1`'s unpacking scratch, 2.5 GB, not needed once the digests match | no |
| `C:\fnv-toolchain\image\` | your plain executable and its `_oep.exe` copy | no, never |
| `C:\fnv-toolchain\obj\` | the 2,989 objects | no, never |
| `C:\fnv-toolchain\ghidra_v2\` | the Ghidra project of your image (step 6, 0.4 GB) | no, never |
| `%USERPROFILE%\ghidra_12.1.4_PUBLIC`, `%USERPROFILE%\jdk-21` (or `get_ghidra.ps1 -HomeDir`), `%USERPROFILE%\Downloads\_ghidra_dl` (or `-Downloads`) | Ghidra and its JDK (1.25 GB), outside the toolchain root, and their zips (0.78 GB, not needed once the install is checked) | no |
| `tools\ghidra_env.ps1` | the three lines naming them, written by `get_ghidra.ps1` (section 2), per machine | no (ignored by git) |
| `C:\fnv-toolchain\link\` | the relink, its map and PDB, `globals.obj`, `code.obj`, `aliases.obj`, `imports.obj`, `rsrc.obj`, `stub.bin` and `rt\`; the probe's `prefs_backup\`, `owner_saves\` (a verified copy of your Saves folder), `saves\` and `shots\` | no, never |
| the run's save folder | `C:\fnv-toolchain\link\saves\<time>\`, or `--saves`: on the drive of your Documents folder (step 8) | no, never |
| `C:\fnv-toolchain\link_nortti\` | the second link, for the RTTI work list (section 5) | no, never |
| `C:\fnv-toolchain\results\` | build-and-match results | no |
| `C:\fnv-toolchain\image_diff\`, `C:\fnv-toolchain\ghidra_relink\` | the checks' snapshot, the runtime check's dumps, the Ghidra projects | no, never |

`.gitignore` excludes `*.exe`, `*.dll`, `*.obj`, `*.pdb`, `*.lib`, `*.esm`, `*.bsa` and `*.fos` as a second line of
defence. Before every commit, the project runs a check that no tracked file has one of the game's or a build's
extensions; it must print nothing (the re-trial ran it before each of its commits):

```
git ls-files | grep -iE '\.(exe|obj|pdb|esm|esp|bsa|fos|png|jpg|bmp|ini|lib|dll|res|bin)$'
```
