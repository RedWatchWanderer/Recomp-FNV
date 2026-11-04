# Static check W3 "ghidra": the relink's Ghidra analysis against the original's

(Worker W3 of the eight independent static checks of `docs/image_diff/spec.md`; branch `claude/a2-image-diff-w3-a9c988`.)

## The method in one paragraph

Ghidra analyses both executables from scratch, knowing nothing of the decomp: it finds functions by following code
from the entry points and from pointers, types data where code points, reads the RTTI records to find every class's
vftable and hierarchy, and records every reference it sees. The same script exports both analyses. Then every item
of the original's analysis (a function, a vftable, a descriptor, a locator, an import, a data item, and above all every
reference) is looked up in the relink's analysis at the place the translation T gives, and judged: the same, or one of
the spec's classes. The primary source of truth is therefore Ghidra's own view of the two programs, not the link's
records: where the link's model of an item and Ghidra's disagree, this check sees what the bytes do.

## Running it

```
python tools/image_diff/ghidra_run.py analyze relink      # import + auto-analysis (two headless runs, ~20 min)
python tools/image_diff/ghidra_run.py analyze original    # the same for your plain image
python tools/image_diff/ghidra_run.py export relink       # each analysis -> C:/fnv-toolchain/ghidra_relink/export/<which>/
python tools/image_diff/ghidra_run.py export original
python tools/image_diff/ghidra_compare.py gate            # stage 1: counts side by side, T on 200 sampled functions
python tools/image_diff/ghidra_compare.py compare         # stage 2: -> tools/out/image_diff_ghidra.json
```

Files: `tools/image_diff/ghidra_run.py` (drives headless Ghidra 12.1.4), `ghidra_prescript.java` (analysis options),
`ghidra_export.java` (the export, one script for both programs), `ghidra_translate.py` (T), `ghidra_compare.py` (the
comparison). The Ghidra projects and exports stay under `C:/fnv-toolchain/ghidra_relink` (layout and names derived
from your executable; nothing of it enters the repository).

## Stage 1: the gate (2026-11-03)

Both analyses complete, with the same 35 analyzers (Windows x86 PE RTTI, Exception Handling and TEB among them):
the relink in 1,132 s, the original in 1,154 s (Ghidra 12.1.4, 8 cores). Nothing was installed: Ghidra's own Java
scripting does the export and Python 3.8's standard library the rest.

| export | original | relink |
|---|---:|---:|
| functions (all in `.text`; the original has 7 more in the Steam wrapper's `.bind`) | 79,112 | 76,966 |
| of which exception-handling funclets (`Unwind@`, `Catch@`, `Catch_All@`) | 12,491 | 12,848 |
| data items | 483,695 | 479,280 |
| of which in `.rdata` / `.data` / `.text` | 81,292 / 13,907 / 31,169 | 84,752 / 13,923 / 28,902 |
| of which base-relocation words in `.reloc` | 357,097 | 351,474 |
| memory references | 966,703 | 941,295 |
| relocations | 353,648 | 348,166 |
| vftables (RTTI) / locators / type descriptors / hierarchies | 3,269 / 3,269 / 3,000 / 2,683 | 3,133 / 3,145 / 3,045 / 2,551 |

T on the original's 79,105 functions in `.text`: 64,922 have a function of the same body size at the translated
entry, 16 one of another size, 376 code but no function there, 13,791 no storage T knows. The 13,791 are mostly
compiler-made pieces no name translates (11,287 unwind funclets and 27 catch blocks: the relink has them, inside their
objects), the game functions the relink leaves out (about 2,000 `FUN_`), and runtime code no unit names. On 200
functions sampled among the placed ones (seed 3): 198 have a function of the same size at the translated entry; at
the other 2 (0x00a9a5f0 and 0x00dbbd70) the relink has exactly the original's instructions, 71 and 21 bytes of code,
but its analysis made no function there (nothing it follows reaches them). T is right on all 200.

## Design decisions

**Both programs analysed the same way, from scratch.** The brief offered the original's existing analysis (project
`fnv`, made by `tools/ghidra/analyze_image.ps1` for A1.3) for re-export. Exported, it has no RTTI at all: 0
vftables, 0 locators, 0 type descriptors. The reason is in the image, not in Ghidra's options. Ghidra runs its
Microsoft analyzers (RTTI and vftables, exception-handling tables, the thread environment block) only on a PE it
recognises as Visual Studio output, and it recognises that by the Rich header and the Microsoft DOS stub. The plain
image is the Steam executable with its code decrypted: its header is still the Steam wrapper's (`VLV` where the DOS
stub's text was, no Rich header), so Ghidra recorded the compiler as "unknown" and skipped those analyzers. The relink
has link.exe's header and gets them. Two analyses that ran different analyzers differ in more than RTTI (the
exception-handling analyzer turns every unwind funclet and catch handler into a function), so comparing them would
measure Ghidra, not the link. Both are therefore analysed here with the compiler set to Visual Studio
(`ghidra_prescript.java`), Ghidra's defaults otherwise, and "Decompiler Parameter ID" off as A1.3 had it (hours of
decompiling for parameter types nothing here reads). The A1.3 project is never opened: `export original_fnv` copies
it and exports the copy read-only, which is how the missing RTTI was seen. *For the manager:* anything built on
`tools/out/ghidra_functions.json` (A1.3's inventory) used an analysis without those analyzers.

**Two headless runs per program.** Headless Ghidra asks every analyzer whether it can analyse the program when it
sets up the analysis, before the pre-scripts of that run; a compiler set by a pre-script of the same run comes too
late. So `analyze` imports with the pre-script and no analysis, then analyses the saved program in a second run. (The
relink's project was made in one run with `tools/ghidra/ConfigureAnalysis.java` before this was understood: the relink's
own header gives Ghidra the compiler, so the options were the same; `ghidra_run.py analyze relink` reproduces it in two
runs.)

**The translation T** (`ghidra_translate.py`) is built from the snapshot alone. The link map says where each name is in
the relink; the original address a name stands for comes from the recipe (listed functions with their sizes, and every
name the units bind to one address), from globals.obj's map (each data name's original address and size; its islands
keep the original's layout from end to end, one piece each), from code.obj's items, and from names that spell their
address (`$fnv<address>`, `_fnv_code_`, `_fnv_data_`, `FUN_`/`DAT_`...). A piece is (original start, size, relink
start). An original address can have several storages in the relink (an object's copy of an item and globals.obj's):
T keeps them apart, so a reference can be judged against every storage, and a split is visible. Where the relink
places an original item under a name of its own (an object's vftable, literal or table), T knows only the item's
first byte; the comparison then gives that piece the original item's extent as the original's analysis measures it,
so that a reference into the middle of the item is checked too (offset k of the original's item stands for offset k
of the relink's storage, which is exactly what the check then tests).

**References are the engine.** Each reference of the original's analysis from a placed instruction or data item is
looked up at the translated place in the relink's analysis. Ghidra makes references from two things: real address
fields, and numbers that happen to fall inside the image (`push 0x01000000`). The same number falls elsewhere in the
relink's layout, so it would look like a wrong target. The original's base relocations decide: a data reference
(read, write, address taken) whose field the original does not relocate is a number in both and is not judged; calls
and jumps are relative, addresses by construction. A judged reference is the same when the relink's target is a
storage T gives for the original's target, and otherwise classed on the original target's item:
- **A** when the relink reaches another offset of the same original item, or reaches the right address but the relink
  has another item there (a name of the relink between the item's storage and the target that does not stand for
  the same original item: the storage is shorter than the original's, and the offset runs into the neighbour);
- **B** when one side relocates the field and the other holds a number;
- **C** when the relink reaches another storage, or the target has no storage in the relink at all;
- **D** when the relink reaches the trap `_fnv_unreachable` or holds no address where the original has one.
Relocated dwords of the original's data that Ghidra did not type as pointers (tables, records nobody reads directly)
get the same judgement in a second pass, and the reverse (the relink relocates where the original holds a number) a
third.

**Vftables are measured, not taken from Ghidra's count.** Ghidra's RTTI analyzer ends a vftable at the first slot
that any non-analysis reference points at (`RttiUtil.getVfTableCount`), so a vftable whose slot the code calls
directly (`call [0x010c4660]`) is cut there: 37 slots for `bhkCharacterProxy` at 0x010c45cc, whose run is 49. That is
the very cut launch 63 found in the link. The check therefore measures each vftable as the run of aligned pointers
into code from its start, ending at the next item (a locator pointer, a place the code takes as a value, another
vftable's label); Ghidra's own count is reported alongside. A vftable is compared slot by slot through T; its locator
at slot -1 is an item of its own (kind `rtti`), so that a missing locator does not hide a correct extent.

**What this method cannot see.** A relocated 32-bit immediate in an instruction for which neither analysis made a
reference (Ghidra did not judge it an address, or never disassembled the instruction) is invisible here; W1 reloc
reads every relocation. Bytes that are not address fields (class B's other half) are W5's. Ghidra's typing of data
differs between the analyses where code reaching it differs, so the per-item reference counts are a note-level
signal, not a verdict.
