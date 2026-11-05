# Scouting question for agy: the A3 pre-flight scan (what breaks when `TESObjectREFR` grows by four bytes)

**Why.** Plan item A3's second change adds a four-byte field to `TESObjectREFR`, the class every placed object and
every actor derives from, to flush out every place the decomp assumes the original layout by a number rather than by
the language: a hard-coded size, a hard-coded offset, a private copy of the class layout. The A3 worker needs the
list before it edits a line; the model's value is finding and classifying the sites, and a worker verifies each one.

**How to run it.** Interactive agy in the repository root (a trusted workspace), Gemini 4 Argon (High), `rg` allowed.
Save the answer as `docs/scout/a3_preflight_scan_answer_<date>.md`. Everything it cites must be a file and line a
worker can open; nothing in the answer is acted on before that.

---

Read-only reconnaissance over the source tree `fnv_decomp\src` of the current folder; modify nothing, create nothing;
never read anything under `C:\fnv-toolchain` or the game folder. Search with `rg` (allowed) and read only the files
your searches point at. Cite every finding as `path:line` with the code on that line. Keep the answer under about 500
lines; where a category has more hits than fit, give the counts per file and the first 40 hits.

Context. This is the byte-matching decompilation of Fallout: New Vegas 1.4.0.525. A project will add one four-byte
field to the class `TESObjectREFR` (its header is under `fnv_decomp\src`; find it) and rebuild, so every class derived
from it (`MobileObject`, `Actor`, `Character`, `PlayerCharacter`, `Creature` and any other) grows by four bytes and
every field after the insertion moves. Code that uses the language (`sizeof`, member access, `offsetof`) adapts; code
that uses a number does not. Find the numbers.

Find and classify, each in its own table with the columns `path:line | the code | classification | why`:

1. **Private layout declarations.** The decomp gives many units their own declaration of a class so that each unit
   matches bytes on its own: files named like `*_private_TESObjectREFR.h`, `*_private_OBJ_REFR.h`,
   `*_layout_support.h`, `*_match.h`, `*_decls.h`, and declarations of `TESObjectREFR`, `MobileObject`, `Actor`,
   `Character`, `PlayerCharacter` or `Creature` inside `.cpp` files. List every file that declares any of these classes
   or a struct standing in for one, with the line of the declaration and the size it implies or asserts. This list is
   the set of files the change must touch, so it must be complete: say how you made sure (the searches you ran).

2. **Hard-coded sizes.** Allocations and copies with a numeric size where the type is one of these classes:
   `FormHeap_Allocate(0x...)`, `operator new(0x...)`, `new (...)` with a literal, `MemoryManager`-style allocators with
   a literal, `memcpy`, `memset`, `memcmp` with a literal size, array declarations by value, `static_assert` or
   `STATIC_ASSERT` naming a size, comments asserting a size (`// size 0x60`, `// sizeof == 0x..`). Separate the
   hits whose literal equals the class's current size (say what that size is, from the headers) from the others.

3. **Hard-coded offsets.** Pointer arithmetic that reaches a field by a number: `((char*)this + 0x..)`,
   `*(int*)((char*)p + 0x..)`, `reinterpret_cast<...>(... + 0x..)`, `((int*)p)[N]`, `unk`-named fields (`unk20`,
   `unk54`) used in code outside their own class, casts between these classes and arrays of `uint32_t`, and
   `offsetof` compared with a literal. For each hit say which class and which field (by the header) the number
   points at today.

4. **Serialization and raw copies.** Code that writes or reads an object of these classes as raw bytes: save and
   load paths (`BGSSaveLoadGame`, change-flag writers, `ExtraDataList` copies), network or file formats, hashing of
   the object's memory, `CompareObjects`-style byte comparisons.

5. **Virtual-table and factory assumptions.** Places that construct these classes by a numeric size or that depend
   on `sizeof` of a derived class being a specific constant: form factories (`TESForm::Create`, `CreateObject`
   tables keyed by form type), object pools with fixed slot sizes, `NiAllocator`-style pools.

6. **Everything else you noticed** that would break if the class grew: inline assembly, alignment assumptions
   (`__declspec(align)`), code that packs a `TESObjectREFR` into a fixed buffer, tests in `fnv_decomp\tools` that
   compare sizes.

End with: the count per category; the ten files the change touches first; and the three riskiest sites in your
judgement, with why. Do not propose edits.
