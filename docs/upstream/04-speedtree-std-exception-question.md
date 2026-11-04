# Draft question: why does `speedtreert_ob1_variant.cpp` catch private copies of `std::exception`?

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02) through this project's clone. Written as a question, because the reason for the copies may be one
> we do not know.

## Summary

`src/speedtree/speedtreert_ob1_variant.cpp` declares its own `std` classes inside per-function namespaces, for
example `fnv_00b044a0::std::exception`. Its catch clauses then name those copies. The original's catch clauses in
these functions name the runtime's `std::exception`. The unit matches, because a catch clause's type is a relocated
pointer in the exception tables. In a linked program, those handlers no longer catch the standard exceptions they
were written for.

## Where

- 27 `namespace std` blocks in the unit, each inside a per-function namespace. For example:
  - line 1315: `namespace fnv_00b044a0 {`;
  - lines 1352 to 1362: `namespace std { class exception { ... }; }`.
- Catch clauses that resolve to those copies. For example, line 1622 `catch (std::exception& exc)` in the function
  that logs `"CSpeedTreeRT::Compute"`, inside `fnv_00b044a0`, so the type caught is `fnv_00b044a0::std::exception`.
- The unit has 74 catch clauses, 45 of them `catch (...)`.

## What the original has

In 29 functions of this unit, the original's catch clause names `.?AVexception@std@@`, the runtime's `std::exception`
(type descriptor `0x01185d14`). W7 (`docs/image_diff/pe.md`, "C: SpeedTree catches another class") lists the 29
functions, the class each linked function catches instead, and what each can see thrown. All of them can see
standard exceptions: `length_error` and `out_of_range` from the runtime's `_Xlength_error` / `_Xout_of_range`
(`0x00ec30b0`, `0x00ec30e8`), several also `bad_alloc`.

## Why byte matching cannot see it

The catch clause's type is a pointer in the function's exception tables, a relocated field. The matcher does not
compare relocated fields by their bytes, and this unit's map binds none of these descriptor names. So any class
there matches. W7 notes that a catch type changes no matched byte.

## The behavioural effect (in a linked program)

The MSVC runtime matches a thrown exception against a handler's type by descriptor address, then by class name.
`.?AVexception@std@fnv_00b044a0@@` is neither `std::exception`'s address nor its name. So a `std::length_error`
thrown under these functions passes the handler that the original takes (W7).

These are error paths: a string or vector past its maximum size, a failed allocation, a bad tree file.

- Where a `catch (...)` follows, the exception lands there instead. In the `Compute` function above, the original
  logs `"%s - failed [%s]"` with the exception's message; the linked program logs `"%s - threw an unknown system
  exception"`. That is our reading of the code.
- Where no `catch (...)` follows, the exception travels further up; W7 says probably to `terminate`.

## The question

Is there a reason the unit declares its own `std` classes instead of including `<exception>`? For example, a
conflict with the unit's other declarations, or with what its `/Ob1` variant needs. If not, would a PR be welcome
that removes the private copies so the clauses catch `::std::exception`? It should change no matched byte (W7), but
we have not compiled it:

```
python tools/build_and_match.py --image <your FalloutNV.exe> --only speedtreert_ob1_variant
```

## Evidence

- Checked by us at `87eb937`:
  - the `namespace std` blocks and their count;
  - the enclosing namespace of line 1352;
  - the catch at line 1622 and the unit's catch counts;
  - the absence of these descriptor names from the unit's map.
- From the project's reports:
  - `docs/image_diff/pe.md` (W7), "C: SpeedTree catches another class (29 catch clauses, 1 descriptor, 3 throw
    items; stop)", with the function table;
  - `docs/image_diff/reloc.md` (W1), rule 2: 29 EH catch clauses that catch the decomp's private types;
  - `docs/image_diff/linkrecords.md` (W4), pattern P9.
