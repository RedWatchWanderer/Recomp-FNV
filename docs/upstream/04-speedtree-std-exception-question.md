# Draft question: why does `speedtreert_ob1_variant.cpp` catch private copies of `std::exception`?

> Draft for momusdigital/fnv_decomp, not filed. Owner review pending. Checked against upstream `87eb937`
> (2026-11-02). Written as a question, because the reason for the copies may be one we do not know. Marks:
> `[unverified: <source>]` = taken from that report and not re-checked for this draft; no mark = checked for this
> draft.

## Summary

`src/speedtree/speedtreert_ob1_variant.cpp` declares its own `std` classes inside per-function namespaces, for
example `fnv_00b044a0::std::exception`. Its catch clauses then name those copies. The original's catch clauses in
these functions name the runtime's `std::exception`. The unit matches, because a catch clause's type is a relocated
pointer in the exception tables. In a linked program, those handlers no longer catch the standard exceptions they
were written for; the `catch (...)` after each of them does instead.

## Where

- The unit includes no header. It has 22 `namespace std` blocks, each inside a per-function namespace, and 18 of them
  declare a `class exception`. For example:
  - line 1315: `namespace fnv_00b044a0 {`;
  - lines 1352 to 1362: `namespace std { class exception { ... }; }`, here with the constructor and the two data
    members of VC++ 2008's own `std::exception`; the copy at lines 1754 to 1762 (for `0x00b05210`) has only the
    virtual destructor and `what`.
- Catch clauses that resolve to those copies. For example, line 1622 `catch (std::exception& exc)` in the function
  that logs `"CSpeedTreeRT::Compute"`, inside `fnv_00b044a0`, so the type caught is `fnv_00b044a0::std::exception`.
- The unit has 74 catch clauses: 29 typed, 45 `catch (...)`. Of the 29, 18 name `std::exception` (written four ways)
  and 11 name classes the unit invents (`ExcQ`, `IdvException`, `Exc59`, `CIdvException` four times, `ExceptionB07`
  four times). Each of the 29 is followed by a `catch (...)`.

## What the original has

In the image, the 29 functions' exception tables (each function's `__ehhandler$` stub loads its FuncInfo, magic
`0x19930522`, from `0x0116f688` for `0x00b02ef0` up to `0x011707a0` for `0x00b0d040`) all have a try block whose
handlers catch `.?AVexception@std@@`, the runtime's `std::exception` (type descriptor `0x01185d14`), then `...`. No
other function of the unit has a typed handler. W7 (`docs/image_diff/pe.md`, "C: SpeedTree catches another class")
lists what each function can see thrown: `length_error` and `out_of_range` from the runtime's `_Xlength_error` /
`_Xout_of_range` (`0x00ec30b0`, `0x00ec30e8`), several also `bad_alloc` [unverified: pe.md].

## Why byte matching cannot see it

The catch clause's type is a pointer in the function's exception tables, a relocated field in read-only data, which
the matcher does not compare. This unit's map binds none of these descriptor names, and no unit's map names
`0x01185d14`. So any class there matches. The code that uses the caught object is the same for either class:
`e.what()` is a virtual call through the slot after the destructor in both.

## The behavioural effect (in a linked program)

The MSVC runtime matches a thrown exception against a handler's type by descriptor address, then by class name.
`.?AVexception@std@fnv_00b044a0@@` is neither `std::exception`'s address nor its name. So a `std::length_error` thrown
under these functions passes the handler that the original takes, and the `catch (...)` that follows takes it. In the
`Compute` function above, the original logs `"%s - failed [%s]"` with the exception's message; the linked program logs
`"%s - threw an unknown system exception"`. That is our reading of the code; no run measured it.

These are error paths: a string or vector past its maximum size, a failed allocation, a bad tree file. W7 expected the
exceptions to go "probably to `terminate`" [unverified: pe.md]; the source and the original's tables both put a
`catch (...)` after every one of the 29 handlers, so they are caught there.

One function, `0x00b05420`, also throws its private class three times (lines 2111 to 2128). Its own handler names the
same copy and still catches them; a handler for the real `std::exception` elsewhere would not.

## The question

Is there a reason the unit declares its own `std` classes instead of naming the runtime's? For example, a conflict
with the unit's other declarations, or with what its `/Ob1` variant needs. If not, would a pull request be welcome that
gives the 29 handlers the real `::std::exception`, for example one file-scope declaration with VC++ 2008's shape (the
copy at lines 1352 to 1362 has it)? It would have to keep the order of the two virtual functions (the destructor
first), which every `e.what()` call depends on, and the unit's `$SG` literal numbering, which can depend on
declarations. We have not tried it:

```
python tools/build_and_match.py --image <your FalloutNV.exe> --only speedtree/speedtreert_ob1_variant.cpp
```

## Evidence

- Checked for this draft at `87eb937`: the absence of includes; the `namespace std` blocks (22) and `class exception`
  declarations (18); the enclosing namespace of line 1352; the catch clauses by type and the `catch (...)` after each;
  lines 1622 to 1626 and 2111 to 2128; the absence of these descriptor names from the unit's map.
- Checked in the plain image (addresses and names only): the 29 FuncInfos, their handlers' caught types and the name of
  the descriptor at `0x01185d14`; `VC\include\exception` of VC++ 2008 SP1 for the class's shape.
- From the project's reports, not re-checked:
  - `docs/image_diff/pe.md` (W7), "C: SpeedTree catches another class (29 catch clauses, 1 descriptor, 3 throw
    items; stop)", with the function table and what each can see thrown;
  - `docs/image_diff/reloc.md` (W1), rule 2: 29 EH catch clauses that catch the decomp's private types;
  - `docs/image_diff/linkrecords.md` (W4), pattern P9.
