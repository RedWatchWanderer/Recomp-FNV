# Draft 4 (a question): SpeedTree's handlers catch private copies of `std::exception`

Status: **draft, owner review pending.** Not filed, not sent. A question, not a bug report: the code matches byte for
byte and we do not know whether a byte-preserving declaration of the real class exists. Checked against upstream
commit `87eb937` (2026-11-02); check it against upstream's current `main` before filing.

Everything between the two rules below is the issue text, written for a reader who has only `fnv_decomp`.

---

**Title:** Question: `speedtreert_ob1_variant.cpp` catches private copies of `std::exception` (29 handlers); is there a
byte-preserving way to name the real class?

**Body:**

`src/speedtree/speedtreert_ob1_variant.cpp` includes no header and gives each listed function a namespace of its own.
Eighteen of those namespaces declare a `std::exception` of their own, for example for 0x00b05210 (lines 1754-1762):

```cpp
namespace fnv_00b05210 {
namespace std {
class exception
{
  public:
    virtual ~exception();
    virtual const char* what() const;
};
}
```

so `catch (std::exception& e)` at line 1927 names `fnv_00b05210::std::exception`, whose type descriptor is
`.?AVexception@std@fnv_00b05210@@`. Eleven more handlers catch classes the unit invents (`ExcQ`, `IdvException`, `Exc59`,
`CIdvException` four times, `ExceptionB07` four times). That is 29 typed handlers, each followed by a `catch (...)`, in
these functions:

0x00b02ef0, 0x00b036d0, 0x00b044a0, 0x00b05210, 0x00b05420, 0x00b059e0, 0x00b06280, 0x00b06440, 0x00b06660, 0x00b06810,
0x00b069c0, 0x00b06c10, 0x00b07060, 0x00b071f0, 0x00b07510, 0x00b076e0, 0x00b07900, 0x00b07b00, 0x00b07db0, 0x00b08050,
0x00b08200, 0x00b088d0, 0x00b08af0, 0x00b08cc0, 0x00b08ec0, 0x00b0a7a0, 0x00b0ab20, 0x00b0cb10, 0x00b0d040.

In the original, all 29 handlers catch the real `std::exception` (`.?AVexception@std@@`, the type descriptor at
0x01185d14), each followed by a catch-all, as in the source (the functions' FuncInfos are at 0x0116f688..0x011707a0).

**Why the match cannot show it.** The caught type lives only in the function's exception-handling tables (the
handler entries its FuncInfo points at, in read-only data), which the matcher does not compare. The code that uses
`e` is the same for either class: `e.what()` is a virtual call through the slot after the destructor in both.

**What it changes, in a link.** A `std::length_error` or `std::out_of_range` (from string or vector growth) or a
`std::bad_alloc` (from `new`) thrown inside one of these `try` blocks no longer matches the typed handler. The
`catch (...)` after it takes it instead, so the error is still handled, but with the generic message (for 0x00b05210:
"threw an unknown system exception" instead of "failed [<what()>]"). One function, 0x00b05420, also throws its private
class (lines 2111-2128); its own handler catches that, but a handler for the real `std::exception` would not. These
are error paths only.

**The question.** Is there a reason for the per-namespace copies beyond the unit including no headers, and would a
byte-preserving declaration of the real class be welcome: for example one file-scope `namespace std { class exception
... }` (outside every `fnv_` namespace) with VC++ 2008's shape, which the copy at line 2028 already has (a constructor
from `const char* const&`, a virtual destructor, a virtual `what`, then a `const char*` and an `int`), named by all 29
handlers? We have not tried it. Two things it would have to keep: the order of the two virtual functions (the
destructor first), which every `e.what()` call depends on, and the unit's `$SG` literal numbering, which can depend
on declarations.

---

## For the owner (not part of the issue)

**Provenance.** `docs/image_diff/pe.md`, "C: SpeedTree catches another class" (the table of the 29 functions, what each
catches in the relink, what it can see thrown, the throw info 0x0116f904 of 0x00b05420; the original's descriptor
0x01185d14); `docs/image_diff/reloc.md`, rule 2 (29 EH catch clauses, handler arrays 0x0116f668..0x01170760);
`docs/image_diff/linkrecords.md`, P9 (the worked example 0x00b044a0, FuncInfo 0x0116f804; the rule candidate "the units
declare `std::exception` itself, a byte-preserving source fix").

**Checked by this session (2026-11-04):**
- in `speedtreert_ob1_variant.cpp` at upstream `87eb937`: no `#include`; 22 `namespace std {` blocks and 18 `class
  exception` declarations; the 29 typed `catch` clauses by type (18 `std::exception`, written four ways: 14 `std::exception& e`,
  2 `const std::exception& e`, 1 `exc`, 1 `e_jzu`; 4 `CIdvException`, 4 `ExceptionB07`, 1 `IdvException`, 1 `ExcQ`, 1
  `Exc59`), each followed within 40 lines by `catch (...)`; lines 1754-1762, 1927-1934 (the two handlers of
  0x00b05210 and their messages), 2027-2037 (the copy with data members), 2111-2128 (three `throw std::exception(...)`);
  the file is the same at `87eb937` and on our branch;
- VC++ 2008 SP1's own `VC\include\exception`: the class declares `exception(const char *const&)`, a virtual `what`,
  and the members `const char *_m_what; int _m_doFree;` (the shape the issue describes);
- `build/units.json`: all 29 addresses are listed functions of this unit, and no unit's map names 0x01185d14 (the
  catch type is reached only from the EH tables, which the recipe does not map);
- the plain image's EH tables (addresses and names only): each function's `__ehhandler$` stub (address from the unit's
  map) loads its FuncInfo (magic 0x19930522, 0x0116f688 for 0x00b02ef0 up to 0x011707a0 for 0x00b0d040); in all 29 the
  try block's handlers catch `.?AVexception@std@@` (the descriptor at 0x01185d14), then `...`; no other function of
  the unit has a typed handler.

**Not checked:** whether a single declaration compiles to the same bytes: not tried. pe.md says an uncaught error
would "probably" go "to `terminate`"; the source shows a `catch (...)` after every typed handler, so this draft says
the `catch (...)` takes it instead (a reading of the source, not a run). The two messages quoted for 0x00b05210 are
the source's strings, not observed output.
