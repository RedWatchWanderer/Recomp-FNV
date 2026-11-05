# Scouting question for agy: the documents' consistency check

**Why.** The project's documents are long (`docs/link.md` 1,800 lines, `docs/milestone3_plan.md` 1,100,
`docs/rebuild.md` 780, two trial logs, `docs/findings.md`, `docs/plan.md`) and were written by many sessions over three
days. The kit re-trial found a stale status row and v2-era counts in one section; there are surely more. A
long-context pass that lists every disagreement between documents is cheap scouting; a worker verifies and fixes.

**How to run it.** Interactive agy in the repository root, Gemini 4 Argon (High). It reads only `docs\*.md`,
`CLAUDE.md` and `README.md` if present; no searches outside `docs\` are needed. Save the answer as
`docs/scout/docs_consistency_answer_<date>.md`.

---

Read-only review of the Markdown documents under `docs\` (and `CLAUDE.md`) in the current folder; modify nothing,
create nothing; read nothing outside those files. Cite every statement you quote as `path:line`. Keep the answer under
about 400 lines; prefer the disagreements that would mislead a reader of the kit (`docs/rebuild.md`) over cosmetic ones.

Context. These documents describe one project: rebuilding Fallout: New Vegas 1.4.0.525 from a decompilation, in
milestones (links, boots, byte-identical, shareable), with a kit (`docs/rebuild.md`) a third party follows, a detailed
link document (`docs/link.md`), a milestone plan (`docs/milestone3_plan.md`), two trial logs (`docs/kit_trial_*.md`),
engine findings (`docs/findings.md`), the overall plan (`docs/plan.md`) and analysis notes (`docs/ghidra_reanalysis.md`,
`docs/out_of_scope.md`, `docs/undefined_symbols.md`, `docs/image_diff/*.md`). Later documents supersede earlier ones;
the kit's claims are marked `[unverified: ...]` where no measurement backs them, and the trial logs record what was
measured when.

Find and list:

1. **Numbers that disagree.** The same quantity stated with different values in two places (counts of functions,
   bytes, islands, launches, times, checkpoint values, section sizes, dates): quote both with `path:line`, say which
   is dated later or is the measured one, and what the fix is (update which one).
2. **Status statements that are stale.** A document saying something is not done, pending, "next" or "today" where
   another document records it done, with both quotes and the date of the later one.
3. **`[unverified ...]` marks that are now verified or refuted.** Each mark in `docs/rebuild.md` whose claim another
   document measures (the trial logs, `docs/link.md`'s launches or checks): quote the mark, quote the measurement,
   say "verified" or "refuted" and what the mark should become.
4. **Dangling references.** A document pointing at a section, step, file, table or launch number that does not exist
   under that name, or at a file whose name changed.
5. **Contradicting explanations.** Two documents giving different causes for the same fact (for example a
   difference between the relink and the original, or a hazard).

Output: one table per category with columns `claim | place A (path:line, value) | place B (path:line, value) | which is
right, and why | fix`. End with the ten disagreements most likely to mislead a reader of `docs/rebuild.md`, in order.
Do not edit any file.
