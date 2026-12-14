# Freeze record, v1 (archived)

Version: v1
Frozen: 2026-11-24 (date recorded in EVAL.md; no timestamp was kept)
Cases: 12 (E1-E12)
SHA-256: 063122cf2a717816e9ab2bb124433f049459e5da68f9a73a6f84b3204082e9bb
Files hashed: EVAL.md (the only v1 eval artefact; v1 had no runner
and no dataset file)

## What v1 was

The 12-case eval table frozen 24 Nov 2026, before any implementation
code was written. Archived here verbatim as `eval/v1/EVAL.md` when v2
was frozen on 5 Dec 2026. The hash above was computed from the
archived file and matches the pre-archive hash taken before the v2
rewrite.

## Measured v1 numbers

The v1 cases were re-measured 5 Dec 2026 as cases D1-D12 of the v2
eval run (`eval/runs/results-2026-12-05T071222Z.json`): 12/12 pass.
No v1 case was weakened in the move to v2; D1-D12 implement E1-E12
as executable checks with the same pass conditions.
