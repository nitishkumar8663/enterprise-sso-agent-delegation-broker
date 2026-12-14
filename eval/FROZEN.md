# Freeze record

Version: v2
Frozen: 2026-12-05T07:21:22Z
Cases: 100 (70 dev / 30 holdout)
SHA-256: 42e0fa005b0999305a82dca13b258929909f70d68b275721f9be4daa375a68e4
Files hashed: eval/cases.py, eval/run_eval.py, EVAL.md
Pass threshold: all 100 cases pass (70 dev, 30 holdout); no partial credit

## How the hash was computed

sha256sum over the concatenation of the three files in this order:
eval/cases.py, eval/run_eval.py, EVAL.md.

Per-file hashes at freeze time:
- eval/cases.py: fbd376371a9f2233640c7d8f94909a5efb40c07ddd83353e3ce7e14736b40607
- eval/run_eval.py: 11341a8c685a6efce5510675863503cb7fccd36551017a415d958ca367a05e9f
- EVAL.md: 9d3985150c0f03035cd9bb50e81365e82b25242d5e2101a1fb0085b622353cb4

## Measured v2 numbers

Pre-freeze verification run, 5 Dec 2026:
`eval/runs/results-2026-12-05T071222Z.json`: dev 70/70, holdout 30/30,
100/100.

## Official frozen run

- File: eval/runs/results-2026-12-05T072200Z.json
- Dev 70/70, holdout 30/30, total 100/100.
- The run was taken after the re-freeze, on the re-frozen files;
  the hash was re-verified after the run and matches the value
  above.
- Unit suite re-run after the re-freeze: 70 tests OK.
- Demo re-run after the re-freeze: 20 steps passed, token mint
  6.4 ms.

## First dry run (before the freeze)

The first full dry run (5 Dec 2026,
`eval/runs/results-2026-12-05T071102Z.json`) scored 97/100: three
dev cases failed, all three because the cases asserted the wrong
behaviour, not because the library was wrong. D24 expected no
refresh token in the token response (oauthlib does mint one; it is
never honoured, see EVAL.md Known behaviours). D34 expected a
wrong-issuer error from a token minted with a different key (the
signature check fires first; the issuer check needs the same key).
D50 expected an operator asking only for admin to keep read and
write (the intersection of asking only for admin with operator
roles is empty). The three cases were corrected to the real,
intended behaviour; no library code changed for any of them. The
re-run then scored 100/100.

## Amendments

- Re-frozen 2026-12-05T07:21:22Z after the first Unslop repo review
  (FAIL, deterministic 5, model 1) found an em dash in EVAL.md.
  The only change to a hashed file was that one punctuation fix in
  EVAL.md; cases.py and run_eval.py are byte-identical to the first
  freeze. The first freeze hash
  34b9236114061cf910a321c4120fe25b72017959d9f99a6d6dcd03adbba2bb17 is
  superseded by the hash above. The official run below is on the
  re-frozen files.
- The first dry-run result file
  (eval/runs/results-2026-12-05T071102Z.json) had its traceback
  home paths scrubbed to relative paths after the same review
  flagged them as a leak. No numbers changed.
