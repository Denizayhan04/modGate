---
name: test-samples
description: Use when creating test or development model samples (benign or malicious-looking pickles, torch zips, safetensors) or when touching data/dev — defines which payloads are allowed and the dataset-hygiene rules.
---

# Test and development samples

## Allowed payloads (canary only)

Malicious-looking samples exist to exercise detectors. Their payloads must be inert even
if someone loads them by mistake:

- Imports/calls that *look* dangerous to a scanner but do nothing harmful when run:
  `os.system("echo MODGATE_CANARY")`, `builtins.print("MODGATE_CANARY")`,
  `pathlib.Path("/tmp/modgate-canary").touch()`.
- Indirection variants are fine as long as the final effect is a canary
  (e.g. `getattr(__import__("os"), "system")("echo MODGATE_CANARY")`).

Never write payloads that open sockets, spawn shells, read credentials or home
directories, download anything, delete or overwrite files, or persist.

## How to build them

- Build pickles by writing opcodes directly or via a helper class with `__reduce__`
  in `tests/samplegen.py`. Generating a pickle never loads one — that is fine.
- Never call `pickle.load(s)` / `torch.load` on a sample outside `sandbox/`.
  To assert what a sample contains, inspect it with `pickletools.genops`.

## Dataset hygiene

- `data/dev/` = SafePickle Hugging Face dataset + our synthetic samples. Keep a
  `data/dev/MANIFEST.tsv` with `sha256  label  source  path`.
- Do not add samples from MalHug or Casey et al. — they are sources of the PickleBall
  held-out set.
- When the held-out hash list exists (`data/heldout_hashes.txt`, produced once by the
  user), drop every dev file whose SHA-256 appears in it and log how many were dropped.
- Never read `data/heldout/`.
