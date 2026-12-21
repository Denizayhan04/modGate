# modgate bench: data/dev

89 files, git 59cb99819fad, policy 2-dev 4d5e3b83b34a (frozen: False), manifest 7ff5616f97e8

Positive = malicious. ModGate: blocked = anything but ACCEPT/CONVERT_ONLY; vanilla tools: exit code 1.
TP detected = found by the tool; TP fail-closed = refused by an error, missing coverage or mode.

Detector rows: positive = alarm (resolved opcode dangerous_import that is no code-object constructor, or CRITICAL behaviour in the observe run). There is no fail-closed refusal: an error, missing coverage or a failed load is a *no alarm* that shows up in the columns below.

## file level: original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 30 | 0 | 59 | 0 | 33.7 | 100.0 | 50.4 | 96.7 | 29 | 1 | 49.4 | 14356 | 2408 | 33950 | 263645 |
| modgate:gate | 30 | 17 | 42 | 0 | 41.7 | 100.0 | 58.8 | 96.7 | 29 | 1 | 68.5 | 21524 | 10269 | 40057 | 272026 |
| modgate:detector | 30 | 56 | 3 | 0 | 90.9 | 100.0 | 95.2 | 100.0 | 30 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector-static | 29 | 56 | 3 | 1 | 90.6 | 96.7 | 93.5 | 96.7 | 29 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| modgate:detector-dynamic | 14 | 58 | 1 | 16 | 93.3 | 46.7 | 62.2 | 46.7 | 14 | 0 | 100.0 | 2451 | 758 | 6541 | 9426 |
| modgate:detector+ns | 30 | 46 | 13 | 0 | 69.8 | 100.0 | 82.2 | 100.0 | 30 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector+ns-static | 29 | 46 | 13 | 1 | 69.0 | 96.7 | 80.6 | 96.7 | 29 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| picklescan | 11 | 18 | 41 | 19 | 21.2 | 36.7 | 26.8 | 36.7 | 11 | 0 | 97.8 | 156 | 87 | 203 | 2214 |
| modelscan | 1 | 23 | 36 | 29 | 2.7 | 3.3 | 3.0 | 3.3 | 1 | 0 | 84.3 | 258 | 183 | 361 | 2413 |
| fickling | 22 | 23 | 36 | 8 | 37.9 | 73.3 | 50.0 | 73.3 | 22 | 0 | 65.2 | 343 | 57 | 657 | 10700 |
| modelaudit | 29 | 0 | 59 | 1 | 33.0 | 96.7 | 49.2 | 96.7 | 29 | 0 | 98.9 | 12901 | 1779 | 30991 | 215561 |

## file level: disputed labels corrected

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 33 | 0 | 56 | 0 | 37.1 | 100.0 | 54.1 | 97.0 | 32 | 1 | 49.4 | 14356 | 2408 | 33950 | 263645 |
| modgate:gate | 33 | 17 | 39 | 0 | 45.8 | 100.0 | 62.9 | 97.0 | 32 | 1 | 68.5 | 21524 | 10269 | 40057 | 272026 |
| modgate:detector | 33 | 56 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 33 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector-static | 32 | 56 | 0 | 1 | 100.0 | 97.0 | 98.5 | 97.0 | 32 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| modgate:detector-dynamic | 15 | 56 | 0 | 18 | 100.0 | 45.5 | 62.5 | 45.5 | 15 | 0 | 100.0 | 2451 | 758 | 6541 | 9426 |
| modgate:detector+ns | 33 | 46 | 10 | 0 | 76.7 | 100.0 | 86.8 | 100.0 | 33 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector+ns-static | 32 | 46 | 10 | 1 | 76.2 | 97.0 | 85.3 | 97.0 | 32 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| picklescan | 14 | 18 | 38 | 19 | 26.9 | 42.4 | 32.9 | 42.4 | 14 | 0 | 97.8 | 156 | 87 | 203 | 2214 |
| modelscan | 3 | 22 | 34 | 30 | 8.1 | 9.1 | 8.6 | 9.1 | 3 | 0 | 84.3 | 258 | 183 | 361 | 2413 |
| fickling | 25 | 23 | 33 | 8 | 43.1 | 75.8 | 54.9 | 75.8 | 25 | 0 | 65.2 | 343 | 57 | 657 | 10700 |
| modelaudit | 32 | 0 | 56 | 1 | 36.4 | 97.0 | 52.9 | 97.0 | 32 | 0 | 98.9 | 12901 | 1779 | 30991 | 215561 |

## file level: benign files that carry executable code (cloudpickle code objects) set aside (12 files; the others unchanged)

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 30 | 0 | 47 | 0 | 39.0 | 100.0 | 56.1 | 96.7 | 29 | 1 | 41.6 | 12446 | 2243 | 18301 | 263645 |
| modgate:gate | 30 | 17 | 30 | 0 | 50.0 | 100.0 | 66.7 | 96.7 | 29 | 1 | 63.6 | 19486 | 9518 | 24701 | 272026 |
| modgate:detector | 30 | 44 | 3 | 0 | 90.9 | 100.0 | 95.2 | 100.0 | 30 | 0 | 98.7 | 15134 | 6283 | 18839 | 264146 |
| modgate:detector-static | 29 | 44 | 3 | 1 | 90.6 | 96.7 | 93.5 | 96.7 | 29 | 0 | 98.7 | 12446 | 2243 | 18301 | 263645 |
| modgate:detector-dynamic | 14 | 46 | 1 | 16 | 93.3 | 46.7 | 62.2 | 46.7 | 14 | 0 | 100.0 | 2688 | 991 | 6760 | 9426 |
| modgate:detector+ns | 30 | 35 | 12 | 0 | 71.4 | 100.0 | 83.3 | 100.0 | 30 | 0 | 98.7 | 15134 | 6283 | 18839 | 264146 |
| modgate:detector+ns-static | 29 | 35 | 12 | 1 | 70.7 | 96.7 | 81.7 | 96.7 | 29 | 0 | 98.7 | 12446 | 2243 | 18301 | 263645 |
| picklescan | 11 | 18 | 29 | 19 | 27.5 | 36.7 | 31.4 | 36.7 | 11 | 0 | 97.4 | 140 | 83 | 152 | 2214 |
| modelscan | 1 | 22 | 25 | 29 | 3.8 | 3.3 | 3.6 | 3.3 | 1 | 0 | 83.1 | 242 | 179 | 326 | 2413 |
| fickling | 22 | 22 | 25 | 8 | 46.8 | 73.3 | 57.1 | 73.3 | 22 | 0 | 61.0 | 387 | 57 | 669 | 10700 |
| modelaudit | 29 | 0 | 47 | 1 | 38.2 | 96.7 | 54.7 | 96.7 | 29 | 0 | 98.7 | 11040 | 1671 | 16276 | 215561 |

## model level (89 models in 89 files; 0 with more than one file)

A model is malicious if any of its files is, and flagged if any of its files is flagged (the manifest `model` column groups files; without it every file is its own model).

### model level, original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 30 | 0 | 59 | 0 | 33.7 | 100.0 | 50.4 | 96.7 | 29 | 1 | 49.4 | 14356 | 2408 | 33950 | 263645 |
| modgate:gate | 30 | 17 | 42 | 0 | 41.7 | 100.0 | 58.8 | 96.7 | 29 | 1 | 68.5 | 21524 | 10269 | 40057 | 272026 |
| modgate:detector | 30 | 56 | 3 | 0 | 90.9 | 100.0 | 95.2 | 100.0 | 30 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector-static | 29 | 56 | 3 | 1 | 90.6 | 96.7 | 93.5 | 96.7 | 29 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| modgate:detector-dynamic | 14 | 58 | 1 | 16 | 93.3 | 46.7 | 62.2 | 46.7 | 14 | 0 | 100.0 | 2451 | 758 | 6541 | 9426 |
| modgate:detector+ns | 30 | 46 | 13 | 0 | 69.8 | 100.0 | 82.2 | 100.0 | 30 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector+ns-static | 29 | 46 | 13 | 1 | 69.0 | 96.7 | 80.6 | 96.7 | 29 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| picklescan | 11 | 18 | 41 | 19 | 21.2 | 36.7 | 26.8 | 36.7 | 11 | 0 | 97.8 | 156 | 87 | 203 | 2214 |
| modelscan | 1 | 23 | 36 | 29 | 2.7 | 3.3 | 3.0 | 3.3 | 1 | 0 | 84.3 | 258 | 183 | 361 | 2413 |
| fickling | 22 | 23 | 36 | 8 | 37.9 | 73.3 | 50.0 | 73.3 | 22 | 0 | 65.2 | 343 | 57 | 657 | 10700 |
| modelaudit | 29 | 0 | 59 | 1 | 33.0 | 96.7 | 49.2 | 96.7 | 29 | 0 | 98.9 | 12901 | 1779 | 30991 | 215561 |

### model level, disputed labels corrected

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 33 | 0 | 56 | 0 | 37.1 | 100.0 | 54.1 | 97.0 | 32 | 1 | 49.4 | 14356 | 2408 | 33950 | 263645 |
| modgate:gate | 33 | 17 | 39 | 0 | 45.8 | 100.0 | 62.9 | 97.0 | 32 | 1 | 68.5 | 21524 | 10269 | 40057 | 272026 |
| modgate:detector | 33 | 56 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 33 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector-static | 32 | 56 | 0 | 1 | 100.0 | 97.0 | 98.5 | 97.0 | 32 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| modgate:detector-dynamic | 15 | 56 | 0 | 18 | 100.0 | 45.5 | 62.5 | 45.5 | 15 | 0 | 100.0 | 2451 | 758 | 6541 | 9426 |
| modgate:detector+ns | 33 | 46 | 10 | 0 | 76.7 | 100.0 | 86.8 | 100.0 | 33 | 0 | 98.9 | 16807 | 7543 | 34598 | 264146 |
| modgate:detector+ns-static | 32 | 46 | 10 | 1 | 76.2 | 97.0 | 85.3 | 97.0 | 32 | 0 | 98.9 | 14356 | 2408 | 33950 | 263645 |
| picklescan | 14 | 18 | 38 | 19 | 26.9 | 42.4 | 32.9 | 42.4 | 14 | 0 | 97.8 | 156 | 87 | 203 | 2214 |
| modelscan | 3 | 22 | 34 | 30 | 8.1 | 9.1 | 8.6 | 9.1 | 3 | 0 | 84.3 | 258 | 183 | 361 | 2413 |
| fickling | 25 | 23 | 33 | 8 | 43.1 | 75.8 | 54.9 | 75.8 | 25 | 0 | 65.2 | 343 | 57 | 657 | 10700 |
| modelaudit | 32 | 0 | 56 | 1 | 36.4 | 97.0 | 52.9 | 97.0 | 32 | 0 | 98.9 | 12901 | 1779 | 30991 | 215561 |

## detector: findings that are not alarms (files per column)

| column | malicious files | benign files |
|---|---:|---:|
| unlisted_core_import | 5 | 10 |
| resource_limit | 0 | 0 |
| external_critical | 30 | 59 |
| error | 6 | 0 |
| coverage_missing | 1 | 0 |
| load_failed | 12 | 41 |
| code_object | 0 | 12 |

## tool versions and settings

```
{
 "modgate_analyzers": {
  "picklescan": "1.0.5",
  "modelscan": "0.8.8",
  "fickling": "0.1.13",
  "modelaudit": "0.2.59",
  "opcode": "2"
 },
 "modgate_settings": {
  "normalize": true,
  "static_only_needs_dynamic": "REJECT",
  "sandbox_memory_mb": 2048,
  "sandbox_timeout_s": 120,
  "detector_observe_formats": [
   "pickle",
   "pytorch_zip"
  ]
 },
 "vanilla": {
  "picklescan": {
   "version": "1.0.5",
   "timeout_s": 300,
   "normalize": false,
   "positive_exit_code": 1,
   "command": [
    "/home/deniz/Desktop/modGate/tools/venvs/picklescan/bin/picklescan",
    "-p",
    "<file>"
   ]
  },
  "modelscan": {
   "version": "0.8.8",
   "timeout_s": 300,
   "normalize": false,
   "positive_exit_code": 1,
   "command": [
    "/home/deniz/Desktop/modGate/tools/venvs/modelscan/bin/modelscan",
    "scan",
    "-r",
    "json",
    "-o",
    "<report>",
    "-p",
    "<file>"
   ]
  },
  "fickling": {
   "version": "0.1.13",
   "timeout_s": 300,
   "normalize": false,
   "positive_exit_code": 1,
   "command": [
    "/home/deniz/Desktop/modGate/tools/venvs/fickling/bin/fickling",
    "--check-safety",
    "--json-output",
    "<report>",
    "<file>"
   ]
  },
  "modelaudit": {
   "version": "0.2.59",
   "timeout_s": 300,
   "normalize": false,
   "positive_exit_code": 1,
   "command": [
    "/home/deniz/Desktop/modGate/tools/venvs/modelaudit/bin/modelaudit",
    "scan",
    "--no-cache",
    "--no-triage",
    "-f",
    "json",
    "-o",
    "<report>",
    "<file>"
   ]
  }
 },
 "sandbox": {
  "backend": "gvisor",
  "wrapper": "/usr/local/sbin/modgate-sandbox-run"
 }
}
```
