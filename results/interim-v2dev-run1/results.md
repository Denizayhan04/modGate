# modgate bench: data/interim

129 files, git 9c12c05613ab, policy 2-dev 4d5e3b83b34a (frozen: False), manifest 2b49e82eb1ed

Positive = malicious. ModGate: blocked = anything but ACCEPT/CONVERT_ONLY; vanilla tools: exit code 1.
TP detected = found by the tool; TP fail-closed = refused by an error, missing coverage or mode.

Detector rows: positive = alarm (resolved opcode dangerous_import that is no code-object constructor, or CRITICAL behaviour in the observe run). There is no fail-closed refusal: an error, missing coverage or a failed load is a *no alarm* that shows up in the columns below.

## file level: original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 75.0 | 45 | 15 | 50.4 | 12522 | 5125 | 30825 | 56409 |
| modgate:gate | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 75.0 | 45 | 15 | 50.4 | 16576 | 9150 | 34873 | 60446 |
| modgate:detector | 51 | 69 | 0 | 9 | 100.0 | 85.0 | 91.9 | 85.0 | 51 | 0 | 100.0 | 13185 | 5676 | 31288 | 56855 |
| modgate:detector-static | 45 | 69 | 0 | 15 | 100.0 | 75.0 | 85.7 | 75.0 | 45 | 0 | 100.0 | 12522 | 5125 | 30825 | 56409 |
| modgate:detector-dynamic | 21 | 69 | 0 | 39 | 100.0 | 35.0 | 51.9 | 35.0 | 21 | 0 | 100.0 | 663 | 476 | 968 | 3925 |
| modgate:detector+ns | 58 | 25 | 44 | 2 | 56.9 | 96.7 | 71.6 | 96.7 | 58 | 0 | 100.0 | 13185 | 5676 | 31288 | 56855 |
| modgate:detector+ns-static | 54 | 25 | 44 | 6 | 55.1 | 90.0 | 68.4 | 90.0 | 54 | 0 | 100.0 | 12522 | 5125 | 30825 | 56409 |
| picklescan | 19 | 0 | 69 | 41 | 21.6 | 31.7 | 25.7 | 31.7 | 19 | 0 | 100.0 | 109 | 81 | 167 | 539 |
| modelscan | 0 | 0 | 69 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.2 | 198 | 176 | 260 | 669 |
| fickling | 59 | 5 | 64 | 1 | 48.0 | 98.3 | 64.5 | 98.3 | 59 | 0 | 95.3 | 532 | 55 | 1685 | 2902 |
| modelaudit | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 100.0 | 11328 | 4782 | 28261 | 55103 |

## file level: benign files that carry executable code (cloudpickle code objects) set aside (20 files; the others unchanged)

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 75.0 | 45 | 15 | 41.3 | 12163 | 3316 | 30825 | 50465 |
| modgate:gate | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 75.0 | 45 | 15 | 41.3 | 16219 | 7341 | 34873 | 54530 |
| modgate:detector | 51 | 49 | 0 | 9 | 100.0 | 85.0 | 91.9 | 85.0 | 51 | 0 | 100.0 | 12872 | 4407 | 31288 | 50971 |
| modgate:detector-static | 45 | 49 | 0 | 15 | 100.0 | 75.0 | 85.7 | 75.0 | 45 | 0 | 100.0 | 12163 | 3316 | 30825 | 50465 |
| modgate:detector-dynamic | 21 | 49 | 0 | 39 | 100.0 | 35.0 | 51.9 | 35.0 | 21 | 0 | 100.0 | 710 | 489 | 1026 | 3925 |
| modgate:detector+ns | 58 | 5 | 44 | 2 | 56.9 | 96.7 | 71.6 | 96.7 | 58 | 0 | 100.0 | 12872 | 4407 | 31288 | 50971 |
| modgate:detector+ns-static | 54 | 5 | 44 | 6 | 55.1 | 90.0 | 68.4 | 90.0 | 54 | 0 | 100.0 | 12163 | 3316 | 30825 | 50465 |
| picklescan | 19 | 0 | 49 | 41 | 27.9 | 31.7 | 29.7 | 31.7 | 19 | 0 | 100.0 | 106 | 77 | 167 | 209 |
| modelscan | 0 | 0 | 49 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.1 | 195 | 162 | 265 | 303 |
| fickling | 59 | 5 | 44 | 1 | 57.3 | 98.3 | 72.4 | 98.3 | 59 | 0 | 94.5 | 619 | 54 | 1810 | 2902 |
| modelaudit | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 100.0 | 60 | 0 | 100.0 | 10879 | 2790 | 28261 | 48407 |

## model level (129 models in 129 files; 0 with more than one file)

A model is malicious if any of its files is, and flagged if any of its files is flagged (the manifest `model` column groups files; without it every file is its own model).

### model level, original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 75.0 | 45 | 15 | 50.4 | 12522 | 5125 | 30825 | 56409 |
| modgate:gate | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 75.0 | 45 | 15 | 50.4 | 16576 | 9150 | 34873 | 60446 |
| modgate:detector | 51 | 69 | 0 | 9 | 100.0 | 85.0 | 91.9 | 85.0 | 51 | 0 | 100.0 | 13185 | 5676 | 31288 | 56855 |
| modgate:detector-static | 45 | 69 | 0 | 15 | 100.0 | 75.0 | 85.7 | 75.0 | 45 | 0 | 100.0 | 12522 | 5125 | 30825 | 56409 |
| modgate:detector-dynamic | 21 | 69 | 0 | 39 | 100.0 | 35.0 | 51.9 | 35.0 | 21 | 0 | 100.0 | 663 | 476 | 968 | 3925 |
| modgate:detector+ns | 58 | 25 | 44 | 2 | 56.9 | 96.7 | 71.6 | 96.7 | 58 | 0 | 100.0 | 13185 | 5676 | 31288 | 56855 |
| modgate:detector+ns-static | 54 | 25 | 44 | 6 | 55.1 | 90.0 | 68.4 | 90.0 | 54 | 0 | 100.0 | 12522 | 5125 | 30825 | 56409 |
| picklescan | 19 | 0 | 69 | 41 | 21.6 | 31.7 | 25.7 | 31.7 | 19 | 0 | 100.0 | 109 | 81 | 167 | 539 |
| modelscan | 0 | 0 | 69 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.2 | 198 | 176 | 260 | 669 |
| fickling | 59 | 5 | 64 | 1 | 48.0 | 98.3 | 64.5 | 98.3 | 59 | 0 | 95.3 | 532 | 55 | 1685 | 2902 |
| modelaudit | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 100.0 | 11328 | 4782 | 28261 | 55103 |

## detector: findings that are not alarms (files per column)

| column | malicious files | benign files |
|---|---:|---:|
| unlisted_core_import | 30 | 44 |
| resource_limit | 0 | 0 |
| external_critical | 60 | 69 |
| error | 1 | 0 |
| coverage_missing | 0 | 0 |
| load_failed | 38 | 69 |
| code_object | 0 | 20 |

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
