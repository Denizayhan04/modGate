# modgate bench: data/interim

129 files, git 6e0c5cf3a777, policy 2-dev 4d5e3b83b34a (frozen: False), manifest 2b49e82eb1ed

Positive = malicious. ModGate: blocked = anything but ACCEPT/CONVERT_ONLY; vanilla tools: exit code 1.
TP detected = found by the tool; TP fail-closed = refused by an error, missing coverage or mode.

Detector rows: positive = alarm (resolved opcode dangerous_import that is no code-object constructor, or CRITICAL behaviour in the observe run). There is no fail-closed refusal: an error, missing coverage or a failed load is a *no alarm* that shows up in the columns below.

## file level: original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 62.0 | 12549 | 5100 | 30607 | 56808 |
| modgate:gate | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 62.0 | 16597 | 9177 | 34601 | 60794 |
| modgate:detector | 60 | 69 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 60 | 0 | 100.0 | 13221 | 5701 | 31122 | 57287 |
| modgate:detector-static | 60 | 69 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 60 | 0 | 100.0 | 12549 | 5100 | 30607 | 56808 |
| modgate:detector-dynamic | 21 | 69 | 0 | 39 | 100.0 | 35.0 | 51.9 | 35.0 | 21 | 0 | 100.0 | 672 | 466 | 1033 | 4042 |
| modgate:detector+ns | 60 | 25 | 44 | 0 | 57.7 | 100.0 | 73.2 | 100.0 | 60 | 0 | 100.0 | 13221 | 5701 | 31122 | 57287 |
| modgate:detector+ns-static | 60 | 25 | 44 | 0 | 57.7 | 100.0 | 73.2 | 100.0 | 60 | 0 | 100.0 | 12549 | 5100 | 30607 | 56808 |
| picklescan | 19 | 0 | 69 | 41 | 21.6 | 31.7 | 25.7 | 31.7 | 19 | 0 | 100.0 | 109 | 79 | 167 | 556 |
| modelscan | 0 | 0 | 69 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.2 | 198 | 178 | 259 | 681 |
| fickling | 59 | 5 | 64 | 1 | 48.0 | 98.3 | 64.5 | 98.3 | 59 | 0 | 95.3 | 531 | 54 | 1661 | 2904 |
| modelaudit | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 100.0 | 11333 | 4643 | 28402 | 52835 |

## file level: benign files that carry executable code (cloudpickle code objects) set aside (20 files; the others unchanged)

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 100.0 | 60 | 0 | 55.0 | 12185 | 3333 | 30607 | 50542 |
| modgate:gate | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 100.0 | 60 | 0 | 55.0 | 16239 | 7341 | 34601 | 54599 |
| modgate:detector | 60 | 49 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 60 | 0 | 100.0 | 12902 | 4375 | 31122 | 51081 |
| modgate:detector-static | 60 | 49 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 60 | 0 | 100.0 | 12185 | 3333 | 30607 | 50542 |
| modgate:detector-dynamic | 21 | 49 | 0 | 39 | 100.0 | 35.0 | 51.9 | 35.0 | 21 | 0 | 100.0 | 717 | 483 | 1034 | 4042 |
| modgate:detector+ns | 60 | 5 | 44 | 0 | 57.7 | 100.0 | 73.2 | 100.0 | 60 | 0 | 100.0 | 12902 | 4375 | 31122 | 51081 |
| modgate:detector+ns-static | 60 | 5 | 44 | 0 | 57.7 | 100.0 | 73.2 | 100.0 | 60 | 0 | 100.0 | 12185 | 3333 | 30607 | 50542 |
| picklescan | 19 | 0 | 49 | 41 | 27.9 | 31.7 | 29.7 | 31.7 | 19 | 0 | 100.0 | 106 | 77 | 168 | 206 |
| modelscan | 0 | 0 | 49 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.1 | 195 | 162 | 261 | 298 |
| fickling | 59 | 5 | 44 | 1 | 57.3 | 98.3 | 72.4 | 98.3 | 59 | 0 | 94.5 | 619 | 54 | 1779 | 2904 |
| modelaudit | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 100.0 | 60 | 0 | 100.0 | 10903 | 2791 | 28402 | 48809 |

## model level (129 models in 129 files; 0 with more than one file)

A model is malicious if any of its files is, and flagged if any of its files is flagged (the manifest `model` column groups files; without it every file is its own model).

### model level, original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 62.0 | 12549 | 5100 | 30607 | 56808 |
| modgate:gate | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 62.0 | 16597 | 9177 | 34601 | 60794 |
| modgate:detector | 60 | 69 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 60 | 0 | 100.0 | 13221 | 5701 | 31122 | 57287 |
| modgate:detector-static | 60 | 69 | 0 | 0 | 100.0 | 100.0 | 100.0 | 100.0 | 60 | 0 | 100.0 | 12549 | 5100 | 30607 | 56808 |
| modgate:detector-dynamic | 21 | 69 | 0 | 39 | 100.0 | 35.0 | 51.9 | 35.0 | 21 | 0 | 100.0 | 672 | 466 | 1033 | 4042 |
| modgate:detector+ns | 60 | 25 | 44 | 0 | 57.7 | 100.0 | 73.2 | 100.0 | 60 | 0 | 100.0 | 13221 | 5701 | 31122 | 57287 |
| modgate:detector+ns-static | 60 | 25 | 44 | 0 | 57.7 | 100.0 | 73.2 | 100.0 | 60 | 0 | 100.0 | 12549 | 5100 | 30607 | 56808 |
| picklescan | 19 | 0 | 69 | 41 | 21.6 | 31.7 | 25.7 | 31.7 | 19 | 0 | 100.0 | 109 | 79 | 167 | 556 |
| modelscan | 0 | 0 | 69 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.2 | 198 | 178 | 259 | 681 |
| fickling | 59 | 5 | 64 | 1 | 48.0 | 98.3 | 64.5 | 98.3 | 59 | 0 | 95.3 | 531 | 54 | 1661 | 2904 |
| modelaudit | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 100.0 | 11333 | 4643 | 28402 | 52835 |

## detector: findings that are not alarms (files per column)

| column | malicious files | benign files |
|---|---:|---:|
| unlisted_core_import | 23 | 44 |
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
