# modgate bench: /home/deniz/Desktop/modGate/data/pickleball

352 files, git 2aba9aaade50, policy 2 a431e8f7c299 (frozen: True), manifest d530ec9ced6a

Positive = malicious. ModGate: blocked = anything but ACCEPT/CONVERT_ONLY; vanilla tools: exit code 1.
TP detected = found by the tool; TP fail-closed = refused by an error, missing coverage or mode.

**WARNING: the sandbox failed on 2 file(s); the modgate:gate column is not a valid full-pipeline result** (is the job directory under allowed_roots in /etc/modgate/sandbox.conf? see --tmp-dir).

Detector rows: positive = alarm (resolved opcode dangerous_import that is no code-object constructor, or CRITICAL behaviour in the observe run). There is no fail-closed refusal: an error, missing coverage or a failed load is a *no alarm* that shows up in the columns below.

## file level: original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 84 | 0 | 268 | 0 | 23.9 | 100.0 | 38.5 | 97.6 | 82 | 2 | 23.3 | 11413 | 4474 | 9349 | 302412 |
| modgate:gate | 84 | 98 | 170 | 0 | 33.1 | 100.0 | 49.7 | 97.6 | 82 | 2 | 51.1 | 26425 | 10655 | 51984 | 359373 |
| modgate:detector | 81 | 268 | 0 | 3 | 100.0 | 96.4 | 98.2 | 96.4 | 81 | 0 | 92.9 | 23063 | 9958 | 33150 | 358455 |
| modgate:detector-static | 81 | 268 | 0 | 3 | 100.0 | 96.4 | 98.2 | 96.4 | 81 | 0 | 97.7 | 11413 | 4474 | 9349 | 302412 |
| modgate:detector-dynamic | 40 | 268 | 0 | 44 | 100.0 | 47.6 | 64.5 | 47.6 | 40 | 0 | 95.2 | 11650 | 4522 | 24412 | 175702 |
| modgate:detector+ns | 82 | 268 | 0 | 2 | 100.0 | 97.6 | 98.8 | 97.6 | 82 | 0 | 92.9 | 23063 | 9958 | 33150 | 358455 |
| modgate:detector+ns-static | 82 | 268 | 0 | 2 | 100.0 | 97.6 | 98.8 | 97.6 | 82 | 0 | 97.7 | 11413 | 4474 | 9349 | 302412 |
| picklescan | 78 | 252 | 16 | 6 | 83.0 | 92.9 | 87.6 | 92.9 | 78 | 0 | 99.7 | 215 | 91 | 172 | 8293 |
| modelscan | 75 | 252 | 16 | 9 | 82.4 | 89.3 | 85.7 | 89.3 | 75 | 0 | 96.9 | 329 | 198 | 349 | 8419 |
| fickling | 29 | 253 | 15 | 55 | 65.9 | 34.5 | 45.3 | 34.5 | 29 | 0 | 12.5 | 55 | 53 | 59 | 139 |
| modelaudit | 83 | 8 | 260 | 1 | 24.2 | 98.8 | 38.9 | 98.8 | 83 | 0 | 98.9 | 7647 | 2445 | 4710 | 225830 |

## model level (352 models in 352 files; 0 with more than one file)

A model is malicious if any of its files is, and flagged if any of its files is flagged (the manifest `model` column groups files; without it every file is its own model).

### model level, original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 84 | 0 | 268 | 0 | 23.9 | 100.0 | 38.5 | 97.6 | 82 | 2 | 23.3 | 11413 | 4474 | 9349 | 302412 |
| modgate:gate | 84 | 98 | 170 | 0 | 33.1 | 100.0 | 49.7 | 97.6 | 82 | 2 | 51.1 | 26425 | 10655 | 51984 | 359373 |
| modgate:detector | 81 | 268 | 0 | 3 | 100.0 | 96.4 | 98.2 | 96.4 | 81 | 0 | 92.9 | 23063 | 9958 | 33150 | 358455 |
| modgate:detector-static | 81 | 268 | 0 | 3 | 100.0 | 96.4 | 98.2 | 96.4 | 81 | 0 | 97.7 | 11413 | 4474 | 9349 | 302412 |
| modgate:detector-dynamic | 40 | 268 | 0 | 44 | 100.0 | 47.6 | 64.5 | 47.6 | 40 | 0 | 95.2 | 11650 | 4522 | 24412 | 175702 |
| modgate:detector+ns | 82 | 268 | 0 | 2 | 100.0 | 97.6 | 98.8 | 97.6 | 82 | 0 | 92.9 | 23063 | 9958 | 33150 | 358455 |
| modgate:detector+ns-static | 82 | 268 | 0 | 2 | 100.0 | 97.6 | 98.8 | 97.6 | 82 | 0 | 97.7 | 11413 | 4474 | 9349 | 302412 |
| picklescan | 78 | 252 | 16 | 6 | 83.0 | 92.9 | 87.6 | 92.9 | 78 | 0 | 99.7 | 215 | 91 | 172 | 8293 |
| modelscan | 75 | 252 | 16 | 9 | 82.4 | 89.3 | 85.7 | 89.3 | 75 | 0 | 96.9 | 329 | 198 | 349 | 8419 |
| fickling | 29 | 253 | 15 | 55 | 65.9 | 34.5 | 45.3 | 34.5 | 29 | 0 | 12.5 | 55 | 53 | 59 | 139 |
| modelaudit | 83 | 8 | 260 | 1 | 24.2 | 98.8 | 38.9 | 98.8 | 83 | 0 | 98.9 | 7647 | 2445 | 4710 | 225830 |

## detector: findings that are not alarms (files per column)

| column | malicious files | benign files |
|---|---:|---:|
| unlisted_core_import | 4 | 0 |
| resource_limit | 0 | 66 |
| external_critical | 84 | 260 |
| error | 3 | 83 |
| coverage_missing | 0 | 25 |
| load_failed | 45 | 98 |
| code_object | 1 | 0 |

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
    "/home/deniz/Desktop/modGate-rules-v2/tools/venvs/picklescan/bin/picklescan",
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
    "/home/deniz/Desktop/modGate-rules-v2/tools/venvs/modelscan/bin/modelscan",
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
    "/home/deniz/Desktop/modGate-rules-v2/tools/venvs/fickling/bin/fickling",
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
    "/home/deniz/Desktop/modGate-rules-v2/tools/venvs/modelaudit/bin/modelaudit",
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
