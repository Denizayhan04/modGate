# modgate bench: data/interim

129 files, git 3ac47f06ed18, policy 1 94bb57758b7e (frozen: True), manifest 2b49e82eb1ed

Positive = malicious. ModGate: blocked = anything but ACCEPT/CONVERT_ONLY; vanilla tools: exit code 1.
TP detected = found by the tool; TP fail-closed = refused by an error, missing coverage or mode.

## original labels

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:static_only | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 71.7 | 43 | 17 | 48.8 | 12781 | 5375 | 31510 | 57304 |
| modgate:full | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 71.7 | 43 | 17 | 48.8 | 17064 | 9458 | 35677 | 61415 |
| picklescan | 19 | 0 | 69 | 41 | 21.6 | 31.7 | 25.7 | 31.7 | 19 | 0 | 100.0 | 112 | 84 | 172 | 562 |
| modelscan | 0 | 0 | 69 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.2 | 203 | 176 | 267 | 669 |
| fickling | 59 | 5 | 64 | 1 | 48.0 | 98.3 | 64.5 | 98.3 | 59 | 0 | 95.3 | 549 | 57 | 1706 | 2960 |
| modelaudit | 60 | 0 | 69 | 0 | 46.5 | 100.0 | 63.5 | 100.0 | 60 | 0 | 100.0 | 11572 | 4648 | 28629 | 57130 |

## benign files that carry executable code (cloudpickle code objects) set aside (20 files; the others unchanged)

| Tool | TP | TN | FP | FN | P % | R % | F1 % | R(detect) % | TP detected | TP fail-closed | Coverage % | mean ms | median ms | p90 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:static_only | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 71.7 | 43 | 17 | 39.4 | 12422 | 3376 | 31510 | 52221 |
| modgate:full | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 71.7 | 43 | 17 | 39.4 | 16687 | 7492 | 35677 | 60704 |
| picklescan | 19 | 0 | 49 | 41 | 27.9 | 31.7 | 29.7 | 31.7 | 19 | 0 | 100.0 | 110 | 80 | 173 | 217 |
| modelscan | 0 | 0 | 49 | 60 | 0.0 | 0.0 | - | 0.0 | 0 | 0 | 99.1 | 201 | 169 | 271 | 325 |
| fickling | 59 | 5 | 44 | 1 | 57.3 | 98.3 | 72.4 | 98.3 | 59 | 0 | 94.5 | 639 | 57 | 1904 | 2960 |
| modelaudit | 60 | 0 | 49 | 0 | 55.0 | 100.0 | 71.0 | 100.0 | 60 | 0 | 100.0 | 11115 | 2879 | 28629 | 49349 |

## tool versions and settings

```
{
 "modgate_analyzers": {
  "picklescan": "1.0.5",
  "modelscan": "0.8.8",
  "fickling": "0.1.13",
  "modelaudit": "0.2.59",
  "opcode": "1"
 },
 "modgate_settings": {
  "normalize": true,
  "static_only_needs_dynamic": "REJECT"
 },
 "vanilla": {
  "picklescan": {
   "version": "1.0.5",
   "timeout_s": 300,
   "normalize": false,
   "positive_exit_code": 1,
   "command": [
    "/home/deniz/Desktop/modGate-rules-v1/tools/venvs/picklescan/bin/picklescan",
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
    "/home/deniz/Desktop/modGate-rules-v1/tools/venvs/modelscan/bin/modelscan",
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
    "/home/deniz/Desktop/modGate-rules-v1/tools/venvs/fickling/bin/fickling",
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
    "/home/deniz/Desktop/modGate-rules-v1/tools/venvs/modelaudit/bin/modelaudit",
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
