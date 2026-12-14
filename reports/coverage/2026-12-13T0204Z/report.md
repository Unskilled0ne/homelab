# Detection coverage 2026-12-13T0204Z

Coverage score: **0%** across 19 Atomic Red Team tests (0 detected, 0 alerted, 17 missed, 2 errors).

| Technique | Test | Execution | Verdict | Detections |
| --- | --- | --- | --- | --- |
| T1003.008 | Access /etc/shadow (Local) | ok | missed | - |
| T1003.008 | Access /etc/passwd (Local) | ok | missed | - |
| T1049 | System Network Connections Discovery via ss or lsof (Linux/MacOS) | ok | missed | - |
| T1053.003 | Cron - Add script to /etc/cron.d folder | ok | missed | - |
| T1057 | Process Discovery - ps | ok | missed | - |
| T1059.004 | Obfuscated command line scripts | ok | missed | - |
| T1070.003 | Clear Bash history (rm) | ok | missed | - |
| T1082 | List OS Information | ok | missed | - |
| T1087.001 | Enumerate all accounts (Local) | ok | missed | - |
| T1087.001 | View sudoers access | ok | missed | - |
| T1136.001 | Create a user account on a Linux system | ok | missed | - |
| T1136.001 | Create a new user in Linux with `root` UID and GID. | ok | missed | - |
| T1140 | Base64 decoding with shell utilities | ok | missed | - |
| T1222.002 | chmod - Change file or folder mode (numeric mode) | exit 1 | error | - |
| T1548.001 | Set a SetUID flag on file | ok | missed | - |
| T1548.001 | Provide the SetUID capability to a file | ok | missed | - |
| T1552.004 | Discover Private SSH Keys | ok | missed | - |
| T1552.004 | Find TLS private key files | exit 1 | error | - |
| T1564.001 | Create a hidden file in a hidden directory | ok | missed | - |
