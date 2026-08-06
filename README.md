# Defense Evasion

<img align="left" width="500" height="500" src="./assets/images/project_image.png">

An educational reference documenting defense evasion techniques within the [MITRE ATT&CK](https://attack.mitre.org/) framework. This project covers directory masquerading, filesystem manipulation, artifact concealment, and detection strategies, designed for authorized use in cybersecurity training environments.

<br><br>
<br><br>

## Table of Contents

- [1. Hidden Directories via Unicode Obfuscation](defense_evasion.md#1-hidden-directories-via-unicode-obfuscation)
- [2. Fractional Slash Directory Masquerading](defense_evasion.md#2-fractional-slash-directory-masquerading)
  - [Additional Unicode-Based Masquerading](defense_evasion.md#additional-unicode-based-masquerading)
  - [Force Removing a Directory by Inode](defense_evasion.md#force-removing-a-directory-by-inode)
- [3. Advanced Visual Masquerading (Right-to-Left Override)](defense_evasion.md#3-advanced-visual-masquerading-right-to-left-override)
- [4. Timestamp Manipulation (Timestomping)](defense_evasion.md#4-timestamp-manipulation-timestomping)
- [5. Alternate Data Streams (NTFS-Specific)](defense_evasion.md#5-alternate-data-streams-ntfs-specific)
- [6. Log Clearing and Command History Removal](defense_evasion.md#6-log-clearing-and-command-history-removal)
- [7. Sandbox Evasion and Environment Awareness](defense_evasion.md#7-sandbox-evasion-and-environment-awareness)
- [8. Persistence via File Monitoring and Exponential Replication](defense_evasion.md#8-persistence-via-file-monitoring-and-exponential-replication)
- [9. Homoglyph Attack (Unicode Character Substitution)](defense_evasion.md#9-homoglyph-attack-unicode-character-substitution)
  - [Programmatic Detection via Python](defense_evasion.md#programmatic-detection-via-python)
  - [Detection via Linux Auditd](defense_evasion.md#detection-via-linux-auditd)
  - [Detection via YARA](defense_evasion.md#detection-via-yara)
- [10. Network-Layer Evasion: IDN Homograph Attacks](defense_evasion.md#10-network-layer-evasion-idn-homograph-attacks)
  - [Punycode Translation](defense_evasion.md#punycode-translation)
  - [Detection via DNS/Proxy Logs (SIEM Logic)](defense_evasion.md#detection-via-dnsproxy-logs-siem-logic)
  - [Programmatic Detection and Normalization (Python)](defense_evasion.md#programmatic-detection-and-normalization-python)
  - [Browser Mitigations and Attacker Bypasses](defense_evasion.md#browser-mitigations-and-attacker-bypasses)
- [11. File Concealment via File Descriptors (Shadow Files)](defense_evasion.md#11-file-concealment-via-file-descriptors-shadow-files)
  - [Demonstration](defense_evasion.md#demonstration)
  - [Shadow File Tool](defense_evasion.md#shadow-file-tool)
- [12. Execution in RAM (Fileless Execution)](defense_evasion.md#12-execution-in-ram-fileless-execution)
  - [Technique 1: `memfd_create` (Kernel-Level)](defense_evasion.md#technique-1-memfd_create-kernel-level)
  - [Technique 2: Shared Memory (`/dev/shm`)](defense_evasion.md#technique-2-shared-memory-devshm)
  - [The `quiet toram` Boot Parameters](defense_evasion.md#the-quiet-toram-boot-parameters)
- [13. System Call Monitoring via BPFtrace](defense_evasion.md#13-system-call-monitoring-via-bpftrace)
- [14. Bash Profile Manipulation (Shell Configuration Hijacking)](defense_evasion.md#14-bash-profile-manipulation-shell-configuration-hijacking)
  - [Demonstration: Command Filtering via Bashrc Injection](defense_evasion.md#demonstration-command-filtering-via-bashrc-injection)
  - [Technical Note: Avoiding Infinite Recursion](defense_evasion.md#technical-note-avoiding-infinite-recursion)
  - [Defensive Implications](defense_evasion.md#defensive-implications)
- [Appendix: MITRE ATT&CK Technique Index](defense_evasion.md#appendix-mitre-attack-technique-index)

## Project Structure

```
defense-evasion/
├── .gitignore                  # Git ignore rules
├── README.md                   # This document
├── DISCLAIMER.md               # Legal disclaimer and liability waiver
├── ATTRIBUTION.md              # Creative Commons attribution requirements
├── LICENSE                     # CC BY 4.0 license
├── defense_evasion.md          # Full educational reference
├── assets/
│   └── images/                 # Screenshots referenced throughout
└── tools/
    ├── stealth/
    │   └── shadow_file.py      # File hiding tool using file descriptors
    └── watcher/
        └── watch_commands.sh   # BPFtrace command monitoring script
```

## Tools

### `shadow_file.py`

A file concealment tool that leverages Linux file descriptor retention to temporarily hide files from the filesystem. Operates in five modes:

| Mode | Command | Description |
|---|---|---|
| **Shadow** | `sudo python3 shadow_file.py shadow [filename]` | Unlinks the file and holds the data block open via a background process |
| **Hunt** | `sudo python3 shadow_file.py hunt [pid]` | Inspects a specific PID's file descriptors for shadow files |
| **Restore** | `sudo python3 shadow_file.py restore [pid\|path] [dest]` | Restores deleted file content by PID or filename. Lists all matches with PIDs and process names when multiple shadows share the same name. Warns if shadow fds are 0 bytes. |
| **Kill** | `sudo python3 shadow_file.py kill [pid]` | Terminates the holding process, releasing the inode for garbage collection |
| **Search** | `sudo python3 shadow_file.py search` | Scans all system processes for shadow file descriptors |

### `watch_commands.sh`

A BPFtrace one-liner that monitors the `execve` system call in real-time, capturing every binary execution event across the system:

```bash
sudo ./tools/watcher/watch_commands.sh
```

This hook intercepts command execution at the kernel level, regardless of history file manipulation.

## Techniques Reference

| # | Technique | MITRE ID | Section |
|---|---|---|---|
| 1 | Hidden Directories via Unicode Obfuscation | T1564.001 | [Go](defense_evasion.md#1-hidden-directories-via-unicode-obfuscation) |
| 2 | Fractional Slash Directory Masquerading | T1036 | [Go](defense_evasion.md#2-fractional-slash-directory-masquerading) |
| 3 | Advanced Visual Masquerading (RTLO) | T1036.008 | [Go](defense_evasion.md#3-advanced-visual-masquerading-right-to-left-override) |
| 4 | Timestamp Manipulation (Timestomping) | T1070.006 | [Go](defense_evasion.md#4-timestamp-manipulation-timestomping) |
| 5 | Alternate Data Streams (NTFS-Specific) | T1564.004 | [Go](defense_evasion.md#5-alternate-data-streams-ntfs-specific) |
| 6 | Log Clearing and Command History Removal | T1070 | [Go](defense_evasion.md#6-log-clearing-and-command-history-removal) |
| 7 | Sandbox Evasion and Environment Awareness | T1497 | [Go](defense_evasion.md#7-sandbox-evasion-and-environment-awareness) |
| 8 | Persistence via File Monitoring and Exponential Replication | TA0003 | [Go](defense_evasion.md#8-persistence-via-file-monitoring-and-exponential-replication) |
| 9 | Homoglyph Attack (Unicode Character Substitution) | T1036.008 | [Go](defense_evasion.md#9-homoglyph-attack-unicode-character-substitution) |
| 10 | Network-Layer Evasion: IDN Homograph Attacks | T1071 | [Go](defense_evasion.md#10-network-layer-evasion-idn-homograph-attacks) |
| 11 | File Concealment via File Descriptors (Shadow Files) | T1564.001 | [Go](defense_evasion.md#11-file-concealment-via-file-descriptors-shadow-files) |
| 12 | Execution in RAM (Fileless Execution) | T1059 | [Go](defense_evasion.md#12-execution-in-ram-fileless-execution) |
| 13 | System Call Monitoring via BPFtrace | T1059.004 | [Go](defense_evasion.md#13-system-call-monitoring-via-bpftrace) |
| 14 | Bash Profile Manipulation (Shell Configuration Hijacking) | T1546.004 | [Go](defense_evasion.md#14-bash-profile-manipulation-shell-configuration-hijacking) |

## References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [MITRE ATT&CK - Defense Evasion](https://attack.mitre.org/tactics/TA0005/)
- [Linux man pages](https://man7.org/linux/man-pages/)


## Attribution & Licensing

This repository is licensed under the **Creative Commons Attribution 4.0 International (CC BY 4.0)** license.

### Attribution Requirements

Any redistribution, mirroring, or derivative use of this project must credit the source repository:

1. **Author Name:** `HelixCipher`

2. **Source Link:** [https://github.com/HelixCipher/defense-evasion](https://github.com/HelixCipher/defense-evasion)

3. **Change Log:** Clearly state if modifications were made to the original project structure.

#### Example Reference Block

>This research utilizes materials from the *Defense Evasion* repository by `HelixCipher`, licensed under CC BY 4.0. Source: https://github.com/HelixCipher/defense-evasion

---

## Terms of Use
For the complete legal framework, waiver of liability, and systemic compliance definitions, review the [DISCLAIMER.md](./DISCLAIMER.md) before cloning this repository.



---

## Legal & Ethical Note

This repository is for educational purposes. Use the tool responsibly and lawfully. Do not use to facilitate illegal activity.
