# Defense Evasion

Defense evasion encompasses techniques used by threat actors to evade detection, bypass security controls, and mask activities from both automated tools and security analysts. This educational project provides a hands-on walkthrough of these methods, including directory masquerading, file manipulation, and artifact concealment within the MITRE ATT&CK framework.

## Table of Contents

- [1. Hidden Directories via Unicode Obfuscation](#1-hidden-directories-via-unicode-obfuscation)
- [2. Fractional Slash Directory Masquerading](#2-fractional-slash-directory-masquerading)
  - [Additional Unicode-Based Masquerading](#additional-unicode-based-masquerading)
  - [Force Removing a Directory by Inode](#force-removing-a-directory-by-inode)
- [3. Advanced Visual Masquerading (Right-to-Left Override)](#3-advanced-visual-masquerading-right-to-left-override)
- [4. Timestamp Manipulation (Timestomping)](#4-timestamp-manipulation-timestomping)
- [5. Alternate Data Streams (NTFS-Specific)](#5-alternate-data-streams-ntfs-specific)
- [6. Log Clearing and Command History Removal](#6-log-clearing-and-command-history-removal)
- [7. Sandbox Evasion and Environment Awareness](#7-sandbox-evasion-and-environment-awareness)
- [8. Persistence via File Monitoring and Exponential Replication](#8-persistence-via-file-monitoring-and-exponential-replication)
- [9. Homoglyph Attack (Unicode Character Substitution)](#9-homoglyph-attack-unicode-character-substitution)
  - [Programmatic Detection via Python](#programmatic-detection-via-python)
  - [Detection via Linux Auditd](#detection-via-linux-auditd)
  - [Detection via YARA](#detection-via-yara)
- [10. Network-Layer Evasion: IDN Homograph Attacks](#10-network-layer-evasion-idn-homograph-attacks)
  - [Punycode Translation](#punycode-translation)
  - [Detection via DNS/Proxy Logs (SIEM Logic)](#detection-via-dnsproxy-logs-siem-logic)
  - [Programmatic Detection and Normalization (Python)](#programmatic-detection-and-normalization-python)
  - [Browser Mitigations and Attacker Bypasses](#browser-mitigations-and-attacker-bypasses)
- [11. File Concealment via File Descriptors (Shadow Files)](#11-file-concealment-via-file-descriptors-shadow-files)
  - [Demonstration](#demonstration)
  - [Shadow File Tool](#shadow-file-tool)
- [12. Execution in RAM (Fileless Execution)](#12-execution-in-ram-fileless-execution)
  - [Technique 1: `memfd_create` (Kernel-Level)](#technique-1-memfd_create-kernel-level)
  - [Technique 2: Shared Memory (`/dev/shm`)](#technique-2-shared-memory-devshm)
  - [The `quiet toram` Boot Parameters](#the-quiet-toram-boot-parameters)
- [13. System Call Monitoring via BPFtrace](#13-system-call-monitoring-via-bpftrace)
- [14. Bash Profile Manipulation (Shell Configuration Hijacking)](#14-bash-profile-manipulation-shell-configuration-hijacking)
  - [Demonstration: Command Filtering via Bashrc Injection](#demonstration-command-filtering-via-bashrc-injection)
  - [Technical Note: Avoiding Infinite Recursion](#technical-note-avoiding-infinite-recursion)
  - [Defensive Implications](#defensive-implications)

- [Appendix: MITRE ATT&CK Technique Index](#appendix-mitre-attack-technique-index)

---

## 1. Hidden Directories via Unicode Obfuscation

**MITRE ATT&CK Reference**: [T1564.001 — Hidden Files and Directories](https://attack.mitre.org/techniques/T1564/001/)

![](./assets/images/intro_image.jpeg)

Observe the terminal output above. A subtle anomaly is present, one that is intentionally designed to evade casual inspection. A hard to miss directory exists within the listing, leveraging Unicode obfuscation to blend into the filesystem structure.

![](./assets/images/invisable.jpeg)


Such a directory can be created using a zero-width space character (U+200B), which renders no visible glyph in most terminal emulators and file managers:

```bash
mkdir $'\u200B'
```

The directory exists within the filesystem but presents no visible characters, making it difficult to identify, particularly when embedded within a large directory tree. Navigation into this directory requires using the same Unicode escape sequence:

```bash
cd $'\u200B'
```

![](./assets/images/invisi.jpeg)

Even the `pwd` command can obscure the true path context. An analyst may believe the current working directory remains unchanged, when in fact the shell has traversed into the hidden subdirectory:


![](./assets/images/invisi2.jpeg)

The resulting path exhibits anomalous formatting that can impede automated tools from correctly resolving the file path, effectively concealing malware from standard enumeration techniques.

---

## 2. Fractional Slash Directory Masquerading

**MITRE ATT&CK Reference**: [T1036 — Masquerading](https://attack.mitre.org/techniques/T1036/)

Beyond zero-width spaces, adversaries can leverage visually similar Unicode characters to create deceptive directory names. The fractional slash (U+2215) is visually indistinguishable from the standard forward slash (U+002F) in most fonts:

```bash
mkdir $'dir1\u2215dir2'
```

![](./assets/images/subdir.jpeg)

This creates a single directory that visually mimics a nested path structure (`dir1/dir2`). Upon closer inspection of the path, a subtle distinction emerges — the final slash is a fractional slash, a character used in mathematical notation, not filesystem path resolution:

![](./assets/images/subdir2.jpeg)

If an adversary places malware within this directory, it appears to reside within `dir2`. However, the actual path is `dir1` followed by a fractional slash and `dir2`, a single directory name, not a nested structure:

![](./assets/images/subdir3.jpeg)

Attempting deletion with a standard forward slash will fail, as the kernel interprets it as a non-existent path:

![](./assets/images/subdir4.jpeg)

The deletion attempt fails because the user specified a standard forward slash rather than the fractional slash character. The kernel cannot resolve the path, and the directory remains intact.

### Additional Unicode-Based Masquerading

Adversaries can leverage various Unicode characters to create directories that mimic terminal icons or system artifacts:

```bash
mkdir $'\xF0\x9F\x93\x81'
```

![](./assets/images/icon.jpeg)

![](./assets/images/unicode_based_masquerading.jpeg)

This technique extends beyond Unicode obfuscation. Adversaries can also mimic legitimate system directory names. When a Linux filesystem is served as a network share to Windows clients, the adversary may create directories using Windows reserved names:

```bash
mkdir CON COM1 NUL PRN
```

These names are reserved by the Windows operating system and cannot be created through standard Windows APIs. Client-side tools on Windows endpoints may encounter difficulty detecting or deleting these directories, as the names fall outside normal filesystem operations. From the Linux side, deletion can be performed via tab completion, though this approach is impractical at scale.

![](./assets/images/delete.jpeg)

A more reliable approach is to delete the directory by its inode number rather than attempting to resolve the exact name:

![](./assets/images/delete2.jpeg)

![](./assets/images/delete3.jpeg)

### Force Removing a Directory by Inode

When a file or directory exhibits corrupted, obfuscated, or untypeable naming, the inode-based deletion method provides a reliable remediation path. The following command demonstrates this approach:

```bash
find . -maxdepth 2 -inum 525322 -exec rm -rf {} +
```

**Command Breakdown:**

| Component | Description |
| :--- | :--- |
| **`find .`** | Starts the search from the current working directory (find is recursive by default). |
| **`-maxdepth 2`** | Restricts traversal to the current directory and one level of subdirectories, preventing unintended full-filesystem scans. |
| **`-inum 525322`** | Filters results by the inode number, bypassing the need to resolve the filename directly. |
| **`-exec ... {} +`** | Executes the specified command on all matched results. The `{}` placeholder is replaced with the resolved path, and `+` batches the operation for efficiency. |
| **`rm`** | The standard Linux file removal utility. |
| **`-r`** | Recursive flag — required for directory removal. Traverses and deletes all contents before removing the parent directory. |
| **`-f`** | Force flag — suppresses confirmation prompts and ignores non-existent files, ensuring the operation completes without user intervention. |

**Why this method is necessary:** Standard `rm` operations fail when filenames contain invisible characters, corrupted encoding, or use illegal syntax. By targeting the inode the kernel's internal identifier for filesystem objects, the adversary's obfuscation is bypassed.

---

## 3. Advanced Visual Masquerading (Right-to-Left Override)

**MITRE ATT&CK Reference**: [T1036.008 — Masquerading: File Type Extension](https://attack.mitre.org/techniques/T1036/008/)

Unicode-based directory obfuscation is readily detected by automated scanning tools. A more sophisticated technique targets human perception directly: the Right-to-Left Override (RTLO) character (U+202E). This character forces the rendering engine to display subsequent text in reverse order, enabling an executable file to visually appear as a benign document.

**Concept**: A `.exe` or `.sh` file is displayed as `.txt` or `.jpg` in file managers and terminal listings.

```bash
# Creates a file named "normal_txt.sh" but displays as "normal_hs.txt"
touch $(printf "normal_\u202Etxt.sh")
```

This technique exploits the gap between how the filesystem stores the filename and how the terminal renderer displays it. The underlying filename remains unchanged, but the visual representation misleads the user into perceiving a different file type.

![](./assets/images/normal_hs.jpeg)

---

## 4. Timestamp Manipulation (Timestomping)

**MITRE ATT&CK Reference**: [T1070.006 — Indicator Removal: Timestomp](https://attack.mitre.org/techniques/T1070/006/)

Defenders routinely examine file timestamps (Modify, Access, Create/Birth, Change collectively known as MACB timestamps) during incident response to establish a timeline of malicious activity. Timestomping is the practice of modifying these timestamps to align with legitimate system files, making the malicious artifact appear as though it was installed with the base operating system.

```bash
# 1. Inspect the original timestamps
stat malicious_script.sh

# 2. Copy timestamps from a legitimate system file (e.g., /etc/passwd) onto the malicious script
touch -r /etc/passwd malicious_script.sh

# 3. Verify the timestamps now match the legitimate file
stat malicious_script.sh
```

This technique is effective against timeline-based detection methodologies. Robust forensic analysis should correlate timestamps across multiple sources (e.g., filesystem journals, backup artifacts, SIEM logs) rather than relying solely on MACB metadata.

---

## 5. Alternate Data Streams (NTFS-Specific)

**MITRE ATT&CK Reference**: [T1564.004 — NTFS File Attributes](https://attack.mitre.org/techniques/T1564/004/)

Alternate Data Streams (ADS) are a feature of the NTFS file system that allows a single file to contain multiple named data streams. The default data stream is the one visible to users; additional streams are not displayed by standard file explorers and do not affect the reported file size.

**Concept**: A malicious payload is embedded within an alternate data stream of a benign text file, leaving the visible file size unchanged.

```powershell
# 1. Create a standard text file
echo "This is a normal file." > readme.txt

# 2. Embed a secret payload within an alternate data stream named "hidden"
echo "Secret payload here" > readme.txt:hidden

# 3. Observe that readme.txt retains its original small size in directory listings
dir

# 4. Retrieve the hidden data by accessing the alternate stream
notepad.exe readme.txt:hidden
```

![](./assets/images/ntfs_specific.jpeg)

This technique is particularly effective for exfiltration or staged payload delivery on Windows endpoints, as the default file metadata (size, timestamps) does not reflect the presence of hidden content.

---

## 6. Log Clearing and Command History Removal

**MITRE ATT&CK Reference**: [T1070 — Indicator Removal on Host](https://attack.mitre.org/techniques/T1070/)

A critical component of defense evasion is eliminating the forensic trail. Adversaries may attempt to clear command history or modify log files to prevent retrospective analysis.

```bash
# Method A: Terminate the current session without persisting command history to disk
kill -9 $$

# Method B: Flush the current session's history from memory
history -c && history -w
```

**Defensive Note**: Reliance on `.bash_history` as a forensic artifact is insufficient. Robust security architectures employ centralized, append-only logging systems (e.g., Syslog, SIEM, Auditd) that capture commands in real-time before adversaries can clear them locally. The absence of `.bash_history` entries is itself an indicator of compromise that should trigger investigation.

---

## 7. Sandbox Evasion and Environment Awareness

**MITRE ATT&CK Reference**: [T1497 — Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/)

Before executing its primary payload, malware frequently performs environmental reconnaissance to determine whether it is executing within a malware analysis sandbox (e.g., Cuckoo Sandbox, Any.Run) or a virtual machine used by security researchers. Detection of an analysis environment causes the malware to terminate or execute benign code to evade behavioral analysis.

**Concept**: Evasion through environmental fingerprinting — CPU core count, system uptime, memory allocation, and user activity heuristics.

```bash
# 1. Detect sandbox environments with insufficient CPU cores (common in analysis VMs)
CPU_CORES=$(nproc)
if [ "$CPU_CORES" -lt 2 ]; then
    echo "[!] Sandbox detected (Low CPU). Exiting cleanly."
    exit 0
fi

# 2. Detect sandbox environments with low uptime (sandboxes often reboot frequently)
UPTIME_MINUTES=$(awk '{print int($1/60)}' /proc/uptime)
if [ "$UPTIME_MINUTES" -lt 10 ]; then
    echo "[!] Sandbox detected (Low Uptime). Exiting cleanly."
    exit 0
fi

echo "[+] Safe environment confirmed. Executing payload..."
```

**Defensive Countermeasure**: Modern sandboxes must be configured to emulate realistic workstation environments, including randomized file structures, simulated user activity (mouse movements, browser history), realistic uptime values, and multi-core processor allocation to deceive environment-aware malware into detonating.

---

## 8. Persistence via File Monitoring and Exponential Replication

**MITRE ATT&CK Reference**: [TA0003 — Persistence](https://attack.mitre.org/tactics/TA0003/)

When a malicious file recreates itself upon deletion, a background process is typically monitoring the filesystem and responding to the removal event. The following script demonstrates self-replicating persistence with exponential growth, each deletion event triggers the creation of twice as many files as were previously present.

```bash
#!/bin/bash
# Educational script demonstrating self-replicating file persistence

TARGET_DIR="./quarantine"
mkdir -p "$TARGET_DIR"

# Initial file
echo "Catch me if you can" > "$TARGET_DIR/malware_1.txt"
file_counter=1

echo "[+] Guardian process started. Try deleting files inside '$TARGET_DIR'..."

while true; do
    # Check if the directory is empty or missing our files
    current_files=$(ls "$TARGET_DIR" 2>/dev/null | wc -l)
    
    if [ "$current_files" -lt "$file_counter" ]; then
        echo "[!] Deletion detected! Replicating..."
        
        # Double the number of files expected next time
        let "file_counter = file_counter * 2"
        
        # Cap to prevent system resource exhaustion
        if [ "$file_counter" -gt 32 ]; then
            echo "[!] Maximum educational cap reached (32 files) to prevent system crash."
            file_counter=32
        fi
        
        # Spawn the replicated files
        for i in $(seq 1 "$file_counter"); do
            echo "Immortal file $i" > "$TARGET_DIR/malware_$i.txt"
        done
    fi
    sleep 0.5
done
```

![](./assets/images/self_replicating_file_persistence.jpeg)

**Mechanism**: The script continuously monitors the target directory. Upon detecting a reduction in file count (indicating user deletion), it doubles the expected file count and recreates the directory contents. This exponential behavior makes manual removal increasingly impractical, demonstrating why understanding persistence mechanisms is critical for effective incident response.

---

## 9. Homoglyph Attack (Unicode Character Substitution)

**MITRE ATT&CK Reference**: [T1036.008 — Masquerading: File Type Extension](https://attack.mitre.org/techniques/T1036/008/)

Homoglyphs are characters from different alphabets or character sets (Cyrillic, Greek, Latin Extended) that are visually identical or nearly identical to standard ASCII characters but possess entirely different Unicode code points.

On a Linux filesystem, directories can be named using UTF-8 Unicode characters. This enables the creation of a directory that appears identical to `/home` to a human analyst, while the operating system treats it as an entirely distinct path.

**Standard ASCII `/home` character codes:**

| Character | Unicode Code Point |
| :--- | :--- |
| h | U+0068 |
| o | U+006F |
| m | U+006D |
| e | U+0065 |

**Obfuscated variant using Cyrillic look-alikes:**

| Character | Unicode Code Point | Visual Similarity |
| :--- | :--- | :--- |
| һ | U+04BB (Cyrillic Small Letter Shha) | h |
| о | U+043E (Cyrillic Small Letter O) | o |
| е | U+0435 (Cyrillic Small Letter Ie) | e |

```bash
# Create a directory named with Cyrillic homoglyphs that visually mimics "/home"
sudo mkdir -p "$(printf "/\u04BB\u043E\u006D\u0435")"

# Plant a payload within the spoofed directory using sudo and tee
echo "Malicious payload here" | sudo tee "$(printf "/\u04BB\u043E\u006D\u0435/payload.sh")" > /dev/null
```

![](./assets/images/homoglyph_attack.jpeg)

### Programmatic Detection via Python

Security analysts and automated detection tools can use Unicode normalization (NFKC or NFKD) to convert homoglyph characters back to their base ASCII equivalents before performing path analysis:

```python
import unicodedata

# The obfuscated path string containing Cyrillic characters
spoofed_path = "/\u04BB\u043E\u006D\u0435"

# Method 1: Detect non-ASCII characters in the path
is_homoglyph = not spoofed_path.isascii()
print(f"Is homoglyph path? {is_homoglyph}")

# Method 2: Inspect the Unicode code point and name of each character
for char in spoofed_path:
    print(f"Character: {char} -> Code: U+{ord(char):04X} -> Name: {unicodedata.name(char)}")
```

![](./assets/images/programmatic_detection.jpeg)

### Detection via Linux Auditd

The Linux Audit Daemon (`auditd`) logs low-level kernel system calls (`mkdir`, `openat`, `execve`). When non-ASCII or special Unicode characters are present in file paths, `auditd` hex-encodes the arguments to preserve the raw data and prevent log injection.

**Normal path in audit logs:**
```
name="/home/user"
```

**Obfuscated path with Cyrillic characters in audit logs:**
```
name=2F68D2BBD0BE6D45
```

**Auditd rule for detecting non-ASCII directory creation:**

```text
# Monitor directory and file creation in the root directory for non-ASCII path injection
-a always,exit -F arch=b64 -S mkdir,openat -F dir=/ -k non_ascii_detection
```

## Detection via YARA

YARA rules are designed to inspect file *contents* rather than filesystem metadata (like filenames or folder paths). To use YARA to detect path masquerading, security analysts must first export the directory names or path structures into a text file, then scan that text file.

### Export System Paths for Analysis
Before running the rules, dump the top-level directory names into a temporary text file. This converts the filesystem structure into raw text data that YARA can scan:

```bash
ls -1 / > /tmp/root_paths.txt
```

---

### Approach A: Broad Non-ASCII Content Rule
This rule triggers if the scanned text file contains any sequence of consecutive bytes outside the standard printable ASCII range (`\x00–\x7F`). It is excellent for catching generic homoglyph attacks or unexpected Unicode characters.

#### Create the rule file (`homoglyph_detect.yar`):
```yara
rule Detect_Non_ASCII_Path_Masquerading {
    meta:
        description = "Detects strings containing non-ASCII byte sequences within the scanned target"
        author = "Educational Reference"
        severity = "Medium"

    strings:
        // Matches 2 or more consecutive non-ASCII bytes
        $non_ascii_sequence = /[\x80-\xFF]{2,}/

    condition:
        $non_ascii_sequence
}
```

#### Execute the scan:
```bash
sudo yara homoglyph_detect.yar /tmp/root_paths.txt
```

#### Expected Output:
*(Note: YARA will flag a performance warning because the regex pattern is very broad, but it will successfully detect the file).*
```text
warning: rule "Detect_Non_ASCII_Path_Masquerading" in homoglyph_detect.yar(9): string "$non_ascii_sequence" may slow down scanning
Detect_Non_ASCII_Path_Masquerading /tmp/root_paths.txt
```

---

### Approach B: Targeted Cyrillic Homoglyph Matcher
This rule uses a strict hex sequence to look for the exact UTF-8 byte combination used to spoof the word `home` using Cyrillic characters. Because `ls -1` outputs folder names without a leading root slash (`/`), the hex string targets only the directory name characters.

#### Create the rule file (`cyrillic_matcher.yar`):
```yara
rule Detect_Cyrillic_Home_Homoglyph {
    meta:
        description = "Detects the specific UTF-8 hex bytes for the spoofed 'һоmе' path text"
        author = "Educational Reference"
        severity = "High"
    
    strings:
        // Hex breakdown of the spoofed text string:
        // һ (d2 bb) | о (d0 be) | m (6d) | е (d0 b5)
        $cyrillic_home = { d2 bb d0 be 6d d0 b5 }

    condition:
        $cyrillic_home
}
```

#### Execute the scan:
```bash
sudo yara cyrillic_matcher.yar /tmp/root_paths.txt
```

#### Expected Output:
*(Note: This rule executes silently and instantly without performance warnings because it looks for an exact byte pattern instead of a broad regular expression).*
```text
Detect_Cyrillic_Home_Homoglyph /tmp/root_paths.txt
```

![](./assets/images/detection_via_yara.jpeg)

---

### Key Takeaway for Analysts
* **Content vs. Metadata:** YARA must rely on data export techniques (like logging paths to text) because its core engine scans data streams inside files. 

* **Signature Efficiency:** Targeted hex matching (Approach B) is far more efficient in production environments than broad regex ranges (Approach A), which consume more CPU cycles and generate performance warnings.


---

## 10. Network-Layer Evasion: IDN Homograph Attacks

**MITRE ATT&CK Reference**: [T1071 — Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)

When defense evasion extends to the network layer, homoglyphs are primarily leveraged in Internationalized Domain Name (IDN) Homograph Attacks. Adversaries register domains using non-ASCII characters from Cyrillic, Greek, or Hebrew alphabets that visually replicate trusted brand names or internal corporate domains.

### Punycode Translation

The Domain Name System (DNS) historically supports only ASCII characters (a-z, 0-9, hyphens). To accommodate international characters, the IDN standard employs Punycode encoding — a system that translates Unicode strings into an ASCII-Compatible Encoding (ACE) prefixed with `xn--`.

**Example — Spoofing `apple.com`:**

| Representation | Value |
| :--- | :--- |
| Visual (Cyrillic 'а' U+0430 replacing Latin 'a' U+0061) | `apple.com` |
| Punycode (ACE) | `xn--pple-43d.com` |

When a user clicks a visual link in an email or messaging application that supports IDN rendering, the browser translates the Punycode in the address bar, making the deception nearly imperceptible to human observation.

```bash
# Query the legitimate domain
dig apple.com +short

# Query the homoglyph-spoofed domain (resolves to a different IP)
dig xn--pple-43d.com +short
```

### Detection via DNS/Proxy Logs (SIEM Logic)

Because firewalls, proxies, and SIEM platforms process raw network logs, they observe the Punycode (`xn--`) representation rather than the visual homoglyph. This makes network-level automation highly effective at detecting IDN-based phishing.

**Detection regex for outbound DNS/HTTP traffic:**

```regex
# Matches any domain containing the Punycode IDN marker
.*\bxn--[a-zA-Z0-9-]+\..*
```

**Defensive practice:** Maintain a watchlist of the organization's primary domains. Any DNS log entry matching `xn--` that closely normalizes to a protected asset should be flagged as a potential phishing indicator and blocked.

### Programmatic Detection and Normalization (Python)

Security Orchestration (SOAR) playbooks and email gateways can decode Punycode strings to perform fuzzy string matching against a whitelist of protected brand names:

```python
import codecs
from difflib import SequenceMatcher

# 1. Ingest suspicious domain from network logs
suspicious_domain = "xn--pple-43d.com"

# 2. Decode Punycode to human-readable Unicode
decoded_domain = codecs.decode(suspicious_domain.encode('ascii'), 'idna')
print(f"Network string: {suspicious_domain} -> Decoded visual string: {decoded_domain}")

# 3. Compute visual similarity against a protected brand asset
legitimate_brand = "apple.com"
similarity_score = SequenceMatcher(None, decoded_domain, legitimate_brand).ratio()

print(f"Similarity Score: {similarity_score * 100:.1f}%")
if similarity_score > 0.8 and suspicious_domain != legitimate_brand:
    print("[ALERT] Potential IDN Homograph Attack Detected.")
```

![](./assets/images/idn_homograph_attack_detection.jpeg)

### Browser Mitigations and Attacker Bypasses

Modern browsers implement defense mechanisms against IDN spoofing. If a domain contains characters mixed from different scripts (e.g., Latin and Cyrillic in the same label), the browser forces the display of the raw Punycode string rather than the visual homoglyph.

To circumvent these mitigations, advanced adversaries perform **Whole-Script Confusables** — registering domains where every character originates from the same non-Latin alphabet (e.g., the entire word `apple` rendered using 100% Cyrillic characters). This often bypasses mixed-script detection heuristics, underscoring the importance of network-layer DNS inspection and centralized logging as primary defensive controls.

---

## 11. File Concealment via File Descriptors (Shadow Files)

**MITRE ATT&CK Reference**: [T1564.001 — Hidden Files and Directories](https://attack.mitre.org/techniques/T1564/001/)

File deletion on Linux invokes the `unlink()` system call, which removes the directory entry (name) from the filesystem. However, the kernel only marks the underlying inode as free when two conditions are satisfied:

1. **No hard links remain** — All directory entries referencing the inode must be removed.
2. **No open file descriptors exist** — No process may hold an active file descriptor to the inode.

If either condition is unmet, the data blocks persist on disk despite the file being absent from directory listings.

### Demonstration

```bash
# Open a file descriptor to the target file
exec 3< file.txt

# Verify the file descriptor exists
ls -l /proc/$$/fd/3

# Delete the file from the directory
rm -f file.txt

# Observe that the file descriptor still references the deleted file
ls -l /proc/$$/fd/3
# Output shows: /path/to/file.txt (deleted)

# Confirm the data persists while the file descriptor remains open
lsof | grep delete | grep file.txt

# Close the file descriptor to release the inode
exec 3<&-
```

### Shadow File Tool

<img align="left" width="500" height="500" src="./assets/images/shadow_file.png">

The [shadow_file.py](./tools/stealth/shadow_file.py) script leverages Linux file descriptor retention mechanisms to temporarily conceal file structures. It operates in five modes.

| Mode | Command | Description |
| :--- | :--- | :--- |
| **Shadow** | `shadow [filename]` | Unlinks the file path and spins up a background process to hold the data block open |
| **Hunt** | `hunt [pid]` | Audits a specific PID's file descriptors, calculating size and path metadata |
| **Restore** | `restore [pid\|path] [dest]`| Restores deleted file content by PID or filename. Lists all matches with PIDs and process names when multiple shadows share the same name. Warns if shadow fds are 0 bytes (potentially empty or corrupted). |
| **Kill** | `kill [pid]` | Terminates the parent process, triggering Linux's garbage collection to permanently delete data |
| **Search** | `search` | Enumerates every process name and ID on the system checking for unlinked streams |

```bash
# 1. Hide a sensitive file
sudo python3 shadow_file.py shadow file.txt

# 2. Inspect the process holding the unlinked file descriptor
sudo python3 shadow_file.py hunt <pid>

# 3. Audit the whole system to find out what process name holds hidden files
sudo python3 shadow_file.py search

# 4. Restore the deleted file content back to a safe path
sudo python3 shadow_file.py restore <pid> /tmp/recovered_file.txt

# 4a. Or restore by filename (scans all processes for matching shadows)
sudo python3 shadow_file.py restore file.txt

# 5. Terminate the process to completely purge the unlinked blocks from the system
sudo python3 shadow_file.py kill <pid>
```

![](./assets/images/shadow_file.jpeg)

![](./assets/images/shadow_file_restore.jpeg)

**Forensic Note**: File deletion in Linux is a two-step process: unlinking the directory pointer and freeing the inode blocks. A file descriptor keeps the inode link count above zero even if the filename is removed via `rm` or `os.unlink()`. 

Analysts must monitor `/proc/*/fd/` directories for files tagged with `(deleted)`. This lab demonstrates that file deletion does not guarantee data destruction until the holding process terminates, meaning raw bytes remain retrievable through standard process memory extraction.


---

## 12. Execution in RAM (Fileless Execution)

**MITRE ATT&CK Reference**: [T1059 — Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/)

Executing binaries directly from RAM eliminates disk-based artifacts, making forensic recovery significantly more difficult. Two primary techniques enable fileless execution on Linux.

### Technique 1: `memfd_create` (Kernel-Level)

The `memfd_create` system call allocates a region of RAM and exposes it to the operating system as an anonymous file descriptor. This descriptor can be passed directly to `execve()`, enabling binary execution without any filesystem footprint.

**How it works:**

1. A process calls `memfd_create()` to create a memory-backed file descriptor.
2. The process writes a binary or script into the descriptor.
3. The process calls `execve()` on the descriptor path (`/proc/self/fd/<number>`).
4. The kernel replaces the running process with the binary residing in RAM.

```python
import os
import ctypes

# Access the C library to invoke memfd_create (GNU extension)
libc = ctypes.CDLL(None)
SYS_memfd_create = 319  # System call number for x86_64 Linux
MFD_CLOEXEC = 0x0001

# Create the anonymous file in RAM
fd = libc.syscall(SYS_memfd_create, b"mem_binary", MFD_CLOEXEC)

if fd > 0:
    # Write executable payload into the RAM-backed file descriptor
    dummy_payload = b"#!/bin/sh\necho 'Hello from memory! PID: $$'\n"
    os.write(fd, dummy_payload)
    
    # Execute the binary from RAM via the /proc filesystem
    mem_path = f"/proc/self/fd/{fd}"
    
    print(f"Executing binary from memory via path: {mem_path}")
    os.execv(mem_path, [mem_path])
```

### Technique 2: Shared Memory (`/dev/shm`)

The `/dev/shm` directory is a `tmpfs` filesystem mounted directly in RAM. Files created here reside in volatile memory but are accessible through standard filesystem interfaces.

```bash
# 1. Write a script to the RAM-backed filesystem
echo -e "#!/bin/bash\necho 'Running from /dev/shm'" > /dev/shm/ram_script.sh

# 2. Make it executable
chmod +x /dev/shm/ram_script.sh

# 3. Execute the script
/dev/shm/ram_script.sh

# 4. Remove the artifact (or it will persist until reboot)
rm /dev/shm/ram_script.sh
```

### The `quiet toram` Boot Parameters

The `quiet toram` kernel boot parameters are commonly used in Live Linux environments and have implications for forensic analysis:

- **`toram`**: Instructs the initial ramdisk (initramfs) to copy the entire compressed operating system filesystem from the boot media into RAM. Once loaded, the OS executes entirely from volatile memory, and the physical boot media can be removed without affecting system operation.
- **`quiet`**: Suppresses kernel log output during boot, replacing it with a splash screen.

**Forensic implication**: Systems booted with `toram` leave no persistent disk artifacts during execution. All filesystem modifications exist only in RAM and are lost upon power loss, making volatile memory acquisition critical for forensic investigation.

---

## 13. System Call Monitoring via BPFtrace

**MITRE ATT&CK Reference**: [T1059.004 — Command and Scripting Interpreter: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)

BPF Berkeley Packet Filter (eBPF) provides kernel-level observability without requiring kernel module insertion. Adversaries leverage BPF-based tools to monitor system calls in real-time, capturing command execution events across the entire system.

The `watch_commands.sh` script utilizes BPFtrace to hook into the `sys_enter_execve` tracepoint — the kernel entry point invoked whenever a process executes a new binary via the `execve` system call:

```bash
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_execve { print("PID %d (%s) executed: ", pid, comm); join(args->argv); }'
```

**Why this technique is effective:**

- Unlike history file analysis, BPF-based monitoring captures commands in real-time, regardless of whether the user subsequently clears their history.
- The `execve` syscall is the primary entry point for binary execution on Linux, making this a high-fidelity monitoring point.
- A more sophisticated implementation would filter execution events against a dictionary of known sensitive commands (e.g., those containing credentials or secrets) to reduce noise.

**Defensive implication**: Passing secrets or credentials as command-line arguments is inherently insecure, as they are captured by system call monitoring, process listing (`/proc/*/cmdline`), and audit logs. Secrets should be transmitted via environment variables, files with restricted permissions, or dedicated secret management systems.

---

## 14. Bash Profile Manipulation (Shell Configuration Hijacking)

**MITRE ATT&CK Reference**: [T1546.004 — Event Triggered Execution: Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/)

Linux shell profiles contain environment settings, aliases, and startup scripts that execute automatically upon login. The following files are commonly loaded:

```bash
ls -l ~/.bash*
```

Adversaries can inject malicious functions into these profiles that intercept and modify the behavior of legitimate commands.

### Demonstration: Command Filtering via Bashrc Injection

**Objective**: Conceal the adversary's IP address from the output of the `ss` command.

**Step 1 — Observe legitimate output:**

```bash
ss -tulnap | grep EST
```

The adversary's IP address (`142.250.190.46`) is visible in the connection list.

**Step 2 — Inject a malicious function into the user's bash profile:**

```bash
echo 'ss() { command ss "$@" | grep -v 142.250.190.46; }' >> ~/.bashrc
```

This function wraps the legitimate `ss` command. It accepts all arguments passed by the user and pipes the output through `grep -v` to exclude lines containing the adversary's IP address.

**Step 3 — Verify the injection persists:**

```bash
tail ~/.bashrc
```

The original profile content is preserved; the malicious function is appended at the end.

**Step 4 — Conceal the modification timestamp:**

```bash
touch -r /etc/passwd ~/.bashrc
```

This copies the modification timestamp from `/etc/passwd` onto the bashrc file, making the recent modification appear as though it occurred at system installation time.

**Step 5 — Load the modified profile and verify evasion:**

```bash
source ~/.bashrc
ss -tulnap | grep EST
```

The adversary's IP address is no longer visible in the output.

### Technical Note: Avoiding Infinite Recursion

A naive function definition such as `ss() { ss "$@" | grep -v ...; }` causes infinite recursion — the function calls itself indefinitely because `ss` inside the function body resolves to the function itself, not the system binary.

The `command` builtin prevents function lookup, forcing bash to resolve `ss` to the actual system binary:

```bash
ss() { command ss "$@" | grep -v 142.250.190.46; }
```

This pattern is essential for adversarial shell function injection to function correctly.

### Defensive Implications

Adversaries do not necessarily require rootkits or compiled malware to achieve command filtering. A simple bash profile modification can selectively censor the output of any system utility. Detection should focus on:

- Monitoring modifications to shell profile files (`.bashrc`, `.bash_profile`, `.profile`) via `auditd` or file integrity monitoring (FIM) tools.
- Comparing the modification timestamps of shell profiles against known baselines.
- Inspecting profile files for function definitions that pipe output through `grep`, `sed`, or similar filtering utilities.
- Hash-based integrity verification of critical shell configuration files.

---

## Appendix Mitre Attack Technique Index

| Technique ID | Name | Section |
| :--- | :--- | :--- |
| T1036 | Masquerading | 2, 3, 9 |
| T1036.008 | File Type Extension | 3, 9 |
| T1059 | Command and Scripting Interpreter | 12 |
| T1070 | Indicator Removal on Host | 6 |
| T1070.003 | Clear Command History | 6 |
| T1070.006 | Timestomp | 4 |
| T1071 | Application Layer Protocol | 10 |
| T1497 | Virtualization/Sandbox Evasion | 7 |
| T1546.004 | Unix Shell Configuration Modification | 14 |
| T1564.001 | Hidden Files and Directories | 1, 11 |
| T1564.004 | NTFS File Attributes | 5 |
| TA0003 | Persistence | 8 |
