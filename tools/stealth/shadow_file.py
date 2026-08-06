#!/usr/bin/env python3
"""
shadow_file.py — File concealment via Linux file descriptor retention
Exploits the Linux kernel's file descriptor retention mechanism to hide files
from the filesystem while keeping their data blocks accessible in memory.
When a file is unlinked (deleted) but a process still holds an open file
descriptor to it, the kernel preserves the inode and data blocks until the
last fd is closed, even though the filename no longer appears in any directory.

This tool creates a background process that holds such a descriptor, effectively
"shadowing" the file: it exists in RAM but is invisible to ls, find, and most
forensic tools that scan directory entries.

Modes:

    shadow  [filename]          Unlink a file and hold its data via a background process

    hunt    [pid]               Inspect a PID's file descriptors for shadow files

    restore [pid|path] [output] Recover unlinked data from a shadow fd back to disk

    kill    [pid]               Terminate the holding process, permanently wiping the data

    search                      Scan all system processes for active shadow file descriptors

How it works:
    1. shadow:  Opens the file, calls unlink() to remove the directory entry,
                then forks a child that calls setsid() + pause() to sleep
                indefinitely while holding the fd open.

    2. hunt:    Reads /proc/<pid>/fd/ symlinks, identifies entries marked
                (deleted) that point to regular files (not devices/sockets/pipes).

    3. restore: Reads the raw bytes from /proc/<pid>/fd/<fd> and writes them
                to a new file on disk. Supports restore by PID or filename;
                disambiguates when multiple shadows share the same basename.

    4. kill:    Sends SIGTERM to the holding process, causing the kernel to
                close the fd and garbage-collect the inode and data blocks.

    5. search:  Iterates all numeric entries in /proc and runs hunt on each.

Usage:

    sudo python3 shadow_file.py shadow  /path/to/secret.txt

    sudo python3 shadow_file.py hunt    <pid>

    sudo python3 shadow_file.py restore <pid> /tmp/recovered.txt

    sudo python3 shadow_file.py restore secret.txt

    sudo python3 shadow_file.py kill    <pid>

    sudo python3 shadow_file.py search

Forensic implications:

    File deletion on Linux is a two-step process: unlinking the directory
    pointer and freeing the inode blocks. A shadow file keeps the inode
    alive via an open fd, meaning the data remains retrievable through
    /proc/<pid>/fd/ until the holding process is killed.
    Analysts can detect shadows by scanning /proc/*/fd/ for symlinks
    containing "(deleted)". This tool's hunt and search modes automate
    that detection.

MITRE ATT&CK: T1564.001 — Hidden Files and Directories
"""

import os
import sys
import signal

BANNER = r"""▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓                            ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░   ░░░░░░░░░░░░░░░░░░░░░░     ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓      ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓  ░▓░   ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓  ░▓▓▓    ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓  ░▓▓▓▓░   ░▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ░░░░░░    ░▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓░             ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓    ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓░    ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓░    ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓░    ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓░    ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓░    ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓░    ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓░   ░▓▓▓▓▓▓░         ░▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓    ▓▓▓▓          ░▓▓▓▓░░░░░░░░░░▓▓    ▓▓▓░  ░▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓░░▓▓▓        ▓▓▓▓░   ░▓▓▓▓▓▓▓▓▓▓░░░░░░░▓▓     ░▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░      ░▓▓▓▓▓▓░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓░   ░▓▓▓       ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░      ▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░▓▓▓        ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓░░░░▓▓▓░░░░░░░░▓▓▓░░░░░▓▓▓▓▓░░░░░░░░░░░░▓▓▓░░░▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░░░░░░░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓░░░▓▓▓▓         ░▓▓░░░░░▓▓▓▓▓▓▓▓▓▓▓▓░░░░▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░░░▓▓▓▓░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓   ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░▓▓▓▓▓▓▓▓▓▓▓░░░▓▓▓▓░░░▓▓▓▓▓░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓░░░▓▓▓▓▓▓▓▓▓▓▓▓░░░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▄▖▌    ▌     ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓  ░▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▚ ▛▌▀▌▛▌▛▌▌▌▌▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
▄▌▌▌█▌▙▌▙▌▚▚▘▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
"""

def check_root():
    if os.geteuid() != 0:
        print("Error: This script must be run as root.")
        sys.exit(1)

def get_process_name(pid):
    try:
        with open(f"/proc/{pid}/comm", "r") as f:
            return f.read().strip()
    except IOError:
        return "unknown"

SKIP_PREFIXES = ('/dev/', 'socket:', 'pipe:', 'anon_inode:')

def is_shadow_fd(link):
    if "(deleted)" not in link:
        return False
    original_path = link.split(" (deleted)")[0]
    return not any(original_path.startswith(p) for p in SKIP_PREFIXES)

def shadow_file(filepath):
    if not os.path.exists(filepath):
        print(f"Error: {filepath} does not exist.")
        return

    # Store absolute path for future restoration logs
    abs_path = os.path.abspath(filepath)

    # Open the file descriptor and unlink the file
    fd = os.open(abs_path, os.O_RDWR)
    os.unlink(abs_path)
    pid = os.fork()

    if pid > 0:
        print(f"[+] File '{abs_path}' is now shadowed.")
        print(f"    Background Process PID: {pid}")
        print(f"    To inspect: 'sudo python3 shadow_file.py hunt {pid}'")
        print(f"    To restore: 'sudo python3 shadow_file.py restore {pid} [output_path]'")
        print(f"    To terminate: 'sudo python3 shadow_file.py kill {pid}'")
        sys.exit(0)

    os.setsid()
    try:
        signal.pause()
    finally:
        os.close(fd)

def hunt_shadow(pid, silent_if_empty=False):
    fd_path = f"/proc/{pid}/fd"
    proc_name = get_process_name(pid)
    try:
        found = False
        for fd in os.listdir(fd_path):
            full_path = os.path.join(fd_path, fd)
            try:
                link = os.readlink(full_path)
                if is_shadow_fd(link):
                    if not found and silent_if_empty:
                        # Header print for global search mode
                        print(f"\n[!] Process: {proc_name} (PID: {pid})")

                    # Gather metadata
                    file_size = os.path.getsize(full_path)
                    print(f"[+] Shadow found at FD {fd}")
                    print(f"    Data Stream:   {full_path}")
                    print(f"    Original Path: {link.split(' ')[0]}")
                    print(f"    Cached Size:   {file_size} bytes")
                    found = True
            except OSError:
                continue
        if not found and not silent_if_empty:
            print(f"No shadow files found for PID {pid}.")
    except Exception:
        if not silent_if_empty:
            print(f"Error accessing PID {pid} or process terminated.")

def search_all_shadows():
    print("[*] Scanning all system processes for active shadow file descriptors...")
    pids = [entry for entry in os.listdir('/proc') if entry.isdigit()]
    for pid in sorted(pids, key=int):
        hunt_shadow(pid, silent_if_empty=True)

def _do_restore(pid, fd, target_path=None):
    """Restore a single shadow fd directly without re-scanning /proc/<pid>/fd.

    Avoids redundant fd scan when called from name-based restore,
    and prevents unintended restore of other shadows in the same PID.
    """
    full_path = f"/proc/{pid}/fd/{fd}"
    try:
        link = os.readlink(full_path)
        if not is_shadow_fd(link):
            print(f"[-] FD {fd} on PID {pid} is no longer a shadow fd.")
            return
        orig = link.split(" (deleted)")[0]
        dest = target_path if target_path else os.path.basename(orig)
        size = os.path.getsize(full_path)
        if size == 0:
            print(f"[!] Warning: Shadow at PID {pid}, FD {fd} is 0 bytes (may be empty or corrupted).")
        print(f"[*] Recovering data from FD {fd}...")
        with open(full_path, "rb") as src, open(dest, "wb") as dst:
            dst.write(src.read())
        print(f"[+] Success. File restored to: {dest}")
    except Exception as e:
        print(f"[-] Restoration failed: {e}")

def restore_shadow(pid, target_path=None):
    fd_path = f"/proc/{pid}/fd"
    try:
        shadows = []
        for fd in os.listdir(fd_path):
            full_path = os.path.join(fd_path, fd)
            link = os.readlink(full_path)
            if is_shadow_fd(link):
                orig = link.split(" (deleted)")[0]
                shadows.append((fd, full_path, orig))

        if not shadows:
            print(f"[-] No shadow file descriptor found for PID {pid}.")
            return

        if len(shadows) > 1:
            print(f"[*] Multiple shadows found in PID {pid}:")
            for fd, fp, orig in shadows:
                size = os.path.getsize(fp)
                print(f"    FD {fd}: {orig} ({size} bytes)")
            print(f"[*] Restoring all to current directory...")

        for fd, full_path, orig in shadows:
            dest = target_path if (target_path and len(shadows) == 1) else os.path.basename(orig)
            print(f"[*] Recovering data from FD {fd}...")
            with open(full_path, "rb") as src, open(dest, "wb") as dst:
                dst.write(src.read())
            print(f"[+] Success. File restored to: {dest}")
    except Exception as e:
        print(f"[-] Restoration failed: {e}")

def kill_shadow(pid):
    try:
        os.kill(int(pid), signal.SIGTERM)
        print(f"[+] Process {pid} terminated. Associated unlinked disk blocks permanently wiped.")
    except Exception as e:
        print(f"[-] Failed to kill process {pid}: {e}")

if __name__ == "__main__":
    check_root()

    if len(sys.argv) < 2:
        print(BANNER)
        print("Usage:")
        print("  sudo python3 shadow_file.py shadow  [filename]     -> Hide a file")
        print("  sudo python3 shadow_file.py hunt    [pid]          -> Find shadow file info by PID")
        print("  sudo python3 shadow_file.py restore [pid|path] [output] -> Recover unlinked data (use full path for disambiguation)")
        print("  sudo python3 shadow_file.py kill    [pid]          -> Force kill process (Permanent wipe)")
        print("  sudo python3 shadow_file.py search                 -> Scan all running processes for shadows")
        sys.exit(1)

    mode = sys.argv[1]

    if mode == "shadow" and len(sys.argv) == 3:
        shadow_file(sys.argv[2])
    elif mode == "hunt" and len(sys.argv) == 3:
        # Validate PID is numeric before attempting to access /proc/<pid>/fd
        if not sys.argv[2].isdigit():
            print(f"[-] Invalid PID: '{sys.argv[2]}'. PID must be a numeric value.")
            sys.exit(1)
        hunt_shadow(sys.argv[2])
    elif mode == "restore" and len(sys.argv) >= 3:
        arg = sys.argv[2]
        out = sys.argv[3] if len(sys.argv) == 4 else None

        if arg.isdigit():
            restore_shadow(arg, out)
        else:
            target_name = os.path.basename(arg)
            pids = [p for p in os.listdir('/proc') if p.isdigit()]
            exact_matches = []
            basename_matches = []

            for pid in sorted(pids, key=int):
                fd_path = f"/proc/{pid}/fd"
                try:
                    for fd in os.listdir(fd_path):
                        link = os.readlink(os.path.join(fd_path, fd))
                        if is_shadow_fd(link):
                            orig = link.split(" (deleted)")[0]
                            if orig == arg:
                                exact_matches.append((pid, fd, orig))
                            elif os.path.basename(orig) == target_name:
                                basename_matches.append((pid, fd, orig))
                except (OSError, PermissionError):
                    continue

            if exact_matches:
                pid, fd, orig = exact_matches[0]
                print(f"[*] Found exact match: PID {pid}, FD {fd} ({orig})")
                # Use _do_restore to avoid re-scanning the fd directory
                _do_restore(pid, fd, out)
            elif len(basename_matches) == 1:
                pid, fd, orig = basename_matches[0]
                print(f"[*] Found shadow: PID {pid}, FD {fd} ({orig})")
                # Use _do_restore to avoid re-scanning the fd directory
                _do_restore(pid, fd, out)
            elif len(basename_matches) > 1:
                # Include process names in ambiguity list
                # Warn on 0-byte shadows
                print(f"[-] Ambiguous: {len(basename_matches)} shadows match '{target_name}':")
                print()
                seen_pids = set()
                zero_count = 0
                for pid, fd, orig in basename_matches:
                    fd_full = os.path.join(f"/proc/{pid}/fd", fd)
                    size = os.path.getsize(fd_full)
                    proc = get_process_name(pid)
                    if size == 0:
                        zero_count += 1
                    print(f"    PID {pid} ({proc}), FD {fd}: {orig} ({size} bytes)")
                    seen_pids.add(pid)
                print()
                if zero_count:
                    print(f"    Note: {zero_count} of {len(basename_matches)} match(es) have 0 bytes (may be empty or corrupted).")
                    print()
                print(f"    Re-run with the full path or PID to restore a specific one:")
                for pid in seen_pids:
                    print(f"      sudo python3 shadow_file.py restore {pid} [output]")
            else:
                print(f"[-] No active shadow found for '{arg}'.")
                print(f"    The process may have been killed. Try: sudo python3 shadow_file.py search")
    elif mode == "kill" and len(sys.argv) == 3:
        kill_shadow(sys.argv[2])
    elif mode == "search":
        search_all_shadows()
    else:
        print("[-] Invalid arguments. Run without arguments to see help menu.")
