#!/bin/bash
# watch_commands.sh — Real-time system-wide command execution monitor
#
# Hooks into the kernel's execve() syscall tracepoint via BPFtrace,
# capturing every binary execution across the entire system in real-time.
#
# Captures:
#   - PID (process ID) of the executing process
#   - Process name
#   - Full command-line arguments
#
# Why kernel-level monitoring matters:
#   - Cannot be bypassed by clearing bash history or shell aliases
#   - Records executions before any user-space logging occurs
#   - Captures the actual command, not just the invoking script
#
# Usage:
#   sudo ./tools/watcher/watch_commands.sh
#
# Requirements: bpftrace, root privileges
# Install: sudo apt install bpftrace

sudo bpftrace -e 'tracepoint:syscalls:sys_enter_execve { printf("PID %d (%s) executed: ", pid, comm); join(args->argv); }'