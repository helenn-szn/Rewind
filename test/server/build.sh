#!/bin/sh
# Builds the guard. BPFTOOL may name the bpftool to use.
set -e
cd "$(dirname "$0")"
T="${BPFTOOL:-$(ls /usr/lib/linux-tools*/*/bpftool /usr/lib/linux-tools/*/bpftool /usr/sbin/bpftool /usr/local/sbin/bpftool 2>/dev/null | head -1)}"
[ -n "$T" ] || { echo "no bpftool found" >&2; exit 1; }
clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c guard.bpf.c -o guard.bpf.o
"$T" gen skeleton guard.bpf.o name guard_bpf > guard.skel.h
gcc -O2 -Wall -o guard guard.c -lbpf -lelf -lz
echo "guard built"
