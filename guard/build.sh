#!/bin/sh
# Builds the guard: needs clang, gcc, libbpf-dev, libelf-dev, zlib1g-dev and a bpftool.
set -e
cd "$(dirname "$0")"
T="${BPFTOOL:-$(ls /usr/lib/linux-tools*/*/bpftool /usr/sbin/bpftool /usr/local/sbin/bpftool 2>/dev/null | head -1)}"
[ -n "$T" ] || { echo "no bpftool found (apt install linux-tools-generic)" >&2; exit 1; }
clang -O2 -g -Wall -target bpf -I/usr/include/$(uname -m)-linux-gnu -c guard.bpf.c -o guard.bpf.o
"$T" gen skeleton guard.bpf.o name guard_bpf > guard.skel.h
gcc -O2 -Wall -o guard guard.c -lbpf -lelf -lz
# The small program that has a copy write out its disk: see inside/settle.c.
gcc -Os -Wall -static -nostdlib -ffreestanding -fno-stack-protector -o ../inside/settle ../inside/settle.c
# The one that tells what runs and what its programs hold in memory: see inside/memory.c.
gcc -O2 -Wall -Wno-misleading-indentation -static -o ../inside/memory ../inside/memory.c
# The one that reads a machine's memory from this server: see outside.c.
gcc -O2 -Wall -Wno-misleading-indentation -o outside outside.c
# The one that finds the programs in that memory by their shape: see programs.c.
gcc -O2 -Wall -Wno-misleading-indentation -o programs programs.c
