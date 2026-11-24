#!/bin/bash
# Build the vulnerable binary with ASLR disabled, NX enabled
gcc -fno-stack-protector -z execstack -no-pie -o vuln vuln.c
echo "Binary built. win function at:"
nm vuln | grep win