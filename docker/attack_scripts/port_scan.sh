#!/bin/bash
# SYN scan across the first 1000 ports -- classic port-scan traffic pattern
# (many short-lived, low-packet-count flows to sequential ports).
set -e
nmap -sS -T4 -p 1-1000 victim
