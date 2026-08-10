#!/bin/bash
# Throttled SYN flood against a single port -- unlike syn_flood.sh's
# --flood (uncapped, ~5M packets/15s, which overwhelms Python/Scapy's
# capture buffer before a flow can even be scored), this stays at a rate
# the capture pipeline can actually keep up with, so the resulting flow
# reaches the ML model instead of being dropped at the kernel level.
# Single destination port also means this won't trip the port-scan
# heuristic -- this is specifically testing per-flow ML classification.
# -k keeps the source port constant: without it, hping3 increments the
# source port every packet by default, which fragments what should be one
# high-volume flow into thousands of separate single-packet flows (each
# looking like an ordinary quick connection individually).
hping3 -S -k -s 51000 -p 80 -i u2000 -c 2000 victim
