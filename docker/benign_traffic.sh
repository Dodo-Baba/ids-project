#!/bin/sh
# Loops ordinary HTTP requests against the victim to generate a background
# of normal traffic alongside whatever attacks are triggered, so the IDS
# has both benign and attack flows to actually distinguish between.
while true; do
    curl -s -o /dev/null "http://victim/"
    sleep 1
done
