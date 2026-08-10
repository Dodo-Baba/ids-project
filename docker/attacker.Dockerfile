# Attack tooling container for the testbed. Runs a small trigger server
# (attacker_trigger_server.py) so attacks can be launched on demand -- either
# from the dashboard's Simulate page (via the backend) or manually via
# `docker compose exec attacker bash /attack_scripts/<name>.sh`.
FROM kalilinux/kali-rolling

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap hping3 hydra iputils-ping python3 \
    && rm -rf /var/lib/apt/lists/*

COPY docker/attacker_trigger_server.py /attacker_trigger_server.py

CMD ["python3", "/attacker_trigger_server.py"]
