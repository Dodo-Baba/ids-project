# Attack tooling container for the testbed. Sits idle (sleep infinity) so
# attacks are triggered on demand via docker compose exec + attack_scripts/,
# giving controlled, repeatable demos instead of everything firing at once.
FROM kalilinux/kali-rolling

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap hping3 hydra iputils-ping \
    && rm -rf /var/lib/apt/lists/*

CMD ["sleep", "infinity"]
