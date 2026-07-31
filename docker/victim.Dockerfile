# Deliberately vulnerable target container for the attack testbed only --
# weak SSH password on purpose, for the hydra brute-force demo. Never
# reachable from outside the isolated Docker network the testbed creates.
FROM ubuntu:24.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        nginx openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && useradd -m -s /bin/bash demo \
    && echo "demo:password123" | chpasswd

COPY docker/victim_entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 22
CMD ["/entrypoint.sh"]
