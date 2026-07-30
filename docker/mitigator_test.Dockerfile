# Minimal image to validate ids/mitigator.py's real iptables execution --
# something we deliberately never run on the host machine. Not part of the
# full attack testbed (that comes later); just enough to prove the block/
# unblock logic actually works against a real firewall + real MongoDB.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir pymongo python-dotenv joblib numpy

COPY ids/ ./ids/
COPY docker/verify_mitigator.py ./

CMD ["python", "verify_mitigator.py"]
