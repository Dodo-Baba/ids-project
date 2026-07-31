# API backend for the review dashboard. Runs with network_mode: service:victim
# (see docker-compose.yml) so its unblock endpoint can issue real iptables
# commands against the same namespace the ids service blocks in -- this
# must never run against the host machine's own firewall.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir \
        fastapi "uvicorn[standard]" pymongo python-dotenv joblib numpy

COPY ids/ ./ids/
COPY backend/ ./backend/

CMD ["uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "8000"]
