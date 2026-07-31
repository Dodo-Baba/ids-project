# The live IDS itself. Runs with network_mode: service:victim in compose,
# so it shares the victim's actual network interface rather than sitting
# separately on the bridge (see docker-compose.yml for why).
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir \
        scapy scikit-learn xgboost joblib pymongo python-dotenv numpy

COPY ids/ ./ids/
COPY research/models/xgboost_weighted.joblib ./research/models/xgboost_weighted.joblib

CMD ["python", "-m", "ids.run"]
