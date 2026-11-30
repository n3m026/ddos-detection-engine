# syntax=docker/dockerfile:1
# Lab-only traffic generator. Compose runs it with every capability dropped except NET_RAW,
# on the internal lab network, and only under the "attack" profile.
FROM python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends hping3 \
 && rm -rf /var/lib/apt/lists/*
COPY deploy/attacker/attack.py /app/attack.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "/app/attack.py"]
