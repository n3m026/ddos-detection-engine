# syntax=docker/dockerfile:1
# Lab sensor: tcpdump (file capability cap_net_raw only) + a stdlib uploader. Runs as a non-root user.
FROM python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends tcpdump libcap2-bin \
 && setcap cap_net_raw=ep "$(command -v tcpdump)" \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin sensor
COPY deploy/sensor/sensor.py /app/sensor.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10002:10002
ENTRYPOINT ["python", "/app/sensor.py"]
