# Attacker tools for the HoneyOS integration suite (integration/run.py).
#
#   docker build -t honeyos-integration integration/
#   docker run --rm --network host -e TARGET=192.0.2.10 -e ADMIN_PASSWORD=... honeyos-integration
#
# Real clients only, from Debian: what an intruder on the LAN would reach for.
FROM debian:trixie-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates curl openssl \
       nmap hydra \
       openssh-client sshpass \
       smbclient python3 python3-impacket \
       freerdp3-x11 xvfb xauth \
       mariadb-client postgresql-client \
       dnsutils netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY run.py /opt/honeyos-it/run.py

ENTRYPOINT ["python3", "-u", "/opt/honeyos-it/run.py"]
