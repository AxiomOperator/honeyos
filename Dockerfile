# ── Stage 1: Build frontend ──────────────────────────────────────────
FROM node:26-alpine AS frontend-build

WORKDIR /app

# npm ci installs exactly the lockfile CI tested; a missing lockfile fails
# the build instead of silently resolving fresh versions.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ .

ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

# ── Stage 2: the node binary for the runtime ─────────────────────────
# Both this and the Python images below name the same Debian release
# (trixie), so the copied binary always finds the glibc/libstdc++ it was
# built against, even when the unsuffixed tags move to a newer release.
FROM node:26-trixie-slim AS node-runtime

# ── Stage 3: Caddy, from the official image ──────────────────────────
# A pinned tag Dependabot can bump, instead of an unverified download of
# whatever caddyserver.com builds today.
FROM caddy:2.10.2 AS caddy

# ── Stage 4: Python dependencies (compilers stay in this stage) ──────
FROM python:3.15-slim-trixie AS backend-build

RUN apt-get update && apt-get install -y --no-install-recommends gcc libffi-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /app/venv
COPY backend/requirements.txt /tmp/requirements.txt
RUN /app/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt

# ── Stage 5: Runtime (Caddy + Python + Node) ─────────────────────────
# The base is the Python image, not the Node one: no official node image
# ships a current Python (they carry whatever Debian has), while the runtime
# only needs the `node` binary to run the standalone Next.js server.
FROM python:3.15-slim-trixie

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy

# The official caddy binary carries a cap_net_bind_service file capability
# (for ports 80/443).  Under no-new-privileges with that capability dropped,
# the kernel refuses to exec it ("Operation not permitted"); Caddy only binds
# 7777/7778 here, so remove it.
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl libstdc++6 libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -c "import os; p='/usr/local/bin/caddy'; 'security.capability' in os.listxattr(p) and os.removexattr(p, 'security.capability')" \
    && node --version \
    && caddy version

# Unprivileged user the services run as.  start.sh starts as root only to
# hand /data (a host bind mount, often root-owned from older versions) to
# this user, then drops to it before starting anything.
RUN groupadd --system --gid 10001 honeyos \
    && useradd --system --uid 10001 --gid honeyos --home-dir /app --no-create-home \
       --shell /usr/sbin/nologin honeyos

# Python venv + dependencies (built above, no compiler in this image)
COPY --from=backend-build /app/venv /app/venv

# Backend source
COPY backend/ /app/backend/

# Frontend standalone build
COPY --from=frontend-build /app/.next/standalone /app/frontend/
COPY --from=frontend-build /app/.next/static     /app/frontend/.next/static
COPY --from=frontend-build /app/public            /app/frontend/public

# Data directory for SQLite + certs; Next.js writes its cache under .next
RUN mkdir -p /data /data/certs /app/frontend/.next/cache \
    && chown -R honeyos:honeyos /data /app/frontend/.next/cache

# Startup and health scripts
COPY start.sh /app/start.sh
COPY bin/healthcheck.py /app/healthcheck.py
# Strip CRs too: a CRLF checkout (Windows) would otherwise give a
# "/bin/bash\r" shebang and "exec /app/start.sh: no such file or directory".
RUN sed -i 's/\r$//' /app/start.sh /app/healthcheck.py && chmod +x /app/start.sh

ENV DATABASE_URL=sqlite:////data/honeyos.db
ENV FLASK_ENV=production
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
# Caddy keeps its state under /data, never in the read-only image.
ENV XDG_DATA_HOME=/data/caddy
ENV XDG_CONFIG_HOME=/tmp/caddy-config

EXPOSE 7777 7778

# Checks gunicorn and the Next.js server; start.sh exits (and the restart
# policy recreates the container) if any of the three processes dies.
HEALTHCHECK --interval=15s --timeout=10s --start-period=60s --retries=10 \
    CMD ["python3", "/app/healthcheck.py"]

CMD ["/app/start.sh"]
