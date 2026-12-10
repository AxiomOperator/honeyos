#!/usr/bin/env bash
# HoneyOS updater: back up, update, verify health, roll back on failure.
#
# Works for both install styles:
#   * git checkout (bin/setup-pi.sh): git pull, rebuild the image locally
#   * image install (bin/install.sh): docker compose pull
#
# Usage (from the install directory, as root or a docker-group user):
#   sudo bash bin/update.sh
#   curl -sSL https://raw.githubusercontent.com/AxiomOperator/honeyos/main/bin/update.sh | sudo bash
#
# Environment:
#   HONEYOS_DIR            install directory (default: this script's checkout,
#                          else /opt/honeyos)
#   HONEYOS_HEALTH_TIMEOUT seconds to wait for "healthy" (default 300)
#   HONEYOS_SKIP_BACKUP=1  skip the pre-update database backup
#
# The data/ directory is never modified, only read by the backup.

set -euo pipefail

CONTAINER=honeyos
TIMEOUT="${HONEYOS_HEALTH_TIMEOUT:-300}"

say()  { echo "[HoneyOS update] $*"; }
fail() { echo "[HoneyOS update] ERROR: $*" >&2; exit 1; }

# ── Locate the install ────────────────────────────────────────────────
if [ -n "${HONEYOS_DIR:-}" ]; then
    DIR="$HONEYOS_DIR"
else
    script_dir=""
    if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
        script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    fi
    if [ -n "$script_dir" ] && [ -f "$script_dir/docker-compose.yml" ]; then
        DIR="$script_dir"
    else
        DIR=/opt/honeyos
    fi
fi
[ -f "$DIR/docker-compose.yml" ] || fail "no docker-compose.yml in $DIR (set HONEYOS_DIR)"
cd "$DIR"

docker compose version >/dev/null 2>&1 || fail "docker compose is not available"

MODE=image
if [ -d .git ]; then
    MODE=git
    command -v git >/dev/null 2>&1 || fail "git is not installed"
    # Root running git in a root-owned checkout made by another user trips
    # git's ownership check; trust this one directory for this run only.
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$DIR"
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
        fail "tracked files in $DIR have local changes; commit or revert them first (git status)"
    fi
fi
say "install: $DIR ($MODE mode)"

# ── Health wait (same logic as setup-pi.sh) ───────────────────────────
container_status() {
    docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        "$CONTAINER" 2>/dev/null || true
}

wait_healthy() {
    local waited=0 status=""
    while [ "$waited" -lt "$TIMEOUT" ]; do
        status=$(container_status)
        [ "$status" = "healthy" ] && return 0
        sleep 5
        waited=$((waited + 5))
    done
    say "container status after ${TIMEOUT}s: ${status:-missing}"
    return 1
}

# ── Record what is running now ────────────────────────────────────────
OLD_COMMIT=""
NEW_COMMIT=""
[ "$MODE" = git ] && OLD_COMMIT=$(git rev-parse HEAD)
OLD_IMAGE_ID=$(docker inspect -f '{{.Image}}' "$CONTAINER" 2>/dev/null || true)
IMAGE_REF=$(docker inspect -f '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || true)
[ -n "$OLD_IMAGE_ID" ] && say "current image: ${IMAGE_REF:-?} (${OLD_IMAGE_ID:7:12})"
[ -n "$OLD_COMMIT" ] && say "current commit: ${OLD_COMMIT:0:12}"

# ── Back up the database first ────────────────────────────────────────
backup_db() {
    if [ "${HONEYOS_SKIP_BACKUP:-0}" = "1" ]; then
        say "skipping database backup (HONEYOS_SKIP_BACKUP=1)"
        return 0
    fi
    local stamp name
    stamp=$(date -u +%Y%m%d-%H%M%S)
    name="honeyos-pre-update-${stamp}.db.gz"
    if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" = "true" ]; then
        # SQLite's online backup API inside the container: consistent while
        # honeypots keep writing.
        docker exec -i -u honeyos "$CONTAINER" python3 - "$name" <<'PY' || return 1
import gzip, os, shutil, sqlite3, sys
os.makedirs("/data/backups", exist_ok=True)
final = os.path.join("/data/backups", sys.argv[1])
raw = final[:-3] + ".tmp"
src = sqlite3.connect("/data/honeyos.db")
dst = sqlite3.connect(raw)
src.backup(dst)
dst.close(); src.close()
with open(raw, "rb") as f, gzip.open(final + ".tmp", "wb") as out:
    shutil.copyfileobj(f, out)
os.replace(final + ".tmp", final)
os.remove(raw)
print("backup:", final)
PY
    elif [ -f data/honeyos.db ]; then
        # Stopped: the file is quiescent, a plain copy is consistent.
        mkdir -p data/backups
        gzip -c data/honeyos.db > "data/backups/${name}.tmp"
        mv "data/backups/${name}.tmp" "data/backups/${name}"
        say "backup: data/backups/${name}"
    else
        say "no database found yet; nothing to back up"
    fi
}
backup_db || fail "database backup failed; nothing was changed (HONEYOS_SKIP_BACKUP=1 to skip)"

# ── Update ────────────────────────────────────────────────────────────
rollback() {
    say "update failed; rolling back"
    if [ "$MODE" = git ] && [ -n "$OLD_COMMIT" ]; then
        # Only tracked files are reset; data/ and .env are untracked.
        git reset --hard -q "$OLD_COMMIT"
        say "code restored to ${OLD_COMMIT:0:12}"
    fi
    if [ -n "$OLD_IMAGE_ID" ] && [ -n "$IMAGE_REF" ]; then
        docker tag "$OLD_IMAGE_ID" "$IMAGE_REF"
        say "image $IMAGE_REF re-pointed at the previous build"
        docker compose up -d --no-build --force-recreate
    elif [ "$MODE" = git ]; then
        docker compose up -d --build
    fi
    if wait_healthy; then
        say "rolled back; HoneyOS is running the previous version"
    else
        say "rollback did not come up healthy either; last log lines:"
        docker logs --tail 30 "$CONTAINER" 2>&1 || true
    fi
    exit 1
}

if [ "$MODE" = git ]; then
    say "pulling the latest code"
    git pull --ff-only -q || fail "git pull failed; nothing was changed"
    NEW_COMMIT=$(git rev-parse HEAD)
    if [ "$NEW_COMMIT" = "$OLD_COMMIT" ] && [ "$(container_status)" = "healthy" ]; then
        say "already up to date (${NEW_COMMIT:0:12})"
        exit 0
    fi
    say "building and starting ${NEW_COMMIT:0:12}"
    docker compose up -d --build || rollback
else
    say "pulling the latest images"
    docker compose pull || fail "docker compose pull failed; nothing was changed"
    docker compose up -d || rollback
fi

say "waiting for HoneyOS to become healthy (up to ${TIMEOUT}s)"
wait_healthy || rollback

NEW_IMAGE_ID=$(docker inspect -f '{{.Image}}' "$CONTAINER" 2>/dev/null || true)
say "update complete: image ${NEW_IMAGE_ID:7:12}${NEW_COMMIT:+, commit ${NEW_COMMIT:0:12}}"
