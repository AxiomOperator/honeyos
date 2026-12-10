# CLAUDE.md - HoneyOS Development Guide

## Project Overview
HoneyOS is a self-hosted network deception and intrusion detection system. It deploys honeypot services (SSH, HTTP, HTTPS, Telnet, FTP, MySQL, PostgreSQL, DNS, SMB, RDP) to catch attackers during lateral movement on local networks.

## Architecture
- **Backend**: Python 3.15 / Flask / SQLAlchemy / SQLite — runs at port 7778
- **Frontend**: Next.js 16 / React 19 / Tailwind CSS 4 / Zustand — runs at port 7777
- **Deployment**: Docker Compose (primary), Raspberry Pi via `bin/setup-pi.sh` running the arm64 Docker image (secondary)

## Quick Start
```bash
make setup    # Copy .env.example to .env
make dev      # Start dev environment with Docker
make prod     # Start production environment
```

## Key Commands
```bash
make dev              # Development mode (with hot reload)
make prod             # Production mode (detached)
make stop             # Stop all services
make logs             # Tail all logs
make test-backend     # Run Python tests
make test-frontend    # Run frontend tests
make pi-build         # Build ARM64 Docker images for Raspberry Pi
```

## Backend Development
- Entry point: `backend/app.py`
- API routes: `backend/api/` (Flask Blueprints)
- Database models: `backend/models/__init__.py`
- Services: `backend/services/`
- Protocol honeypots: `backend/services/protocols/`
- Run locally: `cd backend && pip install -r requirements-dev.txt && python app.py` (`requirements.txt` is runtime only; pytest lives in `requirements-dev.txt`)

## Frontend Development
- Entry point: `frontend/src/app/layout.tsx`
- Pages use Next.js App Router in `frontend/src/app/`
- API client: `frontend/src/lib/api.ts`
- State: `frontend/src/stores/useStore.ts` (Zustand)
- Run locally: `cd frontend && npm install && npm run dev`

## Database
- SQLite database at `/data/honeyos.db` (Docker) or `backend/honeyos.db` (local)
- Models defined with SQLAlchemy ORM
- Schema comes from the models (`db.create_all()`); column/index additions for existing databases go in `_run_migrations` in `backend/app.py`. `database/migrations/` is historical reference only
- Tables auto-created on first run

## API Base URL
- Development: `http://localhost:7778`
- Docker internal: `http://backend:7778`
- All API routes prefixed with `/api/`
- Health check: `GET /health`

## Honeypot Ports (defaults)
- SSH: 2222
- HTTP: 8080
- HTTPS: 8443
- Telnet: 2323
- FTP: 2121
- MySQL: 3307
- PostgreSQL: 5433
- DNS: 5353 (UDP and TCP)
- SMB: 4450
- RDP: 3390

## Testing & Validation
- **Backend syntax check**: `cd backend && python -c "import ast; ast.parse(open('FILE').read())"`
- **Backend tests**: `cd backend && python -m pytest tests/ -v`
- **Frontend**: No local `node_modules` — everything runs in Docker.
- **Frontend type-check (containers running)**: `docker compose -f docker-compose.dev.yml exec frontend npx tsc --noEmit`
- **Frontend type-check (containers stopped)**: `docker compose -f docker-compose.dev.yml run --rm --no-deps frontend npx tsc --noEmit`
- **Frontend lint**: `npm run lint` runs ESLint with the config in `frontend/eslint.config.mjs`. CI runs it, `tsc --noEmit`, the tests and a build on every pull request (`.github/workflows/ci.yml`).
- **TypeScript**: two packages on purpose. `npx tsc` is TypeScript 7 (the `@typescript/native` alias); `import 'typescript'` is the TypeScript 6 API (the `@typescript/typescript6` alias), which ESLint and `next build` need until TypeScript 7 ships an API. Do not replace the pair with a plain `typescript` 7 pin: lint stops loading.
- **Versions**: Node 26 (`.nvmrc`, every Dockerfile, CI) and exact pins in `frontend/package.json`. Dependabot moves the pins; do not add carets.
- **Note**: The `.next/types/validator.ts` error from tsc is a known Next.js internal artifact — ignore it. Only errors in `src/` matter.

## Code Conventions
- Python: type hints, snake_case, docstrings for public functions
- TypeScript: strict mode, interfaces for API responses
- Git: conventional commits (feat:, fix:, docs:, etc.)
- Authentication: one admin password, created on first run with a one-time setup token printed to the backend log (or `SETUP_TOKEN`). Until it exists every API route except `/health` and `/api/auth/*` returns 401. Sessions are an httpOnly cookie; tokens are stored hashed. The dashboard is reachable from the LAN where attackers roam, so treat every API endpoint as attacker-reachable
- Honeypot listeners face hostile clients: every read needs a size cap and a timeout, every session a deadline, and a bad packet must never kill an accept loop (see `services/protocols/_common.py`). Never name HoneyOS in anything an attacker can see (banners, certificates, hostnames)
- All new backend code must include tests. Run `make test-backend` and verify tests pass before considering work complete.
