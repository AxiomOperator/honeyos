.PHONY: help setup build dev dev-detached prod stop clean logs status \
	setup-token test-backend test-frontend test shell db-backup pi-build update

DEV_COMPOSE := docker compose -f docker-compose.dev.yml

# Default target
help: ## Show this help message
	@echo "HoneyOS - Network Deception & Intrusion Detection System"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

setup: ## Initial project setup - create .env with a random SECRET_KEY
	@if [ ! -f .env ]; then \
		key=$$(openssl rand -hex 32 2>/dev/null || od -An -tx1 -N32 /dev/urandom | tr -d ' \n'); \
		awk -v k="$$key" '/^SECRET_KEY=/ { print "SECRET_KEY=" k; next } { print }' .env.example > .env; \
		echo "Created .env from .env.example - edit it with your settings"; \
	else \
		echo ".env already exists"; \
	fi

build: ## Build the production Docker image
	docker compose build

dev: setup ## Start development environment
	$(DEV_COMPOSE) up --build

dev-detached: setup ## Start development environment (detached)
	$(DEV_COMPOSE) up --build -d

prod: setup ## Start production environment
	docker compose up --build -d
	@echo "First start? Get the one-time setup token with: make setup-token"

setup-token: ## Show the one-time setup token from the logs
	@line=$$(docker compose logs honeyos 2>/dev/null | grep -i 'setup token:' | tail -n 1); \
	if [ -n "$$line" ]; then echo "$$line"; \
	else echo "No setup token in the logs (admin already configured, or not started yet)"; fi

stop: ## Stop all services
	docker compose down
	$(DEV_COMPOSE) down

clean: ## Stop all services and remove their containers and locally built images (keeps ./data)
	docker compose down --remove-orphans --rmi local
	$(DEV_COMPOSE) down --remove-orphans --rmi local
	@echo "Captured data in ./data was kept; delete it yourself to start over."

logs: ## Tail logs from all services
	docker compose logs -f

status: ## Show status of all services
	docker compose ps

test-backend: ## Run backend tests (needs: pip install -r backend/requirements-dev.txt)
	cd backend && python -m pytest tests/ -v

test-frontend: ## Run frontend tests in the dev frontend container
	$(DEV_COMPOSE) run --rm --no-deps frontend npm test

test: test-backend test-frontend ## Run all tests

shell: ## Open shell in honeyos container
	docker compose exec -u honeyos honeyos /bin/bash

db-backup: ## Consistent online backup of the SQLite database into ./data/backups
	docker compose exec -u honeyos honeyos python3 -c "import os, sqlite3, sys; \
		os.makedirs('/data/backups', exist_ok=True); \
		src = sqlite3.connect('/data/honeyos.db'); \
		dst = sqlite3.connect(sys.argv[1]); src.backup(dst); dst.close(); src.close(); \
		print('Backed up to', sys.argv[1])" \
		/data/backups/honeyos-$$(date +%Y%m%d_%H%M%S).db

.PHONY: integration integration-local

# Attack a running HoneyOS with real tools (integration/run.py) and check it
# recorded everything. Runs from the tools image on the host network.
#   make integration TARGET=192.0.2.10 ADMIN_PASSWORD=...   (set-up install)
#   make integration TARGET=192.0.2.10 SETUP_TOKEN=...      (fresh install)
# The attacks are recorded as real events on that install.
integration: ## Attack a running HoneyOS with real tools: TARGET=host [ADMIN_PASSWORD=|SETUP_TOKEN=] [PORT_MODE=] [ONLY=]
	@test -n "$(TARGET)" || { echo "usage: make integration TARGET=<host> [ADMIN_PASSWORD=...|SETUP_TOKEN=...] [PORT_MODE=standard|internal] [ONLY=check,...]"; exit 2; }
	docker build -t honeyos-integration integration/
	@docker run --rm --network host \
		-e TARGET="$(TARGET)" -e PORT_MODE="$(or $(PORT_MODE),standard)" \
		-e ADMIN_PASSWORD="$(ADMIN_PASSWORD)" -e SETUP_TOKEN="$(SETUP_TOKEN)" \
		-e ONLY="$(ONLY)" -e API_URL="$(or $(API_URL),https://$(TARGET):7778)" \
		honeyos-integration

integration-local: ## Build the image, start a throwaway copy as CI does, smoke-check and attack it
	docker build -t honeyos-ci:latest .
	docker build -t honeyos-integration integration/
	bash integration/ci.sh up && bash integration/ci.sh check && bash integration/ci.sh test; \
		status=$$?; bash integration/ci.sh down; exit $$status

update: ## Back up, update, rebuild, check health; roll back if unhealthy
	bash bin/update.sh

pi-build: ## Build ARM64 Docker image for Raspberry Pi
	docker buildx build --platform linux/arm64 -t honeyos:pi .
	@echo "Raspberry Pi (arm64) Docker image built"
