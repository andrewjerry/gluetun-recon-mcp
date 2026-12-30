.PHONY: help start stop restart status logs build rebuild clean test-vpn verify new-engagement

ENV_FILE ?= .env

help:
	@echo "gluetun-recon-mcp — Containerized Recon Infrastructure"
	@echo ""
	@echo "  make start          - Start Gluetun VPN and tool containers"
	@echo "  make stop           - Stop all containers"
	@echo "  make restart        - Restart all containers"
	@echo "  make status         - Show container status"
	@echo "  make logs           - Tail logs from all containers"
	@echo "  make build          - Build base image then tool containers"
	@echo "  make rebuild        - Rebuild all images without cache"
	@echo "  make clean          - Stop and remove containers and volumes"
	@echo "  make test-vpn       - Print external IP seen by the recon container"
	@echo "  make verify         - Check container health, VPN egress IP, and DNS"
	@echo "  make new-engagement - Create engagement directory (NAME=my-lab)"

start:
	docker compose --env-file $(ENV_FILE) up -d

stop:
	docker compose --env-file $(ENV_FILE) down

restart:
	docker compose --env-file $(ENV_FILE) restart

status:
	docker compose --env-file $(ENV_FILE) ps

logs:
	docker compose --env-file $(ENV_FILE) logs --tail=100 -f

build:
	docker compose --env-file $(ENV_FILE) build base
	docker compose --env-file $(ENV_FILE) build recon crawl scan ports

rebuild:
	docker compose --env-file $(ENV_FILE) build --no-cache base
	docker compose --env-file $(ENV_FILE) build --no-cache recon crawl scan ports

clean:
	docker compose --env-file $(ENV_FILE) down -v

test-vpn:
	docker exec recon curl -s -m 5 https://api.ipify.org
	@echo ""

verify:
	docker compose --env-file $(ENV_FILE) ps
	docker exec recon curl -s -m 5 https://api.ipify.org
	@echo ""
	docker exec ports nslookup example.com 2>&1 | grep "Server:" || true

new-engagement:
	@if [ -z "$(NAME)" ]; then \
		echo "Error: NAME is required (e.g. make new-engagement NAME=example-lab)" >&2; \
		exit 1; \
	fi
	./scripts/new-engagement.sh $(if $(FORCE),--force )-- "$(NAME)"
