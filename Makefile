.PHONY: test lint dev-api worker up down

dev-api:
	cd apps/api && uvicorn app.main:app --reload --port 8002

worker:
	cd apps/api && arq app.worker.main.WorkerSettings

test:
	cd apps/api && pytest -v

lint:
	cd apps/api && ruff check app tests

up:
	docker compose up --build -d

down:
	docker compose down
