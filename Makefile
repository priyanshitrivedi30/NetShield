# NetShield Makefile
# Works on Linux/macOS. For Windows use the commands directly in PowerShell.

.PHONY: up down build logs train test traffic clean help

help:
	@echo ""
	@echo "  NetShield — Commands"
	@echo "  ─────────────────────────────────────────────"
	@echo "  make up        — Start all services"
	@echo "  make down      — Stop all services"
	@echo "  make build     — Rebuild all containers"
	@echo "  make logs      — Follow all logs"
	@echo "  make train     — Train ML models"
	@echo "  make traffic   — Generate test traffic (triggers alerts)"
	@echo "  make test      — Run test suite"
	@echo "  make clean     — Remove all containers + volumes"
	@echo ""

up:
	docker compose up -d
	@echo ""
	@echo "✅ NetShield started!"
	@echo "   Dashboard: http://localhost"
	@echo "   Login:     admin / admin123"
	@echo "   API docs:  http://localhost/api/docs"
	@echo ""

down:
	docker compose down

build:
	docker compose up -d --build

logs:
	docker compose logs -f

logs-pipeline:
	docker compose logs -f pipeline

logs-sensor:
	docker compose logs -f nids-sensor

logs-ml:
	docker compose logs -f ml_engine

train:
	@echo "Training ML models on NSL-KDD dataset..."
	docker exec nids-ml python training/train.py
	@echo "Models trained ✅"

# Generate test traffic — Suricata detects this as real network traffic
traffic:
	@echo "Generating test traffic (nmap scan + curl)..."
	docker exec nids-sensor nmap -sT -p 80,443,8080 nids-backend
	docker exec nids-sensor curl -s http://nids-backend:8000/api/health
	docker exec nids-sensor curl -s "http://nids-backend:8000/?q=1+UNION+SELECT+1,2,3--"
	@echo "Traffic sent — check dashboard for alerts ✅"

sensor-status:
	docker exec nids-backend python -c "import sensor_client; print(sensor_client.sensor_health())"

test:
	docker compose exec pipeline python -m pytest /app/tests/ -v

psql:
	docker exec -it nids-postgres psql -U nids -d nidsdb

redis-cli:
	docker exec -it nids-redis redis-cli

clean:
	docker compose down -v --remove-orphans
	@echo "All containers and volumes removed."
