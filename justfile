set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

test: test-go test-py validate-yaml

test-go:
    cd services/producer && go vet ./... && go test -race -v ./...
    cd services/receiver && go vet ./... && go test -race -v ./...

test-py:
    pytest -q services/ai-worker/tests

lint:
    test -z "$(gofmt -l services/producer services/receiver)"
    cd services/producer && go vet ./...
    cd services/receiver && go vet ./...

validate-yaml:
    python3 -c "import yaml, glob; [yaml.safe_load(open(f)) for f in glob.glob('ansible/playbooks/*.yml') + ['docker-compose.yml']]"

build-go:
    cd services/producer && go build ./...
    cd services/receiver && go build ./...

up:
    docker compose up --build -d

down:
    docker compose down

logs:
    docker compose logs -f --tail=100
