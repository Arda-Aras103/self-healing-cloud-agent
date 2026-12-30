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
    #!/usr/bin/env bash
    set -euo pipefail
    count=0
    for f in ansible/playbooks/*.yml k8s/*.yaml api-tests/*.yaml docker-compose.yml; do
      [ -f "$f" ] || continue
      yq -e '.' "$f" >/dev/null
      count=$((count + 1))
    done
    echo "Validated $count YAML files"

sec-scan:
    zizmor --no-progress --quiet .github/workflows

api-ui:
    posting --collection api-tests

build-go:
    cd services/producer && go build ./...
    cd services/receiver && go build ./...

up:
    docker compose up --build -d

down:
    docker compose down

logs:
    docker compose logs -f --tail=100
