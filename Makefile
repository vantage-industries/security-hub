.PHONY: run build docs seed-dev reset tidy lint arm test all

DB_PATH ?= securityhub.db
BIN ?= bin/securityhub-api

all: lint test build

run:
	go run ./cmd/api

build:
	go build -o $(BIN) ./cmd/api

docs:
	go tool swag init -g cmd/api/main.go -o docs --parseDependency --parseInternal --useStructName

seed-dev:
	go run -tags seeddev ./cmd/seeddev

reset:
	rm -f $(DB_PATH) $(DB_PATH)-wal $(DB_PATH)-shm
	go run ./cmd/api

tidy:
	go mod tidy

test:
	go test ./...

lint: vet check-todo-scope check-secret-leak

vet:
	go vet ./...
	go vet -tags seeddev ./cmd/seeddev

check-todo-scope:
	@if grep -rnE 'TODO\(system\):' internal/handlers/ internal/service/ internal/auth/ 2>/dev/null; then \
 echo "FAIL 13.13: TODO(system): must not appear outside internal/system/"; exit 1; \
	fi
	@echo "ok 13.13: no TODO(system): marker in handlers/service/auth"

check-secret-leak:
	@if grep -rnE '^\s+(PasswordHash|TOTPSecret|CodeHash|TokenHash|CSRFTokenHash|RecoveryCodeHash)\b' internal/dto/ 2>/dev/null; then \
 echo "FAIL 13.14: a stored credential field is exposed in a DTO"; exit 1; \
	fi
	@if [ "$$(grep -rlE '^\s+PSK\s' internal/dto/ 2>/dev/null | wc -l | tr -d ' ')" != "1" ]; then \
 echo "FAIL 13.14: a live PSK appears outside the single rotate response"; exit 1; \
	fi
	@echo "ok 13.14: no stored credential fields in DTOs; PSK confined to the rotate response"

arm:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(BIN)-arm64 ./cmd/api
