.PHONY: run build docs seed-dev reset tidy lint arm test all

DB_PATH ?= securityhub.db
BIN     ?= bin/securityhub-api

all: lint test build

run:
	go run ./cmd/api

build:
	go build -o $(BIN) ./cmd/api

docs:
	go tool swag init -g cmd/api/main.go -o docs --parseDependency --parseInternal

seed-dev:
	go run -tags seeddev ./cmd/seeddev

reset:
	rm -f $(DB_PATH) $(DB_PATH)-wal $(DB_PATH)-shm
	go run ./cmd/api

tidy:
	go mod tidy

test:
	go test ./...

# go vet, plus the two acceptance criteria that are only checkable by inspection.
lint: vet check-todo-scope check-secret-leak

vet:
	go vet ./...

# CLAUDE.md 13.13 — OS stubs live only behind internal/system/.
#
# Matches the marker, not the words. CLAUDE.md 7 defines the convention as `TODO(system):` with a
# trailing colon, so requiring it lets these packages still *discuss* the rule in a comment without
# tripping their own guard.
check-todo-scope:
	@if grep -rnE 'TODO\(system\):' internal/handlers/ internal/service/ internal/auth/ 2>/dev/null; then \
		echo "FAIL 13.13: TODO(system): must not appear outside internal/system/"; exit 1; \
	fi
	@echo "ok 13.13: no TODO(system): marker in handlers/service/auth"

# CLAUDE.md 13.14 — no *stored* credential material may reach a DTO.
#
# The list is the set of fields the database holds: password and recovery-code hashes, the
# encrypted TOTP secret, and the session/CSRF token hashes. None of them has any reason to be
# serialised, so their presence in internal/dto is the leak this check exists to catch.
#
# A live PSK is deliberately excluded. CLAUDE.md 8 requires POST /devices/:id/psk/rotate to return
# the new key, and it is returned exactly once and never stored — so the check below asserts the
# opposite property instead: that it appears in that one response type and nowhere else.
check-secret-leak:
	@if grep -rnE '^\s+(PasswordHash|TOTPSecret|CodeHash|TokenHash|CSRFTokenHash|RecoveryCodeHash)\b' internal/dto/ 2>/dev/null; then \
		echo "FAIL 13.14: a stored credential field is exposed in a DTO"; exit 1; \
	fi
	@if [ "$$(grep -rlE '^\s+PSK\s' internal/dto/ 2>/dev/null | wc -l | tr -d ' ')" != "1" ]; then \
		echo "FAIL 13.14: a live PSK appears outside the single rotate response"; exit 1; \
	fi
	@echo "ok 13.14: no stored credential fields in DTOs; PSK confined to the rotate response"

# Proof that no CGO-dependent library has crept in. Run after every dependency change.
arm:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(BIN)-arm64 ./cmd/api
