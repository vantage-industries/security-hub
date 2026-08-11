.PHONY: run build docs seed-dev reset tidy lint arm install-arm install-config install-all check-prod-config check-hub-daemons check-deploy-agrees install-nginx test all

DB_PATH ?= securityhub.db
BIN ?= bin/securityhub-api
INSTALL_PATH ?= /usr/bin/security_hub
HUB ?= 100.79.51.38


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

lint: vet check-todo-scope check-secret-leak check-prod-config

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

install-arm: arm
	scp -O $(BIN)-arm64 root@$(HUB):$(INSTALL_PATH).new
	ssh root@$(HUB) 'mv $(INSTALL_PATH).new $(INSTALL_PATH) && chmod 0755 $(INSTALL_PATH)'
	ssh root@$(HUB) 'mkdir -p /etc/securityhub'
	scp -O deploy/vantageos-api.service root@$(HUB):/etc/systemd/system/
	scp -O deploy/securityhub-tmpfiles.conf root@$(HUB):/etc/tmpfiles.d/securityhub.conf
	ssh root@$(HUB) 'mkdir -p /etc/dnsmasq.d'
	scp -O deploy/dnsmasq/securityhub.conf root@$(HUB):/etc/dnsmasq.d/securityhub.conf
	@echo
	@echo "Copied (config untouched). On the hub, as root:"
	@echo "  systemd-tmpfiles --create"
	@echo "  systemctl daemon-reload"
	@echo "  systemctl restart dnsmasq.service"
	@echo "  systemctl restart vantageos-api.service"
	@echo
	@echo "Then confirm the two ends agree -- GET /system/status, preflight.checks:"
	@echo "  hostapd:wpa_psk_file and dnsmasq:dhcp-hostsfile must both be ok"


check-hub-daemons:
	@echo "hostapd (must name the psk file and the control socket):"
	@ssh root@$(HUB) 'grep -nE "^(wpa_psk_file|ctrl_interface|ctrl_interface_group)=" /etc/hostapd/*.conf' \
 || echo "  MISSING -- no enrolled device can associate, and hostapd_cli cannot run"
	@echo "dnsmasq (must name the reservations file):"
	@ssh root@$(HUB) 'grep -rnE "^dhcp-hostsfile=" /etc/dnsmasq.conf /etc/dnsmasq.d/ 2>/dev/null' \
 || echo "  MISSING -- static IPs are recorded and never handed out"
	@echo "securityhub must be able to read the lease file:"
	@ssh root@$(HUB) 'ls -l /var/lib/misc/dnsmasq.leases'

# Everything a freshly flashed appliance needs, in the order it needs it.
install-all: install-arm install-config
	@echo
	@echo "Now run: make check-hub-daemons HUB=$(HUB)"

install-config:
	@if ssh root@$(HUB) 'test -f /etc/securityhub/config.yaml' && [ "$(FORCE)" != "1" ]; then \
 echo "REFUSED: /etc/securityhub/config.yaml exists on $(HUB)."; \
 echo "  It holds secrets.device_key, which cannot be regenerated without invalidating"; \
 echo "  every enrolled TOTP secret. Save it, then re-run with FORCE=1."; exit 1; \
	fi
	ssh root@$(HUB) 'mkdir -p /etc/securityhub'
	scp -O deploy/config.production.yaml root@$(HUB):/etc/securityhub/config.yaml
	ssh root@$(HUB) 'chown root:securityhub /etc/securityhub/config.yaml && chmod 0640 /etc/securityhub/config.yaml'
	@echo
	@echo "Set secrets.device_key on the hub before restarting -- production refuses to start empty:"
	@echo "  KEY=\$$(od -An -tx1 -N32 /dev/urandom | tr -d ' \\n')"
	@echo "  sed -i \"s|^  device_key: .*|  device_key: \\\"\$$KEY\\\"|\" /etc/securityhub/config.yaml"

check-prod-config:
	@grep -qE '^environment: production' deploy/config.production.yaml || { \
 echo "FAIL: deploy/config.production.yaml is not environment: production"; exit 1; }
	@grep -qE '^  backend: linux' deploy/config.production.yaml || { \
 echo "FAIL: deploy/config.production.yaml is not backend: linux -- the appliance would touch nothing"; exit 1; }
	@grep -qE '^  path: /' deploy/config.production.yaml || { \
 echo "FAIL: database.path must be absolute; a relative path resolves under the read-only WorkingDirectory"; exit 1; }
	@if grep -q 'CHANGE-ME' deploy/config.production.yaml; then \
 echo "FAIL: the placeholder device_key must not ship"; exit 1; \
	fi
	@echo "ok: deploy/config.production.yaml is a production config"
	@$(MAKE) --no-print-directory check-deploy-agrees

check-deploy-agrees:
	@set -e; \
	cfg=deploy/config.production.yaml; drop=deploy/dnsmasq/securityhub.conf; \
	tmp=deploy/securityhub-tmpfiles.conf; fail=0; \
	res=$$(sed -n 's|^    dnsmasq_reservations: *||p' $$cfg); \
	psk=$$(sed -n 's|^    hostapd_psk_file: *||p' $$cfg); \
	log=$$(sed -n 's|^    dnsmasq_log: *||p' $$cfg); \
	dres=$$(sed -n 's|^dhcp-hostsfile=||p' $$drop); \
	dlog=$$(sed -n 's|^log-facility=||p' $$drop); \
	[ -n "$$psk" ] || { echo "FAIL: $$cfg declares no hostapd_psk_file"; fail=1; }; \
	[ -n "$$log" ] || { echo "FAIL: $$cfg declares no dnsmasq_log; the resolver observer reads nothing"; fail=1; }; \
	[ "$$res" = "$$dres" ] || { echo "FAIL: reservations path differs -- config $$res vs dnsmasq drop-in $$dres"; fail=1; }; \
	[ "$$log" = "$$dlog" ] || { echo "FAIL: dnsmasq log path differs -- config $$log vs drop-in $$dlog"; fail=1; }; \
	for p in "$$res" "$$psk"; do \
	  d=$$(dirname "$$p"); \
	  case "$$d" in /var/lib/securityhub) continue;; esac; \
	  grep -q "^d $$d " $$tmp || { echo "FAIL: $$d is written by the API but not created by $$tmp -- the atomic writer needs the directory, and a fresh flash has only what StateDirectory= makes"; fail=1; }; \
	done; \
	[ $$fail -eq 0 ] || exit 1; \
	echo "ok: config, dnsmasq drop-in and tmpfiles agree on every rendered path"

install-nginx:
	ssh root@$(HUB) 'mkdir -p /etc/nginx/snippets /etc/nginx/ssl /var/www/securityhub'
	scp -O deploy/nginx/securityhub.conf root@$(HUB):/etc/nginx/conf.d/securityhub.conf
	scp -O deploy/nginx/securityhub-api.conf root@$(HUB):/etc/nginx/snippets/securityhub-api.conf
	scp -O deploy/nginx/securityhub-frontend.conf root@$(HUB):/etc/nginx/snippets/securityhub-frontend.conf
	scp -O deploy/nginx/generate-cert.sh root@$(HUB):/etc/nginx/ssl/generate-cert.sh
	@echo
	@echo "Copied. On the hub, as root:"
	@echo "  sh /etc/nginx/ssl/generate-cert.sh     # once, or after changing SANs"
	@echo "  nginx -t && systemctl reload nginx"
	@echo
	@echo "The PWA's build output goes to /var/www/securityhub."
