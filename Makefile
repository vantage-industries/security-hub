.PHONY: run build docs seed-dev reset tidy lint arm install install-arm install-display test-display install-config install-all check-prod-config check-hub-daemons check-deploy-agrees check-unit-agrees install-nginx test all

DB_PATH ?= securityhub.db
BIN ?= bin/securityhub-api
INSTALL_PATH ?= /usr/bin/security-hub-api
DISPLAY_DIR ?= display
DISPLAY_BIN ?= $(DISPLAY_DIR)/bin/security-hub-display
DISPLAY_BIN_ARM ?= $(DISPLAY_DIR)/bin/security-hub-display-linux-arm64
DISPLAY_INSTALL_PATH ?= /usr/bin/security-hub-display
HUB ?= security_hub_ip


all: lint test build

run:
	go run ./cmd/api

build:
	go build -o $(BIN) ./cmd/api
	@if [ -d "$(DISPLAY_DIR)" ]; then \
		$(MAKE) -C $(DISPLAY_DIR) build; \
	fi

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
	@if [ -d "$(DISPLAY_DIR)" ]; then \
		$(MAKE) -C $(DISPLAY_DIR) build-linux-arm64; \
	fi

install: install-arm

install-arm: arm
	scp -O $(BIN)-arm64 root@$(HUB):$(INSTALL_PATH).new
	ssh root@$(HUB) 'mv $(INSTALL_PATH).new $(INSTALL_PATH) && chmod 0755 $(INSTALL_PATH)'
	@if [ -f "$(DISPLAY_BIN_ARM)" ]; then \
		scp -O $(DISPLAY_BIN_ARM) root@$(HUB):$(DISPLAY_INSTALL_PATH).new; \
		ssh root@$(HUB) 'mv $(DISPLAY_INSTALL_PATH).new $(DISPLAY_INSTALL_PATH) && chmod 0755 $(DISPLAY_INSTALL_PATH)'; \
		scp -O deploy/security-hub-display.service root@$(HUB):/etc/systemd/system/; \
	fi
	ssh root@$(HUB) 'mkdir -p /etc/securityhub'
	scp -O deploy/security-hub-api.service root@$(HUB):/etc/systemd/system/
	scp -O deploy/security-hub-keygen.service root@$(HUB):/etc/systemd/system/
	scp -O deploy/securityhub-tmpfiles.conf root@$(HUB):/etc/tmpfiles.d/securityhub.conf
	ssh root@$(HUB) 'mkdir -p /etc/dnsmasq.d'
	scp -O deploy/dnsmasq/securityhub.conf root@$(HUB):/etc/dnsmasq.d/securityhub.conf
	ssh root@$(HUB) 'mkdir -p /etc/logrotate.d'
	scp -O deploy/logrotate/dnsmasq root@$(HUB):/etc/logrotate.d/dnsmasq
	scp -O deploy/logrotate/suricata root@$(HUB):/etc/logrotate.d/suricata
	ssh root@$(HUB) 'mkdir -p /etc/systemd/system/suricata.service.d'
	scp -O deploy/systemd/suricata.service.d/securityhub.conf root@$(HUB):/etc/systemd/system/suricata.service.d/securityhub.conf
	@echo
	@echo "Copied (config untouched). On the hub, as root:"
	@echo "  systemd-tmpfiles --create"
	@echo "  systemctl daemon-reload"
	@echo "  systemctl enable --now security-hub-keygen.service   # writes the device key, once"
	@echo "  systemctl enable --now security-hub-display.service  # OLED display service"
	@echo "  systemctl restart dnsmasq.service"
	@echo "  systemctl restart suricata.service"
	@echo "  systemctl restart security-hub-api.service"
	@echo "  systemctl restart security-hub-display.service"
	@echo
	@echo "Then confirm the two ends agree -- GET /system/status, preflight.checks:"
	@echo "  hostapd:wpa_psk_file and dnsmasq:dhcp-hostsfile must both be ok"
	@echo "  path:/var/log/dnsmasq.log must be ok -- unreadable means no domains and no"
	@echo "  fingerprints, which reads as an empty list rather than as an error"

install-display: arm
	scp -O $(DISPLAY_BIN_ARM) root@$(HUB):$(DISPLAY_INSTALL_PATH).new
	ssh root@$(HUB) 'mv $(DISPLAY_INSTALL_PATH).new $(DISPLAY_INSTALL_PATH) && chmod 0755 $(DISPLAY_INSTALL_PATH)'
	scp -O deploy/security-hub-display.service root@$(HUB):/etc/systemd/system/
	ssh root@$(HUB) 'systemctl daemon-reload && systemctl enable --now security-hub-display.service && systemctl restart security-hub-display.service'

test-display:
	ssh root@$(HUB) '$(DISPLAY_INSTALL_PATH) test'


# Fixes world hunger
install-hostapd:
	ssh root@$(HUB) 'sed -i "s|^wpa_psk_file=.*|wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk|" /etc/hostapd/vantageos-hostapd.conf && systemctl restart vantageos-hostapd.service && systemctl is-active vantageos-hostapd.service'

check-hub-daemons:
	@echo "hostapd (want wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk"
	@echo "         and ctrl_interface=/var/run/hostapd):"
	@ssh root@$(HUB) 'grep -nE "^(interface|ssid|wpa_psk_file|ctrl_interface|ctrl_interface_group)=" /etc/hostapd/*.conf /etc/hostapd.conf 2>/dev/null' \
 || echo "  MISSING -- no enrolled device can associate, and hostapd_cli cannot run"
	@echo "  The psk line belongs to the wlan1 file (ssid=VantageOS-Setup). /etc/hostapd.conf is a"
	@echo "  stock leftover on wlan0 that serves nothing and fails to start against the guest AP."
	@echo "  A path one directory up from rendered/ is the same failure as a missing line:"
	@echo "  hostapd reads a file nothing writes and reports nothing."
	@echo "dnsmasq (want dhcp-hostsfile=/var/lib/securityhub/rendered/reservations):"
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
	@$(MAKE) --no-print-directory check-unit-agrees
	@$(MAKE) --no-print-directory check-deploy-agrees

check-unit-agrees:
	@set -e; \
	unit=deploy/security-hub-api.service; fail=0; \
	exec_start=$$(sed -n 's|^ExecStart=||p' $$unit); \
	[ "$$exec_start" = "$(INSTALL_PATH)" ] || { \
 echo "FAIL: $$unit runs $$exec_start but make installs the binary to $(INSTALL_PATH) -- systemd answers 203/EXEC"; fail=1; }; \
	for u in $$(sed -n 's|^Requires=||p' $$unit); do \
	  [ -f "deploy/$$u" ] || { \
 echo "FAIL: $$unit requires $$u, which deploy/ does not ship -- the API will not start"; fail=1; }; \
	done; \
	for p in $$(sed -n 's|^ExecStartPre=+*||p' $$unit | awk '{print $$NF}'); do \
	  case "$$p" in /etc/*) echo "WARN: $$unit grants write under $$p; the API renders only into /var/lib/securityhub";; esac; \
	done; \
	log=$$(sed -n 's|^    dnsmasq_log: *||p' deploy/config.production.yaml); \
	grep -q "chgrp securityhub $$log" $$unit || { \
 echo "FAIL: $$unit does not re-assert group ownership of $$log -- dnsmasq recreates that file, and an unreadable log costs every domain and DHCP fingerprint while reporting an empty list"; fail=1; }; \
	eve=$$(sed -n 's|^    suricata_eve: *||p' deploy/config.production.yaml); \
	grep -q "^z $$eve .* securityhub " deploy/securityhub-tmpfiles.conf && grep -q "d=$$(dirname $$eve);" $$unit && grep -q "f=$$eve;" deploy/systemd/suricata.service.d/securityhub.conf || { \
 echo "FAIL: nothing grants securityhub read on $$eve -- suricata recreates it root 0600 and the IDS observer reads nothing"; fail=1; }; \
	[ $$fail -eq 0 ] || exit 1; \
	echo "ok: the unit's ExecStart matches INSTALL_PATH, every Requires= is shipped, and the resolver log is claimed"

check-deploy-agrees:
	@set -e; \
	cfg=deploy/config.production.yaml; drop=deploy/dnsmasq/securityhub.conf; \
	tmp=deploy/securityhub-tmpfiles.conf; fail=0; \
	res=$$(sed -n 's|^    dnsmasq_reservations: *||p' $$cfg); \
	psk=$$(sed -n 's|^    hostapd_psk_file: *||p' $$cfg); \
	log=$$(sed -n 's|^    dnsmasq_log: *||p' $$cfg); \
	dres=$$(sed -n 's|^dhcp-hostsfile=||p' $$drop); \
	dlog=$$(sed -n 's|^log-facility=||p' $$drop); \
	blk=$$(sed -n 's|^    dnsmasq_blocklist: *||p' $$cfg); \
	dblk=$$(sed -n 's|^servers-file=||p' $$drop); \
	[ -n "$$blk" ] && [ "$$blk" = "$$dblk" ] || { echo "FAIL: blocklist path differs -- config $$blk vs dnsmasq drop-in $$dblk; a blocked domain would still resolve"; fail=1; }; \
	grep -q "^f $$blk " $$tmp || { echo "FAIL: $$tmp does not create $$blk -- dnsmasq refuses a servers-file that does not exist yet"; fail=1; }; \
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
