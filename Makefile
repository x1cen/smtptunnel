.PHONY: all build check test fmt clean install install-services uninstall

all: build

build:
	cargo build --release --bins
	cp target/release/smtptunnel-server ./smtptunnel-server
	cp target/release/smtptunnel-client ./smtptunnel-client

check:
	cargo fmt --all -- --check
	cargo clippy --all-targets -- -D warnings

test:
	cargo test --all-targets

fmt:
	cargo fmt --all

clean:
	cargo clean
	rm -f smtptunnel-server smtptunnel-client

install: build
	install -m 0755 target/release/smtptunnel-server /usr/local/bin/smtptunnel-server
	install -m 0755 target/release/smtptunnel-client /usr/local/bin/smtptunnel-client
	mkdir -p /etc/smtptunnel/configs /etc/smtptunnel/certs
	@if [ ! -f /etc/smtptunnel/config.toml ]; then \
		install -m 0600 config.toml /etc/smtptunnel/config.toml; \
		echo "Installed default config to /etc/smtptunnel/config.toml"; \
	fi

install-services:
	cp dist/smtptunnel-server.service /etc/systemd/system/
	cp dist/smtptunnel-client.service /etc/systemd/system/
	systemctl daemon-reload
	@echo "Services installed. Enable with:"
	@echo "  systemctl enable --now smtptunnel-server"
	@echo "  systemctl enable --now smtptunnel-client"

uninstall:
	systemctl stop smtptunnel-server 2>/dev/null || true
	systemctl stop smtptunnel-client 2>/dev/null || true
	systemctl disable smtptunnel-server 2>/dev/null || true
	systemctl disable smtptunnel-client 2>/dev/null || true
	rm -f /usr/local/bin/smtptunnel-server /usr/local/bin/smtptunnel-client
	rm -f /etc/systemd/system/smtptunnel-server.service
	rm -f /etc/systemd/system/smtptunnel-client.service
	systemctl daemon-reload
	@echo "Note: /etc/smtptunnel was NOT removed. Delete manually if needed."
