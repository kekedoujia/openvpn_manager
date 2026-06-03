BINARY := openvpnmgr
GO     := go

.PHONY: build run clean install

# Static single binary (no Go needed on the target host)
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o $(BINARY) .

# Local dev run (binds localhost; password "dev")
run:
	ADMIN_PASSWORD=dev LISTEN_ADDR=127.0.0.1:8099 \
	INSTALL_SH=./openvpn-install.sh \
	$(GO) run .

# Install as a systemd service (needs root)
install: build
	sudo ./deploy/install.sh ./$(BINARY)

clean:
	rm -f $(BINARY)
