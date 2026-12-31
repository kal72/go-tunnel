.PHONY: all build test generate run-server run-webui desktop-dev build-desktop build-desktop-installers podman-build podman-run podman-stop clean migrate-up migrate-down

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
GOGENERATE=$(GOCMD) generate
PROXY_BINARY=./bin/gotunnel-proxy
SERVER_BINARY=./bin/gotunnel-server
WEBUI_BINARY=./bin/gotunnel-webui
CLIENT_BINARY=./bin/gotunnel-client

# Podman parameters
IMAGE_NAME=gotunnel
CONTAINER_NAME=tunnel

ifneq (,$(wildcard ./.env))
    include .env
    export
endif

DB_HOST ?= localhost
DB_PORT ?= 5432
DB_USER ?= postgres
DB_PASS ?= postgres
DB_NAME ?= gotunnel
DB_SSLMODE ?= disable

# DB parameters
DB_URL ?= "postgres://$(DB_USER):$(DB_PASS)@$(DB_HOST):$(DB_PORT)/$(DB_NAME)?sslmode=$(DB_SSLMODE)"

SERVER_URL ?= http://localhost:8080
VERSION ?= dev

all: generate test build build-clients

build:
	@echo "Building binaries..."
	$(GOBUILD) -o $(SERVER_BINARY) ./cmd/tunnel/main.go
	$(GOBUILD) -o $(PROXY_BINARY) ./cmd/proxy/main.go
	$(GOBUILD) -o $(WEBUI_BINARY) ./cmd/webui/main.go
	$(GOBUILD) -o $(CLIENT_BINARY) ./cmd/client/main.go

build-clients:
	@echo "Building cross-platform clients to ./downloads..."
	@mkdir -p ./downloads
	@sed 's|{{DL_URL}}|$(SERVER_URL)/dl|g' ./scripts/install/install.sh.tmpl > ./downloads/install.sh || true
	@sed 's|{{DL_URL}}|$(SERVER_URL)/dl|g' ./scripts/install/install.cmd.tmpl > ./downloads/install.cmd || true
	GOOS=darwin GOARCH=amd64 $(GOBUILD) -ldflags="-X main.ServerURL=$(SERVER_URL) -X main.version=$(VERSION)" -o ./downloads/gotunnel-darwin-amd64 ./cmd/client/main.go
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -ldflags="-X main.ServerURL=$(SERVER_URL) -X main.version=$(VERSION)" -o ./downloads/gotunnel-darwin-arm64 ./cmd/client/main.go
	GOOS=linux GOARCH=amd64 $(GOBUILD) -ldflags="-X main.ServerURL=$(SERVER_URL) -X main.version=$(VERSION)" -o ./downloads/gotunnel-linux-amd64 ./cmd/client/main.go
	GOOS=linux GOARCH=arm64 $(GOBUILD) -ldflags="-X main.ServerURL=$(SERVER_URL) -X main.version=$(VERSION)" -o ./downloads/gotunnel-linux-arm64 ./cmd/client/main.go
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 $(GOBUILD) -ldflags="-X main.ServerURL=$(SERVER_URL) -X main.version=$(VERSION)" -o ./downloads/gotunnel-linux-arm ./cmd/client/main.go
	GOOS=windows GOARCH=amd64 $(GOBUILD) -ldflags="-X main.ServerURL=$(SERVER_URL) -X main.version=$(VERSION)" -o ./downloads/gotunnel-windows-amd64.exe ./cmd/client/main.go
	@if [ ! -f ./downloads/wintun.dll ]; then \
		echo "Downloading official wintun.dll (amd64) for Windows TUN mode..."; \
		(curl -fsSL https://www.wintun.net/builds/wintun-0.14.1.zip -o /tmp/wintun.zip \
		&& unzip -p /tmp/wintun.zip wintun/bin/amd64/wintun.dll > ./downloads/wintun.dll \
		&& rm -f /tmp/wintun.zip) || echo "[Warning] Could not download wintun.dll; Windows --tun mode will require manual wintun.dll"; \
	fi

test:
	@echo "Running unit tests..."
	$(GOTEST) -v -race -coverprofile=coverage.out $(shell go list ./internal/... | grep -v "/mocks")

test-report:
	@echo "Generating HTML coverage report..."
	go tool cover -html=coverage.out

generate:
	@echo "Generating mocks with mockery..."
	mockery

run-server:
	@echo "Starting server..."
	$(GOCMD) run ./cmd/tunnel/main.go

run-webui:
	@echo "Starting Web UI..."
	$(GOCMD) run ./cmd/webui/main.go

run-proxy:
	@echo "Starting proxy..."
	$(GOCMD) run ./cmd/proxy/main.go

desktop-dev:
	@echo "Starting GoTunnel Desktop (Wails dev)..."
	@mkdir -p build && cp cmd/desktop/assets/appicon.png build/appicon.png
	cd cmd/desktop && wails dev

build-desktop:
	@echo "Building GoTunnel Desktop app ($(VERSION))..."
	@mkdir -p build && cp cmd/desktop/assets/appicon.png build/appicon.png
	cd cmd/desktop && wails build -ldflags "-X main.desktopVersion=$(VERSION) -X main.defaultServerURL=$(SERVER_URL)"
	@if [ -f build/bin/gotunnel-desktop.app/Contents/Info.plist ] && [ -x /usr/libexec/PlistBuddy ]; then \
		/usr/libexec/PlistBuddy -c "Set :LSApplicationCategoryType public.app-category.developer-tools" build/bin/gotunnel-desktop.app/Contents/Info.plist 2>/dev/null \
			|| /usr/libexec/PlistBuddy -c "Add :LSApplicationCategoryType string public.app-category.developer-tools" build/bin/gotunnel-desktop.app/Contents/Info.plist; \
		/usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName GoTunnel" build/bin/gotunnel-desktop.app/Contents/Info.plist 2>/dev/null \
			|| /usr/libexec/PlistBuddy -c "Add :CFBundleDisplayName string GoTunnel" build/bin/gotunnel-desktop.app/Contents/Info.plist; \
	fi

build-desktop-installers:
	@echo "Building GoTunnel Desktop GUI installers ($(VERSION)) to ./downloads..."
	VERSION=$(VERSION) SERVER_URL=$(SERVER_URL) ./scripts/desktop/build-all-installers.sh

# Podman Targets
deploy: podman-stop podman-build podman-run

podman-build:
	@echo "Building image with Podman..."
	podman build -t $(IMAGE_NAME):latest .

podman-run: podman-stop
	@echo "Running container with Podman..."
	podman run -d --name $(CONTAINER_NAME) \
		-p 80:80 -p 443:443 -p 9443:9443 -p 8080:8080 \
		-v $(shell pwd)/cert-cache:/app/cert-cache:Z \
		--env-file .env \
		$(IMAGE_NAME):latest

podman-stop:
	@echo "Stopping and removing container..."
	@podman stop $(CONTAINER_NAME) >/dev/null 2>&1 || true
	@podman rm $(CONTAINER_NAME) >/dev/null 2>&1 || true

clean:
	@echo "Cleaning up binaries and build artifacts..."
	rm -f $(SERVER_BINARY) $(PROXY_BINARY) $(WEBUI_BINARY) $(CLIENT_BINARY)
	rm -rf build

migrate-up:
	@echo "Running migrations up..."
	migrate -path db/migrations -database $(DB_URL) up

migrate-down:
	@echo "Running migrations down..."
	migrate -path db/migrations -database $(DB_URL) down -all

lint:
	@echo "Running golangci linter..."
	golangci-lint run
