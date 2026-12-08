GO ?= go
VERSION ?= dev
TAGS ?= with_utls,with_gvisor

.PHONY: build ui run test race clean

build: ui
	mkdir -p bin
	$(GO) build -tags '$(TAGS)' -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o bin/onesocks ./cmd/onesocks

ui:
	npm ci --prefix frontend
	npm run build --prefix frontend

run: ui
	$(GO) run -tags '$(TAGS)' ./cmd/onesocks -config configs/config.example.yaml

test: ui
	$(GO) test -tags '$(TAGS)' ./...

race: ui
	$(GO) test -race -tags '$(TAGS)' ./...

clean:
	rm -f bin/onesocks
	rm -rf internal/webui/dist
