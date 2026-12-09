GO ?= go
VERSION ?= dev
TAGS ?= with_utls,with_gvisor

.PHONY: build ui run test race fuzz lint clean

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

# Smoke-run the parser fuzz targets. Patterns are anchored because -fuzz takes a
# regex matched against all fuzz targets in the package: an unanchored FuzzParse
# would match FuzzParseURI too and go test refuses to fuzz more than one target.
# -run '^$$' skips the seed unit tests so only fuzzing runs.
fuzz:
	$(GO) test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime 45s ./internal/parser/
	$(GO) test -run '^$$' -fuzz '^FuzzParseURI$$' -fuzztime 30s ./internal/parser/

# Requires golangci-lint to be installed separately (https://golangci-lint.run);
# it is deliberately not curl-installed here. Config lives in .golangci.yml.
lint:
	golangci-lint run

clean:
	rm -f bin/onesocks
	rm -rf internal/webui/dist
