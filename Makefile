.PHONY: web build test vet fuzz integration docker clean

VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

# The Departures Board is embedded into waystationd, so build it first.
web:
	cd web/app && npm ci --no-audit --no-fund && npm test && npm run build

build: web
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/waystationd ./cmd/waystationd
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/way ./cmd/way

vet:
	go vet ./...

test:
	go test -count=1 ./...

# Short fuzzing pass over everything that parses untrusted input.
fuzz:
	go test ./internal/tickets -run '^$$' -fuzz FuzzDecode -fuzztime 20s
	go test ./internal/control -run '^$$' -fuzz FuzzEnvelope -fuzztime 20s
	go test ./internal/devices -run '^$$' -fuzz FuzzValidateEndpoints -fuzztime 20s

# Needs root: network namespaces and TUN devices. Runs the Phase 1 acceptance test.
integration:
	sudo -E env "PATH=$$PATH" go test -tags integration -count=1 -v -timeout 300s ./test/integration/

docker:
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) -t ghcr.io/nookarin/waystation:$(VERSION) .

clean:
	rm -rf bin
