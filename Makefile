# Build, test and package Haven.
#   make build     the commands, in bin/
#   make test      vet and the short test suite
#   make dist      release tarballs and SHA256SUMS for linux and darwin, in dist/
#   make docker    the image, as haven:$(VERSION)
#   make demo      ARK, the control plane and an agent on one machine (docker compose)
#   make demo-check  show that the demo's agent container holds only its own token

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG      = github.com/Vasant18/haven/internal/buildinfo
LDFLAGS  = -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
CMDS     = ./cmd/haven ./cmd/haven-server ./cmd/haven-agent ./cmd/haven-mcp ./cmd/haven-sim
PLATFORMS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

# Archives name root as the owner, not the account that built them.
TAR_OWNER := $(shell tar --version 2>/dev/null | grep -q GNU && echo --owner=root:0 --group=root:0 || echo --uid 0 --gid 0 --uname root --gname root --no-xattrs --no-mac-metadata)

.PHONY: build vet test dist docker demo demo-check clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ $(CMDS)

vet:
	go vet ./...

test: vet
	go test -short ./...

dist:
	rm -rf dist && mkdir -p dist
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; name=haven-$(VERSION)-$$os-$$arch; \
	  mkdir -p dist/$$name; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$name/ $(CMDS) || exit 1; \
	  cp LICENSE README.md dist/$$name/; cp -r examples dist/$$name/; \
	  COPYFILE_DISABLE=1 tar $(TAR_OWNER) -C dist -czf dist/$$name.tar.gz $$name; rm -rf dist/$$name; \
	done
	cd dist && shasum -a 256 *.tar.gz > SHA256SUMS
	@ls -l dist

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t haven:$(VERSION) -t haven:latest .

demo:
	docker compose up -d --build

demo-check:
	sh examples/demo-isolation.sh

clean:
	rm -rf bin dist
