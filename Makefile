VM      ?= glassjail
# The physical path, not the one that was typed: the VM mounts the directory
# with symbolic links resolved, so a checkout reached through one (/tmp on
# macOS is /private/tmp) would be mounted somewhere the shell commands below
# could not find.
REPO    := $(shell cd '$(CURDIR)' && pwd -P)
LIMA    := limactl
IN_VM   := $(LIMA) shell --workdir $(REPO) $(VM)

.PHONY: all build build-linux web web-install web-check test test-browser test-vm vet vm vm-shell vm-stop vm-delete

all: web build

build:
	go build -o bin/glassjail ./cmd/glassjail

# The dashboard is built into internal/ui/dist, which is committed so that
# building GlassJail needs only Go.
web: web-install
	cd web && npm run build

web-install:
	cd web && npm install --no-audit --no-fund

web-check:
	cd web && npm run typecheck

build-linux:
	GOOS=linux CGO_ENABLED=0 go build -o bin/glassjail-linux ./cmd/glassjail

test:
	go test ./...

vet:
	go vet ./...

test-vm:
	$(IN_VM) env GLASSJAIL_REQUIRE_KERNEL=1 go test -race ./...

# The dashboard in a real browser: both the way `glassjail ui` serves it and
# the single file `glassjail report -html` writes. Needs Linux, so it runs
# in the VM, where `npx playwright install chromium` has been run once.
test-browser:
	cd web && $(LIMA) shell --workdir $(REPO)/web $(VM) npm run test:browser

vm:
	@if $(LIMA) list -q 2>/dev/null | grep -qx '$(VM)'; then \
		$(LIMA) start $(VM); \
	else \
		$(LIMA) start --tty=false --name=$(VM) \
			--set '.mounts=[{"location":"$(REPO)","writable":true}]' dev/lima.yaml; \
	fi

vm-shell:
	$(IN_VM)

vm-stop:
	$(LIMA) stop $(VM)

vm-delete:
	$(LIMA) delete --force $(VM)
