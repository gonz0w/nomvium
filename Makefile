.PHONY: tools go-toolchain hooks check lint test secrets go-check verify native-lab lab-patches lab-sources lab-bootstrap-inputs lab-bootstrap-construction lab-bootstrap-image-boot lab-bootstrap-installed-inputs

tools: storage-preflight
	python3 tools/bootstrap-tools.py

go-toolchain: storage-preflight
	python3 tools/bootstrap-go.py

hooks:
	git config core.hooksPath .githooks

check: storage-git-check
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh packaging/openbsd/build-go.sh tools/native/*.sh tools/internal/bootstrapauthority/image-stage.sh .githooks/pre-commit .githooks/commit-msg
	.tools/bin/shellcheck cmd/nomvium-setup/handoff-boot.sh cmd/nomvium-setup/handoff-rc.sh cmd/nomvium-setup/persistent-rc.sh
	cat cmd/nomvium-setup/persistent-rc.sh cmd/nomvium-setup/persistent-observer.sh | .tools/bin/shellcheck -
	cat cmd/nomvium-setup/crash-mode.sh cmd/nomvium-setup/persistent-rc.sh cmd/nomvium-setup/persistent-observer.sh | .tools/bin/shellcheck -

test: storage-preflight
	python3 -B tools/run_retained.py python-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check: storage-preflight
	@test -z "$$(sh tools/go.sh fmt ./...)"
	sh tools/go.sh vet ./...
	python3 -B tools/run_retained.py go-check -- sh tools/go.sh test -pgo=off -count=1 ./...
	python3 -B tools/run_retained.py go-audit-pgo -- sh tools/go.sh test -pgo=tools/bootstrap-authority-review/audit.pgo -count=1 ./tools/internal/bootstrapauthority ./tools/bootstrap-authority-review
	@mkdir -p .tools/build
	sh tools/go.sh tool preprofile -i tools/bootstrap-authority-review/audit.pgo -o .tools/build/audit-profile.txt
	cmp tools/bootstrap-authority-review/audit.pgo.txt .tools/build/audit-profile.txt
	sh tools/go.sh build -trimpath -o .tools/build/go-smoke ./tools/go-smoke
	python3 -B tools/run_retained.py go-smoke -- .tools/build/go-smoke
	GOOS=openbsd GOARCH=amd64 sh tools/go.sh build -trimpath -o .tools/build/go-smoke-openbsd-amd64 ./tools/go-smoke
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/dns-probe-openbsd-amd64 ./tools/dns-probe
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/scope-client-openbsd-amd64 ./tools/scope-client
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/m1-collector-check-openbsd-amd64 ./tools/m1-collector-check
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/unbound-source-openbsd-amd64 ./tools/unbound-source
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/unbound-build-openbsd-amd64 ./tools/unbound-build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/bootstrap-authority-audit-openbsd-amd64 ./tools/bootstrap-authority-review
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build ./tools/udp-probe-record
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build ./tools/research-patch
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -o .tools/build/research-patch-tests-openbsd-amd64 ./tools/research-patch

# P role selection is local to this command; never apply it to M or ./....
.PHONY: publisher-openbsd-compile publisher-linkage-compile
publisher-openbsd-compile: storage-preflight
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -tags=nomvium_publisher -o .tools/build/nomvium-publisher-role-openbsd-amd64 ./cmd/nomvium-publisher

# Compile-only analysis images. Tagged init aborts before product operations;
# loader/runtime initialization is not suppressed. Never execute or install.
publisher-linkage-compile: storage-preflight
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -tags=nomvium_publisher,nomvium_linksize -o .tools/build/analysis-only-publisher-openbsd-amd64 ./cmd/nomvium-publisher
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -tags=nomvium_linksize -o .tools/build/analysis-only-management-openbsd-amd64 ./cmd/nomvium-management

.PHONY: package-openbsd-go-check
package-openbsd-go-check:
	sh packaging/openbsd/build-go.sh check

verify: auth-oracle checkpoint-oracle check lint test secrets go-check package-openbsd-go-check

native-lab: storage-image-preflight
	.tools/venv/bin/python3 tools/dns-lab.py

.PHONY: native-lab80-access
native-lab80-access: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py access

.PHONY: native-lab80-privacy
native-lab80-privacy: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py privacy

.PHONY: lab80-image lab80-patch native-lab80 native-lab80-patched native-lab80-private
native-lab80-private: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py private

native-lab80-patched: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py patched

lab80-patch: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py patch

lab80-image: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py install

native-lab80: storage-image-preflight
	.tools/venv/bin/python3 tools/scope-lab.py scope

lab-sources: storage-preflight
	python3 tools/openbsd-unbound-source.py fetch

lab-patches: storage-preflight
	.tools/venv/bin/python3 tools/openbsd-patches.py fetch

lab-bootstrap-inputs: storage-preflight
	.tools/venv/bin/python3 tools/bootstrap-authority-inputs.py fetch

lab-bootstrap-construction: storage-image-preflight
	.tools/venv/bin/python3 tools/bootstrap-construction-lab.py

lab-bootstrap-image-boot: storage-image-preflight
	.tools/venv/bin/python3 tools/bootstrap-image-boot-lab.py

lab-bootstrap-installed-inputs: storage-image-preflight
	.tools/venv/bin/python3 tools/bootstrap-installed-input-lab.py

.PHONY: model-race model-fuzz
model-race: storage-preflight
	python3 -B tools/run_retained.py model-race -- sh tools/go.sh test -race -count=1 -timeout=60s ./internal/records
model-fuzz: storage-preflight
	python3 -B tools/run_retained.py model-fuzz -- sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzModel$$' -fuzztime=3s -parallel=1 -timeout=20s
	python3 -B tools/run_retained.py model-preview-fuzz -- sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzManualPreview$$' -fuzztime=3s -parallel=1 -timeout=20s
	python3 -B tools/run_retained.py model-admission-fuzz -- sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzManualAdmission$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: auth-oracle auth-race auth-fuzz
auth-oracle: storage-preflight
	python3 -B tools/run_retained.py auth-oracle -- .tools/venv/bin/python3 internal/adminauth/testdata/oracle.py --check
	python3 -B tools/run_retained.py auth-bootstrap-oracle -- .tools/venv/bin/python3 internal/adminauth/testdata/bootstrap-oracle.py --check
	python3 -B tools/run_retained.py auth-http-oracle -- .tools/venv/bin/python3 internal/adminauth/testdata/http-oracle.py --check
auth-race: storage-preflight
	python3 -B tools/run_retained.py auth-race -- sh tools/go.sh test -race -count=1 -timeout=60s ./internal/adminauth
auth-fuzz: storage-preflight
	python3 -B tools/run_retained.py auth-session-fuzz -- sh tools/go.sh test ./internal/adminauth -run '^$$' -fuzz '^FuzzSessionCore$$' -fuzztime=3s -parallel=1 -timeout=20s
	python3 -B tools/run_retained.py auth-bootstrap-fuzz -- sh tools/go.sh test ./internal/adminauth -run '^$$' -fuzz '^FuzzBootstrap$$' -fuzztime=3s -parallel=1 -timeout=20s
	python3 -B tools/run_retained.py auth-http-fuzz -- sh tools/go.sh test ./internal/adminauth -run '^$$' -fuzz '^FuzzHTTP$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: auth-openbsd-compile
auth-openbsd-compile: storage-preflight
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -o .tools/build/adminauth-tests-openbsd-amd64 ./internal/adminauth

.PHONY: checkpoint-oracle checkpoint-race checkpoint-fuzz checkpoint-openbsd-compile
checkpoint-oracle: storage-preflight
	python3 -B tools/run_retained.py checkpoint-oracle -- .tools/venv/bin/python3 internal/ownercheckpoint/testdata/oracle.py --check
	python3 -B tools/run_retained.py checkpoint-boundary -- .tools/venv/bin/python3 internal/ownercheckpoint/testdata/boundary-addendum.py --check
checkpoint-race: storage-preflight
	python3 -B tools/run_retained.py checkpoint-race -- sh tools/go.sh test -race -count=1 -timeout=60s ./internal/ownercheckpoint
checkpoint-fuzz: storage-preflight
	python3 -B tools/run_retained.py checkpoint-fuzz -- sh tools/go.sh test ./internal/ownercheckpoint -run '^$$' -fuzz '^FuzzCheckpoint$$' -fuzztime=3s -parallel=1 -timeout=30s
checkpoint-openbsd-compile: storage-preflight
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -o .tools/build/ownercheckpoint-tests-openbsd-amd64 ./internal/ownercheckpoint

.PHONY: storage-preflight storage-image-preflight storage-git-check
storage-preflight:
	python3 tools/storage_preflight.py
storage-image-preflight:
	@test -n "$(IMAGE_OUTPUT_BUDGET_BYTES)" -a -n "$(IMAGE_PEAK_BYTES)" || { echo "Reviewed image budget and peak required" >&2; exit 1; }
	python3 tools/storage_preflight.py --image --image-budget-bytes "$(IMAGE_OUTPUT_BUDGET_BYTES)" --image-peak-bytes "$(IMAGE_PEAK_BYTES)"
storage-git-check:
	python3 tools/storage_guard.py staged --repo .
	python3 tools/storage_guard.py tree --repo .
