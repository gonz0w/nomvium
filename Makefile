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
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh tools/native/*.sh tools/internal/bootstrapauthority/image-stage.sh .githooks/pre-commit .githooks/commit-msg

test:
	.tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check: storage-preflight
	@test -z "$$(sh tools/go.sh fmt ./...)"
	sh tools/go.sh vet ./...
	sh tools/go.sh test -pgo=off -count=1 ./...
	sh tools/go.sh test -pgo=tools/bootstrap-authority-review/audit.pgo -count=1 ./tools/internal/bootstrapauthority ./tools/bootstrap-authority-review
	@mkdir -p .tools/build
	sh tools/go.sh tool preprofile -i tools/bootstrap-authority-review/audit.pgo -o .tools/build/audit-profile.txt
	cmp tools/bootstrap-authority-review/audit.pgo.txt .tools/build/audit-profile.txt
	sh tools/go.sh build -trimpath -o .tools/build/go-smoke ./tools/go-smoke
	.tools/build/go-smoke
	GOOS=openbsd GOARCH=amd64 sh tools/go.sh build -trimpath -o .tools/build/go-smoke-openbsd-amd64 ./tools/go-smoke
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/dns-probe-openbsd-amd64 ./tools/dns-probe
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/unbound-source-openbsd-amd64 ./tools/unbound-source
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/unbound-build-openbsd-amd64 ./tools/unbound-build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -o .tools/build/bootstrap-authority-audit-openbsd-amd64 ./tools/bootstrap-authority-review
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build ./tools/udp-probe-record
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build ./tools/research-patch
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -o .tools/build/research-patch-tests-openbsd-amd64 ./tools/research-patch

verify: check lint test secrets go-check

native-lab: storage-image-preflight
	.tools/venv/bin/python3 tools/dns-lab.py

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
	sh tools/go.sh test -race -count=1 -timeout=60s ./internal/records
model-fuzz: storage-preflight
	sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzModel$$' -fuzztime=3s -parallel=1 -timeout=20s
	sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzManualPreview$$' -fuzztime=3s -parallel=1 -timeout=20s
	sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzManualAdmission$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: storage-preflight storage-image-preflight storage-git-check
storage-preflight:
	python3 tools/storage_preflight.py
storage-image-preflight:
	@test -n "$(IMAGE_OUTPUT_BUDGET_BYTES)" -a -n "$(IMAGE_PEAK_BYTES)" || { echo "Reviewed image budget and peak required" >&2; exit 1; }
	python3 tools/storage_preflight.py --image --image-budget-bytes "$(IMAGE_OUTPUT_BUDGET_BYTES)" --image-peak-bytes "$(IMAGE_PEAK_BYTES)"
storage-git-check:
	python3 tools/storage_guard.py staged --repo .
	python3 tools/storage_guard.py tree --repo .
