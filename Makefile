.PHONY: tools go-toolchain hooks check lint test secrets go-check verify native-lab lab-patches lab-sources lab-bootstrap-inputs lab-bootstrap-construction lab-bootstrap-image-boot lab-bootstrap-installed-inputs

tools:
	python3 tools/bootstrap-tools.py

go-toolchain:
	python3 tools/bootstrap-go.py

hooks:
	git config core.hooksPath .githooks

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/go.sh tools/native/*.sh tools/internal/bootstrapauthority/image-stage.sh .githooks/pre-commit .githooks/commit-msg

test:
	.tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

go-check:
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

# P role selection is local to this command; never apply it to M or ./....
.PHONY: publisher-openbsd-compile publisher-linkage-compile
publisher-openbsd-compile:
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -tags=nomvium_publisher -o .tools/build/nomvium-publisher-role-openbsd-amd64 ./cmd/nomvium-publisher

# Compile-only analysis images. Tagged init aborts before product operations;
# loader/runtime initialization is not suppressed. Never execute or install.
publisher-linkage-compile:
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -tags=nomvium_publisher,nomvium_linksize -o .tools/build/analysis-only-publisher-openbsd-amd64 ./cmd/nomvium-publisher
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath -tags=nomvium_linksize -o .tools/build/analysis-only-management-openbsd-amd64 ./cmd/nomvium-management

verify: auth-oracle checkpoint-oracle check lint test secrets go-check publisher-openbsd-compile

native-lab:
	.tools/venv/bin/python3 tools/dns-lab.py

lab-sources:
	python3 tools/openbsd-unbound-source.py fetch

lab-patches:
	.tools/venv/bin/python3 tools/openbsd-patches.py fetch

lab-bootstrap-inputs:
	.tools/venv/bin/python3 tools/bootstrap-authority-inputs.py fetch

lab-bootstrap-construction:
	.tools/venv/bin/python3 tools/bootstrap-construction-lab.py

lab-bootstrap-image-boot:
	.tools/venv/bin/python3 tools/bootstrap-image-boot-lab.py

lab-bootstrap-installed-inputs:
	.tools/venv/bin/python3 tools/bootstrap-installed-input-lab.py

.PHONY: model-race model-fuzz
model-race:
	sh tools/go.sh test -race -count=1 -timeout=60s ./internal/records
model-fuzz:
	sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzModel$$' -fuzztime=3s -parallel=1 -timeout=20s
	sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzManualPreview$$' -fuzztime=3s -parallel=1 -timeout=20s
	sh tools/go.sh test ./internal/records -run '^$$' -fuzz '^FuzzManualAdmission$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: auth-oracle auth-race auth-fuzz
auth-oracle:
	.tools/venv/bin/python3 internal/adminauth/testdata/oracle.py --check
	.tools/venv/bin/python3 internal/adminauth/testdata/bootstrap-oracle.py --check
	.tools/venv/bin/python3 internal/adminauth/testdata/http-oracle.py --check
auth-race:
	sh tools/go.sh test -race -count=1 -timeout=60s ./internal/adminauth
auth-fuzz:
	sh tools/go.sh test ./internal/adminauth -run '^$$' -fuzz '^FuzzSessionCore$$' -fuzztime=3s -parallel=1 -timeout=20s
	sh tools/go.sh test ./internal/adminauth -run '^$$' -fuzz '^FuzzBootstrap$$' -fuzztime=3s -parallel=1 -timeout=20s
	sh tools/go.sh test ./internal/adminauth -run '^$$' -fuzz '^FuzzHTTP$$' -fuzztime=3s -parallel=1 -timeout=20s

.PHONY: auth-openbsd-compile
auth-openbsd-compile:
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -o .tools/build/adminauth-tests-openbsd-amd64 ./internal/adminauth

.PHONY: checkpoint-oracle checkpoint-race checkpoint-fuzz checkpoint-openbsd-compile
checkpoint-oracle:
	.tools/venv/bin/python3 internal/ownercheckpoint/testdata/oracle.py --check
	.tools/venv/bin/python3 internal/ownercheckpoint/testdata/boundary-addendum.py --check
checkpoint-race:
	sh tools/go.sh test -race -count=1 -timeout=60s ./internal/ownercheckpoint
checkpoint-fuzz:
	sh tools/go.sh test ./internal/ownercheckpoint -run '^$$' -fuzz '^FuzzCheckpoint$$' -fuzztime=3s -parallel=1 -timeout=30s
checkpoint-openbsd-compile:
	@mkdir -p .tools/build
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c -o .tools/build/ownercheckpoint-tests-openbsd-amd64 ./internal/ownercheckpoint
