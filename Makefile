LDFLAGS := -s -w

.PHONY: build linux sums test vuln run-dry screenshots clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/kut .

linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/kut-linux-amd64 .
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/kut-linux-arm64 .
	$(MAKE) sums

# Yayın: ikililer kurulum betiğini gömülü taşır; yalnızca ikililer ve SHA256SUMS yüklenir.
sums:
	cd dist && sha256sum kut-linux-amd64 kut-linux-arm64 > SHA256SUMS

test:
	go vet ./...
	go test ./...

# Bilinen açık taraması (Go zafiyet veritabanı); govulncheck kurulu olmalı.
vuln:
	@command -v govulncheck >/dev/null 2>&1 || { echo "govulncheck not found; install it with: go install golang.org/x/vuln/cmd/govulncheck@latest"; exit 1; }
	govulncheck ./...

# Yerelde dene: wg/iptables'a dokunmaz.
run-dry: build
	@test -f ./data/server.json || ./dist/kut init -dry-run -data ./data -endpoint 203.0.113.10
	@test -f ./data/admin.json  || ./dist/kut passwd -data ./data
	./dist/kut serve -dry-run -data ./data

# README ekran görüntüleri: geçici bir kut-demo-* dizininde sahte verili dry-run, headless Chrome; sonunda demo dizini silinir.
screenshots:
	node tools/screenshots/shoot.mjs

clean:
	rm -rf dist data
