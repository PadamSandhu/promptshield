.PHONY: build test test-go test-web bench run clean

build:
	cd web && npm install --no-package-lock && npm run build
	mkdir -p bin
	go build -o bin/promptshield ./cmd/promptshield

test: test-go test-web

test-go:
	go test -race -v ./...

test-web:
	cd web && npm test && npx tsc --noEmit

bench:
	go run ./cmd/promptshield -bench

run:
	go run ./cmd/promptshield

clean:
	rm -rf bin web/dist
