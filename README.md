# promptshield

A Go HTTP service and React interface for checking untrusted text before it is passed to an LLM, and inspecting responses before returning them. Incoming text is checked for hidden Unicode tag characters, right-to-left overrides, zero-width characters, and look-alike letters from other scripts; encoded blocks (such as Base64, hex, or URL-escaped strings) are decoded across up to four passes to spot hidden instructions or leaked canary strings.

## Quick Start

```bash
go run ./cmd/promptshield -bench
go run ./cmd/promptshield
```

Start the Vite web interface in a second terminal:

```bash
cd web && npm install --no-package-lock && npm run dev
```

## HTTP Routes

- `GET /api/health`
- `POST /v1/scan/input` / `POST /v1/scan/output`
- `POST /v1/spotlight`
- `POST /v1/canary/mint` / `GET /v1/canary/list`
- `GET /v1/benchmark/run`
- `GET /v1/events`

## Tests

```bash
go test -race ./...
cd web && npm test && npx tsc --noEmit
```

## License

MIT
