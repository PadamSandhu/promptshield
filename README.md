# promptshield

![Go 1.24](https://img.shields.io/badge/Go-1.24-b45309?style=flat-square&logo=go&logoColor=white)
![p50 Latency ~39µs](https://img.shields.io/badge/p50_Latency-~39%C2%B5s-e11d48?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-44403c?style=flat-square)

Promptshield filters potentially dangerous input to be passed to a model, and examines responses returned by the model. As input it removes, or at least identifies, various characters in the Unicode Plane 14 range, RLO, ZWJ and similar, and most mixed-script confusables. It will also decode and unwrap Base64, hex and percent-encoded data, to a maximum of 4 levels. Output from the model is monitored for Markdown images which may act as beacons, and for return of the current session canary.

## CLI benchmark & HTTP scanner

![PromptShield 42-case benchmark terminal output](./docs/bench-terminal.svg)

There is a set of 42 tests which can all be executed against the code via the command line, with no HTTP server running (about 39us at p50).

```bash
go run ./cmd/promptshield -bench
```

To run an HTTP server on 8080 and pass some typical RAG data through both input and output filters, and highlight any nonces found, use `make run`:

```bash
make run
./scripts/run-redteam.sh
```

Results can be followed via SSE from `GET /v1/events`.

## Why deterministic Go rules

There is no 'judge' model involved in any of the tests applied to inputs or outputs; all are performed in Go code. As well as being very fast (less than 0.25ms at p99) this avoids problems if the input is able to suborn the judge. Of course, if there are no suspicious features, encodings, RLO sequences or similar in the input, and the model does not disclose the canary, there is no way to detect a purely 'social engineering' type attack on the model, so appropriate defenses should continue to be applied to downstream code.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./docs/architecture-light.svg">
  <img alt="PromptShield bidirectional inspection pipeline architecture" src="./docs/architecture-light.svg" width="100%">
</picture>

## Web UI & tests

If developing the web UI, start a Vite server in `web/`, and after `npm run build` you will find the resulting files served by the Go executable on 8080. `make test` runs all tests, including front-end, and with `-race`.

```bash
cd web && npm install && npm run dev
```

![PromptShield live firewall scanner, red-team matrix, and canary guard walkthrough](./docs/demo.gif)
