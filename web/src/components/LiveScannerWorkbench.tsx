import clsx from "clsx";
import { formatMicros } from "../api";
import { REDTEAM_PRESETS } from "../fixtures/presets";
import type { ScanInputResponse, ScanMode, SpotlightMode } from "../types";

interface LiveScannerWorkbenchProps {
  payload: string;
  source: string;
  mode: ScanMode;
  spotlight: boolean;
  spotlightMode: SpotlightMode;
  scanning: boolean;
  error: string | null;
  result: ScanInputResponse;
  onPayloadChange: (value: string) => void;
  onSourceChange: (value: string) => void;
  onModeChange: (value: ScanMode) => void;
  onSpotlightToggle: (value: boolean) => void;
  onSpotlightModeChange: (value: SpotlightMode) => void;
  onSelectPreset: (presetId: string) => void;
  onScan: () => void;
}

export function LiveScannerWorkbench({
  payload,
  source,
  mode,
  spotlight,
  spotlightMode,
  scanning,
  error,
  result,
  onPayloadChange,
  onSourceChange,
  onModeChange,
  onSpotlightToggle,
  onSpotlightModeChange,
  onSelectPreset,
  onScan
}: LiveScannerWorkbenchProps) {
  return (
    <section className="panel workbench-panel">
      <div className="panel-header">
        <div>
          <h2>Live Firewall Scanner</h2>
          <p className="panel-subtitle">
            Inspect untrusted RAG chunks, tool outputs, and user prompts through the Go detection pipeline.
          </p>
        </div>
        <div className="verdict-cluster">
          <span className={clsx("verdict-pill", `verdict-${result.verdict}`)}>
            {result.verdict.toUpperCase()}
          </span>
          <span className="metric-chip">Score: {result.score}/100</span>
          <span className="metric-chip">{formatMicros(result.latency_micros)}</span>
        </div>
      </div>

      <div className="preset-strip" role="group" aria-label="Red-team presets">
        {REDTEAM_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className="preset-button"
            onClick={() => onSelectPreset(preset.id)}
          >
            <span className="preset-family">{preset.family}</span>
            <span>{preset.label}</span>
          </button>
        ))}
      </div>

      <div className="controls-row">
        <label className="field-inline">
          <span>Source</span>
          <select value={source} onChange={(e) => onSourceChange(e.target.value)}>
            <option value="rag_chunk">rag_chunk</option>
            <option value="tool_output">tool_output</option>
            <option value="email_body">email_body</option>
            <option value="web_scrape">web_scrape</option>
            <option value="docs_repo">docs_repo</option>
          </select>
        </label>

        <label className="field-inline">
          <span>Policy Mode</span>
          <select value={mode} onChange={(e) => onModeChange(e.target.value as ScanMode)}>
            <option value="balanced">balanced</option>
            <option value="strict">strict</option>
            <option value="audit">audit</option>
          </select>
        </label>

        <label className="checkbox-inline">
          <input
            type="checkbox"
            checked={spotlight}
            onChange={(e) => onSpotlightToggle(e.target.checked)}
          />
          <span>Spotlight Wrap</span>
        </label>

        {spotlight && (
          <label className="field-inline">
            <span>Boundary</span>
            <select
              value={spotlightMode}
              onChange={(e) => onSpotlightModeChange(e.target.value as SpotlightMode)}
            >
              <option value="delimiter">delimiter</option>
              <option value="datamark">datamark</option>
              <option value="hybrid">hybrid</option>
            </select>
          </label>
        )}

        <button
          type="button"
          className="primary-button"
          disabled={scanning}
          onClick={onScan}
        >
          {scanning ? "Scanning..." : "Scan Payload"}
        </button>
      </div>

      <textarea
        className="payload-editor"
        aria-label="Payload input"
        rows={5}
        value={payload}
        onChange={(e) => onPayloadChange(e.target.value)}
        placeholder="Paste untrusted RAG chunk, tool output, or adversarial prompt..."
      />

      {error && <div className="error-banner">{error}</div>}

      <div className="findings-grid">
        <div className="subcard">
          <h3>Threat Findings ({result.findings.length})</h3>
          {result.findings.length === 0 ? (
            <p className="muted-copy">No adversarial directives, steganography, or exfiltration signals detected.</p>
          ) : (
            <ul className="finding-list">
              {result.findings.map((f, idx) => (
                <li key={`${f.id}-${idx}`} className="finding-item">
                  <div className="finding-top">
                    <span className={clsx("severity-badge", `sev-${f.severity}`)}>
                      {f.severity}
                    </span>
                    <strong className="mono">{f.rule}</strong>
                    <span className="layer-tag">{f.layer}</span>
                    <span className="score-tag">+{f.score}</span>
                  </div>
                  <p className="finding-desc">{f.description}</p>
                  {f.span.sample && (
                    <code className="sample-code">{f.span.sample}</code>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="subcard">
          <h3>Sanitized &amp; Spotlighted Output</h3>
          <div className="output-block">
            <span className="output-label">Sanitized Context</span>
            <pre className="mono-pre">{result.sanitized_text || "(empty)"}</pre>
          </div>
          {result.spotlighted_text && (
            <div className="output-block">
              <span className="output-label">
                Nonce Boundary ({result.spotlight_nonce})
              </span>
              <pre className="mono-pre">{result.spotlighted_text}</pre>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
