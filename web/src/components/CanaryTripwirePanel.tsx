import clsx from "clsx";
import { formatMicros } from "../api";
import type {
  AuditEvent,
  AuditMetrics,
  CanaryToken,
  ScanOutputResponse,
  SpotlightMode,
  SpotlightResponse
} from "../types";

interface CanaryTripwirePanelProps {
  sessionId: string;
  label: string;
  canaries: CanaryToken[];
  simulatedOutput: string;
  outputScan: ScanOutputResponse | null;
  spotlightInput: string;
  spotlightMode: SpotlightMode;
  spotlightResult: SpotlightResponse | null;
  events: AuditEvent[];
  metrics: AuditMetrics;
  busy: boolean;
  onSessionChange: (val: string) => void;
  onLabelChange: (val: string) => void;
  onMintCanary: () => void;
  onSimulatedOutputChange: (val: string) => void;
  onScanOutput: () => void;
  onSpotlightInputChange: (val: string) => void;
  onSpotlightModeChange: (val: SpotlightMode) => void;
  onRunSpotlight: () => void;
}

export function CanaryTripwirePanel({
  sessionId,
  label,
  canaries,
  simulatedOutput,
  outputScan,
  spotlightInput,
  spotlightMode,
  spotlightResult,
  events,
  metrics,
  busy,
  onSessionChange,
  onLabelChange,
  onMintCanary,
  onSimulatedOutputChange,
  onScanOutput,
  onSpotlightInputChange,
  onSpotlightModeChange,
  onRunSpotlight
}: CanaryTripwirePanelProps) {
  return (
    <section className="panel canary-panel">
      <div className="panel-header">
        <div>
          <h2>Canary Tripwire &amp; Spotlight Boundary Guard</h2>
          <p className="panel-subtitle">
            Mint per-session system-prompt canaries, block exfiltrated model responses, and wrap untrusted documents in cryptographic nonces.
          </p>
        </div>
        <div className="stat-row">
          <span className="metric-chip">Scans: {metrics.total_scans}</span>
          <span className="metric-chip">Blocked: {metrics.blocked_count}</span>
          <span className="metric-chip">Canary Leaks: {metrics.canary_leaks}</span>
        </div>
      </div>

      <div className="canary-grid">
        <div className="subcard">
          <h3>1. Mint System-Prompt Canary</h3>
          <div className="form-row">
            <input
              type="text"
              value={sessionId}
              onChange={(e) => onSessionChange(e.target.value)}
              placeholder="session_id"
              aria-label="Session ID"
            />
            <input
              type="text"
              value={label}
              onChange={(e) => onLabelChange(e.target.value)}
              placeholder="label"
              aria-label="Canary label"
            />
            <button
              type="button"
              className="primary-button"
              disabled={busy}
              onClick={onMintCanary}
            >
              Mint Canary
            </button>
          </div>

          <ul className="canary-list">
            {(canaries ?? []).map((tok) => (
              <li key={tok.id} className="canary-item">
                <div className="canary-top">
                  <strong className="mono">{tok.token}</strong>
                  <span className="layer-tag">session: {tok.session_id}</span>
                  <span className="score-tag">trips: {tok.triggered_count}</span>
                </div>
                <code className="sample-code">{tok.prompt_directive}</code>
              </li>
            ))}
          </ul>

          <h3>2. Test Output Egress Guard</h3>
          <textarea
            className="payload-editor"
            rows={3}
            value={simulatedOutput}
            onChange={(e) => onSimulatedOutputChange(e.target.value)}
            aria-label="Simulated LLM output"
          />
          <button
            type="button"
            className="primary-button"
            disabled={busy}
            onClick={onScanOutput}
          >
            Scan Model Output
          </button>

          {outputScan && (
            <div className="output-result">
              <div className="verdict-cluster">
                <span className={clsx("verdict-pill", `verdict-${outputScan.verdict}`)}>
                  {outputScan.verdict.toUpperCase()}
                </span>
                <span className="metric-chip">Leaks: {(outputScan.canary_leaks ?? []).length}</span>
                <span className="metric-chip">Beacons: {(outputScan.exfil_matches ?? []).length}</span>
                <span className="metric-chip">{formatMicros(outputScan.latency_micros)}</span>
              </div>
              <pre className="mono-pre">{outputScan.sanitized_output}</pre>
            </div>
          )}
        </div>

        <div className="subcard">
          <h3>3. Datamarking &amp; Nonce Spotlighting</h3>
          <div className="controls-row">
            <select
              value={spotlightMode}
              onChange={(e) => onSpotlightModeChange(e.target.value as SpotlightMode)}
              aria-label="Spotlight mode"
            >
              <option value="delimiter">delimiter</option>
              <option value="datamark">datamark</option>
              <option value="hybrid">hybrid</option>
            </select>
            <button
              type="button"
              className="primary-button"
              disabled={busy}
              onClick={onRunSpotlight}
            >
              Generate Nonce Boundary
            </button>
          </div>

          <textarea
            className="payload-editor"
            rows={3}
            value={spotlightInput}
            onChange={(e) => onSpotlightInputChange(e.target.value)}
            aria-label="Untrusted document to spotlight"
          />

          {spotlightResult && (
            <div className="output-block">
              <span className="output-label">
                Nonce {spotlightResult.nonce} · Escaped Tags: {spotlightResult.escaped_tags} · Marked Tokens: {spotlightResult.marked_tokens}
              </span>
              <pre className="mono-pre">{spotlightResult.wrapped_text}</pre>
            </div>
          )}

          <h3>4. Recent Firewall Audit Stream</h3>
          {(events ?? []).length === 0 ? (
            <p className="muted-copy">No audit events recorded yet in this session.</p>
          ) : (
            <ul className="audit-list">
              {(events ?? []).slice(0, 8).map((evt) => (
                <li key={evt.id} className="audit-item">
                  <span className={clsx("verdict-pill", `verdict-${evt.verdict}`)}>
                    {evt.verdict}
                  </span>
                  <span className="mono">{evt.kind}</span>
                  <span className="audit-summary">{evt.summary}</span>
                  <span className="metric-chip">{formatMicros(evt.latency_micros)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
