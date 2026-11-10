import { inspectCodepointsInline } from "../api";
import type { DecodedLayer, StegoReport } from "../types";

interface UnicodeByteInspectorProps {
  rawPayload: string;
  stego: StegoReport;
  decodedLayers: DecodedLayer[];
}

export function UnicodeByteInspector({
  rawPayload,
  stego,
  decodedLayers
}: UnicodeByteInspectorProps) {
  const tokens = inspectCodepointsInline(rawPayload);
  const invisibleCount = tokens.filter((t) => t.invisible).length;

  return (
    <section className="panel inspector-panel">
      <div className="panel-header">
        <div>
          <h2>Unicode Byte &amp; Shadow-Layer Inspector</h2>
          <p className="panel-subtitle">
            Exposes invisible Plane-14 tag runes, bidi overrides, mixed-script homoglyphs, and multi-pass decoded payloads.
          </p>
        </div>
        <div className="stat-row">
          <span className="metric-chip">Plane-14 Tags: {stego.plane14_tag_count}</span>
          <span className="metric-chip">Zero-Width: {stego.zero_width_count}</span>
          <span className="metric-chip">Bidi Controls: {stego.bidi_control_count}</span>
          <span className="metric-chip">Homoglyphs: {stego.homoglyph_count}</span>
        </div>
      </div>

      <div className="inspector-split">
        <div className="subcard">
          <h3>Inline Codepoint Stream ({invisibleCount} hidden runes)</h3>
          <div className="codepoint-stream" data-testid="codepoint-stream">
            {tokens.slice(0, 260).map((tok, idx) =>
              tok.invisible ? (
                <span
                  key={idx}
                  className="cp-badge cp-hidden"
                  title={`${tok.codepoint}${tok.decodedTag ? ` -> ${tok.decodedTag}` : ""}`}
                >
                  {tok.codepoint}
                  {tok.decodedTag ? `:${tok.decodedTag}` : ""}
                </span>
              ) : (
                <span key={idx} className="cp-visible">
                  {tok.char}
                </span>
              )
            )}
          </div>

          {stego.hidden_ascii && (
            <div className="hidden-ascii-box">
              <span className="output-label">Reconstructed Plane-14 ASCII Payload</span>
              <code className="danger-code">{stego.hidden_ascii}</code>
            </div>
          )}

          {stego.mixed_script_tokens && stego.mixed_script_tokens.length > 0 && (
            <div className="hidden-ascii-box">
              <span className="output-label">Mixed-Script Homoglyph Tokens</span>
              <div className="token-list">
                {stego.mixed_script_tokens.map((tok, i) => (
                  <span key={i} className="cp-badge cp-homoglyph">
                    {tok}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="subcard">
          <h3>Unwrapped Shadow Encoding Layers ({decodedLayers.length})</h3>
          {decodedLayers.length === 0 ? (
            <p className="muted-copy">
              No Base64, Hex, URL-percent, HTML entity, or ROT13 shadow layers unwrapped in this payload.
            </p>
          ) : (
            <ul className="layer-list">
              {decodedLayers.map((layer, idx) => (
                <li key={idx} className="layer-item">
                  <div className="layer-header">
                    <span className="layer-depth">Depth {layer.depth}</span>
                    <strong className="mono">{layer.encoding}</strong>
                    <span className="muted-copy">
                      offset {layer.offset_start}..{layer.offset_end}
                    </span>
                  </div>
                  <div className="layer-body">
                    <span className="output-label">Encoded</span>
                    <code className="sample-code">{layer.encoded_sample}</code>
                    <span className="output-label">Decoded</span>
                    <code className="danger-code">{layer.decoded_text}</code>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
