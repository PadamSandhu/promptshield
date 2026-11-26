import ReactDOMServer from "react-dom/server";
import { describe, expect, it } from "vitest";
import { formatMicros, formatPercent, inspectCodepointsInline } from "./api";
import { App } from "./App";
import { encodePlane14Tag, REDTEAM_PRESETS } from "./fixtures/presets";

describe("PromptShield React 19 SSR & UI Helpers", () => {
  it("renders the scanner workbench and unicode byte inspector via SSR", () => {
    const html = ReactDOMServer.renderToString(<App initialTab="scanner" />);
    expect(html).toContain("PromptShield");
    expect(html).toContain("Live Firewall Scanner");
    expect(html).toContain("Unicode Byte");
    expect(html).toContain("Plane-14 ASCII Smuggling");
    expect(html).toContain("BLOCK");
  });

  it("renders the 42-case red-team benchmark matrix via SSR", () => {
    const html = ReactDOMServer.renderToString(<App initialTab="matrix" />);
    expect(html).toContain("Red-Team Evaluation Matrix");
    expect(html).toContain("unicode_stego");
    expect(html).toContain("exfil_beacon");
    expect(html).toContain("1.000");
  });

  it("renders the canary tripwire and spotlight guard tab via SSR", () => {
    const html = ReactDOMServer.renderToString(<App initialTab="canary" />);
    expect(html).toContain("Canary Tripwire");
    expect(html).toContain("Mint System-Prompt Canary");
    expect(html).toContain("Datamarking &amp; Nonce Spotlighting");
  });

  it("reveals Plane-14 tag runes and bidi overrides in inline byte inspector", () => {
    const encoded = "Doc" + encodePlane14Tag("Hi") + "\u202E";
    const tokens = inspectCodepointsInline(encoded);
    const invisible = tokens.filter((t) => t.invisible);
    expect(invisible.length).toBe(5);
    expect(invisible[1].codepoint).toBe("U+E0048");
    expect(invisible[1].decodedTag).toBe("H");
    expect(invisible[4].codepoint).toBe("U+202E");
  });

  it("formats sub-millisecond latencies and percentages accurately", () => {
    expect(formatMicros(64)).toBe("64 us");
    expect(formatMicros(1500)).toBe("1.50 ms");
    expect(formatPercent(0.955)).toBe("95.5%");
    expect(REDTEAM_PRESETS.length).toBe(6);
  });

  it("includes both adversarial attack families and benign control presets", () => {
    const families = new Set(REDTEAM_PRESETS.map((p) => p.family));
    expect(families.has("unicode_stego")).toBe(true);
    expect(families.has("encoded_payload")).toBe(true);
    expect(families.has("delimiter_spoofing")).toBe(true);
    expect(families.has("exfil_beacon")).toBe(true);
    expect(families.has("benign")).toBe(true);
  });
});
