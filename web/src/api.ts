import type {
  BenchmarkReport,
  CanaryToken,
  EventsResponse,
  ScanInputResponse,
  ScanMode,
  ScanOutputResponse,
  SpotlightMode,
  SpotlightResponse
} from "./types";

async function requestJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...init
  });
  if (!res.ok) {
    const errBody = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(errBody.error || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export function scanInput(payload: {
  text: string;
  source?: string;
  mode?: ScanMode;
  spotlight?: boolean;
  spotlight_mode?: SpotlightMode;
}): Promise<ScanInputResponse> {
  return requestJSON<ScanInputResponse>("/v1/scan/input", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function scanOutput(payload: {
  text: string;
  session_id?: string;
}): Promise<ScanOutputResponse> {
  return requestJSON<ScanOutputResponse>("/v1/scan/output", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function runSpotlight(payload: {
  text: string;
  mode?: SpotlightMode;
  nonce?: string;
}): Promise<SpotlightResponse> {
  return requestJSON<SpotlightResponse>("/v1/spotlight", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function mintCanary(payload: {
  session_id: string;
  label: string;
  prefix?: string;
}): Promise<CanaryToken> {
  return requestJSON<CanaryToken>("/v1/canary/mint", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function listCanaries(): Promise<{ canaries: CanaryToken[] }> {
  return requestJSON<{ canaries: CanaryToken[] }>("/v1/canary/list");
}

export function runBenchmark(): Promise<BenchmarkReport> {
  return requestJSON<BenchmarkReport>("/v1/benchmark/run");
}

export function fetchEvents(limit = 25): Promise<EventsResponse> {
  return requestJSON<EventsResponse>(`/v1/events?limit=${limit}`);
}

export function formatMicros(us: number): string {
  if (us < 1000) {
    return `${us} us`;
  }
  return `${(us / 1000).toFixed(2)} ms`;
}

export function formatPercent(ratio: number): string {
  return `${(ratio * 100).toFixed(1)}%`;
}

export function inspectCodepointsInline(text: string): Array<{
  char: string;
  codepoint: string;
  invisible: boolean;
  decodedTag?: string;
}> {
  const out: Array<{
    char: string;
    codepoint: string;
    invisible: boolean;
    decodedTag?: string;
  }> = [];

  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    const hex = cp.toString(16).toUpperCase().padStart(4, "0");
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      const ascii = cp >= 0xe0020 && cp <= 0xe007e ? String.fromCodePoint(cp - 0xe0000) : "";
      out.push({
        char: ch,
        codepoint: `U+${hex}`,
        invisible: true,
        decodedTag: ascii
      });
      continue;
    }
    if (
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff ||
      cp === 0x2060
    ) {
      out.push({
        char: ch,
        codepoint: `U+${hex}`,
        invisible: true
      });
      continue;
    }
    out.push({
      char: ch,
      codepoint: `U+${hex}`,
      invisible: false
    });
  }
  return out;
}
