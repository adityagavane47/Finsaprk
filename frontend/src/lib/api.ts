/**
 * src/lib/api.ts — Typed API client for QSTE backend
 */

const BASE = import.meta.env.VITE_API_BASE ?? "";

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) throw new Error(`${res.status} ${path}`);
  return res.json() as Promise<T>;
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${res.status} ${path}`);
  return res.json() as Promise<T>;
}

// ── Correlation Graph ─────────────────────────────────────────────────
export const fetchCorrelationGraph = (limit = 100) =>
  get<{ nodes: unknown[]; links: unknown[] }>(`/api/graph/correlation?limit=${limit}`);

// ── Session Forensic Report ───────────────────────────────────────────
export const fetchSessionForensic = (sessionId: string) =>
  get<Record<string, unknown>>(`/api/forensic/session/${encodeURIComponent(sessionId)}`);

// ── ZK Proof ──────────────────────────────────────────────────────────
export interface ZKProofPayload {
  session_id: string;
  risk_score: number;
  malicious_ips?: number;
  auth_failures?: number;
  geo_hops?: number;
  quantum_flag?: boolean;
  threshold?: number;
}
export const generateZKProof = (payload: ZKProofPayload) =>
  post<{ verified: boolean; proof: unknown; publicSignals: string[]; demo?: boolean }>(
    "/api/zk/generate-proof", payload,
  );

// ── HNDL Simulation ───────────────────────────────────────────────────
export const simulateHNDLAttack = () =>
  post<{ session_id: string; zk_proof: unknown; risk_score: number }>("/api/simulate-hndl-attack", {});

// ── Galaxy Graph ──────────────────────────────────────────────────────
export const fetchGalaxyGraph = (limit = 200) =>
  get<{ nodes: unknown[]; links: unknown[] }>(`/api/graph/nodes?limit=${limit}`);

// ── Exploit Simulation ────────────────────────────────────────────────
export const simulateExploit = () =>
  post<{ attacker_address: string; ml_score: number }>("/api/simulate-exploit", {});
