/**
 * ZKShieldPanel.tsx — ZK Proof status + Quantum Risk display for a session
 */

import { useState } from "react";

interface ZKProof {
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
  protocol: string;
}

interface ZKResult {
  proof?: ZKProof;
  publicSignals?: string[];
  verified?: boolean;
  demo?: boolean;
}

interface Props {
  sessionId?: string;
  riskScore?: number;
  quantumFlag?: boolean;
  maliciousIps?: number;
  authFailures?: number;
  geoHops?: number;
  onChainTx?: string;
}

export default function ZKShieldPanel({
  sessionId,
  riskScore = 0,
  quantumFlag = false,
  maliciousIps = 0,
  authFailures = 0,
  geoHops = 0,
  onChainTx,
}: Props) {
  const [zkResult, setZkResult] = useState<ZKResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [expanded, setExpanded] = useState(false);

  async function generateProof() {
    if (!sessionId) return;
    setLoading(true);
    try {
      const res = await fetch("/api/zk/generate-proof", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session_id: sessionId,
          risk_score: riskScore,
          malicious_ips: maliciousIps,
          auth_failures: authFailures,
          geo_hops: geoHops,
          quantum_flag: quantumFlag,
          threshold: 0.65,
        }),
      });
      const data = await res.json();
      setZkResult({ proof: data.proof, publicSignals: data.publicSignals, verified: data.verified, demo: data.demo });
    } catch {
      setZkResult({ verified: false });
    } finally {
      setLoading(false);
    }
  }

  const status = !zkResult ? "unverified" : zkResult.verified ? "verified" : "failed";

  const lockIcon = status === "verified"
    ? <span className="text-green-400 text-2xl">🔒</span>
    : status === "failed"
    ? <span className="text-red-400 text-2xl">🔓</span>
    : <span className="text-amber-400 text-2xl animate-pulse">🔐</span>;

  const statusColor = {
    unverified: "text-slate-400 border-slate-600",
    verified:   "text-green-400 border-green-500/50",
    failed:     "text-red-400 border-red-500/50",
  }[status];

  return (
    <div className="bg-gray-950 border border-slate-800 rounded-xl p-4 space-y-3">
      {/* Header */}
      <div className="flex items-center gap-2">
        <span className="font-mono text-xs font-bold tracking-widest text-slate-400">ZK QUANTUM SHIELD</span>
        <span className="ml-auto text-xs font-mono text-slate-600">Groth16 · Circom 2.0</span>
      </div>

      {/* Quantum risk banner */}
      {quantumFlag && (
        <div className="flex items-center gap-2 bg-purple-500/10 border border-purple-500/30 rounded-lg px-3 py-2">
          <span className="text-purple-400 text-sm">⚠</span>
          <span className="font-mono text-xs text-purple-300 font-bold">
            HARVEST-NOW-DECRYPT-LATER RISK DETECTED
          </span>
        </div>
      )}

      {/* Status row */}
      <div className="flex items-center gap-3">
        {lockIcon}
        <div className="flex-1">
          <div className={`font-mono text-xs font-bold border px-2 py-0.5 rounded inline-block ${statusColor}`}>
            {status.toUpperCase()}
            {zkResult?.demo && <span className="text-slate-500 ml-1">(demo)</span>}
          </div>
          {sessionId && (
            <div className="font-mono text-[10px] text-slate-600 mt-1 truncate">
              SESSION: {sessionId}
            </div>
          )}
        </div>
      </div>

      {/* Signal inputs */}
      <div className="grid grid-cols-3 gap-2">
        {[
          { label: "RISK SCORE", value: `${(riskScore * 100).toFixed(0)}%` },
          { label: "THREAT IPs",  value: String(maliciousIps) },
          { label: "GEO HOPS",   value: String(geoHops) },
        ].map(({ label, value }) => (
          <div key={label} className="bg-slate-900 border border-slate-800 rounded-lg p-2 text-center">
            <div className="font-mono text-[9px] text-slate-500 tracking-widest">{label}</div>
            <div className="font-mono text-sm font-bold text-slate-200">{value}</div>
          </div>
        ))}
      </div>

      {/* Public signals */}
      {zkResult?.publicSignals && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-2">
          <div className="font-mono text-[9px] text-slate-500 mb-1">PUBLIC SIGNALS</div>
          <div className="font-mono text-xs text-cyan-400">
            [{zkResult.publicSignals.join(", ")}]
          </div>
        </div>
      )}

      {/* On-chain tx */}
      {onChainTx && (
        <div className="bg-slate-900 border border-green-500/20 rounded-lg p-2">
          <div className="font-mono text-[9px] text-slate-500 mb-1">ON-CHAIN TX</div>
          <div className="font-mono text-[10px] text-green-400 truncate">{onChainTx}</div>
        </div>
      )}

      {/* Proof details accordion */}
      {zkResult?.proof && (
        <div>
          <button
            onClick={() => setExpanded(!expanded)}
            className="w-full text-left font-mono text-[10px] text-slate-500 hover:text-slate-300 transition-colors"
          >
            {expanded ? "▾" : "▸"} Proof components (pi_a, pi_b, pi_c)
          </button>
          {expanded && (
            <pre className="mt-2 bg-slate-900 border border-slate-800 rounded p-2 text-[9px] font-mono text-slate-400 overflow-x-auto max-h-28">
              {JSON.stringify(zkResult.proof, null, 2)}
            </pre>
          )}
        </div>
      )}

      {/* Generate button */}
      <button
        onClick={generateProof}
        disabled={!sessionId || loading}
        className="w-full font-mono text-xs font-bold py-2 rounded-lg border transition-all
          bg-purple-500/10 border-purple-500/40 text-purple-300
          hover:bg-purple-500/20 hover:border-purple-400
          disabled:opacity-40 disabled:cursor-not-allowed"
      >
        {loading ? "GENERATING PROOF…" : "GENERATE ZK PROOF"}
      </button>
    </div>
  );
}
