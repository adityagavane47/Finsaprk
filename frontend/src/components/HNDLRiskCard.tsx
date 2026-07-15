/**
 * HNDLRiskCard.tsx — HNDL Telemetry Risk Warning Card
 * Shown when session.hndl_flag === true.
 * No ZK, no blockchain. HNDL = legacy cipher telemetry problem.
 */

import { motion } from "framer-motion";

interface HNDLRiskCardProps {
  cipherSuite: string | null;
  probeCount?: number;
  recommendation: string;
  riskLevel?: "LOW" | "MEDIUM" | "HIGH";
}

const LEVEL_COLORS = { HIGH: "#f97316", MEDIUM: "#fbbf24", LOW: "#86efac" };
const LEVEL_BG     = { HIGH: "from-orange-500/15 to-amber-600/10", MEDIUM: "from-amber-500/15 to-yellow-600/10", LOW: "from-green-500/10 to-emerald-600/5" };

export default function HNDLRiskCard({
  cipherSuite, probeCount = 0, recommendation, riskLevel = "HIGH",
}: HNDLRiskCardProps) {
  const color = LEVEL_COLORS[riskLevel];
  const bg    = LEVEL_BG[riskLevel];

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      className={`rounded-xl border border-orange-500/30 bg-gradient-to-br ${bg} p-4`}
    >
      {/* Header */}
      <div className="flex items-center gap-2 mb-3">
        <motion.span
          animate={{ scale: [1, 1.2, 1], opacity: [1, 0.6, 1] }}
          transition={{ repeat: Infinity, duration: 1.8 }}
          className="text-orange-400 text-lg"
        >⚠</motion.span>
        <span className="font-mono text-xs font-bold text-orange-300 tracking-widest">
          HNDL QUANTUM RISK DETECTED
        </span>
        <span
          className="ml-auto font-mono text-[9px] px-2 py-0.5 rounded-full border"
          style={{ color, borderColor: `${color}40`, background: `${color}15` }}
        >
          {riskLevel}
        </span>
      </div>

      {/* Cipher info */}
      <div className="grid grid-cols-2 gap-2 mb-3">
        <div className="bg-slate-950/60 rounded-lg p-2">
          <div className="font-mono text-[9px] text-slate-500 mb-0.5">LEGACY CIPHER</div>
          <div className="font-mono text-xs text-orange-300 font-bold">
            {cipherSuite || "RSA-2048"}
          </div>
        </div>
        <div className="bg-slate-950/60 rounded-lg p-2">
          <div className="font-mono text-[9px] text-slate-500 mb-0.5">PROBE EVENTS</div>
          <div className="font-mono text-xs text-amber-300 font-bold">{probeCount}</div>
        </div>
      </div>

      {/* What is HNDL */}
      <div className="bg-slate-950/40 rounded-lg p-2.5 mb-3">
        <div className="font-mono text-[9px] text-slate-500 mb-1">THREAT MODEL</div>
        <p className="font-mono text-[10px] text-slate-300 leading-relaxed">
          Adversary harvests encrypted traffic today for decryption once a cryptographically
          relevant quantum computer becomes available (<em>harvest-now, decrypt-later</em>).
          Sessions using {cipherSuite || "RSA-2048"} are prime targets.
        </p>
      </div>

      {/* Recommendation */}
      <div className="border-t border-orange-500/20 pt-3">
        <div className="font-mono text-[9px] text-orange-400/70 mb-1.5">REMEDIATION</div>
        <p className="font-mono text-[10px] text-slate-200 leading-relaxed">{recommendation}</p>
        <div className="mt-2 flex items-center gap-1.5">
          <span className="font-mono text-[9px] text-slate-500">Migrate to:</span>
          <span className="font-mono text-[9px] px-2 py-0.5 bg-cyan-500/10 border border-cyan-500/30 rounded text-cyan-400">
            NIST FIPS 203 ML-KEM-768
          </span>
        </div>
      </div>
    </motion.div>
  );
}
