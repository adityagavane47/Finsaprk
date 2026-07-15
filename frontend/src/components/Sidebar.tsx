/**
 * Sidebar.tsx — QSTE v2 Session Forensic Intelligence Panel
 * Banking SOC only. No wallet/ZK/blockchain UI.
 */

import { motion } from "framer-motion";
import KillChainBar from "./KillChainBar";
import HNDLRiskCard from "./HNDLRiskCard";

interface SidebarProps {
  selectedSessionId: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  sessionReport: any | null;
  sessionLoading: boolean;
  onClose: () => void;
}

const RISK_COLORS: Record<string, string> = {
  CRITICAL: "#ff3b3b", HIGH: "#ff8c00", MEDIUM: "#ffd700", LOW: "#4ade80",
};

const SEV_MINI: Record<string, string> = {
  CRITICAL: "text-red-400 border-red-500/40",
  HIGH:     "text-orange-400 border-orange-500/40",
  MEDIUM:   "text-amber-400 border-amber-500/40",
  LOW:      "text-slate-400 border-slate-600",
};

function scoreToColor(s: number) {
  if (s >= 0.85) return "#ff3b3b";
  if (s >= 0.65) return "#ff8c00";
  if (s >= 0.40) return "#ffd700";
  return "#4ade80";
}

export default function Sidebar({ sessionReport: sr, sessionLoading, onClose }: SidebarProps) {
  return (
    <motion.div
      className="w-80 flex-shrink-0 h-full flex flex-col bg-gray-950 border-l border-slate-800 overflow-y-auto"
      initial={{ x: "100%", opacity: 0 }}
      animate={{ x: 0, opacity: 1 }}
      exit={{ x: "100%", opacity: 0 }}
      transition={{ type: "spring", stiffness: 320, damping: 30 }}
    >
      {/* Header */}
      <div className="flex items-center gap-2 px-4 py-3 border-b border-slate-800 flex-shrink-0">
        <span className="font-mono text-xs font-bold text-amber-400 tracking-widest flex-1">
          SESSION FORENSIC REPORT
        </span>
        <button
          id="sidebar-close"
          onClick={onClose}
          className="text-slate-500 hover:text-slate-300 font-mono text-sm"
        >✕</button>
      </div>

      {sessionLoading ? (
        <div className="flex-1 flex flex-col items-center justify-center gap-3">
          <div className="w-8 h-8 border-2 border-cyan-500/30 border-t-cyan-400 rounded-full animate-spin" />
          <span className="font-mono text-xs text-cyan-400 animate-pulse">ANALYZING SESSION…</span>
        </div>
      ) : !sr ? (
        <div className="flex-1 flex items-center justify-center">
          <span className="font-mono text-xs text-slate-600">No report data</span>
        </div>
      ) : (
        <div className="flex-1 p-3 space-y-3">

          {/* Session ID + Account */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
            <div className="font-mono text-[9px] text-slate-500 mb-0.5">SESSION</div>
            <div className="font-mono text-xs text-amber-400 truncate">{String(sr.session_id ?? "")}</div>
              {sr.account_id && (
                <div className="font-mono text-[10px] text-slate-400 mt-1">
                  Account: <span className="text-slate-300">{String(sr.account_id)}</span>
                </div>
              )}
          </div>

          {/* Risk score + band */}
          <div className="grid grid-cols-2 gap-2">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-2.5 text-center">
              <div className="font-mono text-[9px] text-slate-500 mb-1">RISK SCORE</div>
              <div
                className="font-mono text-2xl font-bold"
                style={{ color: scoreToColor(Number(sr.risk_score ?? 0)) }}
              >
                {(Number(sr.risk_score ?? 0) * 100).toFixed(0)}%
              </div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-2.5 text-center">
              <div className="font-mono text-[9px] text-slate-500 mb-1">LEVEL</div>
              <div
                className="font-mono text-lg font-bold"
                style={{ color: RISK_COLORS[String(sr.risk_level)] || "#fff" }}
              >
                {String(sr.risk_level ?? "")}
              </div>
            </div>
          </div>

          {/* Kill chain bar */}
          <KillChainBar stage={Number(sr.kill_chain_stage ?? 0)} />

          {/* HNDL risk card */}
          {sr.hndl_flag && (
            <HNDLRiskCard
              cipherSuite={sr.hndl_cipher_suite as string | null}
              probeCount={0}
              recommendation={String(sr.hndl_recommendation || sr.hndl_quantum_risk_note || "")}
              riskLevel="HIGH"
            />
          )}

          {/* Executive summary */}
          {sr.executive_summary && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
              <div className="font-mono text-[9px] text-slate-500 mb-1">EXECUTIVE SUMMARY</div>
              <p className="font-mono text-xs text-slate-300 leading-relaxed">
                {String(sr.executive_summary)}
              </p>
            </div>
          )}

          {/* Threat narrative */}
          {sr.threat_narrative && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
              <div className="font-mono text-[9px] text-slate-500 mb-1">THREAT NARRATIVE</div>
              <p className="font-mono text-xs text-slate-400 leading-relaxed">
                {String(sr.threat_narrative)}
              </p>
            </div>
          )}

          {/* Triggered signals */}
          {(sr.triggered_signals as string[])?.length > 0 && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
              <div className="font-mono text-[9px] text-slate-500 mb-2">TRIGGERED SIGNALS</div>
              <div className="flex flex-wrap gap-1.5">
                {(sr.triggered_signals as string[]).map((sig, i) => (
                  <span key={i} className="font-mono text-[8px] px-1.5 py-0.5 rounded border text-cyan-400 border-cyan-500/30 bg-cyan-500/5">
                    {sig.replace(/_/g, " ").toUpperCase()}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Attack timeline */}
          {(sr.attack_timeline as any[])?.length > 0 && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
              <div className="font-mono text-[9px] text-slate-500 mb-2">ATTACK TIMELINE</div>
              <div className="space-y-1.5">
                {(sr.attack_timeline as any[]).slice(0, 6).map((ev, i) => (
                  <div key={i} className="flex gap-2 items-start">
                    <span className="font-mono text-[9px] text-slate-600 w-10 flex-shrink-0">
                      {ev.timestamp}
                    </span>
                    <span className="font-mono text-[10px] text-slate-300 flex-1">{ev.event}</span>
                    <span className={`font-mono text-[8px] border px-1 rounded flex-shrink-0 ${SEV_MINI[ev.severity] || SEV_MINI.LOW}`}>
                      {ev.severity}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recommended actions */}
          {(sr.recommended_actions as string[])?.length > 0 && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
              <div className="font-mono text-[9px] text-slate-500 mb-2">RECOMMENDED ACTIONS</div>
              <ol className="space-y-1.5">
                {(sr.recommended_actions as string[]).map((a, i) => (
                  <li key={i} className="flex gap-2 items-start font-mono text-xs text-slate-300">
                    <span className="text-cyan-400 flex-shrink-0">{i + 1}.</span>
                    {a}
                  </li>
                ))}
              </ol>
            </div>
          )}

        </div>
      )}
    </motion.div>
  );
}
