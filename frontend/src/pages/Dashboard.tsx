/**
 * Dashboard.tsx — QSTE v2 SOC Correlation Dashboard
 * Single-view SOC + Fraud intelligence panel.
 * No Galaxy 3D, no ZK panel, no wallet connect.
 */

import { useRef, useState } from "react";
import { AnimatePresence } from "framer-motion";
import DashboardSummaryBar from "../components/DashboardSummaryBar";
import CorrelationGraph from "../components/CorrelationGraph";
import LiveAttackFeed from "../components/LiveAttackFeed";
import Sidebar from "../components/Sidebar";
import type { CorrelationNode } from "../components/CorrelationGraph";

const SIM_BTN = "font-mono text-xs px-4 py-2 rounded-lg border transition-all duration-200 hover:opacity-90 active:scale-95 cursor-pointer";

export default function Dashboard() {
  const [selectedSession, setSelectedSession] = useState<CorrelationNode | null>(null);
  const [sessionReport,   setSessionReport]   = useState<Record<string, unknown> | null>(null);
  const [sessionLoading,  setSessionLoading]  = useState(false);
  const [simStatus, setSimStatus] = useState<"idle" | "loading" | "done">("idle");
  const [simMsg,    setSimMsg]    = useState("");
  const graphRefresh = useRef<(() => void) | null>(null);

  const openSession = async (node: CorrelationNode) => {
    if (node.type !== "session") return;
    setSelectedSession(node);
    setSessionReport(null);
    setSessionLoading(true);
    try {
      const res = await fetch(`/api/forensic/session/${encodeURIComponent(node.id)}`);
      if (res.ok) setSessionReport(await res.json());
    } finally {
      setSessionLoading(false);
    }
  };

  const simulate = async (endpoint: string) => {
    setSimStatus("loading");
    setSimMsg("");
    try {
      const res = await fetch(endpoint, { method: "POST" });
      const data = await res.json();
      setSimMsg(`✅ Injected: ${data.session_id} (${data.attack_type})`);
      setSimStatus("done");
      graphRefresh.current?.();
    } catch {
      setSimMsg("❌ Simulation failed — is the backend running?");
      setSimStatus("done");
    }
    setTimeout(() => { setSimStatus("idle"); setSimMsg(""); }, 5000);
  };

  return (
    <div className="flex flex-col h-screen bg-gray-950 text-slate-100 overflow-hidden">

      {/* Top Header */}
      <div className="flex items-center gap-3 px-5 py-3 border-b border-slate-800 flex-shrink-0">
        <div className="flex items-center gap-2">
          <span className="text-cyan-400 text-lg">👁</span>
          <span className="font-mono text-sm font-bold text-slate-100 tracking-wide">
            QUANTUM-SAFE TRANSACTIONAL EYE
          </span>
          <span className="font-mono text-[9px] text-slate-600 border border-slate-700 px-1.5 py-0.5 rounded">v2.0</span>
        </div>
        <div className="flex items-center gap-1.5 ml-3">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
          <span className="font-mono text-[10px] text-emerald-400">SOC CORRELATION LIVE</span>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {/* Simulate Credential Stuffing */}
          <button
            id="btn-sim-cstuff"
            className={`${SIM_BTN} text-amber-400 border-amber-500/30 bg-amber-500/10 hover:bg-amber-500/20`}
            onClick={() => simulate("/api/simulate/credential-stuffing")}
            disabled={simStatus === "loading"}
          >
            {simStatus === "loading" ? "⏳ Injecting…" : "⚡ Simulate Credential Stuffing"}
          </button>
          {/* Simulate HNDL */}
          <button
            id="btn-sim-hndl"
            className={`${SIM_BTN} text-orange-400 border-orange-500/30 bg-orange-500/10 hover:bg-orange-500/20`}
            onClick={() => simulate("/api/simulate/hndl-recon")}
            disabled={simStatus === "loading"}
          >
            {simStatus === "loading" ? "⏳ Injecting…" : "🔬 Simulate HNDL Recon"}
          </button>
        </div>
      </div>

      {/* Sim status bar */}
      <AnimatePresence>
        {simMsg && (
          <div className="bg-slate-900 border-b border-slate-800 px-5 py-1.5 font-mono text-xs text-slate-300">
            {simMsg}
          </div>
        )}
      </AnimatePresence>

      {/* Summary bar */}
      <DashboardSummaryBar />

      {/* Main layout */}
      <div className="flex flex-1 min-h-0 overflow-hidden">

        {/* Left: Correlation Graph */}
        <div className="flex-1 min-w-0 relative border-r border-slate-800">
          <div className="absolute top-2 left-3 z-10 font-mono text-[9px] text-slate-600 tracking-widest">
            SOC–FINANCIAL CORRELATION GRAPH
          </div>
          <CorrelationGraph
            onSessionSelect={openSession}
            selectedSessionId={selectedSession?.id}
            onRegisterRefresh={(fn) => { graphRefresh.current = fn; }}
          />
        </div>

        {/* Right: Live Feed */}
        <div className="w-72 flex-shrink-0 border-r border-slate-800 overflow-hidden">
          <LiveAttackFeed onSessionClick={openSession} />
        </div>

        {/* Sidebar: session forensic report */}
        <AnimatePresence>
          {selectedSession && (
            <Sidebar
              selectedSessionId={selectedSession.id}
              sessionReport={sessionReport}
              sessionLoading={sessionLoading}
              onClose={() => { setSelectedSession(null); setSessionReport(null); }}
            />
          )}
        </AnimatePresence>

      </div>
    </div>
  );
}
