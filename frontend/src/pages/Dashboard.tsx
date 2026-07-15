/**
 * Dashboard.tsx — Quantum-Safe Transactional Eye | Main Layout
 * Galaxy View (existing 3D) ↔ Correlation View (new SOC graph)
 */

import { useCallback, useEffect, useState } from "react";
import Galaxy3D, { type GalaxyNode, type GraphData } from "../components/Galaxy3D";
import Sidebar from "../components/Sidebar";
import CorrelationGraph, { type CorrelationNode, type CorrelationLink } from "../components/CorrelationGraph";
import LiveAttackFeed from "../components/LiveAttackFeed";
import ThreatActivityGraph from "../components/ThreatActivityGraph";
import { useAuth } from "../context/AuthContext";

const EMPTY_GRAPH: GraphData = { nodes: [], links: [] };
type Tab = "galaxy" | "correlation";

// ── Mock fallback for Galaxy3D when Neo4j is offline ────────────────────
const MOCK_GRAPH_DATA: GraphData = {
  nodes: [
    { id: "0xDemo1", address: "0xDemo1", label: "whale",   riskScore: 0.82, flagged: true,  txCount: 145, balanceEth: 450 },
    { id: "0xDemo2", address: "0xDemo2", label: "bot",     riskScore: 0.61, flagged: false, txCount: 89,  balanceEth: 12  },
    { id: "0xDemo3", address: "0xDemo3", label: "attacker",riskScore: 0.95, flagged: true,  txCount: 210, balanceEth: 5   },
  ],
  links: [{ source: "0xDemo3", target: "0xDemo1", txHash: "0xabc", valueEth: 12.5 }],
};

export default function Dashboard() {
  const { authenticated, login } = useAuth();

  // ── Galaxy (original) state ──────────────────────────────────────────
  const [graphData, setGraphData]       = useState<GraphData>(EMPTY_GRAPH);
  const [selectedNode, setSelectedNode] = useState<GalaxyNode | null>(null);
  const [alertMode, setAlertMode]       = useState(false);
  const [simulating, setSimulating]     = useState(false);

  // ── Correlation (new) state ──────────────────────────────────────────
  const [corrNodes, setCorrNodes]       = useState<CorrelationNode[]>([]);
  const [corrLinks, setCorrLinks]       = useState<CorrelationLink[]>([]);
  const [selectedSession, setSelectedSession] = useState<string | null>(null);
  const [sessionReport, setSessionReport]     = useState<any>(null);
  const [sessionLoading, setSessionLoading]   = useState(false);

  // ── UI state ─────────────────────────────────────────────────────────
  const [tab, setTab]       = useState<Tab>("galaxy");
  const [loading, setLoading] = useState(true);
  const [toast, setToast]   = useState<{ msg: string; type: "success"|"error"|"info" }|null>(null);

  const showToast = (msg: string, type: "success"|"error"|"info" = "info") => {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 4500);
  };

  // ── Fetch Galaxy graph ───────────────────────────────────────────────
  const fetchGraph = useCallback(async () => {
    try {
      const res = await fetch("/api/graph/nodes?limit=200");
      if (!res.ok) throw new Error();
      const data = await res.json();
      setGraphData(data);
      setAlertMode(data.nodes?.some((n: GalaxyNode) => n.flagged) ?? false);
    } catch {
      setGraphData(MOCK_GRAPH_DATA);
      setAlertMode(MOCK_GRAPH_DATA.nodes.some(n => n.flagged));
    } finally {
      setLoading(false);
    }
  }, []);

  // ── Fetch Correlation graph ──────────────────────────────────────────
  const fetchCorrelation = useCallback(async () => {
    try {
      const res = await fetch("/api/graph/correlation?limit=80");
      if (!res.ok) throw new Error();
      const data = await res.json();
      setCorrNodes(data.nodes || []);
      setCorrLinks(data.links || []);
    } catch {
      // leave empty — CorrelationGraph shows placeholder
    }
  }, []);

  useEffect(() => {
    fetchGraph();
    const iv = setInterval(fetchGraph, 30_000);
    return () => clearInterval(iv);
  }, [fetchGraph]);

  useEffect(() => {
    if (tab === "correlation") {
      fetchCorrelation();
      const iv = setInterval(fetchCorrelation, 30_000);
      return () => clearInterval(iv);
    }
  }, [tab, fetchCorrelation]);

  // ── Session forensic fetch ───────────────────────────────────────────
  const fetchSessionReport = useCallback(async (sid: string) => {
    setSelectedSession(sid);
    setSessionLoading(true);
    setSessionReport(null);
    try {
      const res = await fetch(`/api/forensic/session/${sid}`);
      if (!res.ok) throw new Error();
      setSessionReport(await res.json());
    } catch {
      showToast("Could not fetch session report", "error");
    } finally {
      setSessionLoading(false);
    }
  }, []);

  // ── Simulate exploit (original) ──────────────────────────────────────
  const simulateExploit = async () => {
    if (!authenticated) { login(); return; }
    setSimulating(true);
    showToast("🚨 Injecting exploit wallet…", "info");
    try {
      const res = await fetch("/api/simulate-exploit", { method: "POST" });
      if (!res.ok) throw new Error();
      const data = await res.json();
      showToast(`Attacker injected: ${data.attacker_address?.slice(0, 12)}…`, "success");
      await fetchGraph();
      if (data.attacker_address) {
        setSelectedNode({ id: data.attacker_address, address: data.attacker_address,
          label: "attacker", riskScore: data.ml_score, flagged: true, txCount: 0, balanceEth: 0 });
      }
    } catch {
      showToast("Simulation failed", "error");
    } finally {
      setSimulating(false);
    }
  };

  // ── Simulate HNDL attack (new) ───────────────────────────────────────
  const simulateHNDL = async () => {
    setSimulating(true);
    showToast("⚛ Injecting Harvest-Now-Decrypt-Later chain…", "info");
    try {
      const res = await fetch("/api/simulate-hndl-attack", { method: "POST" });
      if (!res.ok) throw new Error();
      const data = await res.json();
      showToast(`HNDL chain injected — ZK proof ${data.zk_proof?.verified ? "✓ verified" : "generated"}`, "success");
      await fetchCorrelation();
      setTab("correlation");
      setSelectedSession(data.session_id);
    } catch {
      showToast("HNDL simulation failed", "error");
    } finally {
      setSimulating(false);
    }
  };

  const toastColors: Record<string, string> = {
    success: "bg-green-500/10 border-green-500/40 text-green-300",
    error:   "bg-red-500/10 border-red-500/40 text-red-300",
    info:    "bg-cyan-500/10 border-cyan-500/40 text-cyan-300",
  };

  return (
    <div className="flex h-screen w-screen bg-gray-950 text-gray-100 overflow-hidden">

      {/* ── Left Panel ─────────────────────────────────────────────── */}
      <div className="w-64 flex-shrink-0 flex flex-col border-r border-slate-800 bg-gray-950/80 z-10">
        {/* Logo */}
        <div className="px-4 py-4 border-b border-slate-800">
          <div className="font-mono text-xs font-bold text-cyan-400 tracking-widest">QUANTUM-SAFE</div>
          <div className="font-mono text-xs text-slate-400 tracking-wider">TRANSACTIONAL EYE</div>
          <div className="mt-1 font-mono text-[9px] text-slate-600">SOC ↔ FRAUD INTELLIGENCE</div>
        </div>

        {/* Tab Switcher */}
        <div className="px-3 py-3 border-b border-slate-800 space-y-1">
          {(["galaxy", "correlation"] as Tab[]).map(t => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`w-full text-left font-mono text-xs py-2 px-3 rounded-lg border transition-all
                ${tab === t
                  ? "bg-cyan-500/10 border-cyan-500/40 text-cyan-300"
                  : "border-transparent text-slate-500 hover:text-slate-300 hover:bg-slate-800/40"}`}
            >
              {t === "galaxy" ? "🌌  Galaxy View" : "🕸️  Correlation View"}
            </button>
          ))}
        </div>

        {/* Stats */}
        <div className="px-3 py-3 border-b border-slate-800 space-y-2">
          {[
            { label: "GRAPH NODES",   value: tab === "galaxy" ? graphData.nodes.length : corrNodes.length },
            { label: "ACTIVE ALERTS", value: tab === "galaxy" ? graphData.nodes.filter(n => n.flagged).length : corrNodes.filter(n => n.riskScore > 0.7).length },
          ].map(({ label, value }) => (
            <div key={label} className="flex justify-between items-center">
              <span className="font-mono text-[10px] text-slate-500">{label}</span>
              <span className="font-mono text-sm font-bold text-slate-200">{value}</span>
            </div>
          ))}
          <div className="flex justify-between items-center">
            <span className="font-mono text-[10px] text-slate-500">THREAT MODE</span>
            <span className={`font-mono text-[10px] font-bold ${alertMode ? "text-red-400 animate-pulse" : "text-green-400"}`}>
              {alertMode ? "● ACTIVE" : "● CLEAR"}
            </span>
          </div>
        </div>

        {/* Actions */}
        <div className="px-3 py-3 space-y-2">
          <button
            onClick={simulateExploit}
            disabled={simulating}
            className="w-full font-mono text-xs py-2 px-3 rounded-lg border border-red-500/40 text-red-300
              bg-red-500/10 hover:bg-red-500/20 transition-all disabled:opacity-40"
          >
            {simulating ? "SIMULATING…" : "⚡ SIMULATE EXPLOIT"}
          </button>
          <button
            onClick={simulateHNDL}
            disabled={simulating}
            className="w-full font-mono text-xs py-2 px-3 rounded-lg border border-purple-500/40 text-purple-300
              bg-purple-500/10 hover:bg-purple-500/20 transition-all disabled:opacity-40"
          >
            {simulating ? "SIMULATING…" : "⚛ SIMULATE HNDL"}
          </button>
          <button
            onClick={() => tab === "galaxy" ? fetchGraph() : fetchCorrelation()}
            className="w-full font-mono text-xs py-2 px-3 rounded-lg border border-slate-700 text-slate-400
              hover:bg-slate-800/40 transition-all"
          >
            ↺ REFRESH
          </button>
        </div>

        <div className="flex-1" />

        {/* Auth */}
        <div className="px-3 py-3 border-t border-slate-800">
          {authenticated
            ? <div className="font-mono text-[10px] text-green-400">● WALLET CONNECTED</div>
            : <button onClick={login} className="font-mono text-[10px] text-slate-500 hover:text-slate-300">
                CONNECT WALLET →
              </button>
          }
        </div>
      </div>

      {/* ── Main Canvas ───────────────────────────────────────────────── */}
      <div className="flex-1 flex flex-col min-w-0 relative">
        {/* Header bar */}
        <div className="flex items-center gap-3 px-4 py-2 border-b border-slate-800 bg-gray-950/80 backdrop-blur z-10">
          <div className={`w-2 h-2 rounded-full ${alertMode ? "bg-red-500 animate-pulse-fast" : "bg-green-500"}`} />
          <span className="font-mono text-xs text-slate-400">
            {tab === "galaxy" ? "BLOCKCHAIN THREAT GALAXY" : "SOC-FINANCIAL CORRELATION GRAPH"}
          </span>
          {tab === "correlation" && corrNodes.length > 0 && (
            <span className="ml-2 font-mono text-[10px] text-slate-600">
              {corrNodes.length} nodes · {corrLinks.length} edges
            </span>
          )}
          <div className="ml-auto font-mono text-[10px] text-slate-600">
            {new Date().toLocaleTimeString()} · LIVE
          </div>
        </div>

        {/* Graph canvas */}
        <div className="flex-1 relative">
          {loading ? (
            <div className="flex items-center justify-center h-full">
              <div className="font-mono text-sm text-cyan-400 animate-pulse">LOADING THREAT GRAPH…</div>
            </div>
          ) : tab === "galaxy" ? (
            <Galaxy3D
              graphData={graphData}
              onNodeSelect={setSelectedNode}
              selectedNode={selectedNode}
              alertMode={alertMode}
            />
          ) : (
            <CorrelationGraph
              nodes={corrNodes}
              links={corrLinks}
              onSessionSelect={(n) => {
                setSelectedSession(n.id);
                fetchSessionReport(n.id);
              }}
            />
          )}
        </div>

        {/* Bottom — Threat Activity + Live Feed */}
        <div className="h-52 border-t border-slate-800 flex gap-0">
          <div className="flex-1 p-3">
            <ThreatActivityGraph title="THREAT ACTIVITY · 1H" height={160} />
          </div>
          <div className="w-72 border-l border-slate-800 p-3">
            <LiveAttackFeed onEventClick={(sid) => {
              setTab("correlation");
              fetchSessionReport(sid);
            }} />
          </div>
        </div>
      </div>

      {/* ── Right Sidebar ─────────────────────────────────────────────── */}
      {(selectedNode || (tab === "correlation" && selectedSession)) && (
        <Sidebar
          node={selectedNode}
          onClose={() => { setSelectedNode(null); setSelectedSession(null); setSessionReport(null); }}
          sessionReport={sessionReport}
          sessionLoading={sessionLoading}
          selectedSessionId={selectedSession ?? undefined}
        />
      )}

      {/* ── Toast ─────────────────────────────────────────────────────── */}
      {toast && (
        <div className={`fixed bottom-6 left-1/2 -translate-x-1/2 font-mono text-xs border px-4 py-3 rounded-xl
          backdrop-blur shadow-2xl z-50 animate-slide-down ${toastColors[toast.type]}`}>
          {toast.msg}
        </div>
      )}
    </div>
  );
}
