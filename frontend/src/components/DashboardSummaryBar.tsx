/**
 * DashboardSummaryBar.tsx — Live SOC Stats Bar
 * Polls /api/dashboard/summary every 30 seconds.
 */

import { useEffect, useState } from "react";
import { motion } from "framer-motion";


interface Summary {
  total_sessions: number;
  critical_count: number;
  hndl_risk_count: number;
  kill_chain_max_stage: number;
  top_threat_ips: Array<{ ip: string; country: string; score: number }>;
}

const STAGE_LABEL: Record<number, string> = {
  0: "NONE", 1: "RECON", 2: "ACCESS", 3: "LATERAL", 4: "EXFIL"
};

export default function DashboardSummaryBar() {
  const [data, setData]     = useState<Summary | null>(null);
  const [pulse, setPulse]   = useState(false);

  const refresh = async () => {
    try {
      const res = await fetch("/api/dashboard/summary");
      if (!res.ok) return;
      setData(await res.json());
      setPulse(true);
      setTimeout(() => setPulse(false), 600);
    } catch { /* silent */ }
  };

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 30_000);
    return () => clearInterval(id);
  }, []);

  const cards = [
    {
      label: "TOTAL SESSIONS",
      value: data?.total_sessions ?? "—",
      color: "#00d4ff",
      icon: "📡",
    },
    {
      label: "CRITICAL ALERTS",
      value: data?.critical_count ?? "—",
      color: "#ff3b3b",
      icon: "🔴",
    },
    {
      label: "HNDL RISK",
      value: data?.hndl_risk_count ?? "—",
      color: "#f97316",
      icon: "⚠",
    },
    {
      label: "MAX KILL CHAIN",
      value: STAGE_LABEL[data?.kill_chain_max_stage ?? 0],
      color: data?.kill_chain_max_stage === 4 ? "#ff3b3b"
           : data?.kill_chain_max_stage === 3 ? "#ff8c00"
           : "#ffd700",
      icon: "⛓",
    },
    {
      label: "TOP THREAT IP",
      value: data?.top_threat_ips?.[0]?.ip ?? "—",
      color: "#a78bfa",
      icon: "🌐",
      sub: data?.top_threat_ips?.[0]?.country,
    },
  ];

  return (
    <div className="flex gap-3 overflow-x-auto pb-1 px-4 pt-3">
      {cards.map((c, i) => (
        <motion.div
          key={i}
          animate={pulse ? { scale: [1, 1.03, 1] } : {}}
          transition={{ duration: 0.4 }}
          className="flex-shrink-0 bg-slate-900/80 border border-slate-800 rounded-xl px-4 py-2.5 min-w-[130px]"
          style={{ borderColor: `${c.color}20` }}
        >
          <div className="flex items-center gap-1.5 mb-1">
            <span className="text-sm">{c.icon}</span>
            <span className="font-mono text-[8px] text-slate-500 tracking-widest">{c.label}</span>
          </div>
          <div className="font-mono text-sm font-bold" style={{ color: c.color }}>
            {c.value}
          </div>
          {c.sub && (
            <div className="font-mono text-[9px] text-slate-500 mt-0.5">{c.sub}</div>
          )}
        </motion.div>
      ))}
    </div>
  );
}
