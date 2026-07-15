/**
 * LiveAttackFeed.tsx — QSTE v2 Real-Time SOC Event Feed
 * SSE from /api/telemetry/live-feed.
 * Shows cipher_probe events with purple HNDL badge.
 */

import { useEffect, useRef, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import type { CorrelationNode } from "./CorrelationGraph";

interface FeedEvent {
  id: string;
  type: string;
  severity: string;
  ts: string;
  ip: string;
  session_id: string | null;
  cipher: string | null;
  legacy: boolean;
  country: string | null;
  flagged: boolean;
}

const SEV_STYLES: Record<string, string> = {
  CRITICAL: "text-red-400 border-red-500/40 bg-red-500/5",
  HIGH:     "text-orange-400 border-orange-500/40 bg-orange-500/5",
  MEDIUM:   "text-amber-400 border-amber-500/40 bg-amber-500/5",
  LOW:      "text-slate-400 border-slate-600 bg-slate-800/30",
};

const TYPE_LABEL: Record<string, string> = {
  ssh_fail:     "SSH FAIL",
  ssh_success:  "SSH OK",
  port_scan:    "PORT SCAN",
  tls_scan:     "TLS SCAN",
  cipher_probe: "CIPHER PROBE",
};

interface Props {
  onSessionClick?: (node: CorrelationNode) => void;
}

export default function LiveAttackFeed({ onSessionClick }: Props) {
  const [events, setEvents] = useState<FeedEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    const es = new EventSource("/api/telemetry/live-feed");
    esRef.current = es;
    es.onopen    = () => setConnected(true);
    es.onerror   = () => setConnected(false);
    es.onmessage = (e) => {
      try {
        const data: FeedEvent[] = JSON.parse(e.data);
        setEvents(data);
      } catch { /* ignore */ }
    };
    return () => { es.close(); setConnected(false); };
  }, []);

  const handleClick = (ev: FeedEvent) => {
    if (!ev.session_id || !onSessionClick) return;
    onSessionClick({
      id: ev.session_id, type: "session",
      label: ev.session_id.slice(0, 14),
      riskScore: ev.flagged ? 0.85 : 0.4,
    });
  };

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center gap-2 px-3 py-2.5 border-b border-slate-800 flex-shrink-0">
        <span className="font-mono text-[9px] font-bold text-slate-400 tracking-widest flex-1">
          LIVE SOC TELEMETRY
        </span>
        <span className={`w-1.5 h-1.5 rounded-full ${connected ? "bg-emerald-400 animate-pulse" : "bg-red-500"}`} />
        <span className={`font-mono text-[9px] ${connected ? "text-emerald-400" : "text-red-400"}`}>
          {connected ? "LIVE" : "OFF"}
        </span>
      </div>

      {/* Legend */}
      <div className="flex gap-2 px-3 py-1.5 border-b border-slate-800/50 flex-shrink-0">
        {[["CRITICAL","text-red-400"],["HIGH","text-orange-400"],["CIPHER PROBE","text-purple-400"]].map(([l,c]) => (
          <div key={l} className="flex items-center gap-1">
            <span className={`w-1.5 h-1.5 rounded-full ${c.replace("text-","bg-")}`}/>
            <span className={`font-mono text-[8px] ${c}`}>{l}</span>
          </div>
        ))}
      </div>

      {/* Event list */}
      <div className="flex-1 overflow-y-auto px-2 py-1 space-y-1">
        <AnimatePresence initial={false}>
          {events.map((ev) => (
            <motion.div
              key={ev.id}
              initial={{ opacity: 0, x: 20 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: -20 }}
              className={`rounded-lg border p-2 cursor-pointer hover:opacity-90 transition-opacity ${
                ev.type === "cipher_probe"
                  ? "text-purple-300 border-purple-500/30 bg-purple-500/5"
                  : SEV_STYLES[ev.severity] || SEV_STYLES.LOW
              }`}
              onClick={() => handleClick(ev)}
            >
              <div className="flex items-center gap-1.5 mb-1">
                <span className={`font-mono text-[8px] px-1 py-0.5 rounded border ${
                  ev.type === "cipher_probe"
                    ? "text-purple-400 border-purple-500/40 bg-purple-500/10"
                    : SEV_STYLES[ev.severity] || SEV_STYLES.LOW
                }`}>
                  {TYPE_LABEL[ev.type] || ev.type.toUpperCase()}
                </span>
                {ev.legacy && (
                  <span className="font-mono text-[8px] px-1 py-0.5 rounded border text-orange-400 border-orange-500/30 bg-orange-500/5">
                    LEGACY
                  </span>
                )}
                {ev.flagged && (
                  <span className="ml-auto font-mono text-[8px] text-red-400">⚠ THREAT</span>
                )}
              </div>
              <div className="font-mono text-[10px] text-slate-300 truncate">{ev.ip}</div>
              {ev.cipher && (
                <div className="font-mono text-[9px] text-slate-500 mt-0.5">
                  {ev.type === "cipher_probe" ? `Target: ${ev.cipher}` : `Cipher: ${ev.cipher}`}
                </div>
              )}
              {ev.session_id && (
                <div className="font-mono text-[9px] text-cyan-600 mt-0.5 truncate">
                  → {ev.session_id}
                </div>
              )}
            </motion.div>
          ))}
        </AnimatePresence>
        {events.length === 0 && (
          <div className="flex items-center justify-center h-20">
            <span className="font-mono text-[10px] text-slate-600">Waiting for telemetry…</span>
          </div>
        )}
      </div>
    </div>
  );
}
