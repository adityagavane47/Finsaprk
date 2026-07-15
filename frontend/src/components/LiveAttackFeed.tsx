/**
 * LiveAttackFeed.tsx — SSE-powered real-time threat event ticker
 */

import { useEffect, useRef, useState } from "react";

interface FeedEvent {
  id: string;
  type: string;
  severity: string;
  ts: string;
  ip: string;
  session_id: string;
  country: string;
  flagged: boolean;
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: "bg-red-500/20 text-red-400 border-red-500/40",
  HIGH:     "bg-orange-500/20 text-orange-400 border-orange-500/40",
  MEDIUM:   "bg-amber-500/20 text-amber-400 border-amber-500/40",
  LOW:      "bg-slate-500/20 text-slate-400 border-slate-500/40",
};

interface Props {
  onEventClick?: (sessionId: string) => void;
}

export default function LiveAttackFeed({ onEventClick }: Props) {
  const [events, setEvents] = useState<FeedEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const es = new EventSource("/api/telemetry/live-feed");
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.onmessage = (e) => {
      try {
        const data: FeedEvent[] = JSON.parse(e.data);
        if (data.length) setEvents(data);
      } catch {}
    };
    return () => es.close();
  }, []);

  return (
    <div className="flex flex-col h-full bg-gray-950 border border-slate-800 rounded-xl overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-2 border-b border-slate-800">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2 w-2">
            <span className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${connected ? "bg-green-500" : "bg-red-500"}`} />
            <span className={`relative inline-flex h-2 w-2 rounded-full ${connected ? "bg-green-500" : "bg-red-500"}`} />
          </span>
          <span className="font-mono text-xs font-bold tracking-widest text-slate-300">
            LIVE THREAT FEED
          </span>
        </div>
        <span className="font-mono text-xs text-slate-600">SSE · 5s</span>
      </div>

      {/* Event list */}
      <div ref={listRef} className="flex-1 overflow-y-auto divide-y divide-slate-800/50">
        {events.length === 0 ? (
          <div className="flex items-center justify-center h-full text-slate-600 font-mono text-xs">
            Awaiting events…
          </div>
        ) : (
          events.map((ev) => (
            <button
              key={ev.id}
              onClick={() => ev.session_id && onEventClick?.(ev.session_id)}
              className="w-full text-left px-3 py-2 hover:bg-slate-800/40 transition-colors animate-slide-down"
            >
              <div className="flex items-center gap-2 mb-0.5">
                <span className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border ${SEV_STYLE[ev.severity] ?? SEV_STYLE.LOW}`}>
                  {ev.severity}
                </span>
                <span className="font-mono text-[10px] text-slate-500">
                  {ev.ts ? new Date(ev.ts).toLocaleTimeString() : "--:--"}
                </span>
                {ev.flagged && (
                  <span className="ml-auto font-mono text-[9px] text-red-400 border border-red-500/30 px-1 rounded">
                    THREAT-INTEL
                  </span>
                )}
              </div>
              <div className="font-mono text-xs text-slate-300">
                <span className="text-orange-400">{ev.type}</span>
                {" — "}
                <span className="text-slate-400">{ev.ip}</span>
                {ev.country && <span className="text-slate-600"> [{ev.country}]</span>}
              </div>
              {ev.session_id && (
                <div className="font-mono text-[9px] text-slate-600 mt-0.5 truncate">
                  {ev.session_id}
                </div>
              )}
            </button>
          ))
        )}
      </div>
    </div>
  );
}
