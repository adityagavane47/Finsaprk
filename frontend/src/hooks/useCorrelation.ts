/**
 * src/hooks/useCorrelation.ts — Auto-polling correlation graph hook
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { CorrelationNode } from "../components/CorrelationGraph";

interface CorrelationLink {
  source: string;
  target: string;
  type: string;
}

interface UseCorrelationReturn {
  nodes: CorrelationNode[];
  links: CorrelationLink[];
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  stats: { criticalCount: number; hndlCount: number; exfilCount: number };
}

export function useCorrelation(enabled = true, intervalMs = 30_000): UseCorrelationReturn {
  const [nodes, setNodes] = useState<CorrelationNode[]>([]);
  const [links, setLinks] = useState<CorrelationLink[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const refresh = useCallback(async () => {
    try {
      setError(null);
      const res = await fetch("/api/graph/correlation?limit=100");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setNodes((data.nodes as CorrelationNode[]) ?? []);
      setLinks((data.links as CorrelationLink[]) ?? []);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!enabled) return;
    refresh();
    timerRef.current = setInterval(refresh, intervalMs);
    return () => { if (timerRef.current) clearInterval(timerRef.current); };
  }, [enabled, refresh, intervalMs]);

  const stats = {
    criticalCount: nodes.filter(n => n.riskScore >= 0.85).length,
    hndlCount:     nodes.filter(n => n.hndlFlag).length,
    exfilCount:    nodes.filter(n => n.killChainStage === 4).length,
  };

  return { nodes, links, loading, error, refresh, stats };
}
