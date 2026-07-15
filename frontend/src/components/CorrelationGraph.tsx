/**
 * CorrelationGraph.tsx — SOC Network-to-Financial Correlated Threat Graph
 * Uses react-force-graph-3d (already in package.json) in 2D mode.
 */

import { useCallback, useEffect, useRef } from "react";
import ForceGraph3D from "react-force-graph-3d";

export interface CorrelationNode {
  id: string;
  type: "session" | "network_event" | "ip" | "account" | "transaction";
  label: string;
  riskScore: number;
  killChainStage?: number;
  quantumFlag?: boolean;
  attackType?: string;
  severity?: string;
  sourceIp?: string;
  isTor?: boolean;
  country?: string;
  accountType?: string;
  isMule?: boolean;
  amount?: number;
  channel?: string;
}

export interface CorrelationLink {
  source: string;
  target: string;
  type: string;
}

interface Props {
  nodes: CorrelationNode[];
  links: CorrelationLink[];
  onSessionSelect?: (node: CorrelationNode) => void;
}

const NODE_COLORS: Record<string, string> = {
  session:       "#f59e0b",
  network_event: "#ef4444",
  ip:            "#f97316",
  account:       "#06b6d4",
  transaction:   "#22c55e",
};

const LINK_COLORS: Record<string, string> = {
  TRIGGERED:       "#ef444488",
  ORIGINATED_FROM: "#f9731688",
  OWNS:            "#06b6d488",
  INITIATED:       "#22c55e88",
};

export default function CorrelationGraph({ nodes, links, onSessionSelect }: Props) {
  const fgRef = useRef<any>(null);

  useEffect(() => {
    if (fgRef.current) {
      fgRef.current.d3Force("charge")?.strength(-120);
    }
  }, []);

  const getNodeColor = useCallback((node: any) => {
    const n = node as CorrelationNode;
    if (n.quantumFlag) return "#a855f7";
    const base = NODE_COLORS[n.type] || "#94a3b8";
    return base;
  }, []);

  const getNodeSize = useCallback((node: any) => {
    const n = node as CorrelationNode;
    return 4 + (n.riskScore || 0) * 8;
  }, []);

  const getLinkColor = useCallback((link: any) => {
    return LINK_COLORS[link.type] || "#ffffff22";
  }, []);

  const handleClick = useCallback((node: any) => {
    const n = node as CorrelationNode;
    if ((n.type === "session" || n.type === "account") && onSessionSelect) {
      onSessionSelect(n);
    }
  }, [onSessionSelect]);

  if (!nodes.length) {
    return (
      <div className="flex items-center justify-center h-full text-slate-500 font-mono text-sm">
        No correlation data — run seed or simulate attack
      </div>
    );
  }

  return (
    <div className="w-full h-full relative">
      {/* Legend */}
      <div className="absolute top-3 left-3 z-10 flex flex-col gap-1 bg-black/60 border border-slate-700 rounded-lg p-2">
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <div key={type} className="flex items-center gap-2 text-xs font-mono">
            <span className="w-2 h-2 rounded-full inline-block" style={{ background: color }} />
            <span className="text-slate-400 capitalize">{type.replace("_", " ")}</span>
          </div>
        ))}
        <div className="flex items-center gap-2 text-xs font-mono mt-1 border-t border-slate-700 pt-1">
          <span className="w-2 h-2 rounded-full inline-block bg-purple-500" />
          <span className="text-purple-400">Quantum Risk</span>
        </div>
      </div>

      <ForceGraph3D
        ref={fgRef}
        graphData={{ nodes, links }}
        backgroundColor="#020617"
        nodeColor={getNodeColor}
        nodeVal={getNodeSize}
        linkColor={getLinkColor}
        linkWidth={1.5}
        linkDirectionalParticles={2}
        linkDirectionalParticleSpeed={0.004}
        onNodeClick={handleClick}
        nodeLabel={(n: any) =>
          `<div style="background:#020617;border:1px solid #475569;padding:6px 10px;border-radius:6px;font-family:monospace;font-size:11px;color:#e2e8f0">
            <div style="color:${NODE_COLORS[(n as CorrelationNode).type] || '#94a3b8'};font-weight:700">${(n as CorrelationNode).type.toUpperCase().replace("_"," ")}</div>
            <div>${(n as CorrelationNode).label}</div>
            ${(n as CorrelationNode).riskScore ? `<div style="color:#ef4444">Risk: ${((n as CorrelationNode).riskScore * 100).toFixed(0)}%</div>` : ""}
            ${(n as CorrelationNode).quantumFlag ? `<div style="color:#a855f7">⚠ QUANTUM RISK</div>` : ""}
           </div>`
        }
        width={undefined}
        height={undefined}
      />
    </div>
  );
}
