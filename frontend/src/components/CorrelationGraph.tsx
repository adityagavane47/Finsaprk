/**
 * CorrelationGraph.tsx — QSTE v2 SOC-Financial 3D Force Graph
 * Node types: session | network_event | ip | account | transaction | cipher_probe
 */

import { useCallback, useEffect, useRef, useState } from "react";
import ForceGraph3D from "react-force-graph-3d";
import * as THREE from "three";

export interface CorrelationNode {
  id: string;
  type: "session" | "network_event" | "ip" | "account" | "transaction" | "cipher_probe";
  label: string;
  riskScore: number;
  killChainStage?: number;
  hndlFlag?: boolean;
  attackType?: string;
  encSuite?: string;
  isMule?: boolean;
  threatFlag?: boolean;
  isKnownApt?: boolean;
  flagged?: boolean;
  cipherTargeted?: string;
  x?: number; y?: number; z?: number;
  __threeObj?: THREE.Object3D;
}

interface CorrelationLink {
  source: string;
  target: string;
  type: string;
}

interface Props {
  onSessionSelect?: (node: CorrelationNode) => void;
  selectedSessionId?: string;
  onRegisterRefresh?: (fn: () => void) => void;
}

const NODE_COLORS: Record<string, string> = {
  session:       "#00d4ff",
  network_event: "#ff8c00",
  ip:            "#ff3b3b",
  account:       "#4ade80",
  transaction:   "#ffd700",
  cipher_probe:  "#a855f7",
};

function nodeColor(n: CorrelationNode): string {
  if (n.type === "session" && n.hndlFlag) return "#f97316";   // HNDL = amber
  if (n.type === "ip"      && n.isKnownApt) return "#dc2626";
  if (n.type === "account" && n.isMule)     return "#f43f5e";
  return NODE_COLORS[n.type] ?? "#64748b";
}

function nodeSize(n: CorrelationNode): number {
  if (n.type === "session")   return 4 + (n.riskScore ?? 0) * 6;
  if (n.type === "ip")        return 3 + (n.riskScore ?? 0) * 4;
  if (n.type === "transaction") return 2.5;
  if (n.type === "cipher_probe") return 4;
  return 2;
}

export default function CorrelationGraph({ onSessionSelect, selectedSessionId, onRegisterRefresh }: Props) {
  const [graphData, setGraphData] = useState<{ nodes: CorrelationNode[]; links: CorrelationLink[] }>({ nodes: [], links: [] });
  const [loading, setLoading] = useState(true);
  const fgRef = useRef<any>(null);

  const fetch_ = useCallback(async () => {
    try {
      const res = await fetch("/api/graph/correlation?limit=120");
      if (!res.ok) return;
      const data = await res.json();
      setGraphData({
        nodes: (data.nodes ?? []).map((n: Record<string, unknown>) => ({
          id:             n.id,
          type:           n.type,
          label:          n.label,
          riskScore:      n.riskScore ?? 0,
          killChainStage: n.killChainStage ?? 0,
          hndlFlag:       n.hndlFlag ?? false,
          attackType:     n.attackType,
          encSuite:       n.encSuite,
          isMule:         n.isMule ?? false,
          threatFlag:     n.threatFlag ?? false,
          isKnownApt:     n.isKnownApt ?? false,
          flagged:        n.flagged ?? false,
          cipherTargeted: n.cipherTargeted,
        })),
        links: data.links ?? [],
      });
    } catch { /* silent */ }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    fetch_();
    const id = setInterval(fetch_, 30_000);
    return () => clearInterval(id);
  }, [fetch_]);

  // Register refresh callback for parent (simulate buttons)
  useEffect(() => {
    if (onRegisterRefresh) onRegisterRefresh(fetch_);
  }, [fetch_, onRegisterRefresh]);

  const makeObject = useCallback((node: CorrelationNode) => {
    const color  = nodeColor(node);
    const size   = nodeSize(node);
    const isHndl = node.hndlFlag;

    const mesh = new THREE.Mesh(
      new THREE.SphereGeometry(size, 16, 16),
      new THREE.MeshStandardMaterial({
        color: new THREE.Color(color),
        emissive: new THREE.Color(color),
        emissiveIntensity: node.type === "cipher_probe" ? 0.8 : 0.4,
        metalness: 0.3,
        roughness: 0.5,
        transparent: true,
        opacity: selectedSessionId && node.id !== selectedSessionId ? 0.5 : 1.0,
      }),
    );

    // HNDL sessions get a pulsing ring
    if (isHndl && node.type === "session") {
      const ring = new THREE.Mesh(
        new THREE.TorusGeometry(size * 1.6, 0.4, 8, 32),
        new THREE.MeshBasicMaterial({ color: 0xf97316, transparent: true, opacity: 0.4 }),
      );
      const group = new THREE.Group();
      group.add(mesh);
      group.add(ring);
      return group;
    }

    return mesh;
  }, [selectedSessionId]);

  const handleClick = useCallback((node: CorrelationNode) => {
    if (!onSessionSelect) return;
    onSessionSelect(node);
    if (fgRef.current) {
      fgRef.current.cameraPosition(
        { x: (node.x ?? 0) + 60, y: (node.y ?? 0), z: (node.z ?? 0) + 60 },
        node,
        800,
      );
    }
  }, [onSessionSelect]);

  if (loading) {
    return (
      <div className="w-full h-full flex items-center justify-center">
        <span className="font-mono text-xs text-cyan-400 animate-pulse">LOADING CORRELATION GRAPH…</span>
      </div>
    );
  }

  return (
    <ForceGraph3D
      ref={fgRef}
      graphData={graphData}
      nodeThreeObject={makeObject}
      onNodeClick={handleClick}
      nodeLabel={(n: unknown) => {
        const node = n as CorrelationNode;
        return `[${node.type.toUpperCase()}] ${node.label} | Risk: ${(node.riskScore * 100).toFixed(0)}%${node.hndlFlag ? " ⚠ HNDL" : ""}`;
      }}
      linkColor={() => "rgba(99,118,142,0.25)"}
      linkWidth={0.4}
      backgroundColor="#030712"
      width={undefined}
      height={undefined}
    />
  );
}
