"use client";

import React, { useState, useEffect, useRef, useCallback } from "react";
import {
  Network,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Info,
  Maximize2,
  RefreshCw,
} from "lucide-react";
import { Incident } from "@/types";

interface AttackGraphCanvasProps {
  incident: Incident;
  graphData: any;
  isLoading: boolean;
}

interface PhysicsNode {
  id: string;
  type: string;
  label: string;
  x: number;
  y: number;
  vx: number;
  vy: number;
  fx?: number;
  fy?: number;
  mass: number;
  r: number;
}

interface PhysicsEdge {
  source: string;
  target: string;
  relationship: string;
}

const NODE_COLORS: Record<string, { fill: string; stroke: string; text: string; glow: string }> = {
  User:     { fill: "#92400e", stroke: "#f59e0b", text: "#fef3c7", glow: "rgba(245,158,11,0.35)" },
  Host:     { fill: "#0e4a5a", stroke: "#06b6d4", text: "#ecfeff", glow: "rgba(6,182,212,0.35)" },
  IP:       { fill: "#5a0e0e", stroke: "#ef4444", text: "#fee2e2", glow: "rgba(239,68,68,0.5)" },
  Domain:   { fill: "#4a0e5a", stroke: "#c084fc", text: "#faf5ff", glow: "rgba(192,132,252,0.35)" },
  Process:  { fill: "#2d1a5a", stroke: "#8b5cf6", text: "#f5f3ff", glow: "rgba(139,92,246,0.35)" },
  File:     { fill: "#1a3a1a", stroke: "#6ee7b7", text: "#f0fdf4", glow: "rgba(110,231,183,0.25)" },
  Hash:     { fill: "#1a2a3a", stroke: "#60a5fa", text: "#eff6ff", glow: "rgba(96,165,250,0.25)" },
  Alert:    { fill: "#3a1a0e", stroke: "#fb923c", text: "#fff7ed", glow: "rgba(251,146,60,0.4)" },
  Incident: { fill: "#3a0e3a", stroke: "#a855f7", text: "#faf5ff", glow: "rgba(168,85,247,0.5)" },
};

const DEFAULT_COLORS = { fill: "#1e293b", stroke: "#64748b", text: "#e2e8f0", glow: "rgba(100,116,139,0.2)" };

const getNodeColors = (type: string) =>
  NODE_COLORS[type] || DEFAULT_COLORS;

// Pure SVG force-directed simulation (no external deps)
function useForceSimulation(nodes: PhysicsNode[], edges: PhysicsEdge[], width: number, height: number) {
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});
  const frameRef = useRef<number>(0);
  const nodesRef = useRef<PhysicsNode[]>([]);

  useEffect(() => {
    if (nodes.length === 0) return;

    // Initialize node positions if not already placed
    nodesRef.current = nodes.map((n, i) => ({
      ...n,
      x: n.x || width / 2 + (Math.random() - 0.5) * width * 0.6,
      y: n.y || height / 2 + (Math.random() - 0.5) * height * 0.6,
      vx: 0,
      vy: 0,
    }));

    let alpha = 1.0;
    const alphaDecay = 0.02;
    const alphaMin = 0.005;

    const tick = () => {
      if (alpha < alphaMin) return;
      alpha *= (1 - alphaDecay);

      const ns = nodesRef.current;
      const edgeMap: Record<string, Record<string, boolean>> = {};

      // Repulsion between all nodes
      for (let i = 0; i < ns.length; i++) {
        for (let j = i + 1; j < ns.length; j++) {
          const dx = ns[j].x - ns[i].x;
          const dy = ns[j].y - ns[i].y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const minDist = (ns[i].r + ns[j].r) * 4.5;
          if (dist < minDist) {
            const force = ((minDist - dist) / minDist) * 0.4 * alpha;
            const fx = (dx / dist) * force;
            const fy = (dy / dist) * force;
            ns[i].vx -= fx / ns[i].mass;
            ns[i].vy -= fy / ns[i].mass;
            ns[j].vx += fx / ns[j].mass;
            ns[j].vy += fy / ns[j].mass;
          }
          if (!edgeMap[ns[i].id]) edgeMap[ns[i].id] = {};
          if (!edgeMap[ns[j].id]) edgeMap[ns[j].id] = {};
        }
      }

      // Attraction along edges
      for (const edge of edges) {
        const src = ns.find((n) => n.id === edge.source);
        const tgt = ns.find((n) => n.id === edge.target);
        if (!src || !tgt) continue;
        const dx = tgt.x - src.x;
        const dy = tgt.y - src.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const idealDist = 140;
        const force = ((dist - idealDist) / dist) * 0.08 * alpha;
        src.vx += dx * force / src.mass;
        src.vy += dy * force / src.mass;
        tgt.vx -= dx * force / tgt.mass;
        tgt.vy -= dy * force / tgt.mass;
      }

      // Center gravity
      const cx = width / 2;
      const cy = height / 2;
      for (const n of ns) {
        n.vx += (cx - n.x) * 0.01 * alpha;
        n.vy += (cy - n.y) * 0.01 * alpha;
      }

      // Integrate + damping + bounds
      for (const n of ns) {
        if (n.fx !== undefined) { n.x = n.fx; n.vx = 0; continue; }
        n.vx *= 0.85;
        n.vy *= 0.85;
        n.x = Math.max(n.r + 20, Math.min(width - n.r - 20, n.x + n.vx));
        n.y = Math.max(n.r + 20, Math.min(height - n.r - 20, n.y + n.vy));
      }

      setPositions(
        Object.fromEntries(nodesRef.current.map((n: PhysicsNode) => [n.id, { x: n.x, y: n.y }]))
      );

      frameRef.current = requestAnimationFrame(tick);
    };

    frameRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frameRef.current);
  }, [nodes.length, edges.length, width, height]);

  return positions;
}

export const AttackGraphCanvas: React.FC<AttackGraphCanvasProps> = ({
  incident,
  graphData,
  isLoading,
}) => {
  const containerRef = useRef<SVGSVGElement>(null);
  const [zoom, setZoom] = useState(1.0);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isDragging, setIsDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const [selectedNode, setSelectedNode] = useState<PhysicsNode | null>(null);
  const [svgSize, setSvgSize] = useState({ w: 800, h: 500 });

  // Build nodes and edges from graphData (API) or incident fallback
  const { rawNodes, rawEdges } = React.useMemo(() => {
    if (graphData?.nodes?.length > 0 && graphData?.edges !== undefined) {
      return {
        rawNodes: graphData.nodes.map((n: any): PhysicsNode => ({
          id: n.id,
          type: n.type || "Alert",
          label: n.label || n.id,
          x: 0, y: 0, vx: 0, vy: 0,
          mass: n.type === "Incident" ? 3 : n.type === "Host" ? 2 : 1,
          r: n.type === "Incident" ? 30 : n.type === "Host" ? 24 : 20,
        })),
        rawEdges: (graphData.edges || []).map((e: any): PhysicsEdge => ({
          source: e.source,
          target: e.target,
          relationship: e.relationship || e.label || "",
        })),
      };
    }

    // Fallback: build from incident object
    const nodes: PhysicsNode[] = [];
    const edges: PhysicsEdge[] = [];

    // Central incident node
    nodes.push({
      id: incident.incident_id,
      type: "Incident",
      label: incident.incident_id,
      x: svgSize.w / 2, y: svgSize.h / 2,
      vx: 0, vy: 0, mass: 3, r: 30,
      fx: svgSize.w / 2, fy: svgSize.h / 2,
    });

    // Affected hosts
    (incident.affected_assets || []).forEach((host, i) => {
      const id = `host-${i}`;
      nodes.push({ id, type: "Host", label: host, x: 0, y: 0, vx: 0, vy: 0, mass: 2, r: 24 });
      edges.push({ source: incident.incident_id, target: id, relationship: "TARGETS_HOST" });
    });

    // Affected users
    (incident.affected_users || []).forEach((user, i) => {
      const id = `user-${i}`;
      nodes.push({ id, type: "User", label: user, x: 0, y: 0, vx: 0, vy: 0, mass: 1.5, r: 22 });
      edges.push({ source: id, target: incident.incident_id, relationship: "COMPROMISED_CREDS" });
    });

    // Indicators
    (incident.indicators || []).forEach((ind: any, i) => {
      const val = typeof ind === "string" ? ind : ind.value || String(ind);
      const iocType = (typeof ind === "object" ? ind.type : "ip") || "IP";
      const typeMap: Record<string, string> = {
        ip: "IP", domain: "Domain", url: "Domain", hash: "Hash", file: "File",
      };
      const nodeType = typeMap[iocType.toLowerCase()] || "IP";
      const id = `ioc-${i}`;
      nodes.push({ id, type: nodeType, label: val.length > 24 ? val.slice(0, 22) + "…" : val, x: 0, y: 0, vx: 0, vy: 0, mass: 1, r: 20 });
      edges.push({ source: incident.incident_id, target: id, relationship: "C2_EGRESS" });
    });

    // MITRE techniques as process nodes
    (incident.techniques || []).slice(0, 3).forEach((tid, i) => {
      const id = `technique-${i}`;
      nodes.push({ id, type: "Process", label: tid, x: 0, y: 0, vx: 0, vy: 0, mass: 1, r: 20 });
      edges.push({ source: incident.incident_id, target: id, relationship: "USES_TECHNIQUE" });
    });

    return { rawNodes: nodes, rawEdges: edges };
  }, [graphData, incident, svgSize.w, svgSize.h]);

  const positions = useForceSimulation(rawNodes, rawEdges, svgSize.w, svgSize.h);

  // Arrow marker for directional edges
  const markerId = `arrow-${incident.incident_id.replace(/[^a-z0-9]/gi, "")}`;

  // Pan handlers
  const handleMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    if ((e.target as SVGElement).closest("g[data-node]")) return;
    setIsDragging(true);
    setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };
  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!isDragging) return;
    setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
  };
  const handleMouseUp = () => setIsDragging(false);

  const resetView = () => { setZoom(1); setPan({ x: 0, y: 0 }); };

  const getEdgePoints = (edge: PhysicsEdge) => {
    const src = positions[edge.source];
    const tgt = positions[edge.target];
    if (!src || !tgt) return null;
    const srcNode = rawNodes.find((n: PhysicsNode) => n.id === edge.source);
    const tgtNode = rawNodes.find((n: PhysicsNode) => n.id === edge.target);
    const sr = srcNode?.r || 20;
    const tr = tgtNode?.r || 20;

    const dx = tgt.x - src.x;
    const dy = tgt.y - src.y;
    const dist = Math.sqrt(dx * dx + dy * dy) || 1;
    const ux = dx / dist;
    const uy = dy / dist;

    return {
      x1: src.x + ux * sr,
      y1: src.y + uy * sr,
      x2: tgt.x - ux * (tr + 8),
      y2: tgt.y - uy * (tr + 8),
      midX: (src.x + tgt.x) / 2,
      midY: (src.y + tgt.y) / 2,
    };
  };

  return (
    <div className="space-y-4 animate-fade-in">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            Adversary Entity & Attack Graph
            {graphData?.nodes?.length > 0 && (
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950/40 text-cyan-400 border border-cyan-800/40">
                API Data — {rawNodes.length} nodes
              </span>
            )}
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Force-directed multi-entity correlation topology • drag to pan, scroll to zoom
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => setZoom((z) => Math.max(0.4, z - 0.15))} className="p-1.5 bg-slate-900 border border-slate-800 rounded text-slate-400 hover:text-slate-200 hover:border-slate-600 transition" title="Zoom Out"><ZoomOut className="w-3.5 h-3.5" /></button>
          <span className="text-xs font-mono text-slate-400 min-w-[42px] text-center">{Math.round(zoom * 100)}%</span>
          <button onClick={() => setZoom((z) => Math.min(2.5, z + 0.15))} className="p-1.5 bg-slate-900 border border-slate-800 rounded text-slate-400 hover:text-slate-200 hover:border-slate-600 transition" title="Zoom In"><ZoomIn className="w-3.5 h-3.5" /></button>
          <button onClick={resetView} className="p-1.5 bg-slate-900 border border-slate-800 rounded text-slate-400 hover:text-slate-200 hover:border-slate-600 transition" title="Reset View"><RotateCcw className="w-3.5 h-3.5" /></button>
        </div>
      </div>

      {/* Graph Canvas */}
      <div className="relative glass-panel rounded-xl border border-slate-800 bg-[#040810] overflow-hidden soc-scanlines" style={{ height: 520 }}>
        {isLoading ? (
          <div className="flex items-center justify-center h-full gap-3 text-slate-400 text-xs font-mono">
            <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
            <span>Loading attack graph topology...</span>
          </div>
        ) : (
          <svg
            ref={containerRef}
            className={`w-full h-full ${isDragging ? "cursor-grabbing" : "cursor-grab"}`}
            onMouseDown={handleMouseDown}
            onMouseMove={handleMouseMove}
            onMouseUp={handleMouseUp}
            onMouseLeave={handleMouseUp}
            onWheel={(e) => {
              e.preventDefault();
              setZoom((z) => Math.max(0.4, Math.min(2.5, z - e.deltaY * 0.001)));
            }}
          >
            <defs>
              {/* Grid pattern */}
              <pattern id="graph-grid" width="40" height="40" patternUnits="userSpaceOnUse">
                <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(51,65,85,0.18)" strokeWidth="1" />
              </pattern>
              {/* Arrowhead marker */}
              <marker
                id={markerId}
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerUnits="strokeWidth"
                markerWidth="6"
                markerHeight="6"
                orient="auto"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="rgba(6,182,212,0.6)" />
              </marker>
              {/* Node glow filters */}
              <filter id="node-glow" x="-50%" y="-50%" width="200%" height="200%">
                <feGaussianBlur stdDeviation="3" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <filter id="node-glow-critical" x="-80%" y="-80%" width="260%" height="260%">
                <feGaussianBlur stdDeviation="5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Background grid */}
            <rect width="100%" height="100%" fill="url(#graph-grid)" />

            {/* Pan/Zoom transform group */}
            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {/* Edges */}
              {rawEdges.map((edge: PhysicsEdge, idx: number) => {
                const pts = getEdgePoints(edge);
                if (!pts) return null;
                return (
                  <g key={idx}>
                    <line
                      x1={pts.x1} y1={pts.y1} x2={pts.x2} y2={pts.y2}
                      stroke="rgba(6,182,212,0.28)"
                      strokeWidth="1.5"
                      strokeDasharray="5 3"
                      markerEnd={`url(#${markerId})`}
                    />
                    {/* Edge label */}
                    <text
                      x={pts.midX} y={pts.midY - 7}
                      fill="rgba(148,163,184,0.7)"
                      fontSize="8"
                      fontFamily="'JetBrains Mono', monospace"
                      textAnchor="middle"
                    >
                      {edge.relationship.replace(/_/g, " ")}
                    </text>
                  </g>
                );
              })}

              {/* Nodes */}
              {rawNodes.map((node: PhysicsNode) => {
                const pos = positions[node.id] || { x: node.x || 200, y: node.y || 200 };
                const colors = getNodeColors(node.type);
                const isSelected = selectedNode?.id === node.id;
                const isIncident = node.type === "Incident";
                const isIP = node.type === "IP";

                return (
                  <g
                    key={node.id}
                    data-node="true"
                    onClick={(e) => { e.stopPropagation(); setSelectedNode(isSelected ? null : { ...node, ...pos }); }}
                    className="cursor-pointer"
                    style={{ transition: "filter 0.2s" }}
                    filter={isSelected || isIncident ? `url(#node-glow${isIncident ? "-critical" : ""})` : undefined}
                  >
                    {/* Outer glow ring */}
                    {(isSelected || isIncident || isIP) && (
                      <circle
                        cx={pos.x} cy={pos.y}
                        r={node.r + 8}
                        fill="none"
                        stroke={colors.stroke}
                        strokeWidth="1"
                        strokeOpacity="0.4"
                        strokeDasharray={isIncident ? "none" : "3 3"}
                      />
                    )}
                    {/* Node fill circle */}
                    <circle
                      cx={pos.x} cy={pos.y}
                      r={node.r}
                      fill={colors.fill}
                      stroke={colors.stroke}
                      strokeWidth={isSelected ? 3 : isIncident ? 2.5 : 1.5}
                    />
                    {/* Node type initial */}
                    <text
                      x={pos.x} y={pos.y + 4}
                      fill={colors.text}
                      fontSize={isIncident ? 12 : 10}
                      fontFamily="'JetBrains Mono', monospace"
                      fontWeight="700"
                      textAnchor="middle"
                    >
                      {node.type === "Incident" ? "⚡" : node.type[0]}
                    </text>
                    {/* Node label below */}
                    <text
                      x={pos.x} y={pos.y + node.r + 14}
                      fill="#e2e8f0"
                      fontSize="10"
                      fontFamily="'JetBrains Mono', monospace"
                      fontWeight="600"
                      textAnchor="middle"
                      style={{ maxWidth: "120px" }}
                    >
                      {node.label.length > 18 ? node.label.slice(0, 16) + "…" : node.label}
                    </text>
                    <text
                      x={pos.x} y={pos.y + node.r + 26}
                      fill="rgba(148,163,184,0.6)"
                      fontSize="8"
                      fontFamily="'JetBrains Mono', monospace"
                      textAnchor="middle"
                    >
                      [{node.type}]
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}

        {/* Legend */}
        <div className="absolute bottom-3 left-3 bg-slate-950/90 backdrop-blur-sm border border-slate-800 rounded-lg p-2.5 flex flex-wrap gap-3 text-[10px] font-mono max-w-xs">
          {Object.entries(NODE_COLORS).slice(0, 6).map(([type, colors]) => (
            <div key={type} className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full border" style={{ background: colors.fill, borderColor: colors.stroke }} />
              <span className="text-slate-400">{type}</span>
            </div>
          ))}
        </div>

        {/* Edge count badge */}
        <div className="absolute top-3 left-3 flex items-center gap-2 text-[10px] font-mono">
          <span className="bg-slate-950/80 border border-slate-800 px-2 py-1 rounded text-slate-400">
            {rawNodes.length} nodes • {rawEdges.length} edges
          </span>
        </div>

        {/* Selected Node Inspector */}
        {selectedNode && (
          <div className="absolute top-3 right-3 w-72 bg-slate-900/98 backdrop-blur-md border border-slate-700 rounded-xl p-4 shadow-2xl text-xs font-mono space-y-3 animate-slide-right">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-cyan-400 font-bold flex items-center gap-1.5">
                <Info className="w-3.5 h-3.5" />
                Node Inspector
              </span>
              <button onClick={() => setSelectedNode(null)} className="text-slate-500 hover:text-slate-300 transition text-base leading-none">✕</button>
            </div>
            <div className="space-y-2">
              <div>
                <span className="text-slate-500 block text-[10px] uppercase mb-0.5">Entity Type</span>
                <span
                  className="inline-block px-2 py-0.5 rounded text-[11px] font-bold border"
                  style={{
                    background: getNodeColors(selectedNode.type).fill,
                    borderColor: getNodeColors(selectedNode.type).stroke,
                    color: getNodeColors(selectedNode.type).text,
                  }}
                >
                  {selectedNode.type}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px] uppercase mb-0.5">Identifier</span>
                <span className="text-emerald-400 font-semibold break-all">{selectedNode.label}</span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px] uppercase mb-0.5">Incident Scope</span>
                <span className="text-slate-300">{incident.incident_id}</span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px] uppercase mb-0.5">Connected Edges</span>
                <span className="text-slate-300">
                  {rawEdges.filter((e: PhysicsEdge) => e.source === selectedNode.id || e.target === selectedNode.id).length} connection(s)
                </span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px] uppercase mb-0.5">Relationships</span>
                <div className="space-y-1">
                  {rawEdges
                    .filter((e: PhysicsEdge) => e.source === selectedNode.id || e.target === selectedNode.id)
                    .slice(0, 4)
                    .map((e: PhysicsEdge, i: number) => {
                      const isSource = e.source === selectedNode.id;
                      const otherId = isSource ? e.target : e.source;
                      const otherNode = rawNodes.find((n: PhysicsNode) => n.id === otherId);
                      return (
                        <div key={i} className="text-[10px] text-slate-400">
                          {isSource ? "→" : "←"} {e.relationship.replace(/_/g, " ")} → {otherNode?.label || otherId}
                        </div>
                      );
                    })}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
