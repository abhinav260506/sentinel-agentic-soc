"use client";

import React, { useState } from "react";
import {
  FileText,
  Hash,
  Terminal,
  Globe,
  Copy,
  Check,
  ShieldCheck,
  Search,
  ExternalLink,
} from "lucide-react";
import { Incident } from "@/types";

interface EvidenceExplorerProps {
  incident: Incident;
  isLoading: boolean;
}

export const EvidenceExplorer: React.FC<EvidenceExplorerProps> = ({
  incident,
  isLoading,
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<string>("all");

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  // Compile indicators and forensic evidence
  const rawIndicators = incident.indicators || [];
  const evidenceObj = incident.evidence || {};

  const evidenceItems = [
    ...rawIndicators.map((ind: any, i: number) => ({
      id: `ioc-${i}`,
      category: typeof ind === "object" ? ind.type || "ioc" : "ioc",
      value: typeof ind === "object" ? ind.value : ind,
      source: "Extracted from Telemetry",
      confidence: 0.95,
      trustLevel: "VERIFIED",
    })),
    ...(incident.affected_assets || []).map((asset, i) => ({
      id: `asset-${i}`,
      category: "host",
      value: asset,
      source: "Endpoint Agent",
      confidence: 1.0,
      trustLevel: "TRUSTED",
    })),
    ...(incident.affected_users || []).map((user, i) => ({
      id: `user-${i}`,
      category: "identity",
      value: user,
      source: "Active Directory / IAM",
      confidence: 1.0,
      trustLevel: "TRUSTED",
    })),
  ];

  const filteredItems = evidenceItems.filter((item) => {
    if (filterType === "all") return true;
    return item.category.toLowerCase().includes(filterType.toLowerCase());
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <FileText className="w-4 h-4 text-cyan-400" />
            Forensic Evidence & Artifact Explorer
          </h3>
          <p className="text-xs text-slate-400">
            Validated indicators of compromise, file hashes, and telemetry artifacts
          </p>
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1 text-xs font-mono">
          {["all", "ip", "hash", "host", "identity"].map((type) => (
            <button
              key={type}
              onClick={() => setFilterType(type)}
              className={`px-2.5 py-1 rounded capitalize transition ${
                filterType === type
                  ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                  : "bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800"
              }`}
            >
              {type}
            </button>
          ))}
        </div>
      </div>

      {/* Artifacts Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        {filteredItems.map((item) => (
          <div
            key={item.id}
            className="glass-panel p-3.5 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-cyan-500/30 transition space-y-2"
          >
            <div className="flex items-center justify-between text-xs font-mono">
              <div className="flex items-center gap-2">
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-bold uppercase border border-slate-700">
                  {item.category}
                </span>
                <span className="text-emerald-400 flex items-center gap-1 text-[11px]">
                  <ShieldCheck className="w-3 h-3" />
                  {item.trustLevel}
                </span>
              </div>

              <button
                onClick={() => handleCopy(item.value, item.id)}
                className="text-slate-400 hover:text-cyan-300 transition flex items-center gap-1 text-[10px]"
                title="Copy value"
              >
                {copiedId === item.id ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>{copiedId === item.id ? "Copied" : "Copy"}</span>
              </button>
            </div>

            <div className="font-mono text-xs text-slate-200 bg-slate-950/80 p-2 rounded border border-slate-800/80 break-all select-all">
              {item.value}
            </div>

            <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 pt-1">
              <span>Source: {item.source}</span>
              <span>Confidence: {(item.confidence * 100).toFixed(0)}%</span>
            </div>
          </div>
        ))}

        {filteredItems.length === 0 && (
          <div className="col-span-2 p-12 text-center text-slate-500 font-mono text-xs">
            No evidence artifacts found for category &apos;{filterType}&apos;.
          </div>
        )}
      </div>

      {/* Raw Forensics JSON View */}
      <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/40 space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-mono font-semibold text-slate-300">
            Raw Incident Evidence Telemetry
          </span>
          <button
            onClick={() => handleCopy(JSON.stringify(evidenceObj, null, 2), "raw-evidence")}
            className="flex items-center gap-1 text-[11px] font-mono text-cyan-400 hover:text-cyan-300 transition"
          >
            {copiedId === "raw-evidence" ? (
              <Check className="w-3.5 h-3.5" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
            <span>{copiedId === "raw-evidence" ? "Copied" : "Copy Forensics JSON"}</span>
          </button>
        </div>

        <pre className="bg-black/80 rounded-lg p-3.5 border border-slate-800/80 font-mono text-[11px] text-emerald-400 overflow-x-auto max-h-56">
          {JSON.stringify(evidenceObj, null, 2)}
        </pre>
      </div>
    </div>
  );
};
