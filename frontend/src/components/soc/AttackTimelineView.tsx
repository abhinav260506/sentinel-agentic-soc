"use client";

import React, { useState } from "react";
import {
  Clock,
  Shield,
  Terminal,
  Activity,
  ChevronRight,
  ExternalLink,
  ChevronDown,
} from "lucide-react";
import { Incident } from "@/types";

interface AttackTimelineViewProps {
  incident: Incident;
  timeline: any[];
  isLoading: boolean;
}

export const AttackTimelineView: React.FC<AttackTimelineViewProps> = ({
  incident,
  timeline,
  isLoading,
}) => {
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);

  const displayTimeline =
    timeline && timeline.length > 0
      ? timeline
      : incident.attack_timeline && incident.attack_timeline.length > 0
      ? incident.attack_timeline
      : [
          {
            timestamp: incident.first_seen || incident.created_at,
            stage: "Initial Access",
            description: "Initial anomalous event recorded by perimeter sensor or endpoint agent.",
            source: "edr",
            entities: { hosts: incident.affected_assets, users: incident.affected_users },
          },
          {
            timestamp: incident.last_seen || incident.updated_at,
            stage: "Execution / Lateral Movement",
            description: "Correlated detection sequence triggered alert escalation.",
            source: "correlation_engine",
            entities: { techniques: incident.techniques },
          },
        ];

  // Stage color mapping
  const getStageBadge = (stage: string) => {
    const s = stage.toLowerCase();
    if (s.includes("initial") || s.includes("recon"))
      return "bg-cyan-500/20 text-cyan-300 border-cyan-500/30";
    if (s.includes("exec") || s.includes("priv"))
      return "bg-amber-500/20 text-amber-300 border-amber-500/30";
    if (s.includes("credential") || s.includes("lateral"))
      return "bg-purple-500/20 text-purple-300 border-purple-500/30";
    if (s.includes("exfil") || s.includes("impact") || s.includes("c2"))
      return "bg-red-500/20 text-red-300 border-red-500/30";
    return "bg-slate-800 text-slate-300 border-slate-700";
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <Clock className="w-4 h-4 text-cyan-400" />
            Attack Timeline & Kill-Chain Chronology
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Sequential progression of adversary actions across the incident lifecycle
          </p>
        </div>
        <span className="text-xs font-mono text-slate-400 bg-slate-900 px-3 py-1 rounded border border-slate-800">
          {displayTimeline.length} Chronological Stages
        </span>
      </div>

      {/* Timeline Steps */}
      <div className="relative pl-6 space-y-6 before:content-[''] before:absolute before:left-2.5 before:top-3 before:bottom-3 before:w-0.5 before:bg-slate-800">
        {displayTimeline.map((step, idx) => {
          const isExpanded = expandedIndex === idx;
          const stageName = step.stage || "Detection Event";
          const timestamp = step.timestamp ? new Date(step.timestamp).toLocaleString() : "N/A";

          return (
            <div key={idx} className="relative group">
              {/* Timeline Marker Dot */}
              <div className="absolute -left-6 top-1.5 w-3.5 h-3.5 rounded-full bg-slate-950 border-2 border-cyan-400 group-hover:scale-125 transition" />

              <div
                onClick={() => setExpandedIndex(isExpanded ? null : idx)}
                className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-cyan-500/30 transition cursor-pointer space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded border font-bold uppercase tracking-wider ${getStageBadge(
                        stageName
                      )}`}
                    >
                      {stageName}
                    </span>
                    <span className="text-xs font-mono text-slate-400">{timestamp}</span>
                  </div>

                  <div className="flex items-center gap-2 text-xs font-mono text-slate-500">
                    <span>Source: {step.source || "Detection Rule"}</span>
                    {isExpanded ? (
                      <ChevronDown className="w-4 h-4 text-cyan-400" />
                    ) : (
                      <ChevronRight className="w-4 h-4 text-slate-500" />
                    )}
                  </div>
                </div>

                <p className="text-xs text-slate-200 font-medium">
                  {step.description || "Adversary behavioral signature detected in telemetry stream."}
                </p>

                {/* Collapsible Forensic Context */}
                {isExpanded && (
                  <div className="pt-3 mt-2 border-t border-slate-800/80 space-y-2 text-xs font-mono">
                    {step.entities && (
                      <div className="grid grid-cols-2 gap-2">
                        {step.entities.hosts && (
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-800/80">
                            <span className="text-slate-500 block text-[10px]">Hosts:</span>
                            <span className="text-cyan-300">
                              {Array.isArray(step.entities.hosts)
                                ? step.entities.hosts.join(", ")
                                : step.entities.hosts}
                            </span>
                          </div>
                        )}
                        {step.entities.users && (
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-800/80">
                            <span className="text-slate-500 block text-[10px]">Users:</span>
                            <span className="text-amber-300">
                              {Array.isArray(step.entities.users)
                                ? step.entities.users.join(", ")
                                : step.entities.users}
                            </span>
                          </div>
                        )}
                      </div>
                    )}

                    {step.raw_event && (
                      <div>
                        <span className="text-slate-400 text-[11px] block mb-1">
                          Raw Event Telemetry:
                        </span>
                        <pre className="bg-black/80 p-2 rounded text-[10px] text-emerald-400 overflow-x-auto">
                          {JSON.stringify(step.raw_event, null, 2)}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
