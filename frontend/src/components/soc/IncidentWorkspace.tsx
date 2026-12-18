"use client";

import React, { useState, useEffect } from "react";
import {
  Crosshair,
  Flame,
  Shield,
  Clock,
  Network,
  FileText,
  Globe2,
  Cpu,
  Zap,
  History,
  FileSignature,
  ArrowLeft,
  AlertTriangle,
  Server,
  User,
  CheckCircle2,
  Activity,
} from "lucide-react";
import { Incident, ResponseAction } from "@/types";
import { ApiClient } from "@/lib/api";
import { AttackTimelineView } from "./AttackTimelineView";
import { AttackGraphCanvas } from "./AttackGraphCanvas";
import { EvidenceExplorer } from "./EvidenceExplorer";
import { ThreatIntelPanel } from "./ThreatIntelPanel";
import { MitreAttackPanel } from "./MitreAttackPanel";
import { AIInvestigationPanel } from "./AIInvestigationPanel";
import { ResponseRecommendationPanel } from "./ResponseRecommendationPanel";
import { AuditAgentTracePanel } from "./AuditAgentTracePanel";
import { AnalystVerdictPanel } from "./AnalystVerdictPanel";

export type WorkspaceTab =
  | "timeline"
  | "graph"
  | "evidence"
  | "threat_intel"
  | "mitre"
  | "ai_investigation"
  | "response"
  | "trace"
  | "verdict";

interface IncidentWorkspaceProps {
  incident: Incident;
  onBack: () => void;
  onIncidentUpdated: () => Promise<void>;
  isLoading: boolean;
}

export const IncidentWorkspace: React.FC<IncidentWorkspaceProps> = ({
  incident,
  onBack,
  onIncidentUpdated,
  isLoading,
}) => {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("ai_investigation");
  const [timeline, setTimeline] = useState<any[]>([]);
  const [graphData, setGraphData] = useState<any>(null);
  const [actions, setActions] = useState<ResponseAction[]>([]);
  const [isTabLoading, setIsTabLoading] = useState<boolean>(false);

  // Load ancillary incident data
  const loadIncidentData = async () => {
    setIsTabLoading(true);
    try {
      const [tl, gr, acts] = await Promise.allSettled([
        ApiClient.getIncidentTimeline(incident.incident_id),
        ApiClient.getIncidentGraph(incident.incident_id),
        ApiClient.getResponseActions(incident.incident_id),
      ]);
      if (tl.status === "fulfilled") setTimeline(tl.value);
      if (gr.status === "fulfilled") setGraphData(gr.value);
      if (acts.status === "fulfilled") setActions(acts.value);
    } catch {
      // Graceful fallback to incident object properties
    } finally {
      setIsTabLoading(false);
    }
  };

  useEffect(() => {
    loadIncidentData();
  }, [incident.incident_id]);

  const handleStatusChange = async (newStatus: string) => {
    try {
      await ApiClient.updateIncidentStatus(incident.incident_id, newStatus);
      await onIncidentUpdated();
    } catch (err: any) {
      alert(`Failed to update status: ${err.message}`);
    }
  };

  const tabs: { id: WorkspaceTab; label: string; icon: any }[] = [
    { id: "ai_investigation", label: "AI Investigation & Q&A", icon: Cpu },
    { id: "timeline", label: "Attack Timeline", icon: Clock },
    { id: "graph", label: "Attack Graph", icon: Network },
    { id: "evidence", label: "Evidence Explorer", icon: FileText },
    { id: "threat_intel", label: "Threat Intel", icon: Globe2 },
    { id: "mitre", label: "MITRE ATT&CK", icon: Crosshair },
    { id: "response", label: "Response & Containment", icon: Zap },
    { id: "trace", label: "Agent Trace", icon: History },
    { id: "verdict", label: "Analyst Notes & Verdict", icon: FileSignature },
  ];

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Back Button & Top Action Strip */}
      <div className="flex items-center justify-between">
        <button
          onClick={onBack}
          className="flex items-center gap-1.5 text-xs font-mono text-slate-400 hover:text-cyan-300 transition"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Incident Queue</span>
        </button>

        <div className="flex items-center gap-3">
          <span className="text-xs font-mono text-slate-500">
            Case Status:
          </span>
          <select
            value={incident.status}
            onChange={(e) => handleStatusChange(e.target.value)}
            className="bg-slate-900 border border-slate-700 text-slate-200 text-xs font-mono rounded px-2.5 py-1 focus:border-cyan-400 focus:outline-none cursor-pointer"
          >
            <option value="OPEN">OPEN</option>
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="CONTAINED">CONTAINED</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="CLOSED">CLOSED</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>
        </div>
      </div>

      {/* Primary Incident Dossier Header */}
      <div className="glass-panel p-6 rounded-xl border border-slate-800 bg-slate-900/80 space-y-4 shadow-xl">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="text-sm font-mono font-bold text-cyan-400">
                {incident.incident_id}
              </span>
              <span
                className={`text-xs font-mono px-2.5 py-0.5 rounded font-bold ${
                  incident.severity === "CRITICAL"
                    ? "bg-red-500/20 text-red-300 border border-red-500/30"
                    : incident.severity === "HIGH"
                    ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                    : "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                }`}
              >
                {incident.severity}
              </span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 font-semibold">
                Priority: {incident.priority}
              </span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                Verdict: {incident.analyst_verdict || "UNDECIDED"}
              </span>
            </div>

            <h1 className="text-xl font-bold text-slate-100 font-mono tracking-tight">
              {incident.title}
            </h1>

            <p className="text-xs text-slate-300 leading-relaxed">
              {incident.investigation_summary ||
                incident.summary ||
                "Incident correlated from multiple behavioral anomaly alerts across the internal enterprise environment."}
            </p>
          </div>

          {/* Quantitative Risk Score Meter */}
          <div className="flex flex-col items-end gap-2 text-right">
            <div className="bg-slate-950/80 p-3 rounded-lg border border-slate-800 min-w-[170px]">
              <div className="text-[10px] font-mono uppercase text-slate-400 mb-1">
                Deterministic Risk Score
              </div>
              <div className="flex items-baseline justify-end gap-1.5">
                <span
                  className={`text-3xl font-bold font-mono ${
                    incident.risk_score >= 80
                      ? "text-red-400"
                      : incident.risk_score >= 60
                      ? "text-amber-400"
                      : "text-cyan-400"
                  }`}
                >
                  {incident.risk_score.toFixed(1)}
                </span>
                <span className="text-xs font-mono text-slate-500">/ 100.0</span>
              </div>
              <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden mt-1.5">
                <div
                  className={`h-full rounded-full ${
                    incident.risk_score >= 80
                      ? "bg-red-500"
                      : incident.risk_score >= 60
                      ? "bg-amber-500"
                      : "bg-cyan-500"
                  }`}
                  style={{ width: `${Math.min(100, incident.risk_score)}%` }}
                />
              </div>
              <div className="text-[10px] font-mono text-slate-400 mt-1">
                Confidence: {incident.confidence_score.toFixed(0)}%
              </div>
            </div>
          </div>
        </div>

        {/* Blast Radius Chips: Affected Assets & Affected Users */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-3 border-t border-slate-800 text-xs font-mono">
          {/* Affected Assets */}
          <div className="flex items-center gap-2 flex-wrap">
            <Server className="w-4 h-4 text-cyan-400 shrink-0" />
            <span className="text-slate-400 font-semibold">Affected Assets:</span>
            {(incident.affected_assets || []).map((asset, i) => {
              const isDC = asset.toLowerCase().includes("dc");
              return (
                <span
                  key={i}
                  className={`px-2 py-0.5 rounded text-[11px] border font-bold ${
                    isDC
                      ? "bg-red-500/20 text-red-300 border-red-500/30"
                      : "bg-slate-800 text-slate-300 border-slate-700"
                  }`}
                >
                  {asset} {isDC ? "(Crown Jewel)" : ""}
                </span>
              );
            })}
            {(!incident.affected_assets || incident.affected_assets.length === 0) && (
              <span className="text-slate-500">None registered</span>
            )}
          </div>

          {/* Affected Users */}
          <div className="flex items-center gap-2 flex-wrap">
            <User className="w-4 h-4 text-amber-400 shrink-0" />
            <span className="text-slate-400 font-semibold">Affected Users:</span>
            {(incident.affected_users || []).map((user, i) => {
              const isAdmin = user.toLowerCase().includes("admin");
              return (
                <span
                  key={i}
                  className={`px-2 py-0.5 rounded text-[11px] border font-bold ${
                    isAdmin
                      ? "bg-amber-500/20 text-amber-300 border-amber-500/30"
                      : "bg-slate-800 text-slate-300 border-slate-700"
                  }`}
                >
                  {user} {isAdmin ? "(Admin)" : ""}
                </span>
              );
            })}
            {(!incident.affected_users || incident.affected_users.length === 0) && (
              <span className="text-slate-500">None registered</span>
            )}
          </div>
        </div>
      </div>

      {/* Investigation Sub-Navigation Ribbon (Tabs 5-13) */}
      <div className="border-b border-slate-800 flex gap-1 overflow-x-auto select-none">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;

          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-3.5 py-2.5 text-xs font-mono font-medium tracking-wide transition border-b-2 whitespace-nowrap ${
                isActive
                  ? "border-cyan-400 text-cyan-300 bg-cyan-950/20"
                  : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/30"
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${isActive ? "text-cyan-400" : "text-slate-500"}`} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Active Panel View */}
      <div className="pt-2">
        {activeTab === "timeline" && (
          <AttackTimelineView
            incident={incident}
            timeline={timeline}
            isLoading={isTabLoading}
          />
        )}

        {activeTab === "graph" && (
          <AttackGraphCanvas
            incident={incident}
            graphData={graphData}
            isLoading={isTabLoading}
          />
        )}

        {activeTab === "evidence" && (
          <EvidenceExplorer incident={incident} isLoading={isTabLoading} />
        )}

        {activeTab === "threat_intel" && (
          <ThreatIntelPanel incident={incident} isLoading={isTabLoading} />
        )}

        {activeTab === "mitre" && (
          <MitreAttackPanel incident={incident} isLoading={isTabLoading} />
        )}

        {activeTab === "ai_investigation" && (
          <AIInvestigationPanel incident={incident} isLoading={isTabLoading} />
        )}

        {activeTab === "response" && (
          <ResponseRecommendationPanel
            incident={incident}
            actions={actions}
            onRefreshActions={loadIncidentData}
            isLoading={isTabLoading}
          />
        )}

        {activeTab === "trace" && (
          <AuditAgentTracePanel
            incident={incident}
            isLoading={isTabLoading}
          />
        )}

        {activeTab === "verdict" && (
          <AnalystVerdictPanel
            incident={incident}
            onRefreshIncident={onIncidentUpdated}
            isLoading={isTabLoading}
          />
        )}
      </div>
    </div>
  );
};
