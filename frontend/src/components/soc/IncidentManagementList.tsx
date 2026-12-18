"use client";

import React, { useState, useMemo } from "react";
import {
  FolderGit2,
  Plus,
  RefreshCw,
  Search,
  Filter,
  ArrowRight,
  ShieldAlert,
  Flame,
  User,
  Zap,
  ArrowUpDown,
  ChevronUp,
  ChevronDown,
} from "lucide-react";
import { Incident } from "@/types";

interface IncidentManagementListProps {
  incidents: Incident[];
  onSelectIncident: (inc: Incident) => void;
  onTriggerCorrelation: () => Promise<void>;
  isCorrelating: boolean;
  isLoading: boolean;
}

export const IncidentManagementList: React.FC<IncidentManagementListProps> = ({
  incidents,
  onSelectIncident,
  onTriggerCorrelation,
  isCorrelating,
  isLoading,
}) => {
  const [filterSeverity, setFilterSeverity] = useState<string>("");
  const [filterStatus, setFilterStatus] = useState<string>("");
  const [filterPriority, setFilterPriority] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [sortBy, setSortBy] = useState<"severity" | "risk_score" | "created_at" | "status">("severity");
  const [sortDir, setSortDir] = useState<"desc" | "asc">("desc");

  const SEV_ORDER: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  const STATUS_ORDER: Record<string, number> = { INVESTIGATING: 4, OPEN: 3, CONTAINED: 2, RESOLVED: 1, CLOSED: 0, FALSE_POSITIVE: 0 };

  const filteredIncidents = useMemo(() => {
    const filtered = incidents.filter((inc) => {
      if (filterSeverity && inc.severity !== filterSeverity) return false;
      if (filterStatus && inc.status !== filterStatus) return false;
      if (filterPriority && inc.priority !== filterPriority) return false;
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        const matchesTitle = inc.title.toLowerCase().includes(q);
        const matchesId = inc.incident_id.toLowerCase().includes(q);
        const matchesAsset = (inc.affected_assets || []).some((a) => a.toLowerCase().includes(q));
        const matchesUser = (inc.affected_users || []).some((u) => u.toLowerCase().includes(q));
        if (!matchesTitle && !matchesId && !matchesAsset && !matchesUser) return false;
      }
      return true;
    });

    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortBy === "severity") cmp = (SEV_ORDER[a.severity] || 0) - (SEV_ORDER[b.severity] || 0);
      else if (sortBy === "risk_score") cmp = a.risk_score - b.risk_score;
      else if (sortBy === "status") cmp = (STATUS_ORDER[a.status] || 0) - (STATUS_ORDER[b.status] || 0);
      else if (sortBy === "created_at") cmp = new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
      return sortDir === "desc" ? -cmp : cmp;
    });
  }, [incidents, filterSeverity, filterStatus, filterPriority, searchQuery, sortBy, sortDir]);

  return (
    <div className="p-6 space-y-4 max-w-7xl mx-auto">
      {/* Control Ribbon */}
      <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/80 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-purple-500/10 border border-purple-500/30 text-purple-400 rounded-lg">
            <FolderGit2 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100 font-mono">
              Correlated Security Incidents
            </h2>
            <p className="text-xs text-slate-400">
              Deterministic graph clustering spanning users, hosts, IPs, and MITRE techniques
            </p>
          </div>
        </div>

        {/* Action Trigger Button */}
        <div className="flex items-center gap-2.5">
          <button
            onClick={onTriggerCorrelation}
            disabled={isCorrelating}
            className="flex items-center gap-2 px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-mono font-semibold transition disabled:opacity-50 shadow-[0_0_15px_rgba(6,182,212,0.3)]"
          >
            <Zap className={`w-4 h-4 ${isCorrelating ? "animate-spin" : ""}`} />
            <span>{isCorrelating ? "Clustering Alerts..." : "Correlate Active Alerts"}</span>
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
        {/* Search */}
        <div className="relative">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search ID, title, asset, user..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-slate-200 placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
          />
        </div>

        {/* Severity */}
        <div>
          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:border-cyan-400 focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>

        {/* Status */}
        <div>
          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:border-cyan-400 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="CONTAINED">CONTAINED</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="CLOSED">CLOSED</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>
        </div>

        {/* Priority */}
        <div>
          <select
            value={filterPriority}
            onChange={(e) => setFilterPriority(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:border-cyan-400 focus:outline-none"
          >
            <option value="">All Priorities</option>
            <option value="P1">P1 (Critical Impact)</option>
            <option value="P2">P2 (High Impact)</option>
            <option value="P3">P3 (Medium Impact)</option>
            <option value="P4">P4 (Low Impact)</option>
          </select>
        </div>

        {/* Sort Controls */}
        <div className="flex items-center gap-2">
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as any)}
            className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:border-cyan-400 focus:outline-none text-xs font-mono"
          >
            <option value="severity">Sort: Severity</option>
            <option value="risk_score">Sort: Risk Score</option>
            <option value="created_at">Sort: Created At</option>
            <option value="status">Sort: Status</option>
          </select>
          <button
            onClick={() => setSortDir((d) => (d === "desc" ? "asc" : "desc"))}
            className="p-2 bg-slate-900 border border-slate-800 rounded-lg text-slate-400 hover:text-slate-200 hover:border-slate-700 transition shrink-0"
            title={`Sort ${sortDir === "desc" ? "ascending" : "descending"}`}
          >
            {sortDir === "desc" ? <ChevronDown className="w-4 h-4" /> : <ChevronUp className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Incidents High-Density Table */}
      <div className="glass-panel rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="bg-slate-950/80 text-slate-400 border-b border-slate-800 uppercase tracking-wider text-[11px]">
                <th className="py-3 px-4">Priority / Severity</th>
                <th className="py-3 px-4">Incident Dossier</th>
                <th className="py-3 px-4">Deterministic Risk</th>
                <th className="py-3 px-4">Blast Radius</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Verdict</th>
                <th className="py-3 px-4 text-right">Workspace</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredIncidents.map((inc) => {
                const sevColor =
                  inc.severity === "CRITICAL"
                    ? "text-red-400 bg-red-500/10 border-red-500/30"
                    : inc.severity === "HIGH"
                    ? "text-amber-400 bg-amber-500/10 border-amber-500/30"
                    : "text-cyan-400 bg-cyan-500/10 border-cyan-500/30";

                return (
                  <tr
                    key={inc.incident_id}
                    onClick={() => onSelectIncident(inc)}
                    className="hover:bg-slate-800/40 transition cursor-pointer"
                  >
                    {/* Priority & Severity */}
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-bold border border-slate-700 text-[10px]">
                          {inc.priority}
                        </span>
                        <span className={`px-2 py-0.5 rounded border font-bold text-[10px] ${sevColor}`}>
                          {inc.severity}
                        </span>
                      </div>
                    </td>

                    {/* Dossier */}
                    <td className="py-3 px-4 max-w-sm">
                      <div className="text-cyan-300 font-bold text-[11px]">{inc.incident_id}</div>
                      <div className="text-slate-200 font-medium truncate mt-0.5">{inc.title}</div>
                      <div className="text-[10px] text-slate-500 truncate mt-0.5">
                        {inc.summary || "No summary specified"}
                      </div>
                    </td>

                    {/* Risk Score */}
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <div className="w-14 bg-slate-800 h-2 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              inc.risk_score >= 80
                                ? "bg-red-500"
                                : inc.risk_score >= 60
                                ? "bg-amber-500"
                                : "bg-cyan-500"
                            }`}
                            style={{ width: `${Math.min(100, inc.risk_score)}%` }}
                          />
                        </div>
                        <span
                          className={`font-bold ${
                            inc.risk_score >= 80
                              ? "text-red-400"
                              : inc.risk_score >= 60
                              ? "text-amber-400"
                              : "text-cyan-400"
                          }`}
                        >
                          {inc.risk_score.toFixed(1)}
                        </span>
                      </div>
                      <span className="text-[10px] text-slate-500">Conf: {inc.confidence_score.toFixed(0)}%</span>
                    </td>

                    {/* Blast Radius */}
                    <td className="py-3 px-4 text-[11px] text-slate-300">
                      <div className="flex flex-wrap gap-1">
                        <span className="bg-slate-800 px-1.5 py-0.5 rounded text-[10px] text-slate-300">
                          Hosts: {(inc.affected_assets || []).length}
                        </span>
                        <span className="bg-slate-800 px-1.5 py-0.5 rounded text-[10px] text-slate-300">
                          Users: {(inc.affected_users || []).length}
                        </span>
                        <span className="bg-slate-800 px-1.5 py-0.5 rounded text-[10px] text-slate-300">
                          TTPs: {(inc.techniques || []).length}
                        </span>
                      </div>
                    </td>

                    {/* Status */}
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded font-semibold ${
                          inc.status === "OPEN"
                            ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                            : inc.status === "INVESTIGATING"
                            ? "bg-purple-500/20 text-purple-300 border border-purple-500/30"
                            : inc.status === "CONTAINED"
                            ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                            : inc.status === "RESOLVED"
                            ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
                            : "bg-slate-800 text-slate-400 border border-slate-700"
                        }`}
                      >
                        {inc.status}
                      </span>
                    </td>

                    {/* Verdict */}
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`text-[10px] px-1.5 py-0.5 rounded ${
                          inc.analyst_verdict === "TRUE_POSITIVE"
                            ? "bg-red-500/20 text-red-300"
                            : inc.analyst_verdict === "FALSE_POSITIVE"
                            ? "bg-slate-700 text-slate-400"
                            : "bg-slate-800/80 text-slate-400"
                        }`}
                      >
                        {inc.analyst_verdict || "UNDECIDED"}
                      </span>
                    </td>

                    {/* Actions */}
                    <td className="py-3 px-4 whitespace-nowrap text-right">
                      <span className="text-cyan-400 hover:text-cyan-300 text-xs font-mono font-semibold inline-flex items-center gap-1 group">
                        Open Workspace
                        <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition" />
                      </span>
                    </td>
                  </tr>
                );
              })}

              {filteredIncidents.length === 0 && !isLoading && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500 font-mono text-xs">
                    No incidents matched your query. Click &quot;Correlate Active Alerts&quot; to form new incidents.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
