"use client";

import React, { useState } from "react";
import {
  Filter,
  Search,
  CheckCircle2,
  XCircle,
  AlertCircle,
  ExternalLink,
  Copy,
  Check,
  ChevronDown,
  RotateCcw,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { Alert, AlertFilterState } from "@/types";

interface AlertQueueTableProps {
  alerts: Alert[];
  filters: AlertFilterState;
  onFilterChange: (filters: AlertFilterState) => void;
  onStatusUpdate: (alertId: string, status: string, reason?: string) => Promise<void>;
  isLoading: boolean;
}

export const AlertQueueTable: React.FC<AlertQueueTableProps> = ({
  alerts,
  filters,
  onFilterChange,
  onStatusUpdate,
  isLoading,
}) => {
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [copied, setCopied] = useState(false);
  const [showFilters, setShowFilters] = useState(true);

  const handleCopyJson = (obj: any) => {
    navigator.clipboard.writeText(JSON.stringify(obj, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleResetFilters = () => {
    onFilterChange({});
  };

  return (
    <div className="p-6 space-y-4 max-w-7xl mx-auto">
      {/* Top Filter Bar Controls */}
      <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/80 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Filter className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-mono font-semibold text-slate-200">
              Multi-Dimensional Alert Queue Filter
            </h3>
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">
              {alerts.length} Matched
            </span>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setShowFilters(!showFilters)}
              className="text-xs font-mono px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 flex items-center gap-1.5 transition"
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span>{showFilters ? "Collapse Filters" : "Expand Filters"}</span>
            </button>
            <button
              onClick={handleResetFilters}
              className="text-xs font-mono px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 flex items-center gap-1.5 transition"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset</span>
            </button>
          </div>
        </div>

        {/* 9 Multi-Dimensional Filters */}
        {showFilters && (
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-2.5 pt-2 border-t border-slate-800 text-xs font-mono">
            {/* 1. Severity */}
            <div>
              <label className="text-slate-400 block mb-1">Severity</label>
              <select
                value={filters.severity || ""}
                onChange={(e) => onFilterChange({ ...filters, severity: e.target.value || undefined })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 focus:border-cyan-400 focus:outline-none"
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFORMATIONAL">INFORMATIONAL</option>
              </select>
            </div>

            {/* 2. Status */}
            <div>
              <label className="text-slate-400 block mb-1">Status</label>
              <select
                value={filters.status || ""}
                onChange={(e) => onFilterChange({ ...filters, status: e.target.value || undefined })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 focus:border-cyan-400 focus:outline-none"
              >
                <option value="">All Statuses</option>
                <option value="NEW">NEW</option>
                <option value="TRIAGING">TRIAGING</option>
                <option value="INVESTIGATING">INVESTIGATING</option>
                <option value="ESCALATED">ESCALATED</option>
                <option value="CONFIRMED">CONFIRMED</option>
                <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                <option value="RESOLVED">RESOLVED</option>
                <option value="CLOSED">CLOSED</option>
              </select>
            </div>

            {/* 3. Source */}
            <div>
              <label className="text-slate-400 block mb-1">Source Layer</label>
              <select
                value={filters.source || ""}
                onChange={(e) => onFilterChange({ ...filters, source: e.target.value || undefined })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 focus:border-cyan-400 focus:outline-none"
              >
                <option value="">All Sources</option>
                <option value="deterministic_rule">Deterministic Rules</option>
                <option value="ioc_match">IOC Engine</option>
                <option value="behavioral_sequence">Behavioral Engine</option>
                <option value="ml_anomaly">ML Anomaly (iForest)</option>
              </select>
            </div>

            {/* 4. Host Filter */}
            <div>
              <label className="text-slate-400 block mb-1">Host / Endpoint</label>
              <input
                type="text"
                placeholder="e.g. WKSTN-02, DC-01"
                value={filters.host || ""}
                onChange={(e) => onFilterChange({ ...filters, host: e.target.value || undefined })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 placeholder-slate-600 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            {/* 5. User Filter */}
            <div>
              <label className="text-slate-400 block mb-1">Affected User</label>
              <input
                type="text"
                placeholder="e.g. alice, svc_backup"
                value={filters.user || ""}
                onChange={(e) => onFilterChange({ ...filters, user: e.target.value || undefined })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 placeholder-slate-600 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            {/* 6. Detection Type / Rule */}
            <div>
              <label className="text-slate-400 block mb-1">Detection Rule</label>
              <input
                type="text"
                placeholder="e.g. POWERSHELL, LSASS"
                value={filters.detection_rule || filters.detection_type || ""}
                onChange={(e) =>
                  onFilterChange({
                    ...filters,
                    detection_rule: e.target.value || undefined,
                    detection_type: e.target.value || undefined,
                  })
                }
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 placeholder-slate-600 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            {/* 7. MITRE Technique */}
            <div>
              <label className="text-slate-400 block mb-1">MITRE Technique</label>
              <input
                type="text"
                placeholder="e.g. T1059.001, T1003"
                value={filters.mitre_technique || ""}
                onChange={(e) => onFilterChange({ ...filters, mitre_technique: e.target.value || undefined })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 placeholder-slate-600 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            {/* 8. Min Confidence */}
            <div>
              <label className="text-slate-400 block mb-1">
                Min Confidence: {filters.min_confidence ?? 0}%
              </label>
              <input
                type="range"
                min="0"
                max="100"
                step="5"
                value={filters.min_confidence ?? 0}
                onChange={(e) =>
                  onFilterChange({
                    ...filters,
                    min_confidence: parseInt(e.target.value) || undefined,
                  })
                }
                className="w-full accent-cyan-400 cursor-pointer"
              />
            </div>

            {/* 9. Time Range */}
            <div>
              <label className="text-slate-400 block mb-1">Time Range</label>
              <select
                value={filters.time_range || "all"}
                onChange={(e) => onFilterChange({ ...filters, time_range: e.target.value })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 focus:border-cyan-400 focus:outline-none"
              >
                <option value="all">All Time</option>
                <option value="1h">Last 1 Hour</option>
                <option value="6h">Last 6 Hours</option>
                <option value="24h">Last 24 Hours</option>
                <option value="7d">Last 7 Days</option>
              </select>
            </div>
          </div>
        )}
      </div>

      {/* Alert High-Density Table */}
      <div className="glass-panel rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="bg-slate-950/80 text-slate-400 border-b border-slate-800 uppercase tracking-wider text-[11px]">
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Alert ID & Title</th>
                <th className="py-3 px-4">Detection Rule</th>
                <th className="py-3 px-4">Target Entity</th>
                <th className="py-3 px-4">Confidence</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {alerts.map((a) => {
                const sevColor =
                  a.severity === "CRITICAL"
                    ? "text-red-400 bg-red-500/10 border-red-500/30"
                    : a.severity === "HIGH"
                    ? "text-amber-400 bg-amber-500/10 border-amber-500/30"
                    : a.severity === "MEDIUM"
                    ? "text-cyan-400 bg-cyan-500/10 border-cyan-500/30"
                    : "text-slate-400 bg-slate-500/10 border-slate-500/30";

                return (
                  <tr
                    key={a.alert_id}
                    className="hover:bg-slate-800/40 transition cursor-pointer"
                    onClick={() => setSelectedAlert(a)}
                  >
                    {/* Severity */}
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${sevColor}`}>
                        {a.severity}
                      </span>
                    </td>

                    {/* Title */}
                    <td className="py-2.5 px-4 max-w-xs truncate">
                      <div className="text-slate-200 font-medium truncate">{a.title}</div>
                      <div className="text-[10px] text-slate-500 truncate">{a.alert_id}</div>
                    </td>

                    {/* Rule */}
                    <td className="py-2.5 px-4 whitespace-nowrap text-slate-300">
                      <span className="text-cyan-300 bg-cyan-950/40 px-1.5 py-0.5 rounded border border-cyan-800/40 text-[11px]">
                        {a.detection_rule || a.source_rule || a.source}
                      </span>
                    </td>

                    {/* Entity */}
                    <td className="py-2.5 px-4 whitespace-nowrap text-slate-300">
                      {a.entity_id ||
                        (a.entities?.hosts && a.entities.hosts[0]) ||
                        (a.entities?.users && a.entities.users[0]) ||
                        "—"}
                    </td>

                    {/* Confidence */}
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <div className="w-12 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              a.confidence >= 80
                                ? "bg-red-400"
                                : a.confidence >= 60
                                ? "bg-amber-400"
                                : "bg-cyan-400"
                            }`}
                            style={{ width: `${a.confidence}%` }}
                          />
                        </div>
                        <span className="text-slate-400 text-[11px]">{a.confidence}%</span>
                      </div>
                    </td>

                    {/* Status */}
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded font-semibold ${
                          a.status === "NEW"
                            ? "bg-cyan-500/20 text-cyan-300"
                            : a.status === "INVESTIGATING"
                            ? "bg-purple-500/20 text-purple-300"
                            : a.status === "RESOLVED"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : a.status === "FALSE_POSITIVE"
                            ? "bg-slate-700 text-slate-400"
                            : "bg-amber-500/20 text-amber-300"
                        }`}
                      >
                        {a.status}
                      </span>
                    </td>

                    {/* Timestamp */}
                    <td className="py-2.5 px-4 whitespace-nowrap text-slate-400 text-[11px]">
                      {a.timestamp
                        ? new Date(a.timestamp).toLocaleTimeString()
                        : new Date(a.created_at).toLocaleTimeString()}
                    </td>

                    {/* Quick Actions */}
                    <td
                      className="py-2.5 px-4 whitespace-nowrap text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="flex items-center justify-end gap-1.5">
                        {a.status === "NEW" && (
                          <button
                            onClick={() => onStatusUpdate(a.alert_id, "TRIAGING")}
                            className="px-2 py-1 bg-cyan-600/30 hover:bg-cyan-600/50 text-cyan-300 rounded text-[10px] transition"
                            title="Mark as Triaging"
                          >
                            Triage
                          </button>
                        )}
                        {a.status !== "FALSE_POSITIVE" && (
                          <button
                            onClick={() => onStatusUpdate(a.alert_id, "FALSE_POSITIVE", "Analyst marked FP")}
                            className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-400 rounded text-[10px] transition"
                            title="Mark as False Positive"
                          >
                            FP
                          </button>
                        )}
                        <button
                          onClick={() => setSelectedAlert(a)}
                          className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] transition"
                        >
                          Details
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}

              {alerts.length === 0 && !isLoading && (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-500 font-mono text-xs">
                    No alerts matched your active filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Forensic Evidence Slide-Out Drawer */}
      {selectedAlert && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex justify-end">
          <div className="w-full max-w-2xl bg-[#0a0f1d] border-l border-slate-800 h-full overflow-y-auto p-6 space-y-6 flex flex-col justify-between shadow-2xl">
            <div className="space-y-4">
              {/* Drawer Header */}
              <div className="flex items-start justify-between border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-bold text-cyan-400">
                      {selectedAlert.alert_id}
                    </span>
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold ${
                        selectedAlert.severity === "CRITICAL"
                          ? "bg-red-500/20 text-red-300 border border-red-500/30"
                          : selectedAlert.severity === "HIGH"
                          ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                          : "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                      }`}
                    >
                      {selectedAlert.severity}
                    </span>
                  </div>
                  <h3 className="text-base font-semibold text-slate-100 mt-1">
                    {selectedAlert.title}
                  </h3>
                </div>

                <button
                  onClick={() => setSelectedAlert(null)}
                  className="p-1 rounded-md text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Alert Meta Attributes */}
              <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block">Detection Rule:</span>
                  <span className="text-cyan-300 font-semibold">{selectedAlert.detection_rule}</span>
                </div>
                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block">Detection Source:</span>
                  <span className="text-slate-200">{selectedAlert.source}</span>
                </div>
                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block">Confidence Score:</span>
                  <span className="text-slate-200 font-semibold">{selectedAlert.confidence}%</span>
                </div>
                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block">Status:</span>
                  <span className="text-purple-300 font-semibold">{selectedAlert.status}</span>
                </div>
              </div>

              {/* Description */}
              {selectedAlert.description && (
                <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800 text-xs text-slate-300">
                  <span className="text-slate-400 font-mono block mb-1 font-semibold">
                    Description:
                  </span>
                  <p>{selectedAlert.description}</p>
                </div>
              )}

              {/* Forensic Evidence Payload */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-semibold text-slate-300">
                    Forensic Evidence & Matched Telemetry
                  </span>
                  <button
                    onClick={() => handleCopyJson(selectedAlert)}
                    className="flex items-center gap-1 text-[11px] font-mono text-cyan-400 hover:text-cyan-300 transition"
                  >
                    {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied ? "Copied" : "Copy Raw JSON"}</span>
                  </button>
                </div>

                <div className="bg-black/80 rounded-lg p-3.5 border border-slate-800 font-mono text-[11px] text-emerald-400 overflow-x-auto max-h-72">
                  <pre>{JSON.stringify(selectedAlert.evidence || {}, null, 2)}</pre>
                </div>
              </div>
            </div>

            {/* Actions Footer */}
            <div className="pt-4 border-t border-slate-800 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <button
                  onClick={async () => {
                    await onStatusUpdate(selectedAlert.alert_id, "CONFIRMED");
                    setSelectedAlert({ ...selectedAlert, status: "CONFIRMED" });
                  }}
                  className="px-3 py-1.5 bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 rounded text-xs font-mono hover:bg-emerald-600/30 transition"
                >
                  Confirm TP
                </button>
                <button
                  onClick={async () => {
                    await onStatusUpdate(selectedAlert.alert_id, "FALSE_POSITIVE");
                    setSelectedAlert({ ...selectedAlert, status: "FALSE_POSITIVE" });
                  }}
                  className="px-3 py-1.5 bg-slate-800 border border-slate-700 text-slate-300 rounded text-xs font-mono hover:bg-slate-700 transition"
                >
                  Mark FP
                </button>
                <button
                  onClick={async () => {
                    await onStatusUpdate(selectedAlert.alert_id, "RESOLVED");
                    setSelectedAlert({ ...selectedAlert, status: "RESOLVED" });
                  }}
                  className="px-3 py-1.5 bg-cyan-600/20 border border-cyan-500/40 text-cyan-300 rounded text-xs font-mono hover:bg-cyan-600/30 transition"
                >
                  Resolve
                </button>
              </div>

              <button
                onClick={() => setSelectedAlert(null)}
                className="px-4 py-1.5 bg-slate-800 text-slate-300 rounded text-xs font-mono hover:bg-slate-700 transition"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
