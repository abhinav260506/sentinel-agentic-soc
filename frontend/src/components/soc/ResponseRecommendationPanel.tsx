"use client";

import React, { useState } from "react";
import {
  ShieldAlert,
  CheckCircle2,
  XCircle,
  Edit3,
  Flame,
  Zap,
  RotateCcw,
  KeyRound,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";
import { Incident, ResponseAction } from "@/types";
import { ApiClient } from "@/lib/api";

interface ResponseRecommendationPanelProps {
  incident: Incident;
  actions: ResponseAction[];
  onRefreshActions: () => Promise<void>;
  isLoading: boolean;
}

export const ResponseRecommendationPanel: React.FC<ResponseRecommendationPanelProps> = ({
  incident,
  actions,
  onRefreshActions,
  isLoading,
}) => {
  const [selectedAction, setSelectedAction] = useState<ResponseAction | null>(null);
  const [modalMode, setModalMode] = useState<"APPROVE" | "REJECT" | "MODIFY" | null>(null);
  const [decisionNotes, setDecisionNotes] = useState<string>("");
  const [modifiedTarget, setModifiedTarget] = useState<string>("");
  const [modifiedReason, setModifiedReason] = useState<string>("");
  const [isProcessing, setIsProcessing] = useState<boolean>(false);
  const [isGenerating, setIsGenerating] = useState<boolean>(false);
  const [notification, setNotification] = useState<{ type: "success" | "error"; text: string } | null>(
    null
  );

  const handleGenerateRecommendations = async () => {
    setIsGenerating(true);
    setNotification(null);
    try {
      await ApiClient.generateRecommendations(incident.incident_id);
      await onRefreshActions();
      setNotification({
        type: "success",
        text: "Policy-governed response recommendations generated successfully.",
      });
    } catch (err: any) {
      setNotification({ type: "error", text: err.message || "Failed to generate recommendations." });
    } finally {
      setIsGenerating(false);
    }
  };

  const handleOpenModal = (action: ResponseAction, mode: "APPROVE" | "REJECT" | "MODIFY") => {
    setSelectedAction(action);
    setModalMode(mode);
    setDecisionNotes("");
    setModifiedTarget(action.target);
    setModifiedReason(action.reason);
  };

  const handleExecuteDecision = async () => {
    if (!selectedAction || !modalMode) return;
    setIsProcessing(true);
    setNotification(null);
    try {
      await ApiClient.handleResponseDecision(
        selectedAction.action_id,
        modalMode,
        selectedAction.approval_token,
        decisionNotes,
        modalMode === "MODIFY" ? { target: modifiedTarget, reason: modifiedReason } : undefined
      );
      setNotification({
        type: "success",
        text: `Action ${selectedAction.action_id} ${
          modalMode === "APPROVE"
            ? "authorized and dispatched to response adapters"
            : modalMode === "REJECT"
            ? "rejected"
            : "modified and updated"
        }.`,
      });
      setModalMode(null);
      setSelectedAction(null);
      await onRefreshActions();
    } catch (err: any) {
      setNotification({ type: "error", text: err.message || "Action processing failed." });
    } finally {
      setIsProcessing(false);
    }
  };

  const handleRollback = async (action: ResponseAction) => {
    setIsProcessing(true);
    setNotification(null);
    try {
      await ApiClient.rollbackResponseAction(action.action_id);
      setNotification({
        type: "success",
        text: `Compensating rollback executed for action ${action.action_id}.`,
      });
      await onRefreshActions();
    } catch (err: any) {
      setNotification({ type: "error", text: err.message || "Rollback failed." });
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Generate Button */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <Zap className="w-4 h-4 text-cyan-400" />
            Policy-Governed Response Recommendations & Containment
          </h3>
          <p className="text-xs text-slate-400">
            Autonomous agent proposes containment; Zero-Trust policy governs; Human analyst authorizes
          </p>
        </div>

        <button
          onClick={handleGenerateRecommendations}
          disabled={isGenerating}
          className="flex items-center gap-2 px-3 py-1.5 bg-purple-600/30 hover:bg-purple-600/50 text-purple-200 border border-purple-500/40 rounded-lg text-xs font-mono font-semibold transition disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isGenerating ? "animate-spin" : ""}`} />
          <span>{isGenerating ? "Generating..." : "Generate AI Recommendations"}</span>
        </button>
      </div>

      {notification && (
        <div
          className={`p-3 rounded-lg border text-xs font-mono flex items-center gap-2 ${
            notification.type === "success"
              ? "bg-emerald-950/40 border-emerald-500/40 text-emerald-300"
              : "bg-red-950/40 border-red-500/40 text-red-300"
          }`}
        >
          {notification.type === "success" ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0" />
          )}
          <span>{notification.text}</span>
        </div>
      )}

      {/* Response Action Cards */}
      <div className="space-y-4">
        {actions.map((act) => {
          const isPending = act.status === "PENDING_APPROVAL" || act.status === "PROPOSED";
          const isExecuted = act.status === "EXECUTED";

          return (
            <div
              key={act.action_id}
              className="glass-panel p-5 rounded-xl border border-slate-800 bg-slate-900/70 space-y-3.5 hover:border-cyan-500/30 transition shadow-lg"
            >
              {/* Card Top Ribbon */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-cyan-300">{act.action_id}</span>
                  <span className="text-xs font-mono font-bold bg-slate-800 px-2 py-0.5 rounded text-slate-200 border border-slate-700">
                    {act.action_type}
                  </span>
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold ${
                      act.status === "EXECUTED"
                        ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
                        : act.status === "PENDING_APPROVAL"
                        ? "bg-amber-500/20 text-amber-300 border border-amber-500/30 animate-pulse"
                        : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    {act.status}
                  </span>
                </div>

                {/* Expected Impact & Approval Badge */}
                <div className="flex items-center gap-2 text-xs font-mono">
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      act.expected_impact === "CRITICAL" || act.expected_impact === "HIGH"
                        ? "bg-red-500/20 text-red-300 border border-red-500/30"
                        : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    Impact: {act.expected_impact}
                  </span>
                  <span className="bg-purple-950/60 text-purple-300 border border-purple-800/40 px-2 py-0.5 rounded text-[10px] font-bold">
                    {act.requires_approval ? "Mandatory Human Approval" : "Autonomous Allowed"}
                  </span>
                </div>
              </div>

              {/* Action Body */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                <div className="bg-slate-950/80 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block text-[10px]">Target Entity:</span>
                  <span className="text-emerald-400 font-bold text-sm break-all">{act.target}</span>
                </div>
                <div className="bg-slate-950/80 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block text-[10px]">Justification & Reason:</span>
                  <span className="text-slate-200">{act.reason}</span>
                </div>
              </div>

              {/* Confidence & Risk Score Meters */}
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs font-mono pt-1">
                <div>
                  <span className="text-slate-500 block text-[10px]">Recommendation Confidence:</span>
                  <span className="text-cyan-300 font-bold">{(act.confidence * 100).toFixed(0)}%</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Incident Risk Score:</span>
                  <span className="text-red-400 font-bold">{act.risk_score.toFixed(1)}/100</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Cryptographic Token:</span>
                  <span className="text-slate-400 font-mono text-[10px]">
                    {act.approval_token ? "Signed & Ready" : "Consumed / None"}
                  </span>
                </div>
              </div>

              {/* Action Buttons: Approve, Reject, Modify */}
              <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  {isPending && (
                    <>
                      <button
                        onClick={() => handleOpenModal(act, "APPROVE")}
                        className="px-4 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-xs font-mono font-bold transition flex items-center gap-1.5 shadow-[0_0_10px_rgba(16,185,129,0.3)]"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Approve</span>
                      </button>
                      <button
                        onClick={() => handleOpenModal(act, "REJECT")}
                        className="px-3.5 py-1.5 bg-red-600/30 hover:bg-red-600/50 text-red-200 border border-red-500/40 rounded text-xs font-mono font-semibold transition flex items-center gap-1.5"
                      >
                        <XCircle className="w-3.5 h-3.5" />
                        <span>Reject</span>
                      </button>
                      <button
                        onClick={() => handleOpenModal(act, "MODIFY")}
                        className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded text-xs font-mono font-semibold transition flex items-center gap-1.5"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                        <span>Modify</span>
                      </button>
                    </>
                  )}

                  {isExecuted && act.reversibility === "REVERSIBLE" && (
                    <button
                      onClick={() => handleRollback(act)}
                      disabled={isProcessing}
                      className="px-3 py-1.5 bg-amber-600/20 hover:bg-amber-600/40 text-amber-300 border border-amber-500/40 rounded text-xs font-mono transition flex items-center gap-1.5"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      <span>Rollback Containment</span>
                    </button>
                  )}
                </div>

                <span className="text-[11px] font-mono text-slate-500">
                  Proposed: {new Date(act.created_at).toLocaleTimeString()}
                </span>
              </div>
            </div>
          );
        })}

        {actions.length === 0 && !isLoading && (
          <div className="glass-panel p-10 text-center text-slate-500 font-mono text-xs rounded-xl border border-slate-800 space-y-2">
            <p>No response recommendations currently registered for this incident.</p>
            <p className="text-slate-400">
              Click &quot;Generate AI Recommendations&quot; above to calculate containment steps.
            </p>
          </div>
        )}
      </div>

      {/* Decision Modal (Approve / Reject / Modify) */}
      {modalMode && selectedAction && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0a0f1d] border border-slate-700 rounded-xl p-6 max-w-lg w-full space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h4 className="text-base font-bold font-mono text-slate-100 flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                <span>
                  {modalMode === "APPROVE"
                    ? "Authorize Response Action"
                    : modalMode === "REJECT"
                    ? "Reject Containment Proposal"
                    : "Modify Action Parameters"}
                </span>
              </h4>
              <button
                onClick={() => setModalMode(null)}
                className="text-slate-400 hover:text-slate-200"
              >
                ✕
              </button>
            </div>

            <div className="text-xs font-mono space-y-3">
              <div className="bg-slate-950 p-2.5 rounded border border-slate-800">
                <span className="text-slate-500 block text-[10px]">Action Type:</span>
                <span className="text-cyan-300 font-bold">{selectedAction.action_type}</span>
              </div>

              {modalMode === "MODIFY" ? (
                <>
                  <div>
                    <label className="text-slate-400 block mb-1">Target Entity:</label>
                    <input
                      type="text"
                      value={modifiedTarget}
                      onChange={(e) => setModifiedTarget(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-200 focus:border-cyan-400 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="text-slate-400 block mb-1">Reason / Justification:</label>
                    <input
                      type="text"
                      value={modifiedReason}
                      onChange={(e) => setModifiedReason(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-slate-200 focus:border-cyan-400 focus:outline-none"
                    />
                  </div>
                </>
              ) : (
                <div className="bg-slate-950 p-2.5 rounded border border-slate-800">
                  <span className="text-slate-500 block text-[10px]">Target Entity:</span>
                  <span className="text-emerald-400 font-bold">{selectedAction.target}</span>
                </div>
              )}

              <div>
                <label className="text-slate-400 block mb-1">Analyst Notes & Audit Rationale:</label>
                <textarea
                  rows={3}
                  value={decisionNotes}
                  onChange={(e) => setDecisionNotes(e.target.value)}
                  placeholder="Mandatory analyst sign-off rationale for cryptographic audit trail..."
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200 placeholder-slate-600 focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setModalMode(null)}
                className="px-3.5 py-1.5 bg-slate-800 text-slate-300 rounded text-xs font-mono hover:bg-slate-700 transition"
              >
                Cancel
              </button>
              <button
                onClick={handleExecuteDecision}
                disabled={isProcessing}
                className={`px-4 py-1.5 rounded text-xs font-mono font-bold text-white transition disabled:opacity-50 ${
                  modalMode === "APPROVE"
                    ? "bg-emerald-600 hover:bg-emerald-500 shadow-[0_0_12px_rgba(16,185,129,0.3)]"
                    : modalMode === "REJECT"
                    ? "bg-red-600 hover:bg-red-500"
                    : "bg-cyan-600 hover:bg-cyan-500"
                }`}
              >
                {isProcessing ? "Processing..." : `Confirm ${modalMode}`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
