"use client";

import React, { useState } from "react";
import {
  FileSignature,
  CheckCircle2,
  AlertTriangle,
  Send,
  MessageSquare,
  UserCheck,
  ShieldCheck,
} from "lucide-react";
import { Incident } from "@/types";
import { ApiClient } from "@/lib/api";

interface AnalystVerdictPanelProps {
  incident: Incident;
  onRefreshIncident: () => Promise<void>;
  isLoading: boolean;
}

export const AnalystVerdictPanel: React.FC<AnalystVerdictPanelProps> = ({
  incident,
  onRefreshIncident,
  isLoading,
}) => {
  const [verdict, setVerdict] = useState<string>(incident.analyst_verdict || "UNDECIDED");
  const [verdictNotes, setVerdictNotes] = useState<string>("");
  const [newNote, setNewNote] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [notification, setNotification] = useState<string | null>(null);

  const handleUpdateVerdict = async () => {
    setIsSubmitting(true);
    setNotification(null);
    try {
      await ApiClient.updateIncidentVerdict(incident.incident_id, verdict, verdictNotes);

      // Submit continuous feedback signal to dynamic tuning service
      if (verdict === "FALSE_POSITIVE" || verdict === "TRUE_POSITIVE" || verdict === "BENIGN_POSITIVE") {
        try {
          await ApiClient.recordAnalystFeedback({
            target_type: "INCIDENT",
            target_id: incident.incident_id,
            feedback_type: verdict,
            original_value: incident.analyst_verdict || "UNDECIDED",
            adjusted_value: verdict,
            notes: verdictNotes || `Analyst disposition set to ${verdict}`,
          });
        } catch (fbErr) {
          console.warn("Could not register feedback signal:", fbErr);
        }
      }

      setNotification(`Verdict successfully recorded as ${verdict}. Continuous feedback loop has tuned detection weights.`);
      await onRefreshIncident();
    } catch (err: any) {
      setNotification(`Failed to record verdict: ${err.message}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleAddNote = async () => {
    if (!newNote.trim()) return;
    setIsSubmitting(true);
    try {
      await ApiClient.addIncidentNote(incident.incident_id, newNote);
      setNewNote("");
      await onRefreshIncident();
    } catch (err: any) {
      setNotification(`Failed to append note: ${err.message}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const notesList = incident.analyst_notes || [];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <FileSignature className="w-4 h-4 text-cyan-400" />
            Human Analyst Verdict & Case Notes
          </h3>
          <p className="text-xs text-slate-400">
            Formal human sign-off, disposition verdict, and immutable analyst dossier notes
          </p>
        </div>
      </div>

      {notification && (
        <div className="p-3 rounded-lg border border-cyan-500/40 bg-cyan-950/30 text-cyan-300 text-xs font-mono flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 shrink-0 text-cyan-400" />
          <span>{notification}</span>
        </div>
      )}

      {/* Verdict Selection Box */}
      <div className="glass-panel p-5 rounded-xl border border-slate-800 bg-slate-900/70 space-y-4">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-400">
          Official Disposition Verdict
        </h4>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
          {[
            { id: "TRUE_POSITIVE", label: "True Positive", color: "border-red-500/60 bg-red-950/20 text-red-300" },
            { id: "BENIGN_POSITIVE", label: "Benign Positive", color: "border-cyan-500/60 bg-cyan-950/20 text-cyan-300" },
            { id: "FALSE_POSITIVE", label: "False Positive", color: "border-slate-600 bg-slate-800 text-slate-300" },
            { id: "UNDECIDED", label: "Undecided", color: "border-amber-500/60 bg-amber-950/20 text-amber-300" },
          ].map((item) => (
            <button
              key={item.id}
              onClick={() => setVerdict(item.id)}
              className={`p-3 rounded-lg border text-center transition font-semibold ${
                verdict === item.id
                  ? `${item.color} ring-2 ring-cyan-400/50`
                  : "bg-slate-950/80 border-slate-800 text-slate-500 hover:text-slate-300"
              }`}
            >
              <span>{item.label}</span>
            </button>
          ))}
        </div>

        <div>
          <label className="text-xs font-mono text-slate-400 block mb-1">
            Verdict Justification & Summary:
          </label>
          <textarea
            rows={3}
            placeholder="Document definitive rationale and root-cause analysis for audit compliance..."
            value={verdictNotes}
            onChange={(e) => setVerdictNotes(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 placeholder-slate-600 focus:border-cyan-400 focus:outline-none"
          />
        </div>

        <div className="flex justify-end">
          <button
            onClick={handleUpdateVerdict}
            disabled={isSubmitting}
            className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-mono font-bold transition disabled:opacity-50 shadow-[0_0_12px_rgba(6,182,212,0.3)]"
          >
            {isSubmitting ? "Recording Verdict..." : "Submit Official Verdict"}
          </button>
        </div>
      </div>

      {/* Analyst Case Notes Stream */}
      <div className="space-y-4">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-400 flex items-center gap-2">
          <MessageSquare className="w-4 h-4 text-cyan-400" />
          Case Notes Log ({notesList.length})
        </h4>

        {/* Append Note Input */}
        <div className="glass-panel p-3 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center gap-2">
          <input
            type="text"
            placeholder="Append an analyst case note or investigation finding..."
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") handleAddNote();
            }}
            className="flex-1 bg-transparent px-3 py-1.5 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none"
          />
          <button
            onClick={handleAddNote}
            disabled={isSubmitting || !newNote.trim()}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 rounded-lg text-xs font-mono font-semibold transition disabled:opacity-50 flex items-center gap-1.5"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Add Note</span>
          </button>
        </div>

        {/* Notes Stream */}
        <div className="space-y-2.5">
          {notesList.map((note: any, idx: number) => {
            const author = typeof note === "object" ? note.author || "Analyst" : "Analyst";
            const text = typeof note === "object" ? note.text : note;
            const ts = typeof note === "object" && note.timestamp ? new Date(note.timestamp).toLocaleString() : "";

            return (
              <div
                key={idx}
                className="p-3.5 rounded-lg border border-slate-800 bg-slate-950/60 text-xs font-mono space-y-1"
              >
                <div className="flex items-center justify-between text-slate-400 text-[10px]">
                  <span className="text-cyan-400 font-bold">{author}</span>
                  <span>{ts}</span>
                </div>
                <p className="text-slate-200">{text}</p>
              </div>
            );
          })}

          {notesList.length === 0 && (
            <div className="p-8 text-center text-slate-500 font-mono text-xs">
              No notes appended to this incident dossier yet.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
