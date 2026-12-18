"use client";

import React, { useState, useEffect } from "react";
import {
  Sparkles,
  Send,
  HelpCircle,
  ShieldCheck,
  Cpu,
  Layers,
  FileCheck2,
  AlertCircle,
  ExternalLink,
  ChevronRight,
  Database,
  History,
  BookOpen,
  ArrowUpRight,
  Search,
} from "lucide-react";
import { Incident, IncidentQAResponse, SimilarIncidentMatch } from "@/types";
import { ApiClient } from "@/lib/api";

interface AIInvestigationPanelProps {
  incident: Incident;
  isLoading: boolean;
}

const CANONICAL_QUESTIONS = [
  "Why is this incident high severity?",
  "What evidence supports this conclusion?",
  "What happened before this event?",
  "Which machines are affected?",
  "Which users are affected?",
  "Which MITRE techniques are involved?",
  "What should I investigate next?",
  "Show related incidents.",
];

export const AIInvestigationPanel: React.FC<AIInvestigationPanelProps> = ({
  incident,
  isLoading,
}) => {
  const [question, setQuestion] = useState<string>("");
  const [isAsking, setIsAsking] = useState<boolean>(false);
  const [qaHistory, setQaHistory] = useState<IncidentQAResponse[]>([]);
  const [error, setError] = useState<string | null>(null);

  // Institutional SOC Episodic Memory State
  const [precedentMatches, setPrecedentMatches] = useState<SimilarIncidentMatch[]>([]);
  const [precedentBriefing, setPrecedentBriefing] = useState<string>("");
  const [isLoadingMemory, setIsLoadingMemory] = useState<boolean>(false);
  const [memorySearchQuery, setMemorySearchQuery] = useState<string>("");

  useEffect(() => {
    const loadMemoryPrecedents = async () => {
      if (!incident?.incident_id) return;
      setIsLoadingMemory(true);
      try {
        const resp = await ApiClient.getSimilarIncidents(incident.incident_id);
        setPrecedentMatches(resp.matches || []);
        setPrecedentBriefing(resp.precedent_briefing || "");
      } catch (err) {
        console.warn("Could not load episodic precedents:", err);
      } finally {
        setIsLoadingMemory(false);
      }
    };
    loadMemoryPrecedents();
  }, [incident?.incident_id]);

  const handleSearchMemory = async () => {
    if (!memorySearchQuery.trim()) return;
    setIsLoadingMemory(true);
    try {
      const resp = await ApiClient.searchSimilarIncidents(memorySearchQuery);
      setPrecedentMatches(resp.matches || []);
      setPrecedentBriefing(resp.precedent_briefing || "");
    } catch (err: any) {
      setError(err.message || "Failed to search episodic memory.");
    } finally {
      setIsLoadingMemory(false);
    }
  };

  const handleAsk = async (queryText: string) => {
    if (!queryText.trim()) return;
    setIsAsking(true);
    setError(null);
    try {
      const resp = await ApiClient.askIncidentQA(incident.incident_id, queryText);
      setQaHistory((prev) => [resp, ...prev]);
      setQuestion("");
    } catch (err: any) {
      setError(err.message || "Failed to retrieve grounded answer from investigation service.");
    } finally {
      setIsAsking(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            Autonomous AI Investigation & Epistemic Grounded Q&A
          </h3>
          <p className="text-xs text-slate-400">
            Multi-agent reasoning strictly validated against real incident evidence (Zero Fabrication)
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <span className="flex items-center gap-1 text-emerald-400 bg-emerald-950/40 border border-emerald-800/40 px-2.5 py-1 rounded">
            <ShieldCheck className="w-3.5 h-3.5" />
            Zero-Hallucination Enforced
          </span>
        </div>
      </div>

      {/* Institutional SOC Memory (Episodic Case Precedents) */}
      <div className="glass-panel p-4 rounded-xl border border-cyan-500/30 bg-gradient-to-b from-cyan-950/20 to-slate-900/80 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/20 pb-2.5">
          <div className="flex items-center gap-2">
            <History className="w-4 h-4 text-cyan-400" />
            <span className="text-xs font-mono font-bold text-slate-100">
              Institutional SOC Memory · Historical Precedents ({precedentMatches.length})
            </span>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950/70 border border-cyan-700/50 text-cyan-300">
              Episodic RAG
            </span>
          </div>

          <div className="flex items-center gap-1.5 text-xs font-mono">
            <input
              type="text"
              placeholder="Search historical incidents..."
              value={memorySearchQuery}
              onChange={(e) => setMemorySearchQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") handleSearchMemory();
              }}
              className="bg-slate-950 border border-slate-700 px-2 py-1 rounded text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
            <button
              onClick={handleSearchMemory}
              disabled={isLoadingMemory}
              className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded border border-slate-700 text-[11px] flex items-center gap-1"
            >
              <Search className="w-3 h-3 text-cyan-400" />
              <span>Find</span>
            </button>
          </div>
        </div>

        {/* Precedent Briefing Alert */}
        {precedentBriefing && (
          <div className="p-2.5 rounded-lg bg-cyan-950/40 border border-cyan-800/40 text-xs font-mono text-cyan-200 flex items-start gap-2">
            <BookOpen className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <div className="leading-relaxed">
              <span className="font-semibold text-cyan-300">Case Similarity Synthesis: </span>
              {precedentBriefing}
            </div>
          </div>
        )}

        {/* Precedent Cards Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
          {precedentMatches.map((prec, idx) => (
            <div
              key={idx}
              className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 hover:border-cyan-500/40 transition space-y-2"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-bold text-xs text-cyan-300 flex items-center gap-1.5">
                  <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                  {prec.incident_id}
                </span>
                <span className="text-[11px] font-mono font-bold px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-700/50 text-emerald-400">
                  {prec.similarity_pct}% Similarity
                </span>
              </div>

              <div className="text-xs font-medium text-slate-200 line-clamp-1">{prec.title}</div>

              <div className="text-[11px] font-mono text-slate-400 bg-slate-900/70 p-2 rounded border border-slate-800/80 space-y-1">
                <div>
                  <span className="text-slate-500">Root Cause: </span>
                  <span className="text-slate-300">{prec.root_cause}</span>
                </div>
                <div>
                  <span className="text-emerald-500 font-semibold">Proven Mitigation: </span>
                  <span className="text-emerald-300">{prec.successful_mitigation}</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-1 pt-1 text-[10px] font-mono text-slate-500">
                <span>Resolved: {prec.resolution_date}</span>
                <div className="flex items-center gap-1">
                  {prec.mitre_techniques?.slice(0, 2).map((t, tIdx) => (
                    <span key={tIdx} className="bg-slate-900 text-slate-400 px-1.5 py-0.5 rounded border border-slate-800">
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Grounded Quick Prompt Buttons (All 8 User Canonical Questions) */}
      <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 space-y-2.5">
        <span className="text-xs font-mono font-semibold text-slate-400 block">
          Canonical Grounded Questions:
        </span>
        <div className="flex flex-wrap gap-2">
          {CANONICAL_QUESTIONS.map((q, idx) => (
            <button
              key={idx}
              onClick={() => handleAsk(q)}
              disabled={isAsking}
              className="text-xs font-mono px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-950/40 hover:text-cyan-300 hover:border-cyan-500/40 border border-slate-700 text-slate-300 transition text-left disabled:opacity-50 flex items-center gap-1.5"
            >
              <HelpCircle className="w-3 h-3 text-cyan-400 shrink-0" />
              <span>&ldquo;{q}&rdquo;</span>
            </button>
          ))}
        </div>
      </div>

      {/* Input Bar */}
      <div className="glass-panel p-3 rounded-xl border border-slate-800 bg-slate-900/80 flex items-center gap-2">
        <input
          type="text"
          placeholder="Ask a question grounded in incident evidence (e.g. 'Which machines are affected?')..."
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") handleAsk(question);
          }}
          disabled={isAsking}
          className="flex-1 bg-transparent px-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none"
        />
        <button
          onClick={() => handleAsk(question)}
          disabled={isAsking || !question.trim()}
          className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-semibold rounded-lg transition disabled:opacity-40 flex items-center gap-1.5 shadow-[0_0_12px_rgba(6,182,212,0.25)]"
        >
          {isAsking ? (
            <Sparkles className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <Send className="w-3.5 h-3.5" />
          )}
          <span>{isAsking ? "Evaluating..." : "Ask Agent"}</span>
        </button>
      </div>

      {error && (
        <div className="p-3 bg-red-950/40 border border-red-500/40 rounded-lg text-xs font-mono text-red-300 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Q&A Responses Stream */}
      <div className="space-y-4">
        {qaHistory.map((item, idx) => (
          <div
            key={idx}
            className="glass-panel p-5 rounded-xl border border-cyan-500/20 bg-slate-900/70 space-y-4 shadow-lg"
          >
            {/* Question Header */}
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2">
                <HelpCircle className="w-4 h-4 text-cyan-400" />
                <span className="text-xs font-mono font-bold text-slate-200">
                  {item.question}
                </span>
              </div>
              <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400">
                <span className="text-emerald-400 font-semibold">
                  Confidence: {(item.confidence * 100).toFixed(0)}%
                </span>
              </div>
            </div>

            {/* Grounded Answer Body */}
            <div className="text-xs text-slate-200 font-mono leading-relaxed whitespace-pre-wrap">
              {item.answer}
            </div>

            {/* Verified Citations Breakdown */}
            {item.grounded_evidence && item.grounded_evidence.length > 0 && (
              <div className="pt-3 border-t border-slate-800 space-y-2">
                <span className="text-[11px] font-mono font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                  <Database className="w-3 h-3 text-cyan-400" />
                  Verified Evidence Citations ({item.grounded_evidence.length}):
                </span>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {item.grounded_evidence.map((cit, cIdx) => (
                    <div
                      key={cIdx}
                      className="p-2 rounded bg-slate-950/80 border border-slate-800 text-[11px] font-mono space-y-1"
                    >
                      <div className="flex items-center justify-between">
                        <span className="px-1.5 py-0.2 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800/40 text-[10px] font-bold uppercase">
                          {cit.type}
                        </span>
                        <span className="text-slate-500 text-[10px]">{cit.reference}</span>
                      </div>
                      <div className="text-slate-200 font-semibold truncate">{cit.id}</div>
                      <div className="text-slate-400 text-[10px] line-clamp-2">
                        {cit.description}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Sources Trace */}
            {item.sources_used && item.sources_used.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono text-slate-500 pt-1">
                <span>Database Sources:</span>
                {item.sources_used.map((s, sIdx) => (
                  <span
                    key={sIdx}
                    className="bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800/80 text-slate-400"
                  >
                    {s}
                  </span>
                ))}
              </div>
            )}
          </div>
        ))}

        {qaHistory.length === 0 && (
          <div className="glass-panel p-8 text-center text-slate-500 font-mono text-xs rounded-xl border border-slate-800">
            Select one of the canonical questions above or enter a query to investigate evidence.
          </div>
        )}
      </div>
    </div>
  );
};
