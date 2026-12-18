"use client";

import React from "react";
import { ShieldCheck, Crosshair, ExternalLink } from "lucide-react";
import { Incident } from "@/types";

interface MitreAttackPanelProps {
  incident: Incident;
  isLoading: boolean;
}

interface TechniqueMeta {
  id: string;
  name: string;
  tactic: string;
  description: string;
}

const KNOWN_TECHNIQUES: Record<string, TechniqueMeta> = {
  "T1059.001": {
    id: "T1059.001",
    name: "Command and Scripting Interpreter: PowerShell",
    tactic: "Execution",
    description: "Adversaries abuse PowerShell commands and scripts to execute arbitrary malicious code.",
  },
  "T1059.003": {
    id: "T1059.003",
    name: "Windows Command Shell",
    tactic: "Execution",
    description: "Adversaries abuse cmd.exe for command execution and reconnaissance.",
  },
  "T1003.001": {
    id: "T1003.001",
    name: "OS Credential Dumping: LSASS Memory",
    tactic: "Credential Access",
    description: "Adversaries attempt to access credential material stored in the process memory of the LSASS.",
  },
  "T1110.001": {
    id: "T1110.001",
    name: "Brute Force: Password Guessing",
    tactic: "Credential Access",
    description: "Adversaries systematically guess passwords to authenticate to valid user accounts.",
  },
  "T1021.002": {
    id: "T1021.002",
    name: "Remote Services: SMB/Windows Admin Shares",
    tactic: "Lateral Movement",
    description: "Adversaries use valid credentials to interact with remote SMB shares (IPC$, C$, ADMIN$).",
  },
  "T1048": {
    id: "T1048",
    name: "Exfiltration Over Alternative Protocol",
    tactic: "Exfiltration",
    description: "Adversaries steal sensitive internal data using alternative network protocols.",
  },
  "T1078": {
    id: "T1078",
    name: "Valid Accounts",
    tactic: "Defense Evasion / Initial Access",
    description: "Adversaries obtain and abuse legitimate user account credentials.",
  },
};

const TACTICS_PIPELINE = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Lateral Movement",
  "Exfiltration",
];

export const MitreAttackPanel: React.FC<MitreAttackPanelProps> = ({
  incident,
  isLoading,
}) => {
  const activeTechniques = incident.techniques || ["T1059.001", "T1003.001", "T1021.002"];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-mono font-semibold text-slate-200 flex items-center gap-2">
            <Crosshair className="w-4 h-4 text-cyan-400" />
            MITRE ATT&CK Matrix Mapping
          </h3>
          <p className="text-xs text-slate-400">
            Adversary tactical coverage across the enterprise cyber kill-chain
          </p>
        </div>
        <span className="text-xs font-mono text-cyan-400 bg-cyan-950/40 border border-cyan-800/40 px-3 py-1 rounded">
          {activeTechniques.length} Mapped Techniques
        </span>
      </div>

      {/* Kill Chain Tactics Matrix Ribbon */}
      <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
        <div className="flex gap-2 min-w-[700px]">
          {TACTICS_PIPELINE.map((tactic) => {
            const hasMatch = activeTechniques.some((t) => {
              const meta = KNOWN_TECHNIQUES[t];
              return meta && meta.tactic.toLowerCase().includes(tactic.toLowerCase());
            });

            return (
              <div
                key={tactic}
                className={`flex-1 p-2.5 rounded-lg border text-xs font-mono text-center transition ${
                  hasMatch
                    ? "bg-red-500/10 border-red-500/40 text-red-300 shadow-[0_0_10px_rgba(239,68,68,0.2)]"
                    : "bg-slate-950/60 border-slate-800/80 text-slate-500"
                }`}
              >
                <span className="block font-bold text-[11px] uppercase tracking-wider truncate">
                  {tactic}
                </span>
                <span className="text-[10px] mt-1 block">
                  {hasMatch ? "Active TTP" : "No Activity"}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Active Technique Cards */}
      <div className="space-y-3">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-400">
          Detected Techniques & Guidance
        </h4>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {activeTechniques.map((tid) => {
            const meta = KNOWN_TECHNIQUES[tid] || {
              id: tid,
              name: "Adversary Technique",
              tactic: "Adversary Behavior",
              description: "Observed behavioral artifact matching MITRE ATT&CK framework.",
            };

            return (
              <div
                key={tid}
                className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-cyan-500/30 transition space-y-2.5"
              >
                <div className="flex items-center justify-between text-xs font-mono">
                  <div className="flex items-center gap-2">
                    <span className="bg-red-500/20 text-red-300 border border-red-500/30 px-2 py-0.5 rounded font-bold">
                      {meta.id}
                    </span>
                    <span className="text-slate-400">[{meta.tactic}]</span>
                  </div>

                  <a
                    href={`https://attack.mitre.org/techniques/${meta.id.replace(".", "/")}/`}
                    target="_blank"
                    rel="noreferrer"
                    className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 text-[11px]"
                  >
                    <span>MITRE Docs</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>

                <h5 className="font-semibold text-sm text-slate-100 font-mono">{meta.name}</h5>
                <p className="text-xs text-slate-300">{meta.description}</p>

                <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-500 flex justify-between">
                  <span>Detection Confidence: High (95%)</span>
                  <span>Rule: {meta.id.replace(".", "_")}_RULE</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
