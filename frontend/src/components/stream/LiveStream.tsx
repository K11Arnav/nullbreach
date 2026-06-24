import { useState, useEffect, useRef, useMemo, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import { useScan } from "../../context/ScanContext";
import DiffViewer from "../report/DiffViewer";
import { approvePatch, fetchSummary, downloadJsonExport } from "../../api/scanApi";
import { PatchPayload } from "../../types";
import { AGENT_COLORS, PIPELINE_AGENTS } from "../../constants";

const STAGE_ORDER = ["PF", "A1", "A2", "GATE", "A5", "A6"];

const STAGE_NAMES: Record<string, string> = {
  PF: "Pre-flight",
  A1: "Context+Intel",
  A2: "Vuln Analyst",
  GATE: "Human Gate",
  A5: "Patcher",
  A6: "Audit",
};

const STAGE_COLORS: Record<string, string> = {
  PF: "#71717A",
  A1: "#06B6D4",
  A2: "#EAB308",
  GATE: "#F472B6",
  A5: "#10B981",
  A6: "#F97316",
};

function getExpandedContent(stageCode: string, events: any[]): string {
  if (events.length === 0) return "";

  if (stageCode === "PF") {
    const parts: string[] = [];
    for (const ev of events) {
      if (ev.detail) parts.push(ev.detail);
      if (ev.payload) {
        const p = ev.payload;
        if (p.file_count || p.files?.length) parts.push(`Files scanned: ${p.file_count || p.files?.length || 0}`);
        if (p.redacted_count || p.secrets_redacted?.length) {
          parts.push(`Secrets found/redacted: ${p.redacted_count || p.secrets_redacted?.length || 0}`);
          if (p.secrets_redacted) parts.push(`  Redacted: ${JSON.stringify(p.secrets_redacted)}`);
        }
        if (p.validation_pass !== undefined) parts.push(`Validation pass: ${p.validation_pass}`);
        if (p.reason) parts.push(`Reason: ${p.reason}`);
        if (p.status) parts.push(`Status: ${p.status}`);
      }
      if (ev.message && !parts.includes(ev.message)) parts.push(ev.message);
    }
    return parts.join("\n") || "No result available yet";
  }

  if (stageCode === "A1") {
    const parts: string[] = [];
    for (const ev of events) {
      if (ev.detail) parts.push(ev.detail);
      const p = ev.payload;
      if (p) {
        if (p.framework) parts.push(`Framework: ${p.framework} ${p.framework_version || ""}`);
        if (p.languages) parts.push(`Languages: ${p.languages.join(", ")}`);
        if (p.source_root) parts.push(`Source root: ${p.source_root}`);
        if (p.routes?.length) {
          parts.push(`\nRoutes found (${p.routes.length}):`);
          p.routes.forEach((r: string) => parts.push(`  ${r}`));
        }
        if (p.packages && Object.keys(p.packages).length) {
          parts.push(`\nPackages (${Object.keys(p.packages).length}):`);
          Object.entries(p.packages).slice(0, 30).forEach(([k, v]) => parts.push(`  ${k}: ${v}`));
        }
        if (p.cves?.length || p.cve_advisories?.length) {
          const cves = p.cves || p.cve_advisories || [];
          parts.push(`\nCVE Advisories (${cves.length}):`);
          cves.forEach((c: any) => {
            if (typeof c === "string") { parts.push(`  ${c}`); }
            else { parts.push(`  ${c.cve_id || c.id} [${c.severity || "?"}] ${c.description || ""}`); }
          });
        }
        if (p.entry_points?.length) {
          parts.push(`\nEntry points: ${p.entry_points.join(", ")}`);
        }
        if (p.dynamic_probes) parts.push(`Dynamic probes extracted: ${JSON.stringify(p.dynamic_probes)}`);
        // Repo summary fields
        if (p.description) parts.push(`\nRepo Summary: ${p.description}`);
        if (p.user_types) parts.push(`User types: ${p.user_types.join(", ")}`);
        if (p.attack_surface_notes) parts.push(`Attack surface: ${p.attack_surface_notes.join("\n  ")}`);
      }
      if (ev.message && !parts.some(l => l === ev.message)) parts.push(ev.message);
    }
    return parts.join("\n") || "No result available yet";
  }

  if (stageCode === "A2") {
    const parts: string[] = [];
    for (const ev of events) {
      if (ev.detail) parts.push(ev.detail);
      const p = ev.payload;
      if (p) {
        if (p.hypotheses?.length) {
          parts.push(`Hypotheses (${p.hypotheses.length}):`);
          p.hypotheses.forEach((h: any, i: number) => {
            parts.push(`\n  [${i+1}] ${h.hypothesis || h.title || "Untitled"}`);
            if (h.severity) parts.push(`      Severity: ${h.severity}`);
            if (h.reason) parts.push(`      Reason: ${h.reason}`);
            if (h.attack_surface) parts.push(`      Attack surface: ${h.attack_surface}`);
            if (h.confidence) {
              parts.push(`      Static confidence: ${h.confidence.static_confidence ?? "?"}`);
              parts.push(`      Exploitability confidence: ${h.confidence.exploitability_confidence ?? "?"}`);
            }
            if (h.why_not_vulnerable) parts.push(`      Why-not-vulnerable: ${h.why_not_vulnerable}`);
          });
        }
        if (p.raw) parts.push(`\nRaw LLM output:\n${p.raw}`);
      }
      if (ev.message && !parts.some(l => l === ev.message)) parts.push(ev.message);
    }
    return parts.join("\n") || "No result available yet";
  }

  if (stageCode === "GATE") {
    const parts: string[] = [];
    for (const ev of events) {
      if (ev.detail) parts.push(ev.detail);
      if (ev.finding_id || ev.hypothesis_id) {
        const id = ev.finding_id || ev.hypothesis_id;
        const decision = ev.decision || ev.status || "pending";
        parts.push(`Finding ${id}: ${decision.toUpperCase()}`);
        if (ev.context) parts.push(`  Context: ${ev.context}`);
      }
      if (ev.payload) {
        const p = ev.payload;
        if (p.findings_sent?.length) {
          parts.push(`\nFindings sent for review (${p.findings_sent.length}):`);
          p.findings_sent.forEach((f: any) => parts.push(`  ${f.id || f.hypothesis_id}: ${f.status || "pending"}`));
        }
        if (p.triage_decisions) {
          parts.push(`\nTriage decisions:`);
          Object.entries(p.triage_decisions).forEach(([k, v]) => parts.push(`  ${k}: ${v}`));
        }
      }
      if (ev.message && !parts.some(l => l === ev.message)) parts.push(ev.message);
    }
    return parts.join("\n") || "No result available yet";
  }

  if (stageCode === "A5") {
    const parts: string[] = [];
    for (const ev of events) {
      if (ev.detail) parts.push(ev.detail);
      const p = ev.payload;
      if (p) {
        if (p.patch_description || p.description) parts.push(`Patch: ${p.patch_description || p.description}`);
        if (p.break_risk !== undefined || p.break_risk_score !== undefined) parts.push(`Break risk: ${p.break_risk ?? p.break_risk_score}`);
        if (p.diff) parts.push(`\nDiff:\n${p.diff}`);
        if (p.affected_files?.length) parts.push(`Affected files: ${p.affected_files.join(", ")}`);
        if (p.patches?.length) {
          p.patches.forEach((patch: any, i: number) => {
            parts.push(`\n  [Patch ${i+1}] ${patch.description || patch.patch_description || ""}`);
            if (patch.break_risk !== undefined) parts.push(`    Break risk: ${patch.break_risk}`);
            if (patch.diff) parts.push(`    Diff:\n${patch.diff}`);
          });
        }
      }
      if (ev.message && !parts.some(l => l === ev.message)) parts.push(ev.message);
    }
    return parts.join("\n") || "No result available yet";
  }

  if (stageCode === "A6") {
    const parts: string[] = [];
    for (const ev of events) {
      if (ev.detail) parts.push(ev.detail);
      const p = ev.payload;
      if (p) {
        if (p.risk_score !== undefined) parts.push(`Risk score: ${p.risk_score}`);
        if (p.validated_findings?.length) {
          parts.push(`\nValidated findings (${p.validated_findings.length}):`);
          p.validated_findings.forEach((f: any) => parts.push(`  ${JSON.stringify(f)}`));
        }
        if (p.timeline?.length) {
          parts.push(`\nTimeline:`);
          p.timeline.forEach((t: any) => parts.push(`  ${t.timestamp || t.time}: ${t.event || t.description}`));
        }
        if (p.recommendations?.length) {
          parts.push(`\nRecommendations:`);
          p.recommendations.forEach((r: string) => parts.push(`  • ${r}`));
        }
        if (p.report) parts.push(`\nFull report:\n${typeof p.report === "string" ? p.report : JSON.stringify(p.report, null, 2)}`);
        if (p.probe_results?.length) {
          parts.push(`\nProbe results (${p.probe_results.length}):`);
          p.probe_results.forEach((pr: any) => parts.push(`  ${pr.name || pr.probe}: ${pr.passed ? "PASS" : "FAIL"} — ${pr.detail || ""}`));
        }
      }
      if (ev.message && !parts.some(l => l === ev.message)) parts.push(ev.message);
    }
    return parts.join("\n") || "No result available yet";
  }

  const parts: string[] = [];
  for (const ev of events) {
    if (ev.detail) parts.push(ev.detail);
    else if (ev.message) parts.push(ev.message);
  }
  return parts.join("\n") || "No result available yet";
}

function StageCard({ 
  stageCode, 
  events, 
  status,
  lastEvent,
  isPulse = false
}: { 
  stageCode: string;
  events: any[];
  status: "pending" | "running" | "done" | "error";
  lastEvent: any | null;
  isPulse?: boolean;
}) {
  const [isExpanded, setIsExpanded] = useState(false);
  const stageName = STAGE_NAMES[stageCode] || stageCode;
  const color = STAGE_COLORS[stageCode] || "#71717A";

  const getInputDisplay = () => {
    if (!lastEvent) return { label: "No input received", value: "" };
    
    if (stageCode === "PF") {
      return { label: "Repo path", value: lastEvent.detail || lastEvent.message };
    }
    if (stageCode === "A1") {
      return { label: "Context request", value: lastEvent.message };
    }
    if (stageCode === "A2") {
      return { label: "Findings for analysis", value: lastEvent.message };
    }
    if (stageCode === "GATE") {
      const findingCount = events.filter(e => e.type === "finding").length;
      return { label: "Triage queue", value: `${findingCount} findings awaiting review` };
    }
    if (stageCode === "A5") {
      return { label: "Patch request", value: lastEvent.message };
    }
    if (stageCode === "A6") {
      return { label: "Probe request", value: lastEvent.message };
    }
    return { label: "Input", value: lastEvent.message };
  };

  const getOutputDisplay = () => {
    if (!lastEvent) return { label: "No output yet", value: "" };
    const payload = lastEvent.payload;

    if (stageCode === "PF") {
      if (payload) {
        const files = payload.file_count || payload.files?.length || "—";
        const secrets = payload.redacted_count || payload.secrets_redacted?.length || 0;
        return { label: "Validation result", value: `${files} files · ${secrets} secrets redacted` };
      }
      return { label: "Validation", value: lastEvent.message };
    }
    if (stageCode === "A1") {
      const routes = payload?.routes?.length || payload?.entry_points?.length || "—";
      const cves = payload?.cves?.length || payload?.cve_count || 0;
      return { label: "Repository analysis", value: `${routes} routes · ${cves} CVEs detected` };
    }
    if (stageCode === "A2") {
      const findingType = payload?.findings?.[0]?.severity || payload?.severity || "";
      const hypothesis = payload?.findings?.[0]?.hypothesis || payload?.hypothesis || lastEvent.message;
      return { label: "Analysis result", value: `${findingType ? findingType.toUpperCase() + ": " : ""}${hypothesis?.substring(0, 60) || "—"}${hypothesis?.length > 60 ? "..." : ""}` };
    }
    if (stageCode === "GATE") {
      const approved = events.filter(e => e.decision === "approve").length;
      const total = events.filter(e => e.decision).length;
      return { label: "Triage decision", value: total > 0 ? `${approved}/${total} approved` : "Awaiting decisions" };
    }
    if (stageCode === "A5") {
      const fileCount = payload?.affected_files?.length || payload?.files?.length || "—";
      const breakRisk = payload?.break_risk || payload?.break_risk_score || "—";
      return { label: "Patch generated", value: `${fileCount} file(s) · break risk: ${breakRisk}` };
    }
    if (stageCode === "A6") {
      const passed = payload?.probe_results?.filter((p: any) => p.passed)?.length || payload?.passed || 0;
      const total = payload?.probe_results?.length || payload?.total || 0;
      return { label: "Probe results", value: `${passed}/${total} blocked` };
    }
    return { label: "Output", value: lastEvent.message };
  };

  const input = getInputDisplay();
  const output = getOutputDisplay();
  const expandedContent = isExpanded ? getExpandedContent(stageCode, events) : "";
  const borderColor = status === "running" ? "#F97316" : status === "done" ? "#22C55E33" : status === "error" ? "#EF4444" : "#2a2a2a";

  return (
    <div style={{
      background: "#1a1a1a",
      border: `1px solid ${borderColor}`,
      borderRadius: "8px",
      overflow: "hidden",
      minHeight: "280px",
      display: "flex",
      flexDirection: "column",
      boxShadow: status === "running" ? "0 0 20px #F9731630" : "none",
      animation: isPulse ? "pulse-orange 2s infinite" : "none",
      transition: "border-color 0.3s, box-shadow 0.3s",
    }}>
      <div style={{
        background: "#1e1e1e",
        padding: "8px 12px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        borderBottom: "1px solid #2a2a2a",
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <span style={{
            fontSize: "10px", fontWeight: "700", background: color + "20", color: color,
            border: `1px solid ${color}50`, borderRadius: "4px", padding: "2px 6px",
          }}>{stageCode}</span>
          <span style={{ fontSize: "12px", color: "#e0e0e0", fontWeight: "500" }}>{stageName}</span>
        </div>
        <div style={{
          width: "10px", height: "10px", borderRadius: "50%",
          background: status === "pending" ? "#71717A" : status === "running" ? "#F97316" : status === "done" ? "#22C55E" : "#EF4444",
          animation: status === "running" ? "pulse 1.5s infinite" : "none",
        }} />
      </div>

      <div style={{ padding: "12px", flex: 1, overflow: "auto" }}>
        <div style={{ fontSize: "9px", color: "#71717A", letterSpacing: "1px", textTransform: "uppercase", marginBottom: "6px" }}>← INPUT</div>
        <div style={{ fontSize: "11px", color: "#a0a0a0", marginBottom: "4px" }}>{input.label}</div>
        <div style={{ fontSize: "12px", color: "#e0e0e0", lineHeight: "1.5" }}>{input.value || "—"}</div>
      </div>

      <div style={{ height: "1px", background: "#2a2a2a" }} />

      <div style={{ padding: "12px", flex: 1, overflow: "auto" }}>
        <div style={{ fontSize: "9px", color: "#71717A", letterSpacing: "1px", textTransform: "uppercase", marginBottom: "6px" }}>OUTPUT →</div>
        <div style={{ fontSize: "11px", color: "#a0a0a0", marginBottom: "4px" }}>{output.label}</div>
        <div style={{ fontSize: "12px", color: "#e0e0e0", lineHeight: "1.5" }}>{output.value || "—"}</div>
      </div>

      <div style={{ height: "1px", background: "#2a2a2a" }} />

      <button
        onClick={() => setIsExpanded(!isExpanded)}
        style={{
          display: "flex", alignItems: "center", gap: "6px", width: "100%", padding: "6px 12px",
          background: "transparent", border: "none", cursor: "pointer", fontSize: "10px",
          fontWeight: "700", letterSpacing: "0.08em", textTransform: "uppercase",
          color: isExpanded ? color : "#71717A", transition: "color 0.2s",
        }}
      >
        <span style={{ fontSize: "8px" }}>{isExpanded ? "▼" : "▶"}</span> RESULT
      </button>

      {isExpanded && (
        <div style={{
          background: "#141414", fontFamily: "monospace", fontSize: "11px", maxHeight: "220px",
          overflowY: "auto", padding: "10px 12px", borderTop: "1px solid #2a2a2a", color: "#c0c0c0",
          lineHeight: "1.6", whiteSpace: "pre-wrap", wordBreak: "break-word",
        }}>
          {expandedContent || <span style={{ color: "#555" }}>No result available yet</span>}
        </div>
      )}

      <div style={{ padding: "8px 12px", borderTop: "1px solid #2a2a2a", fontSize: "10px", color: "#71717A" }}>
        {lastEvent?.timestamp || "—"}
      </div>
    </div>
  );
}

export default function LiveStream() {
  const navigate = useNavigate();
  const { 
    scanId, 
    agentEvents: events, 
    appendEvent, 
    gateAlert, 
    setGateAlert, 
    summaryData, 
    setSummaryData, 
    scanStatus, 
    setScanStatus, 
    sseRef 
  } = (useScan() as any);

  const [activeAgents, setActiveAgents] = useState(PIPELINE_AGENTS.map(a => ({ ...a, done: false, active: false })));
  const [dynamicProbeCount, setDynamicProbeCount] = useState(0);
  const [patchPayload, setPatchPayload] = useState<PatchPayload | null>(null);
  const [patchDecided, setPatchDecided] = useState(false);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);

  const isDone = scanStatus === "complete";

  const loadSummary = useCallback(async () => {
    if (!scanId) return;
    setSummaryLoading(true);
    try {
      const data = await fetchSummary(scanId);
      if (data && data.scan_id) setSummaryData(data);
    } catch (err) {
      console.error("Failed to fetch summary:", err);
    } finally {
      setSummaryLoading(false);
    }
  }, [scanId, setSummaryData]);

  useEffect(() => {
    if (!scanId || sseRef.current) return;

    const eventSource = new EventSource(`http://localhost:8000/scan/${scanId}/events`);
    sseRef.current = eventSource;
    
    eventSource.onmessage = (event) => {
      try {
        const parsed = JSON.parse(event.data);
        const data = parsed.data || parsed;
        const type = parsed.type;

        if (type !== "heartbeat") {
          const newEvent = {
            ...data,
            id: data.id || Math.random().toString(36),
            type: data.type || type,
            timestamp: data.timestamp || new Date().toLocaleTimeString('en-US', {hour12: false}).slice(0,8)
          };
          appendEvent(newEvent);

          if (data.agentCode) {
            setActiveAgents(prev => prev.map(a => {
              if (a.code === data.agentCode) return { ...a, active: true, done: false };
              const agentOrder = ["PF", "A1", "A2", "A3", "A4", "A5", "A6"];
              const currentIdx = agentOrder.indexOf(data.agentCode);
              const thisIdx = agentOrder.indexOf(a.code);
              if (thisIdx < currentIdx) return { ...a, done: true, active: false };
              if (thisIdx > currentIdx) return { ...a, done: false, active: false };
              return a;
            }));
          }

          if (type === "triage_ready" || data.type === "triage_ready") {
            setScanStatus("paused_gate");
          }

          const msg = (data.message || "").toUpperCase();
          if (data.agentCode === "GATE" || data.agentCode === "A3") {
            if (msg.includes("WAITING") || msg.includes("PENDING")) {
              const countMatch = msg.match(/(\d+)\s+FINDINGS/);
              setGateAlert({ findingCount: countMatch ? parseInt(countMatch[1]) : 1, scanId });
              setScanStatus("paused_gate");
            }
          }

          if (type === "triage_complete" || msg.includes("APPROVED") || msg.includes("TRIAGE COMPLETE")) {
            setGateAlert(null);
            setScanStatus("running");
          }

          if (type === "patch_ready" || data.type === "patch_ready") {
            setPatchPayload((data.payload || data) as PatchPayload);
            setPatchDecided(false);
          }
          if (type === "dynamic_probe_found" || data.type === "dynamic_probe_found") {
            setDynamicProbeCount(prev => prev + 1);
          }
          if (type === "scan_completed" || type === "scan_finished") {
             setScanStatus("complete");
             loadSummary();
             eventSource.close();
             sseRef.current = null;
          }
        }
      } catch (err) {
        console.error("Failed to parse event", err);
      }
    };

    eventSource.onerror = () => {
      eventSource.close();
      sseRef.current = null;
    };
  }, [scanId, appendEvent, setScanStatus, setGateAlert, loadSummary, sseRef]);

  useEffect(() => { 
    bottomRef.current?.scrollIntoView({ behavior: "smooth" }); 
  }, [events]);

  const handleApprove = async () => {
    if (!scanId) return;
    await approvePatch(scanId, true, "");
    setPatchDecided(true);
  };

  const handleReject = async () => {
    if (!scanId) return;
    await approvePatch(scanId, false, "");
    setPatchDecided(true);
    setPatchPayload(null);
  };

  const eventsByStage = useMemo(() => {
    const map: Record<string, any[]> = { PF: [], A1: [], A2: [], GATE: [], A5: [], A6: [] };
    events.forEach((ev: any) => {
      const agentCode = ev.agentCode;
      if (agentCode === "A3" || agentCode === "A4") {
        map.GATE.push(ev);
      } else if (map[agentCode]) {
        map[agentCode].push(ev);
      }
    });
    return map;
  }, [events]);

  const activeAgentCode = events.length > 0 ? events[events.length - 1].agentCode : null;

  const getStageStatus = (stageCode: string): "pending" | "running" | "done" | "error" => {
    const stageEvents = eventsByStage[stageCode] || [];
    if (stageEvents.length === 0) return "pending";
    if (stageEvents.some(e => e.type === "error")) return "error";
    if (stageCode === activeAgentCode) return "running";
    const stageIndex = STAGE_ORDER.indexOf(stageCode);
    const activeIndex = activeAgentCode ? STAGE_ORDER.indexOf(activeAgentCode) : -1;
    return (stageIndex < activeIndex || activeIndex === -1) ? "done" : "running";
  };

  const getLastEventForStage = (stageCode: string) => {
    const stageEvents = eventsByStage[stageCode] || [];
    return stageEvents.length > 0 ? stageEvents[stageEvents.length - 1] : null;
  };

  return (
    <div style={{ padding: "24px", animation: "fadeUp 0.5s ease" }}>
      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "20px", marginBottom: "24px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "20px" }}>
            <span style={{ fontSize: "11px", fontWeight: "600", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.1em" }}>Orchestrator Pipeline</span>
            <span style={{ fontSize: "11px", color: isDone ? "#22C55E" : "#EF4444", fontWeight: "600" }}>{isDone ? "SCAN COMPLETE" : "ACTIVE SCAN · PIPELINE BUSY"}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {PIPELINE_AGENTS.map((a) => (
            <div key={a.code} style={{ flex: 1, display: "flex", alignItems: "center", gap: "8px" }}>
              <div style={{ 
                width: "100%", height: "6px", 
                background: a.done ? "#22C55E" : a.active ? "#27272A" : "#18181B", 
                borderRadius: "100px", position: "relative", overflow: "hidden"
              }}>
                {a.active && <div className="loading-bar" style={{ position: "absolute", inset: 0, background: "#EF4444", animation: "loading 2s infinite" }} />}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "16px", marginBottom: "24px" }}>
        {STAGE_ORDER.map(stageCode => (
          <StageCard key={stageCode} stageCode={stageCode} events={eventsByStage[stageCode] || []} status={getStageStatus(stageCode)} lastEvent={getLastEventForStage(stageCode)} isPulse={stageCode === "GATE" && !!gateAlert} />
        ))}
      </div>

      {gateAlert && (
        <div style={{ background: "#F9731615", border: "1px solid #F9731650", borderRadius: "8px", padding: "16px 20px", marginBottom: "24px", display: "flex", alignItems: "center", justifyContent: "space-between", animation: "fadeUp 0.4s ease", boxShadow: "0 4px 20px #00000040" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
            <div style={{ width: "32px", height: "32px", borderRadius: "50%", background: "#F97316", display: "flex", alignItems: "center", justifyContent: "center", fontSize: "14px", fontWeight: "bold", color: "#000", animation: "pulse 2s infinite" }}>!</div>
            <div>
              <div style={{ fontSize: "14px", fontWeight: "700", color: "#F97316", marginBottom: "2px" }}>PIPELINE PAUSED: HUMAN GATE APPROVAL REQUIRED</div>
              <div style={{ fontSize: "12px", color: "#A1A1AA" }}>{gateAlert.findingCount} hypothetical vulnerability path(s) detected. Review required before proceeding to exploit generation.</div>
            </div>
          </div>
          <button onClick={() => navigate("/findings")} style={{ background: "#F97316", color: "#000", border: "none", borderRadius: "6px", padding: "10px 18px", fontSize: "12px", fontWeight: "700", cursor: "pointer" }}>Review Findings →</button>
        </div>
      )}

      {isDone && summaryLoading && !summaryData && (
        <div style={{ padding: "32px", background: "#0f0f0f", border: "1px solid #27272A", borderRadius: "8px", marginBottom: "24px", animation: "fadeUp 0.5s ease" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div style={{ width: "20px", height: "20px", border: "2px solid #22C55E40", borderTop: "2px solid #22C55E", borderRadius: "50%", animation: "spin 1s linear infinite" }} />
            <span style={{ fontSize: "13px", color: "#71717A", fontFamily: "monospace", textTransform: "uppercase", letterSpacing: "0.08em" }}>Generating summary report…</span>
          </div>
        </div>
      )}

      {isDone && summaryData && (
        <div style={{ animation: "fadeUp 0.5s ease" }}>
          <div style={{ background: "#0f0f0f", border: "1px solid #22C55E", borderLeft: "4px solid #22C55E", borderRadius: "8px 8px 0 0", padding: "16px 20px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span style={{ fontFamily: "monospace", fontSize: "13px", fontWeight: "700", color: "#22C55E", letterSpacing: "0.1em", textTransform: "uppercase" }}>SCAN COMPLETE — SUMMARY REPORT</span>
            <button onClick={() => downloadJsonExport(summaryData, scanId)} style={{ background: "#1a1a1a", border: "1px solid #2a2a2a", borderRadius: "6px", padding: "6px 14px", color: "#e0e0e0", fontSize: "11px", fontWeight: "600", cursor: "pointer" }}>Export JSON</button>
          </div>
          <div style={{ background: "#0f0f0f", border: "1px solid #22C55E", borderTop: "none", borderRadius: "0 0 8px 8px", padding: "24px 20px", marginBottom: "24px" }}>
            {summaryData.narrative && <p style={{ fontSize: "14px", color: "#ccc", lineHeight: "1.7", marginBottom: "28px" }}>{summaryData.narrative}</p>}
            <button onClick={() => navigate("/reports")} style={{ background: "#22C55E", color: "#000", border: "none", borderRadius: "6px", padding: "10px 20px", fontSize: "12px", fontWeight: "700", cursor: "pointer" }}>View Full Report</button>
          </div>
        </div>
      )}
      <div ref={bottomRef} />
    </div>
  );
}