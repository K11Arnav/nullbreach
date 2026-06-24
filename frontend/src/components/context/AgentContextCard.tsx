import { useState, useEffect } from "react";
import PayloadRenderer from "./PayloadRenderer";

interface AgentEvent {
  timestamp: string;
  agentCode: string;
  type: string;
  message: string;
  detail?: string;
  payload?: Record<string, unknown>;
}

interface Props {
  agentCode: string;
  events: AgentEvent[];
  isActive: boolean;
  isDone: boolean;
}

const AGENT_META: Record<string, {
  name: string; color: string;
  inputLabel: string; outputLabel: string;
  outputType: string;
}> = {
  PF:   { name: "Pre-flight",      color: "#71717A", inputLabel: "Repo path",       outputLabel: "Validation result", outputType: "generic" },
  A1:   { name: "Context + Intel", color: "#06B6D4", inputLabel: "Raw repo",        outputLabel: "Repo context + CVEs", outputType: "repo_context" },
  A2:   { name: "Vuln Analyst",    color: "#EAB308", inputLabel: "Repo context",    outputLabel: "Findings",          outputType: "findings" },
  A3:   { name: "Strategy",        color: "#8B5CF6", inputLabel: "Findings",        outputLabel: "Attack strategy",   outputType: "strategy" },
  A4:   { name: "Executor",        color: "#F43F5E", inputLabel: "Strategy",        outputLabel: "Evaluation",        outputType: "evaluation" },
  A5:   { name: "Patch Gen",       color: "#10B981", inputLabel: "Confirmed exploit", outputLabel: "Patch + diff",   outputType: "patch" },
  A6:   { name: "Validator",       color: "#F97316", inputLabel: "Patch + exploit spec", outputLabel: "Probe results", outputType: "probe_results" },
  GATE: { name: "Human Gate",      color: "#3B82F6", inputLabel: "Findings / patch", outputLabel: "Human decision",  outputType: "generic" },
};

export default function AgentContextCard({ agentCode, events, isActive, isDone }: Props) {
  const [expanded, setExpanded] = useState(isActive);
  
  const meta = AGENT_META[agentCode] ?? {
    name: agentCode, color: "#71717A",
    inputLabel: "Input", outputLabel: "Output", outputType: "generic",
  };

  const payloadEvents = events.filter(e => e.payload && Object.keys(e.payload).length > 0);
  const findingEvents = events.filter(e => e.type === "finding");
  const warnEvents    = events.filter(e => e.type === "warn");
  const successEvent  = events.find(e => e.type === "success" || e.type === "done");

  const outputPayload = successEvent?.payload ??
    payloadEvents[payloadEvents.length - 1]?.payload ?? null;

  const infoCount    = events.filter(e => e.type === "info").length;
  const findingCount = findingEvents.length;
  const warnCount    = warnEvents.length;

  // 3b — Auto-expand Agent 1 if context is ready (shows repo summary automatically)
  useEffect(() => {
    if (agentCode === "A1" && outputPayload) {
      setExpanded(true);
    }
  }, [agentCode, outputPayload]);

  // Also auto-expand if it becomes active
  useEffect(() => {
      if (isActive) {
          setExpanded(true);
      }
  }, [isActive]);

  return (
    <div style={{
      background: isActive ? "linear-gradient(135deg, #09090B 0%, #111114 100%)" : "#09090B",
      border: `1px solid ${isActive ? meta.color + "60" : isDone ? "#27272A" : "#18181B"}`,
      borderRadius: 10,
      overflow: "hidden",
      marginBottom: 16,
      transition: "all 0.3s ease",
      boxShadow: isActive ? `0 0 20px -5px ${meta.color}30` : "none",
      position: "relative"
    }}>
      {/* Connector Line */}
      {isDone && (
        <div style={{
          position: "absolute",
          left: "30px",
          top: "100%",
          width: "2px",
          height: "16px",
          background: `linear-gradient(to bottom, ${meta.color}40, transparent)`,
          zIndex: 0
        }} />
      )}

      <div
        onClick={() => setExpanded(e => !e)}
        style={{
          display: "flex", alignItems: "center", gap: 12,
          padding: "14px 16px", cursor: "pointer",
          background: isActive ? meta.color + "12" : "transparent",
        }}>

        <div style={{
          width: "36px",
          height: "36px",
          borderRadius: "8px",
          background: meta.color + "18",
          color: meta.color,
          border: `1px solid ${meta.color}40`,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          fontSize: "11px",
          fontWeight: "900",
          letterSpacing: "0.05em",
          flexShrink: 0,
          boxShadow: isActive ? `0 0 12px ${meta.color}40` : "none"
        }}>{agentCode}</div>

        <div style={{ flex: 1 }}>
          <div style={{ fontSize: "13px", color: isActive ? "#FFFFFF" : "#F4F4F5", fontWeight: "600" }}>
            {meta.name}
          </div>
          <div style={{ fontSize: "10px", color: "#71717A", marginTop: "1px" }}>
             {isActive ? "Currently executing analysis..." : "Stage completed"}
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          {findingCount > 0 && (
            <span style={{
              fontSize: 10, padding: "2px 8px", borderRadius: 4,
              background: "#EAB30810", border: "1px solid #EAB30830",
              color: "#EAB308", fontWeight: "600"
            }}>{findingCount} Finding{findingCount !== 1 ? "s" : ""}</span>
          )}
          {isActive ? (
             <div style={{ display: "flex", gap: "3px" }}>
                {[0, 1, 2].map(i => (
                  <div key={i} style={{ 
                    width: "4px", height: "4px", borderRadius: "50%", background: meta.color,
                    animation: `pulse 1.5s infinite ${i * 0.2}s`
                  }} />
                ))}
             </div>
          ) : isDone ? (
            <div style={{ 
              width: "20px", height: "20px", borderRadius: "50%", background: "#22C55E20", 
              display: "flex", alignItems: "center", justifyContent: "center", color: "#22C55E"
            }}>
               <span style={{ fontSize: "12px" }}>✓</span>
            </div>
          ) : null}
        </div>
      </div>

      {expanded && (
        <div style={{ padding: "0 14px 12px" }}>

          {events.length > 0 && (
            <div style={{ marginBottom: 10 }}>
              <div style={{
                fontSize: 9, color: "#52525B", letterSpacing: 1.5,
                textTransform: "uppercase" as const, marginBottom: 6,
              }}>
                Event log ({events.length})
              </div>
              {events.map((ev, i) => (
                <div key={i} style={{
                  display: "flex", gap: 8, padding: "4px 0",
                  borderBottom: i < events.length - 1 ? "1px solid #18181B" : "none",
                  alignItems: "flex-start",
                }}>
                  <span style={{
                    fontSize: 9, minWidth: 50, color: "#52525B",
                    flexShrink: 0, paddingTop: 1, fontFamily: "monospace",
                  }}>{ev.timestamp.split("T")[1]?.slice(0, 8) ?? ev.timestamp}</span>
                  <span style={{
                    fontSize: 9, minWidth: 10,
                    color: ev.type === "finding" ? "#EAB308" :
                           ev.type === "warn"    ? "#F43F5E" :
                           ev.type === "success" ? "#22C55E" : "#52525B",
                    flexShrink: 0,
                  }}>●</span>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 11, color: "#A1A1AA", lineHeight: 1.4 }}>
                      {ev.message}
                    </div>
                    {ev.detail && (
                      <div style={{ fontSize: 10, color: "#52525B", marginTop: 1, lineHeight: 1.4 }}>
                        {ev.detail}
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          <div style={{
            background: "#000", border: "1px solid #18181B",
            borderRadius: 4, padding: "10px 12px", marginBottom: 8,
          }}>
            <div style={{
              fontSize: 9, color: "#52525B", letterSpacing: 1.5,
              textTransform: "uppercase" as const, marginBottom: 4,
              display: "flex", justifyContent: "space-between",
            }}>
              <span>Input → {meta.name}</span>
              <span style={{ color: "#27272A" }}>{meta.inputLabel}</span>
            </div>
            {payloadEvents.length > 0 ? (
              payloadEvents.slice(0, 2).map((ev, i) => (
                ev.payload ? (
                  <PayloadRenderer
                    key={i}
                    payload={ev.payload as Record<string, unknown>}
                    type={meta.outputType as any}
                    collapsed={i > 0}
                  />
                ) : null
              ))
            ) : (
              <div style={{ fontSize: 10, color: "#52525B" }}>
                No structured context yet
              </div>
            )}
          </div>

          {outputPayload && (
            <div style={{
              background: "#050a06", border: `1px solid ${meta.color}15`,
              borderRadius: 4, padding: "10px 12px",
            }}>
              <div style={{
                fontSize: 9, color: "#52525B", letterSpacing: 1.5,
                textTransform: "uppercase" as const, marginBottom: 4,
                display: "flex", justifyContent: "space-between",
              }}>
                <span>Output → next agent</span>
                <span style={{ color: meta.color + "60" }}>{meta.outputLabel}</span>
              </div>
              <PayloadRenderer
                payload={outputPayload as Record<string, unknown>}
                type={meta.outputType as any}
                collapsed={false}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
}