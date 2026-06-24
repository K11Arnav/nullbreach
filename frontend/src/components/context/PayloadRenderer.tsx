import { useState } from "react";

interface Props {
  payload: Record<string, unknown>;
  type?: "repo_context" | "findings" | "strategy" | "evaluation" | "patch" | "probe_results" | "triage" | "dynamic_probes" | "generic";
  collapsed?: boolean;
}

function ConfidenceBar({ value, label }: { value: number; label: string }) {
  const color = value >= 0.7 ? "#4ade80" : value >= 0.4 ? "#facc15" : "#f87171";
  return (
    <div style={{ marginBottom: 6 }}>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 3 }}>
        <span style={{ fontSize: 10, color: "#71717A", fontFamily: "inherit" }}>{label}</span>
        <span style={{ fontSize: 10, fontWeight: 600, color, fontFamily: "inherit" }}>
          {Math.round(value * 100)}%
        </span>
      </div>
      <div style={{ height: 2, background: "#18181B", borderRadius: 1 }}>
        <div style={{
          height: "100%", width: `${value * 100}%`,
          background: color, borderRadius: 1,
          transition: "width 0.6s ease",
        }} />
      </div>
    </div>
  );
}

function SevBadge({ sev }: { sev: string }) {
  const colors: Record<string, string> = {
    critical: "#f87171", high: "#fb923c",
    medium: "#facc15", low: "#4ade80", unknown: "#71717A",
  };
  const c = colors[sev?.toLowerCase()] ?? "#71717A";
  return (
    <span style={{
      fontSize: 9, padding: "1px 6px", borderRadius: 2,
      background: c + "18", color: c,
      border: `1px solid ${c}30`,
      fontWeight: 700, letterSpacing: 0.5,
      textTransform: "uppercase" as const,
    }}>{sev}</span>
  );
}

function TaintTrace({ trace }: { trace: string[] }) {
  return (
    <div style={{ marginTop: 6 }}>
      {trace.map((step, i) => (
        <div key={i} style={{ display: "flex", gap: 6, marginBottom: 3, alignItems: "flex-start" }}>
          <span style={{
            fontSize: 10, color: i === 0 ? "#38bdf8" : i === trace.length - 1 ? "#f87171" : "#71717A",
            minWidth: 12, paddingTop: 1, flexShrink: 0,
          }}>
            {i === 0 ? "→" : i === trace.length - 1 ? "⚡" : "↓"}
          </span>
          <span style={{
            fontSize: 10,
            color: i === 0 ? "#38bdf8" : i === trace.length - 1 ? "#f87171" : "#71717A",
            lineHeight: 1.5, fontFamily: "inherit",
          }}>{step}</span>
        </div>
      ))}
    </div>
  );
}

function StringArrayField({ items, label }: { items: string[]; label: string }) {
  if (!items?.length) return null;
  return (
    <div style={{ marginBottom: 8 }}>
      {label && <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 4 }}>{label}</div>}
      {items.map((item, i) => (
        <div key={i} style={{
          fontSize: 10, color: "#71717A", paddingLeft: 8,
          borderLeft: "1px solid #27272A", marginBottom: 2, lineHeight: 1.5,
        }}>{item}</div>
      ))}
    </div>
  );
}

function Badge({ text, color = "#71717A" }: { text: string; color?: string }) {
    return (
      <span style={{
        fontSize: 9, padding: "2px 6px", borderRadius: 3,
        background: color + "10", color,
        border: `1px solid ${color}30`,
        marginRight: 6, marginBottom: 6, display: "inline-block",
        fontWeight: 600, letterSpacing: 0.5,
      }}>
        {text}
      </span>
    );
}

function RepoContextRenderer({ payload }: { payload: Record<string, unknown> }) {
  return (
    <div style={{ paddingRight: 4 }}>
      {/* 3a — New compact metrics display for Agent 1 context */}
      <div style={{ 
        display: "grid", gridTemplateColumns: "1fr 1fr", 
        gap: 12, marginBottom: 16,
        padding: "10px", background: "#09090b",
        border: "1px solid #27272a", borderRadius: 6
      }}>
        <div>
          <div style={{ fontSize: 9, color: "#52525b", letterSpacing: 1, textTransform: "uppercase", marginBottom: 6 }}>
            Architecture
          </div>
          <div style={{ fontSize: 11, color: "#f4f4f5", fontWeight: 500, lineHeight: 1.4 }}>
            {payload.system_type as string || "Web Application"}
          </div>
          <div style={{ fontSize: 10, color: "#71717a", marginTop: 4 }}>
            {payload.primary_purpose as string || "Generic backend service"}
          </div>
        </div>
        <div>
          <div style={{ fontSize: 9, color: "#52525b", letterSpacing: 1, textTransform: "uppercase", marginBottom: 6 }}>
            Surface Assessment
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
            <Badge text={`SENSITIVITY: ${payload.data_sensitivity || 'MEDIUM'}`} color="#fb923c" />
            <Badge text={`${(payload.routes as any[])?.length ?? 0} API ENDPOINTS`} color="#38bdf8" />
            <Badge text={`${(payload.entry_points as any[])?.length ?? 0} ENTRY POINTS`} color="#a78bfa" />
          </div>
        </div>
      </div>

      <div style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 9, color: "#52525b", letterSpacing: 1.5, textTransform: "uppercase", marginBottom: 6 }}>
          Tech Stack
        </div>
        <div style={{ display: "flex", flexWrap: "wrap" }}>
          {(payload.languages as string[] || []).map(lang => (
            <Badge key={lang} text={lang.toUpperCase()} color="#4ade80" />
          ))}
        </div>
      </div>

      <StringArrayField items={payload.business_critical_flows as string[]} label="Business Critical Flows" />
      <StringArrayField items={payload.sensitive_areas as string[]} label="High-Risk Modules" />
      <StringArrayField items={payload.trust_boundaries as string[]} label="Trust Boundaries" />
      <StringArrayField items={payload.user_types as string[]} label="User Archetypes" />

      {Boolean(payload.attack_surface_notes) && (
        <div style={{ marginTop: 12, padding: "10px", background: "#0c0a09", border: "1px solid #44403c", borderRadius: 6 }}>
           <div style={{ fontSize: 9, color: "#a8a29e", letterSpacing: 1, textTransform: "uppercase", marginBottom: 6 }}>
            Strategic Attack Surface Notes
          </div>
          <div style={{ fontSize: 11, color: "#d6d3d1", lineHeight: 1.5, fontStyle: "italic" }}>
             "{payload.attack_surface_notes as string}"
          </div>
        </div>
      )}

      {(payload.static_confidence !== undefined || payload.summary_confidence !== undefined) && (
        <ConfidenceBar value={(payload.static_confidence ?? payload.summary_confidence) as number} label="Analysis Confidence" />
      )}
    </div>
  );
}

function FindingsRenderer({ payload }: { payload: Record<string, unknown> }) {
  const findings = (payload.findings ?? [payload]) as Record<string, unknown>[];
  if (!findings?.length) return <div style={{ fontSize: 11, color: "#52525B" }}>No findings</div>;
  return (
    <div>
      {findings.map((f: Record<string, unknown>, i: number) => (
        <div key={i} style={{
          background: "#09090B", border: "1px solid #27272A",
          borderRadius: 5, padding: "10px 12px", marginBottom: 8,
        }}>
          <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 6 }}>
            <SevBadge sev={f.severity as string} />
            <span style={{ fontSize: 11, color: "#F4F4F5", fontWeight: 500, lineHeight: 1.4 }}>{f.hypothesis as string}</span>
          </div>
          {(f.static_confidence !== undefined || f.exploitability_confidence !== undefined) && (
            <div style={{ marginBottom: 6 }}>
              {f.static_confidence !== undefined && <ConfidenceBar value={f.static_confidence as number} label="Static" />}
              {f.exploitability_confidence !== undefined && <ConfidenceBar value={f.exploitability_confidence as number} label="Exploitability" />}
            </div>
          )}
          {Array.isArray(f.data_flow_trace) && f.data_flow_trace.length > 0 && (
            <TaintTrace trace={f.data_flow_trace as string[]} />
          )}
          {Boolean(f.why_not_vulnerable) && (
            <div style={{
              marginTop: 6, padding: "6px 8px",
              background: "#052e16", border: "1px solid #166534",
              borderRadius: 3, fontSize: 10, color: "#22c55e", lineHeight: 1.5,
            }}>
              <span style={{ color: "#16a34a" }}>Why not: </span>{f.why_not_vulnerable as string}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function StrategyRenderer({ payload }: { payload: Record<string, unknown> }) {
  return (
    <div>
      <div style={{ marginBottom: 8 }}>
        <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 4 }}>Target</div>
        <div style={{ fontSize: 11, color: "#38bdf8" }}>{payload.selected_target as string}</div>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginBottom: 8 }}>
        <div>
          <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 3 }}>Attack</div>
          <div style={{ fontSize: 11, color: "#F4F4F5" }}>{payload.attack_type as string}</div>
        </div>
        <div>
          <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 3 }}>Family</div>
          <div style={{ fontSize: 11, color: "#F4F4F5" }}>{payload.attack_family as string}</div>
        </div>
      </div>
      {payload.confidence !== undefined && <ConfidenceBar value={payload.confidence as number} label="Strategy confidence" />}
      {Boolean(payload.reason) && (
        <div style={{ marginTop: 8 }}>
          <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 4 }}>Reasoning</div>
          <div style={{ fontSize: 11, color: "#71717A", lineHeight: 1.6 }}>{payload.reason as string}</div>
        </div>
      )}
      {Array.isArray(payload.chain_plan) && payload.chain_plan.length > 0 && (
        <StringArrayField items={payload.chain_plan as string[]} label="Chain Plan" />
      )}
      {Boolean(payload.action) && (
        <div style={{ marginTop: 8 }}>
          <span style={{
            fontSize: 10, padding: "2px 8px", borderRadius: 3,
            background: payload.action === "proceed" ? "#052e16" : payload.action === "gather_more_context" ? "#422006" : "#450a0a",
            color: payload.action === "proceed" ? "#4ade80" : payload.action === "gather_more_context" ? "#facc15" : "#f87171",
            border: `1px solid ${payload.action === "proceed" ? "#166534" : payload.action === "gather_more_context" ? "#ca8a04" : "#dc2626"}`,
          }}>{payload.action as string}</span>
        </div>
      )}
    </div>
  );
}

function EvaluationRenderer({ payload }: { payload: Record<string, unknown> }) {
  const attempts = (payload.attempts ?? []) as Record<string, unknown>[];
  
  const resultColors: Record<string, string> = {
    success: "#4ade80",
    partial: "#facc15",
    failure: "#f87171",
    failure_not_vulnerable: "#38bdf8",
    failure_infra_blocked: "#fb923c",
  };

  if (attempts.length === 0) {
      return <div style={{ fontSize: 11, color: "#52525B" }}>No exploit attempts yet.</div>;
  }

  return (
    <div>
      {attempts.map((att: any, i: number) => {
        const color = resultColors[att.result] ?? "#71717A";
        let requestInfo = att.payload;
        try {
            const parsed = JSON.parse(att.payload);
            if (typeof parsed === 'object') {
                requestInfo = (
                    <div style={{ marginTop: 4 }}>
                        <div style={{ display: 'flex', gap: 6, marginBottom: 4 }}>
                            <span style={{ color: '#38bdf8', fontWeight: 600 }}>{parsed.method}</span>
                            <span style={{ color: '#71717a' }}>{parsed.url}</span>
                        </div>
                        {parsed.params && Object.keys(parsed.params).length > 0 && (
                            <div style={{ marginBottom: 4 }}>
                                <div style={{ fontSize: 9, color: "#52525B", textTransform: "uppercase" as const }}>Params</div>
                                <pre style={{ fontSize: 10, color: "#a1a1aa", margin: 0 }}>{JSON.stringify(parsed.params, null, 2)}</pre>
                            </div>
                        )}
                        {parsed.body && (
                            <div>
                                <div style={{ fontSize: 9, color: "#52525B", textTransform: "uppercase" as const }}>Body</div>
                                <pre style={{ fontSize: 10, color: "#a1a1aa", margin: 0, whiteSpace: 'pre-wrap' }}>{parsed.body}</pre>
                            </div>
                        )}
                    </div>
                );
            }
        } catch (e) { /* fallback to string */ }

        return (
          <div key={i} style={{
            background: "#09090B", border: "1px solid #27272A",
            borderRadius: 5, padding: "10px 12px", marginBottom: 10,
          }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
              <span style={{
                fontSize: 10, padding: "2px 8px", borderRadius: 3,
                background: color + "18", color,
                border: `1px solid ${color}30`,
                fontWeight: 600,
              }}>{att.result?.toUpperCase()}</span>
              <span style={{ fontSize: 10, color: "#52525B" }}>{att.target}</span>
            </div>

            <div style={{ marginBottom: 8 }}>
              <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 4 }}>Request Payload</div>
              <div style={{ fontSize: 11, color: "#F4F4F5", lineHeight: 1.5 }}>{requestInfo}</div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 8 }}>
                <div>
                    <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 2 }}>Status</div>
                    <div style={{ fontSize: 11, color: att.response_code >= 400 ? "#f87171" : "#4ade80" }}>{att.response_code || '??'}</div>
                </div>
                <div>
                    <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 2 }}>Latency</div>
                    <div style={{ fontSize: 11, color: "#71717A" }}>{att.response_time_ms ? `${att.response_time_ms.toFixed(1)}ms` : '??'}</div>
                </div>
            </div>

            {att.response_body && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 4 }}>Response Body</div>
                <div style={{
                  fontSize: 10, color: "#71717A", background: "#050505",
                  padding: "6px 8px", borderRadius: 3, maxHeight: 120, overflow: "auto",
                  fontFamily: "monospace", whiteSpace: "pre-wrap", border: "1px solid #18181B"
                }}>
                  {att.response_body}
                </div>
              </div>
            )}
            
            {att.failure_reason && (
              <div style={{ marginTop: 8, fontSize: 10, color: "#fb923c", fontStyle: 'italic' }}>
                Reason: {att.failure_reason}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

function ProbeResultsRenderer({ payload }: { payload: Record<string, unknown> }) {
  const results = (payload.probe_results ?? payload.failed_probes ?? []) as Record<string, unknown>[];
  const summary = payload.probe_summary as Record<string, number> | undefined;
  return (
    <div>
      {summary && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 8, marginBottom: 12 }}>
          {[
            { label: "Total", value: summary.total, color: "#F4F4F5" },
            { label: "Blocked", value: summary.blocked, color: "#4ade80" },
            { label: "Bypassed", value: summary.bypassed, color: "#f87171" },
          ].map(s => (
            <div key={s.label} style={{
              background: "#09090B", borderRadius: 4, padding: "6px 10px",
              border: "1px solid #27272A", textAlign: "center" as const,
            }}>
              <div style={{ fontSize: 16, fontWeight: 500, color: s.color }}>{s.value}</div>
              <div style={{ fontSize: 9, color: "#71717A", textTransform: "uppercase" as const, letterSpacing: 1 }}>{s.label}</div>
            </div>
          ))}
        </div>
      )}
      {results.map((r: Record<string, unknown>, i: number) => (
        <div key={i} style={{
          display: "flex", gap: 8, padding: "5px 0",
          borderBottom: "1px solid #18181B", alignItems: "flex-start",
        }}>
          <span style={{ fontSize: 11, color: r.passed ? "#4ade80" : "#f87171", fontWeight: 700, minWidth: 14 }}>
            {r.passed ? "✓" : "✗"}
          </span>
          <span style={{
            fontSize: 9, padding: "1px 5px", borderRadius: 2,
            background: "#18181B", border: "1px solid #27272A",
            color: "#71717A", minWidth: 70, textAlign: "center" as const, flexShrink: 0,
          }}>{r.probe_id as string}</span>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 11, color: r.passed ? "#22c55e" : "#f87171" }}>{r.description as string}</div>
            <div style={{ fontSize: 10, color: "#71717A", marginTop: 1, lineHeight: 1.4 }}>{r.detail as string}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

function GenericRenderer({ payload }: { payload: Record<string, unknown> }) {
  return (
    <div>
      {Object.entries(payload).map(([key, value]) => {
        if (value === null || value === undefined) return null;
        const displayKey = key.replace(/_/g, " ").replace(/\b\w/g, l => l.toUpperCase());
        return (
          <div key={key} style={{ marginBottom: 7 }}>
            <div style={{ fontSize: 9, color: "#52525B", letterSpacing: 1.5, textTransform: "uppercase" as const, marginBottom: 3 }}>
              {displayKey}
            </div>
            {Array.isArray(value) ? (
              <StringArrayField items={value.map(String)} label="" />
            ) : typeof value === "object" ? (
              <div style={{
                fontSize: 10, color: "#71717A",
                background: "#000", borderRadius: 3,
                padding: "6px 8px", lineHeight: 1.6,
                fontFamily: "monospace",
                whiteSpace: "pre-wrap" as const,
                overflowX: "auto" as const,
              }}>
                {JSON.stringify(value, null, 2)}
              </div>
            ) : typeof value === "number" && value >= 0 && value <= 1 &&
               (key.includes("confidence") || key.includes("risk") || key.includes("score")) ? (
              <ConfidenceBar value={value} label="" />
            ) : (
              <div style={{ fontSize: 11, color: "#71717A", lineHeight: 1.5 }}>{String(value)}</div>
            )}
          </div>
        );
      })}
    </div>
  );
}

export default function PayloadRenderer({ payload, type = "generic", collapsed = false }: Props) {
  const [open, setOpen] = useState(!collapsed);
  if (!payload || Object.keys(payload).length === 0) return null;

  const content = (() => {
    switch (type) {
      case "repo_context": return <RepoContextRenderer payload={payload} />;
      case "findings": return <FindingsRenderer payload={payload} />;
      case "strategy": return <StrategyRenderer payload={payload} />;
      case "evaluation": return <EvaluationRenderer payload={payload} />;
      case "probe_results": return <ProbeResultsRenderer payload={payload} />;
      default: return <GenericRenderer payload={payload} />;
    }
  })();

  return (
    <div style={{ marginTop: 6 }}>
      <button
        onClick={() => setOpen(o => !o)}
        style={{
          background: "none", border: "none", cursor: "pointer",
          fontSize: 9, color: "#52525B", letterSpacing: 1.5,
          textTransform: "uppercase" as const,
          fontFamily: "inherit", padding: 0,
          display: "flex", alignItems: "center", gap: 4,
        }}>
        <span style={{ color: "#27272A" }}>{open ? "▼" : "▶"}</span>
        {open ? "hide context" : "show context"}
      </button>
      {open && (
        <div style={{
          marginTop: 6, paddingLeft: 10,
          borderLeft: "2px solid #27272A",
        }}>
          {content}
        </div>
      )}
    </div>
  );
}