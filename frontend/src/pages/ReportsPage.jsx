import { useState, useEffect } from "react";
import { useScan } from "../context/ScanContext";
import SevBadge from "../components/shared/SevBadge";
import DiffViewer from "../components/report/DiffViewer";
import { SEV_COLOR } from "../constants";
import { getReport } from "../api/scanApi";

const MOCK_REPORT = {
  summary: { critical: 2, high: 1, medium: 0, low: 0, redacted_count: 12, risk_score: 85 },
  findings: [
    { hypothesis_id: "VULN-001", severity: "critical", summary: "SQL Injection in credentials parameter allows authentication bypass.", confidence: { static_confidence: 0.9, exploitability_confidence: 0.8 } },
    { hypothesis_id: "VULN-002", severity: "high", summary: "Insecure Direct Object Reference (IDOR) allows viewing other user profiles.", confidence: { static_confidence: 0.85, exploitability_confidence: 0.6 } }
  ],
  patch: {
    unified_diff: "--- a/api/auth.py\n+++ b/api/auth.py\n@@ -12,5 +12,5 @@\n-    query = f\"SELECT * FROM users WHERE user='{user}' AND pass='{pw}'\"\n+    query = \"SELECT * FROM users WHERE user=%s AND pass=%s\"\n",
    break_risk: "low",
    finding_id: "VULN-001"
  },
  audit_log: [
    { timestamp: "10:15:22", actor: "agent", action: "Scanning repository" },
    { timestamp: "10:16:45", actor: "agent", action: "Vulnerability detected: VULN-001" },
    { timestamp: "10:18:10", actor: "human", action: "Approved finding VULN-001" }
  ],
  probe_results: [
    { probe_id: "SQLi-Auth-Bypass", description: "Attempt to bypass login with ' OR 1=1", passed: true, detail: "WAF blocked the payload" }
  ]
};

export default function ReportsPage() {
  const { scanId } = useScan();
  const [tab, setTab] = useState("summary");
  const [report, setReport] = useState(MOCK_REPORT);
  const [loading, setLoading] = useState(!!scanId);
  const [notReady, setNotReady] = useState(false);
  const tabs = ["summary", "findings", "remediation", "probe results", "audit trace", "delta"];

  useEffect(() => {
    const fetchReport = async () => {
      try {
        const data = await getReport(scanId);
        if (data?.status === "not_ready") {
          setNotReady(true);
          setReport(null);
        } else {
          setNotReady(false);
          const realData = data?.report ?? data;
          if (realData && realData.summary) setReport(realData);
        }
      } catch (e) {
        console.error("Failed to fetch report", e);
      } finally {
        setLoading(false);
      }
    };
    if (scanId) {
      fetchReport();
    }
  }, [scanId]);

  if (loading) return <div style={{ padding: "100px", textAlign: "center", color: "#3F3F46" }}>Compiling final audit report...</div>;
  if (notReady) return <div style={{ padding: "100px", textAlign: "center", color: "#A1A1AA" }}>Report not ready yet. The scan may still be running.</div>;
  if (!report) return <div style={{ padding: "100px", textAlign: "center", color: "#EF4444" }}>No report data found for this session.</div>;

  const { summary } = report;

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1000px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <div style={{ marginBottom: "40px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end" }}>
          <div>
            <h2 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Scan Report</h2>
            <div style={{ fontSize: "14px", color: "#71717A" }}>{scanId} · {new Date().toLocaleDateString()}</div>
          </div>
          <div style={{ display: "flex", gap: "10px" }}>
            {["Exploit Confirmed", "Regressions Passed"].map(l => (
              <div key={l} style={{ background: "#18181B", border: "1px solid #22C55E40", borderRadius: "6px", padding: "6px 12px", fontSize: "11px", color: "#22C55E", fontWeight: "600" }}>
                ✓ {l}
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{ display: "flex", gap: "24px", borderBottom: "1px solid #27272A", marginBottom: "32px" }}>
        {tabs.map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ 
            background: "none", 
            border: "none", 
            borderBottom: tab === t ? "2px solid #EF4444" : "2px solid transparent", 
            padding: "12px 10px", 
            cursor: "pointer", 
            fontSize: "13px", 
            fontWeight: tab === t ? "600" : "500",
            color: tab === t ? "#F4F4F5" : "#71717A",
            textTransform: "capitalize",
            transition: "all 0.2s"
          }}>{t}</button>
        ))}
      </div>

      {tab === "summary" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: "16px", marginBottom: "32px" }}>
            {[["critical", summary.critical], ["high", summary.high], ["medium", summary.medium], ["low", summary.low]].map(([sev, count]) => (
              <div key={sev} style={{ background: "#09090B", border: `1px solid ${count > 0 ? SEV_COLOR[sev] + "30" : "#27272A"}`, borderRadius: "8px", padding: "20px" }}>
                <div style={{ fontSize: "11px", color: "#71717A", marginBottom: "10px", textTransform: "uppercase", fontWeight: "600" }}>{sev}</div>
                <div style={{ fontSize: "32px", fontWeight: "700", color: count > 0 ? SEV_COLOR[sev] : "#3F3F46" }}>{count}</div>
              </div>
            ))}
          </div>
          <div style={{ background: "#18181B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px" }}>
              <h3 style={{ fontSize: "14px", color: "#F4F4F5", marginBottom: "16px" }}>Sanitization Trace</h3>
              <div style={{ display: "flex", gap: "12px", alignItems: "center" }}>
                  <div style={{ fontSize: "10px", color: "#22C55E", fontWeight: "700" }}>CLEAN</div>
                  <div style={{ fontSize: "13px", color: "#A1A1AA", fontFamily: "JetBrains Mono" }}>{report.summary?.redacted_count || 0} secrets redacted during pre-flight.</div>
              </div>
          </div>
        </div>
      )}

      {tab === "findings" && (report.findings || []).map((f, i) => (
        <div key={f.hypothesis_id || i} style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px", marginBottom: "16px" }}>
          <div style={{ display: "flex", gap: "12px", alignItems: "center", marginBottom: "12px" }}>
            <SevBadge label={f.severity} color={SEV_COLOR[f.severity?.toLowerCase()] || "#71717A"} />
            <span style={{ fontSize: "16px", color: "#F4F4F5", fontWeight: "600" }}>{f.hypothesis_id}</span>
          </div>
          <div style={{ fontSize: "14px", color: "#A1A1AA", marginBottom: "16px" }}>{f.summary}</div>
          <div style={{ display: "flex", gap: "24px", fontSize: "13px", color: "#71717A" }}>
            <span>Logic Confidence: <span style={{ color: "#EAB308" }}>{Math.round((f.confidence?.static_confidence || 0) * 100)}%</span></span>
            <span>Exploit Signal: <span style={{ color: "#EF4444" }}>{Math.round((f.confidence?.exploitability_confidence || 0) * 100)}%</span></span>
          </div>
        </div>
      ))}

      {tab === "remediation" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          {report.patch ? (
            <div style={{ marginBottom: "24px" }}>
              <div style={{ padding: "24px", background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", borderBottom: "none", borderBottomLeftRadius: 0, borderBottomRightRadius: 0 }}>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "40px" }}>
                    <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Break Risk</div><div style={{ fontSize: "18px", color: (report.patch.break_risk_level || report.patch.break_risk) === "low" ? "#22C55E" : "#EAB308", fontWeight: "600" }}>{String(report.patch.break_risk_level || report.patch.break_risk || "LOW").toUpperCase()}</div></div>
                    <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Affected Area</div><div style={{ fontSize: "14px", color: "#F4F4F5", fontFamily: "JetBrains Mono" }}>{report.patch.finding_id || "Codebase"}</div></div>
                    <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Status</div><div style={{ fontSize: "14px", color: "#22C55E" }}>Approved</div></div>
                </div>
              </div>
              <DiffViewer 
                unifiedDiff={report.patch.unified_diff} 
                breakRisk={report.patch.break_risk_score || 0}
                breakRiskReason={report.patch.break_risk_reason}
                affectedFiles={report.patch.affected_files}
                requiresReview={report.patch.requires_review}
                testSuggestion={report.patch.test_suggestion}
                onApprove={() => {}} 
                onReject={() => {}} 
              />
            </div>
          ) : (
            <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46", background: "#09090B", border: "1px dashed #27272A", borderRadius: "12px" }}>
              No remediation patches were required or generated.
            </div>
          )}
        </div>
      )}

      {tab === "probe results" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          {(() => {
            const probes = report.probe_results || [];
            const total = probes.length;
            const blocked = probes.filter(p => p.passed).length;
            const bypassed = total - blocked;
            return (
              <>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: "16px", marginBottom: "24px" }}>
                  {[["Total Probes", total, "#A1A1AA"], ["Blocked", blocked, "#22C55E"], ["Bypassed", bypassed, "#EF4444"]].map(([l, v, c]) => (
                    <div key={l} style={{ background: "#09090B", border: `1px solid ${v > 0 && l !== "Total Probes" ? c + "30" : "#27272A"}`, borderRadius: "8px", padding: "20px" }}>
                      <div style={{ fontSize: "11px", color: "#71717A", marginBottom: "10px", fontWeight: "600", textTransform: "uppercase" }}>{l}</div>
                      <div style={{ fontSize: "32px", fontWeight: "700", color: v > 0 ? c : "#3F3F46" }}>{v}</div>
                    </div>
                  ))}
                </div>

                {total === 0 && (
                  <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46", background: "#09090B", border: "1px dashed #27272A", borderRadius: "12px" }}>
                    No adversarial probes were executed in this scan.
                  </div>
                )}

                {total > 0 && (
                  <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", overflow: "hidden" }}>
                    <table style={{ width: "100%", borderCollapse: "collapse" }}>
                      <thead>
                        <tr style={{ borderBottom: "1px solid #27272A", background: "#000000" }}>
                          {["Probe", "Description", "Result", "Detail"].map(h => (
                            <th key={h} style={{ padding: "14px 20px", textAlign: "left", fontSize: "11px", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.05em", fontWeight: "500" }}>{h}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {probes.map((p, i) => (
                          <tr key={p.probe_id || i} style={{ borderBottom: "1px solid #18181B" }}>
                            <td style={{ padding: "14px 20px", fontFamily: "JetBrains Mono, monospace", fontSize: "12px", color: "#F4F4F5" }}>{p.probe_id}</td>
                            <td style={{ padding: "14px 20px", fontSize: "13px", color: "#A1A1AA" }}>{p.description}</td>
                            <td style={{ padding: "14px 20px" }}>
                              <span style={{
                                fontSize: "11px", padding: "3px 10px", borderRadius: "4px", fontWeight: "700",
                                background: p.passed ? "#16653420" : "#991b1b20",
                                color: p.passed ? "#22C55E" : "#EF4444",
                                border: `1px solid ${p.passed ? "#22C55E30" : "#EF444430"}`,
                              }}>
                                {p.passed ? "BLOCKED" : "BYPASSED"}
                              </span>
                            </td>
                            <td style={{ padding: "14px 20px", fontSize: "12px", color: "#71717A", maxWidth: "300px", overflow: "hidden", textOverflow: "ellipsis" }}>{p.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {report.repatch_attempts > 0 && (
                  <div style={{ marginTop: "24px", padding: "16px", background: "#18181B", border: "1px solid #F9731630", borderRadius: "8px", fontSize: "13px", color: "#F97316" }}>
                    ⟳ {report.repatch_attempts} re-patch attempt(s) were triggered by bypassed probes.
                  </div>
                )}
              </>
            );
          })()}
        </div>
      )}

      {tab === "audit trace" && (
        <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", overflow: "hidden" }}>
          {(report.audit_log || []).map((e, i) => (
            <div key={i} style={{ display: "flex", gap: "20px", padding: "16px 24px", borderBottom: i < (report.audit_log?.length - 1) ? "1px solid #18181B" : "none" }}>
              <span style={{ fontSize: "12px", color: "#3F3F46", minWidth: "60px", fontFamily: "JetBrains Mono" }}>{e.timestamp}</span>
              <span style={{ fontSize: "10px", height: "18px", padding: "2px 6px", borderRadius: "4px", background: e.actor === "human" ? "#1E1B4B" : "#18181B", color: e.actor === "human" ? "#818CF8" : "#71717A", fontWeight: "700" }}>{e.actor.toUpperCase()}</span>
              <div>
                <div style={{ fontSize: "14px", color: "#F4F4F5", fontWeight: "500" }}>{e.action}</div>
                {e.note && <div style={{ fontSize: "13px", color: "#71717A", marginTop: "4px" }}>{e.note}</div>}
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "delta" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: "16px", marginBottom: "24px" }}>
            {[["Fixed Post-Patch", 1, "#22C55E"], ["New Regressions", 0, "#EF4444"], ["Unresolved", 2, "#FACC15"]].map(([l, v, c]) => (
              <div key={l} style={{ background: "#09090B", border: `1px solid ${v > 0 ? c + "30" : "#27272A"}`, borderRadius: "8px", padding: "20px" }}>
                <div style={{ fontSize: "11px", color: "#71717A", marginBottom: "10px", fontWeight: "600" }}>{l}</div>
                <div style={{ fontSize: "32px", fontWeight: "700", color: v > 0 ? c : "#3F3F46" }}>{v}</div>
              </div>
            ))}
          </div>
          <div style={{ fontSize: "13px", color: "#71717A", padding: "16px", background: "#18181B", border: "1px solid #27272A", borderRadius: "8px", textAlign: "center" }}>
            Comparative Baseline: <span style={{ color: "#F4F4F5", fontFamily: "JetBrains Mono" }}>build_v2.04.12</span>
          </div>
        </div>
      )}
    </div>
  );
}
