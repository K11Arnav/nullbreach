import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useScan } from "../context/ScanContext";
import SevBadge from "../components/shared/SevBadge";
import ConfBar from "../components/shared/ConfBar";
import { SEV_COLOR } from "../constants";
import { getTriage, postTriageDecision, completeTriage } from "../api/scanApi";

function FindingCard({ scanId, finding, index, onDecision }) {
  const [open, setOpen] = useState(index === 0);
  const [ctxInput, setCtxInput] = useState("");
  const [showCtx, setShowCtx] = useState(false);
  const [reEval, setReEval] = useState(null);
  const [evaling, setEvaling] = useState(false);
  const [status, setStatus] = useState(finding.decision || "pending");
  const done = status !== "pending";

  const handleDecision = async (decision) => {
    setEvaling(true);
    try {
      await postTriageDecision(scanId, finding.id, decision, ctxInput);
      setStatus(decision);
      onDecision(finding.id, decision);
    } catch (e) {
      console.error("Decision failed", e);
    }
    setEvaling(false);
  };

  const submitContext = async () => {
    if (!ctxInput.trim()) return;
    setEvaling(true);
    try {
      const data = await postTriageDecision(scanId, finding.id, "context", ctxInput);
      if (data.reeval) {
        setReEval(data.reeval);
        setShowCtx(false);
      }
    } catch (e) {
      console.error("Context submission failed", e);
    }
    setEvaling(false);
  };

  return (
    <div style={{ 
      background: "#09090B", 
      border: `1px solid ${done ? (finding.status === "approved" ? "#22C55E30" : "#EF444420") : "#27272A"}`, 
      borderRadius: "12px", 
      marginBottom: "16px",
      overflow: "hidden",
      transition: "all 0.3s ease"
    }}>
      <div onClick={() => setOpen(!open)} style={{ display: "flex", alignItems: "center", gap: "16px", padding: "16px 20px", cursor: "pointer", background: open ? "#18181B40" : "transparent" }}>
        <SevBadge label={finding.severity} color={SEV_COLOR[finding.severity?.toLowerCase()] || "#71717A"} />
        <span style={{ fontSize: "14px", color: "#F4F4F5", flex: 1, fontWeight: "500" }}>{finding.hypothesis_id}</span>
        <span style={{ fontSize: "11px", color: "#71717A", fontFamily: "JetBrains Mono" }}>{finding.attack_surface}</span>
        {done && <span style={{ fontSize: "11px", color: status === "exploit" ? "#22C55E" : "#71717A" }}>{status === "exploit" ? "Approved" : "Dismissed"}</span>}
        <span style={{ color: "#3F3F46", fontSize: "18px", width: "20px", textAlign: "center" }}>{open ? "−" : "+"}</span>
      </div>

      {open && (
        <div style={{ padding: "0 20px 20px" }}>
          <div style={{ marginBottom: "16px", fontSize: "13px", color: "#A1A1AA", lineHeight: "1.6" }}>{finding.summary}</div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "20px" }}>
            <div style={{ background: "#000", border: "1px solid #27272A", borderRadius: "8px", padding: "16px" }}>
              <ConfBar value={finding.confidence?.static_confidence || 0} color="#EAB308" label="Analysis Depth" />
              <ConfBar value={finding.confidence?.exploitability_confidence || 0} color="#EF4444" label="Reachability" />
            </div>
          </div>

          {reEval && (
            <div style={{ background: "#1E1B4B40", border: "1px solid #312E81", borderRadius: "8px", padding: "16px", marginBottom: "20px", animation: "fadeUp 0.3s ease" }}>
              <div style={{ fontSize: "11px", color: "#818CF8", fontWeight: "700", textTransform: "uppercase", marginBottom: "8px" }}>Agent 2 Re-evaluation Result</div>
              <div style={{ fontSize: "13px", color: "#A5B4FC", lineHeight: "1.6" }}>{reEval.analysis || reEval.text || JSON.stringify(reEval)}</div>
              {reEval.new_confidence && <div style={{ marginTop: "12px", borderTop: "1px solid #312E81", paddingTop: "12px" }}>
                  <ConfBar value={reEval.new_confidence.static_confidence} color="#EAB308" label="New Static Confidence" />
                  <ConfBar value={reEval.new_confidence.exploitability_confidence} color="#EF4444" label="New Exploitability" />
              </div>}
            </div>
          )}

          {showCtx && (
            <div style={{ marginBottom: "20px", animation: "fadeUp 0.2s ease" }}>
               <textarea 
                value={ctxInput} 
                onChange={e => setCtxInput(e.target.value)}
                placeholder="Provide context for re-evaluation (e.g. 'This is behind a VPN', 'Rate limiting is active here')..."
                style={{ width: "100%", height: "80px", background: "#000", border: "1px solid #27272A", borderRadius: "6px", padding: "10px", color: "#F4F4F5", fontSize: "13px", resize: "none", outline: "none", display: "block", marginBottom: "10px" }}
               />
               <div style={{ display: "flex", gap: "8px" }}>
                 <button onClick={submitContext} disabled={evaling} style={{ background: "#3B82F6", border: "none", borderRadius: "6px", padding: "8px 16px", color: "#fff", fontSize: "12px", fontWeight: "600", cursor: "pointer" }}>Submit for A2 Review</button>
                 <button onClick={() => setShowCtx(false)} style={{ background: "transparent", border: "none", color: "#71717A", fontSize: "12px", cursor: "pointer" }}>Cancel</button>
               </div>
            </div>
          )}

          {!done && !evaling && !showCtx && (
            <div style={{ display: "flex", gap: "10px" }}>
              <button onClick={() => handleDecision("approve")} style={{ background: "#22C55E", border: "none", borderRadius: "6px", padding: "10px 20px", color: "#fff", fontSize: "13px", fontWeight: "600", cursor: "pointer" }}>Approve Finding</button>
              <button onClick={() => setShowCtx(true)} style={{ background: "#27272A", border: "none", borderRadius: "6px", padding: "10px 20px", color: "#F4F4F5", fontSize: "13px", fontWeight: "500", cursor: "pointer" }}>Challenge / Add Context</button>
              <button onClick={() => handleDecision("dismiss")} style={{ background: "transparent", border: "1px solid #27272A", borderRadius: "6px", padding: "10px 20px", color: "#71717A", fontSize: "13px", cursor: "pointer" }}>Dismiss</button>
            </div>
          )}
          
          {evaling && <div style={{ fontSize: "12px", color: "#71717A", fontStyle: "italic" }}>Synchronizing decision with backend...</div>}
        </div>
      )}
    </div>
  );
}

const MOCK_FINDINGS = [
  { id: "f1", hypothesis_id: "VULN-001", severity: "critical", attack_surface: "/api/login", summary: "SQL Injection in credentials parameter allows authentication bypass.", confidence: { static_confidence: 0.9, exploitability_confidence: 0.8 }, decision: null },
  { id: "f2", hypothesis_id: "VULN-002", severity: "high", attack_surface: "/api/user/profile", summary: "Insecure Direct Object Reference (IDOR) allows viewing other user profiles.", confidence: { static_confidence: 0.85, exploitability_confidence: 0.6 }, decision: "dismiss" },
];

export default function FindingsPage() {
  const { scanId, scanStatus, setGateAlert, setScanStatus } = useScan();
  const navigate = useNavigate();
  const [items, setItems] = useState(MOCK_FINDINGS);
  const [loading, setLoading] = useState(!!scanId);
  const [globalInstructions, setGlobalInstructions] = useState("");

  useEffect(() => {
    const fetchFindings = async () => {
      try {
        const data = await getTriage(scanId);
        const live = data.findings || [];
        if (live.length > 0) setItems(live);
      } catch (e) {
        console.error("Failed to fetch triage findings", e);
      } finally {
        setLoading(false);
      }
    };
    if (scanId) {
      fetchFindings();
      const timer = setInterval(fetchFindings, 15000);
      return () => clearInterval(timer);
    }
  }, [scanId]);

  const allDone = items.length > 0 && items.every(f => f.decision && f.decision !== "context");
  const approvedCount = items.filter(f => f.decision === "approve").length;

  const handleDecision = (id, decision) => {
    setItems(prev => prev.map(f => f.id === id ? { ...f, decision: decision } : f));
  };

  const handleComplete = async () => {
    try {
      await completeTriage(scanId, globalInstructions);
    } catch (e) {
      console.error("Failed to signal triage completion", e);
    }
    setGateAlert(null);
    setScanStatus("running");
    navigate("/live");
  };

  return (
    <div style={{ padding: "40px 24px", maxWidth: "900px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      {/* Back button + status chip */}
      <div style={{ display: "flex", alignItems: "center", gap: "12px", marginBottom: "24px" }}>
        {scanId && (
          <button
            onClick={() => navigate("/live")}
            style={{
              background: "transparent",
              border: "1px solid #333",
              color: "#aaa",
              padding: "6px 14px",
              borderRadius: "4px",
              cursor: "pointer",
              fontSize: "13px",
              display: "flex",
              alignItems: "center",
              gap: "6px",
            }}
          >
            ← Back to Live Engine
          </button>
        )}
        {scanStatus === "running" && (
          <span style={{
            background: "#052e16",
            border: "1px solid #22c55e",
            color: "#22c55e",
            fontSize: "11px",
            padding: "3px 10px",
            borderRadius: "4px",
          }}>
            ● Agents running — view progress in Live Engine
          </span>
        )}
      </div>

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: "40px" }}>
        <div>
          <h2 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Review Findings</h2>
          <p style={{ fontSize: "14px", color: "#71717A" }}>Manual sign-off required before moving to the automated exploit phase.</p>
        </div>
        <div style={{ textAlign: "right" }}>
          <div style={{ fontSize: "28px", fontWeight: "600", color: "#EF4444" }}>{approvedCount}/{items.length}</div>
          <div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase" }}>Approved Items</div>
        </div>
      </div>

      {loading ? (
        <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46" }}>Fetching findings from orchestrator...</div>
      ) : (
        items.map((f, i) => (
          <FindingCard key={f.hypothesis_id || i} scanId={scanId} finding={f} index={i}
            onDecision={handleDecision} />
        ))
      )}

      {items.length === 0 && !loading && (
        <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46", background: "#09090B", border: "1px dashed #27272A", borderRadius: "12px" }}>
          No findings available yet. The pipeline may still be in the analysis phase.
        </div>
      )}

      {allDone && (
        <div style={{ 
          marginTop: "40px", 
          padding: "24px", 
          background: "#18181B", 
          borderRadius: "12px", 
          display: "flex", 
          justifyContent: "space-between", 
          alignItems: "center",
          border: "1px solid #EF444430"
        }}>
          <div>
            <div style={{ fontSize: "16px", color: "#F4F4F5", fontWeight: "600" }}>Ready for Remediation</div>
            <div style={{ fontSize: "14px", color: "#71717A", marginTop: "4px", marginBottom: "12px" }}>Exploits will be confirmed before patches are generated.</div>
            <textarea 
               value={globalInstructions}
               onChange={e => setGlobalInstructions(e.target.value)}
               placeholder="Optional: Provide global instructions for the agent (e.g. 'Prioritize auth fixes', 'Ignore port 8080')..."
               style={{ width: "100%", height: "60px", background: "#000", border: "1px solid #27272A", borderRadius: "6px", padding: "8px", color: "#F4F4F5", fontSize: "12px", resize: "none", outline: "none" }}
            />
          </div>
          <button onClick={handleComplete} style={{ background: "#EF4444", border: "none", borderRadius: "6px", padding: "12px 28px", color: "#fff", fontSize: "14px", fontWeight: "700", cursor: "pointer", marginLeft: "20px" }}>
            Begin Exploit Phase
          </button>
        </div>
      )}
    </div>
  );
}
