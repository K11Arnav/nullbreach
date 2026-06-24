import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useScan } from "../context/ScanContext";
import SevBadge from "../components/shared/SevBadge";
import { SEV_COLOR, STATUS_COLOR } from "../constants";
import { startScan, listScans } from "../api/scanApi";

const MOCK_SCANS = [
  { scan_id: "s1", repo_path: "acme-corp/backend-api", status: "triage", vulns_found: 2, vulns_fixed: 0, duration: "4m 12s", loopCycles: 0 },
  { scan_id: "s2", repo_path: "acme-corp/auth-service", status: "done", vulns_found: 5, vulns_fixed: 2, duration: "6m 48s", loopCycles: 3 },
  { scan_id: "s3", repo_path: "acme-corp/payments-api", status: "done", vulns_found: 2, vulns_fixed: 1, duration: "3m 20s", loopCycles: 1 },
];

export default function Dashboard() {
  const [repoInput, setRepoInput] = useState("");
  const [launching, setLaunching] = useState(false);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const { setScanId, setRepoPath, setScanStatus } = useScan();
  const navigate = useNavigate();

  useEffect(() => {
    const fetchScans = async () => {
      try {
        const data = await listScans();
        const live = data.scans || [];
        // Show live scans first, then mocks if we want to fill the table
        setScans(live.length > 0 ? live : MOCK_SCANS);
      } catch (e) {
        console.error("Failed to fetch scans", e);
        setScans(MOCK_SCANS);
      } finally {
        setLoading(false);
      }
    };
    fetchScans();
  }, []);

  const handleLaunch = async () => {
    if (!repoInput.trim()) return;
    setLaunching(true);
    
    try {
      const data = await startScan(repoInput);
      setLaunching(false);
      setScanId(data.scan_id);
      setRepoPath(repoInput);
      setScanStatus("running");
      navigate("/live");
    } catch (e) {
      console.error("Scan failed to launch", e);
      setLaunching(false);
      alert("Failed to connect to backend. Make sure it is running on port 8000.");
    }
  };

  const handleStartScan = (id, path) => {
    setScanId(id);
    setRepoPath(path);
    setScanStatus("running");
    navigate("/live");
  };

  const stats = {
    completed: scans.filter(s => s.status === "completed" || s.status === "done").length,
    active: scans.filter(s => s.status === "running" || s.status === "starting" || s.status === "triage").length,
    findings: scans.reduce((acc, s) => acc + (s.vulns_found || 0), 0),
    avgCycles: scans.length > 0 ? (scans.reduce((acc, s) => acc + (s.loopCycles || 0), 0) / scans.length).toFixed(1) : "0.0"
  };

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1000px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <header style={{ marginBottom: "40px" }}>
        <h1 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Security Overview</h1>
        <p style={{ fontSize: "14px", color: "#71717A" }}>Real-time autonomous vulnerability assessment and remediation.</p>
      </header>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "16px", marginBottom: "40px" }}>
        {[
          { label: "Completed Scans", value: stats.completed },
          { label: "Active Scans", value: stats.active, accent: stats.active > 0 ? "#EF4444" : null },
          { label: "Total Findings", value: stats.findings, accent: stats.findings > 0 ? "#EF4444" : null },
          { label: "Avg Loop Cycles", value: stats.avgCycles },
        ].map(s => (
          <div key={s.label} style={{ 
            background: "#09090B", 
            border: `1px solid ${s.accent ? s.accent + "30" : "#27272A"}`, 
            borderRadius: "8px", 
            padding: "20px",
            boxShadow: s.accent ? `${s.accent}05 0px 4px 20px` : "none"
          }}>
            <div style={{ fontSize: "11px", color: "#71717A", fontWeight: "500", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "8px" }}>{s.label}</div>
            <div style={{ fontSize: "28px", fontWeight: "600", color: s.accent || "#F4F4F5" }}>{s.value}</div>
          </div>
        ))}
      </div>

      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px", marginBottom: "40px" }}>
        <div style={{ display: "flex", gap: "12px", alignItems: "flex-end" }}>
          <div style={{ flex: 1 }}>
            <label style={{ fontSize: "12px", color: "#A1A1AA", display: "block", marginBottom: "8px" }}>Repository or Local Path</label>
            <input value={repoInput} onChange={e => setRepoInput(e.target.value)} onKeyDown={e => e.key === "Enter" && handleLaunch()}
              placeholder="e.g. org/repo or /path/to/archive.zip"
              style={{ 
                width: "100%", 
                background: "#000000", 
                border: "1px solid #27272A", 
                borderRadius: "6px", 
                padding: "10px 14px", 
                color: "#F4F4F5", 
                fontSize: "14px", 
                outline: "none",
                transition: "border-color 0.2s",
              }} />
          </div>
          <button onClick={handleLaunch} disabled={!repoInput.trim() || launching}
            style={{ 
              background: launching ? "#27272A" : "#EF4444", 
              border: "none", 
              borderRadius: "6px", 
              padding: "10px 24px", 
              color: "#fff", 
              fontSize: "14px", 
              fontWeight: "600", 
              cursor: "pointer", 
              opacity: !repoInput.trim() ? 0.5 : 1,
              transition: "all 0.2s"
            }}>
            {launching ? "Starting..." : "Start Scan"}
          </button>
        </div>
        <div style={{ display: "flex", gap: "20px", marginTop: "16px" }}>
          {["Sandbox Mode", "Delta Scan", "Resume Latest"].map(f => (
            <label key={f} style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "12px", color: "#71717A", cursor: "pointer" }}>
              <input type="checkbox" style={{ accentColor: "#EF4444" }} defaultChecked={f === "Sandbox Mode"} />{f}
            </label>
          ))}
        </div>
      </div>

      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", overflow: "hidden" }}>
        {loading ? (
          <div style={{ padding: "40px", textAlign: "center", color: "#71717A" }}>Loading scan history...</div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #27272A", background: "#000000" }}>
                {["Repository", "Status", "Findings", "Duration"].map(h => (
                  <th key={h} style={{ padding: "14px 20px", textAlign: "left", fontSize: "11px", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.05em", fontWeight: "500" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {scans.map(scan => {
                const status = scan.status?.toLowerCase() || "unknown";
                return (
                  <tr key={scan.scan_id} onClick={() => status === "triage" && handleStartScan(scan.scan_id, scan.repo_path)} style={{ cursor: status === "triage" ? "pointer" : "default", borderBottom: "1px solid #18181B" }}>
                    <td style={{ padding: "16px 20px" }}>
                      <div style={{ fontSize: "14px", color: "#F4F4F5", fontWeight: "500" }}>{scan.repo_path}</div>
                      <div style={{ fontSize: "12px", color: "#71717A" }}>{scan.scan_id.substring(0, 8)}</div>
                    </td>
                    <td style={{ padding: "16px 20px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <div style={{ width: "6px", height: "6px", borderRadius: "50%", background: STATUS_COLOR[status] || "#71717A" }} />
                        <span style={{ fontSize: "12px", color: "#A1A1AA", textTransform: "capitalize" }}>{status}</span>
                      </div>
                    </td>
                    <td style={{ padding: "16px 20px" }}>
                      <div style={{ display: "flex", gap: "6px" }}>
                        {scan.vulns_found > 0 && <SevBadge label={`${scan.vulns_found} Detected`} color="#EF4444" />}
                        {scan.vulns_fixed > 0 && <SevBadge label={`${scan.vulns_fixed} Fixed`} color="#22C55E" />}
                        {!scan.vulns_found && !scan.vulns_fixed && <span style={{ color: "#3F3F46", fontSize: "12px" }}>—</span>}
                      </div>
                    </td>
                    <td style={{ padding: "16px 20px", fontSize: "13px", color: "#71717A" }}>{scan.duration || "—"}</td>
                  </tr>
                );
              })}
              {scans.length === 0 && (
                <tr>
                  <td colSpan="4" style={{ padding: "40px", textAlign: "center", color: "#3F3F46" }}>No recent scans found.</td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
