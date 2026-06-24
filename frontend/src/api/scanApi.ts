const BASE = "http://localhost:8000";

export const startScan = (repoPath: string) =>
  fetch(`${BASE}/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ repo_path: repoPath, max_loops: 5, sandbox: true }),
  }).then(r => r.json());

export const listScans = (limit: number = 20) =>
  fetch(`${BASE}/scans?limit=${limit}`).then(r => r.json());

export const getTriage = (scanId: string) =>
  fetch(`${BASE}/scan/${scanId}/triage`).then(r => r.json());

export const postTriageDecision = (scanId: string, findingId: string, decision: string, context?: string) =>
  fetch(`${BASE}/scan/${scanId}/triage/${findingId}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision, context }),
  }).then(r => r.json());

export const completeTriage = (scanId: string, instructions?: string) =>
  fetch(`${BASE}/scan/${scanId}/triage/complete`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_instructions: instructions }),
  }).then(r => r.json());

export const fetchSummary = (scanId: string): Promise<any> =>
  fetch(`${BASE}/scan/${scanId}/summary`).then(r => {
    if (!r.ok) throw new Error(`Summary fetch failed: ${r.status}`);
    return r.json();
  });

export const getReport = (scanId: string) =>
  fetch(`${BASE}/scan/${scanId}/report`).then(r => r.json());

export const approvePatch = async (scanId: string, approved: boolean, notes: string = "") => {
  const res = await fetch(`${BASE}/scan/${scanId}/approve-patch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ approved, notes }),
  });
  return res.json();
}

export function downloadJsonExport(data: any, scanId: string) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `nullbreach-${scanId}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
