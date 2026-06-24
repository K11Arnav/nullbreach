export const SEV_COLOR = { 
  critical: "#EF4444", 
  high: "#F97316",     
  medium: "#FACC15",   
  low: "#22C55E"       
};

export const STATUS_COLOR = { 
  running: "#EF4444", 
  triage: "#FACC15", 
  exploiting: "#F97316", 
  patching: "#3B82F6", 
  done: "#22C55E", 
  queued: "#71717A" 
};

export const AGENT_COLORS = { 
  PF: "#71717A", 
  A1: "#06B6D4", 
  A2: "#EAB308", 
  A3: "#8B5CF6", 
  A4: "#F43F5E", 
  A5: "#10B981", 
  A6: "#F97316",
  GATE: "#F472B6" 
};

export const PIPELINE_AGENTS = [
  { code: "PF", name: "Pre-flight", done: true },
  { code: "A1", name: "Context+Intel", done: true },
  { code: "A2", name: "Vuln Analyst", done: true },
  { code: "A3", name: "Strategy", done: false, active: true },
  { code: "A4", name: "Executor", done: false },
  { code: "A5", name: "Patch Gen", done: false },
  { code: "A6", name: "Validator", done: false },
];
