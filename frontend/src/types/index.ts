export interface PatchPayload {
  finding_id: string;
  unified_diff: string;
  break_risk: number;
  break_risk_reason: string;
  affected_files: string[];
  requires_review: boolean;
  test_suggestion: string;
}

export type EventType =
  | "info" | "finding" | "warn" | "exploit" | "loop"
  | "success" | "done" | "heartbeat" | "triage_ready"
  | "triage_complete" | "patch_ready" | "loop_exhausted"
  | "reeval_result" | "triage_decision" | "loop_decision"
  | "agent_event" | "probe_result" | "scan_completed" | "scan_failed"
  | "app_snapshot" | "error" | "llm_raw_output";

export interface AgentEvent {
  id: string;
  timestamp: string;
  agent: string;
  agentCode: string;
  type: EventType;
  message: string;
  detail?: string;
  payload?: any;
  is_dynamic?: boolean;
}
