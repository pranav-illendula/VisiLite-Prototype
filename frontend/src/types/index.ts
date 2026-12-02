export type TaskCreate = {
  instruction: string;
  start_url?: string;
};

export type PendingConfirmation = {
  action?: string | { action?: string; element_id?: string };
  element_id?: string;
  value?: string;
  destination?: string;
  reason?: string;
};

export type TaskLastAction = {
  action?: string;
  element_id?: string;
  reason?: string;
};

export type TaskStatus = {
  id: string;
  instruction: string;
  status: "idle" | "running" | "awaiting_confirmation" | "completed" | "failed" | "cancelled" | "blocked";
  current_url: string;
  current_page: string;
  current_action: string;
  step: number;
  message: string;
  pending_confirmation?: PendingConfirmation | null;
  last_model_context?: unknown;
  last_action?: TaskLastAction | null;
  last_guard?: unknown;
};

export type PrivacyStats = {
  pii_detected_locally: number;
  pii_tokenized: number;
  raw_pii_sent_to_ai: number;
  sanitized_context_sent: boolean;
  blocked_actions: number;
};

export type PerfStats = {
  dom_scans: number;
  dom_processing_latency_ms: number;
  accessibility_processing_latency_ms: number;
  ocr_invocations: number;
  ocr_skipped: number;
  average_ocr_latency_ms: number;
  last_ocr_latency_ms: number;
  ocr_regions: number;
  last_ocr_reason: string;
  llm_calls: number;
  llm_latency_ms: number;
  agent_steps: number;
  blocked_actions: number;
  completed_actions: number;
  ocr_events?: Array<Record<string, unknown>>;
  ocr_model_load_count?: number;
};

export type HealthResponse = {
  status: string;
  llm_provider: string;
  llm_available: boolean;
  ocr_enabled: boolean;
  ocr_loaded: boolean;
  browser_ready: boolean;
  privacy_gateway: string;
};

export type VaultStatusResponse = {
  initialized: boolean;
  locked: boolean;
  fields: string[];
};

export type VoiceStatusResponse = {
  enabled: boolean;
  provider: string;
  mode_label: string;
  hosted_opt_in: boolean;
  available: boolean;
  max_bytes: number;
  max_duration_seconds: number;
  allowed_mime_types: string[];
  disclosure: string;
  unavailable_reason?: string | null;
};

export type VoiceTranscribeResponse = {
  transcript: string;
  provider: string;
  duration_seconds?: number | null;
  empty: boolean;
};
