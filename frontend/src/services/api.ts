import type {
  HealthResponse,
  PerfStats,
  PrivacyStats,
  TaskCreate,
  TaskStatus,
  VaultStatusResponse,
  VoiceStatusResponse,
  VoiceTranscribeResponse,
} from "../types";

const API_BASE = (import.meta.env.VITE_API_BASE || "").replace(/\/+$/, "");
const TOKEN_STORAGE_KEY = "visilite_api_token";

export const POLLING_INTERVALS = {
  TASK: 1500,
  PRIVACY_STATS: 2000,
  HEALTH: 5000,
} as const;

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail ? `API error (${status}): ${detail}` : `API error (${status})`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export function getApiToken(): string {
  try {
    const stored = window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
    if (stored && stored.trim()) {
      return stored.trim();
    }
  } catch {
    // Ignore storage access errors in restricted environments
  }
  const envToken = import.meta.env.VITE_API_TOKEN;
  return typeof envToken === "string" ? envToken.trim() : "";
}

export function setApiToken(token: string): void {
  try {
    const cleaned = token.trim();
    if (cleaned) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, cleaned);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors
  }
}

async function parseErrorDetail(response: Response): Promise<string> {
  try {
    const text = await response.text();
    if (!text) return response.statusText || "Request failed";
    try {
      const parsed = JSON.parse(text) as { detail?: unknown; message?: unknown };
      if (typeof parsed.detail === "string" && parsed.detail) return parsed.detail;
      if (typeof parsed.message === "string" && parsed.message) return parsed.message;
    } catch {
      // Plain text error response
    }
    return text.slice(0, 200);
  } catch {
    return response.statusText || "Request failed";
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getApiToken();
  const headers = new Headers(init?.headers);
  const isFormData = typeof FormData !== "undefined" && init?.body instanceof FormData;
  if (!isFormData && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token && !headers.has("X-VisiLite-Token")) {
    headers.set("X-VisiLite-Token", token);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });

  if (!response.ok) {
    const detail = await parseErrorDetail(response);
    throw new ApiError(response.status, detail);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const api = {
  getHealth: () => requestJson<HealthResponse>("/api/system/health"),
  getPrivacyStats: () => requestJson<PrivacyStats>("/api/privacy/statistics"),
  getPerformanceStats: () => requestJson<PerfStats>("/api/performance/statistics"),
  getAuditLogs: () => requestJson<Array<Record<string, unknown>>>("/api/audit/logs"),
  getVaultStatus: () => requestJson<VaultStatusResponse>("/api/vault/status"),
  unlockVault: (password: string) =>
    requestJson<{ unlocked: boolean; fields: string[] }>("/api/vault/unlock", {
      method: "POST",
      body: JSON.stringify({ password }),
    }),
  lockVault: () =>
    requestJson<{ locked: boolean }>("/api/vault/lock", {
      method: "POST",
    }),
  createTask: (task: TaskCreate) =>
    requestJson<TaskStatus>("/api/tasks", {
      method: "POST",
      body: JSON.stringify(task),
    }),
  getTask: (id: string) => requestJson<TaskStatus>(`/api/tasks/${encodeURIComponent(id)}`),
  approveAction: (id: string, allow: boolean) =>
    requestJson<TaskStatus>(`/api/tasks/${encodeURIComponent(id)}/approve?allow=${allow}`, {
      method: "POST",
    }),
  cancelTask: (id: string) =>
    requestJson<TaskStatus>(`/api/tasks/${encodeURIComponent(id)}/cancel`, {
      method: "POST",
    }),
  getVoiceStatus: () => requestJson<VoiceStatusResponse>("/api/voice/status"),
  transcribeVoice: (audioBlob: Blob, durationMs: number, signal?: AbortSignal) => {
    const formData = new FormData();
    formData.append("file", audioBlob, "voice-command.webm");
    formData.append("duration_ms", String(Math.max(0, Math.round(durationMs))));
    return requestJson<VoiceTranscribeResponse>("/api/voice/transcribe", {
      method: "POST",
      body: formData,
      signal,
    });
  },
};
