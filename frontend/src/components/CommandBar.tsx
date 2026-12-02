import React, { useState } from "react";
import { Send } from "lucide-react";
import { api, ApiError } from "../services/api";
import type { TaskStatus } from "../types";
import { VoiceInput } from "./VoiceInput";

interface CommandBarProps {
  onTaskStarted: (task: TaskStatus) => void;
  disabled: boolean;
}

export function CommandBar({ onTaskStarted, disabled }: CommandBarProps) {
  const [instruction, setInstruction] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submitInstruction = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed) return;

    setLoading(true);
    setError(null);
    try {
      const task = await api.createTask({ instruction: trimmed });
      setInstruction("");
      onTaskStarted(task);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setError(
          "Web task runner endpoint (/api/tasks) is not enabled in extension-only mode. Run tasks from the Chrome Extension popup."
        );
      } else {
        setError(err instanceof Error ? err.message : "Failed to start task.");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitInstruction(instruction);
  };

  return (
    <div className="card" style={{ marginBottom: "2rem" }}>
      <h2 className="card-title">Command VisiLite</h2>
      <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
        <div className="input-group">
          <input
            type="text"
            className="input"
            placeholder="e.g. Complete the registration form using saved vault tokens..."
            value={instruction}
            onChange={(e) => setInstruction(e.target.value)}
            disabled={disabled || loading}
          />
          <button type="submit" className="btn btn-primary" disabled={!instruction.trim() || disabled || loading}>
            <Send size={18} />
            {loading ? "Starting..." : "Run"}
          </button>
        </div>

        <VoiceInput
          disabled={disabled || loading}
          onConfirmTranscript={async (confirmed) => {
            setInstruction(confirmed);
            await submitInstruction(confirmed);
          }}
        />

        {error && (
          <div
            role="alert"
            style={{
              padding: "0.625rem 0.75rem",
              borderRadius: "var(--radius-md)",
              backgroundColor: "rgba(239, 68, 68, 0.08)",
              border: "1px solid var(--danger-color)",
              color: "var(--danger-color)",
              fontSize: "0.875rem",
            }}
          >
            {error}
          </div>
        )}
      </form>
    </div>
  );
}
