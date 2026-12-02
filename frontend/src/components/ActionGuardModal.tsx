import React, { useState } from "react";
import { ShieldAlert, CheckCircle, XCircle } from "lucide-react";
import { api } from "../services/api";
import type { TaskStatus } from "../types";

interface ActionGuardModalProps {
  task: TaskStatus | null;
  onResolved: () => void;
}

export function ActionGuardModal({ task, onResolved }: ActionGuardModalProps) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!task || task.status !== "awaiting_confirmation") return null;

  const pendingAction = task.pending_confirmation?.action;
  const actionName =
    typeof pendingAction === "string"
      ? pendingAction
      : pendingAction?.action || "sensitive_action";
  const elementId =
    task.pending_confirmation?.element_id ||
    (typeof pendingAction === "object" ? pendingAction?.element_id : undefined) ||
    "N/A";

  const handleDecision = async (allow: boolean) => {
    setSubmitting(true);
    setError(null);
    try {
      await api.approveAction(task.id, allow);
      onResolved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit confirmation.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-overlay">
      <div className="modal-content" role="dialog" aria-modal="true">
        <h2 className="card-title" style={{ color: "var(--warning-color)" }}>
          <ShieldAlert />
          Action Confirmation Required
        </h2>

        <p style={{ margin: "1rem 0", color: "var(--text-secondary)" }}>
          The agent is attempting to perform a potentially dangerous action. Please review and approve.
        </p>

        <div
          style={{
            backgroundColor: "var(--bg-color)",
            padding: "1rem",
            borderRadius: "var(--radius-md)",
            fontFamily: "monospace",
            fontSize: "0.875rem",
          }}
        >
          <strong>Action:</strong> {actionName}
          <br />
          <strong>Element ID:</strong> {elementId}
          <br />
          <strong>Reason:</strong> {task.pending_confirmation?.reason || "High-risk action"}
        </div>

        {error && (
          <p role="alert" style={{ marginTop: "0.75rem", color: "var(--danger-color)", fontSize: "0.875rem" }}>
            {error}
          </p>
        )}

        <div className="modal-actions">
          <button
            className="btn btn-outline"
            onClick={() => handleDecision(false)}
            disabled={submitting}
            style={{ borderColor: "var(--danger-color)", color: "var(--danger-color)" }}
          >
            <XCircle size={18} />
            Block
          </button>
          <button className="btn btn-success" onClick={() => handleDecision(true)} disabled={submitting}>
            <CheckCircle size={18} />
            {submitting ? "Submitting..." : "Approve"}
          </button>
        </div>
      </div>
    </div>
  );
}
