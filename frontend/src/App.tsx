import React, { useEffect, useState } from "react";
import { ActionGuardModal } from "./components/ActionGuardModal";
import { CommandBar } from "./components/CommandBar";
import { LiveFeed } from "./components/LiveFeed";
import { PrivacyDashboard } from "./components/PrivacyDashboard";
import { api, getApiToken, POLLING_INTERVALS, setApiToken } from "./services/api";
import type { HealthResponse, TaskStatus, VaultStatusResponse } from "./types";

function App() {
  const [task, setTask] = useState<TaskStatus | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [taskError, setTaskError] = useState<string | null>(null);

  const [tokenInput, setTokenInput] = useState(() => getApiToken());
  const [vaultStatus, setVaultStatus] = useState<VaultStatusResponse | null>(null);
  const [vaultPassword, setVaultPassword] = useState("");
  const [securityFeedback, setSecurityFeedback] = useState<string | null>(null);

  const refreshVault = async () => {
    if (!getApiToken()) {
      setVaultStatus(null);
      return;
    }
    try {
      const status = await api.getVaultStatus();
      setVaultStatus(status);
      setSecurityFeedback(null);
    } catch (err) {
      setVaultStatus(null);
      setSecurityFeedback(err instanceof Error ? err.message : "Failed to check vault status.");
    }
  };

  useEffect(() => {
    let active = true;
    const fetchHealth = async () => {
      try {
        const res = await api.getHealth();
        if (!active) return;
        setHealth(res);
        setHealthError(null);
      } catch (err) {
        if (!active) return;
        setHealth(null);
        setHealthError(err instanceof Error ? err.message : "Backend offline.");
      }
    };
    fetchHealth();
    const interval = setInterval(fetchHealth, POLLING_INTERVALS.HEALTH);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    refreshVault();
  }, []);

  useEffect(() => {
    if (!task || task.status === "completed" || task.status === "failed" || task.status === "cancelled") {
      return;
    }

    let active = true;
    const interval = setInterval(async () => {
      try {
        const res = await api.getTask(task.id);
        if (!active) return;
        setTask(res);
        setTaskError(null);
      } catch (err) {
        if (!active) return;
        setTaskError(err instanceof Error ? err.message : "Failed to poll task status.");
      }
    }, POLLING_INTERVALS.TASK);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [task?.id, task?.status]);

  const handleTaskStarted = (newTask: TaskStatus) => {
    setTaskError(null);
    setTask(newTask);
  };

  const handleActionResolved = async () => {
    if (!task) return;
    try {
      const res = await api.getTask(task.id);
      setTask(res);
      setTaskError(null);
    } catch (err) {
      setTaskError(err instanceof Error ? err.message : "Failed to refresh task after confirmation.");
    }
  };

  const handleSaveToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setApiToken(tokenInput);
    setSecurityFeedback(tokenInput.trim() ? "API token saved for this browser session." : "API token cleared.");
    await refreshVault();
  };

  const handleUnlockVault = async (e: React.FormEvent) => {
    e.preventDefault();
    const pwd = vaultPassword;
    setVaultPassword("");
    if (!pwd) return;
    try {
      await api.unlockVault(pwd);
      setSecurityFeedback("Vault unlocked.");
      await refreshVault();
    } catch (err) {
      setSecurityFeedback(err instanceof Error ? err.message : "Vault unlock failed.");
    }
  };

  const handleLockVault = async () => {
    try {
      await api.lockVault();
      setSecurityFeedback("Vault locked.");
      await refreshVault();
    } catch (err) {
      setSecurityFeedback(err instanceof Error ? err.message : "Failed to lock vault.");
    }
  };

  const isTaskActive = task?.status === "running" || task?.status === "awaiting_confirmation";

  return (
    <div className="app-container">
      <ActionGuardModal task={task} onResolved={handleActionResolved} />

      <main className="main-content">
        <h1 style={{ fontSize: "1.5rem", fontWeight: "bold", marginBottom: "2rem" }}>
          VisiLite{" "}
          <span style={{ color: "var(--text-secondary)", fontWeight: "normal", fontSize: "1rem" }}>Web Client</span>
        </h1>

        {healthError && (
          <div
            role="alert"
            style={{
              marginBottom: "1rem",
              padding: "0.75rem 1rem",
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--danger-color)",
              backgroundColor: "rgba(239, 68, 68, 0.08)",
              color: "var(--danger-color)",
              fontSize: "0.875rem",
            }}
          >
            Backend connection error: {healthError}
          </div>
        )}

        {taskError && (
          <div
            role="alert"
            style={{
              marginBottom: "1rem",
              padding: "0.75rem 1rem",
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--warning-color)",
              backgroundColor: "rgba(245, 158, 11, 0.08)",
              color: "var(--text-primary)",
              fontSize: "0.875rem",
            }}
          >
            Task update warning: {taskError}
          </div>
        )}

        <CommandBar onTaskStarted={handleTaskStarted} disabled={isTaskActive} />

        <LiveFeed task={task} />
      </main>

      <aside className="sidebar">
        <PrivacyDashboard />

        <div className="card">
          <h3 className="card-title" style={{ fontSize: "1rem" }}>
            Local Security &amp; Vault
          </h3>
          <form onSubmit={handleSaveToken} style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
            <input
              type="password"
              className="input"
              placeholder="Local API Token (X-VisiLite-Token)"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              autoComplete="off"
            />
            <button type="submit" className="btn btn-outline" style={{ padding: "0.5rem 0.75rem" }}>
              Save Session Token
            </button>
          </form>

          <div style={{ marginTop: "0.75rem", fontSize: "0.85rem", color: "var(--text-secondary)" }}>
            Vault:{" "}
            <strong style={{ color: "var(--text-primary)" }}>
              {vaultStatus === null
                ? "Unknown"
                : !vaultStatus.initialized
                ? "Not Initialized"
                : vaultStatus.locked
                ? "Locked"
                : `Unlocked (${vaultStatus.fields.length} fields)`}
            </strong>
          </div>

          <form
            onSubmit={handleUnlockVault}
            style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem", alignItems: "center" }}
          >
            <input
              type="password"
              className="input"
              placeholder="Master password"
              value={vaultPassword}
              onChange={(e) => setVaultPassword(e.target.value)}
              autoComplete="off"
            />
            <button type="submit" className="btn btn-primary" style={{ padding: "0.5rem 0.75rem" }}>
              Unlock
            </button>
            <button
              type="button"
              className="btn btn-outline"
              onClick={handleLockVault}
              style={{ padding: "0.5rem 0.75rem" }}
            >
              Lock
            </button>
          </form>

          {securityFeedback && (
            <p role="status" style={{ marginTop: "0.5rem", fontSize: "0.8rem", color: "var(--text-secondary)" }}>
              {securityFeedback}
            </p>
          )}
        </div>

        <div className="card">
          <h3 className="card-title" style={{ fontSize: "1rem" }}>
            System Status
          </h3>
          <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", fontSize: "0.875rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ color: "var(--text-secondary)" }}>Backend</span>
              <span
                style={{
                  color: health?.status === "ok" ? "var(--success-color)" : "var(--danger-color)",
                  fontWeight: 500,
                }}
              >
                {health ? "Online" : "Offline"}
              </span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ color: "var(--text-secondary)" }}>LLM Planner</span>
              <span
                style={{
                  color: health?.llm_available ? "var(--success-color)" : "var(--danger-color)",
                  fontWeight: 500,
                }}
              >
                {health ? (health.llm_available ? `Connected (${health.llm_provider})` : "Unavailable") : "Unknown"}
              </span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ color: "var(--text-secondary)" }}>Current Task</span>
              <span style={{ fontWeight: 500, textTransform: "capitalize" }}>
                {task ? task.status.replace("_", " ") : "Idle"}
              </span>
            </div>
          </div>
        </div>
      </aside>
    </div>
  );
}

export default App;
