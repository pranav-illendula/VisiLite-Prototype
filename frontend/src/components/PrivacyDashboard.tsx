import React, { useEffect, useState } from "react";
import { Shield, ShieldAlert, ShieldCheck } from "lucide-react";
import { api, ApiError, POLLING_INTERVALS } from "../services/api";
import type { PrivacyStats } from "../types";

export function PrivacyDashboard() {
  const [stats, setStats] = useState<PrivacyStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const fetchStats = async () => {
      try {
        const res = await api.getPrivacyStats();
        if (!active) return;
        setStats(res);
        setError(null);
      } catch (err) {
        if (!active) return;
        if (err instanceof ApiError && err.status === 401) {
          setError("Enter your local API token in Security Settings to view live privacy telemetry.");
        } else {
          setError(err instanceof Error ? err.message : "Failed to fetch privacy statistics.");
        }
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, POLLING_INTERVALS.PRIVACY_STATS);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  return (
    <div className="card">
      <h2 className="card-title">
        <Shield color="var(--primary-color)" />
        Privacy Gateway
      </h2>

      {error && (
        <p role="alert" style={{ color: "var(--danger-color)", fontSize: "0.8rem", marginBottom: "0.75rem" }}>
          {error}
        </p>
      )}

      {!stats ? (
        <p style={{ color: "var(--text-secondary)", fontSize: "0.875rem" }}>
          {error ? "Telemetry unavailable." : "Loading telemetry..."}
        </p>
      ) : (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem", marginTop: "1rem" }}>
          <div className="stat-box">
            <div className="stat-value">{stats.pii_detected_locally}</div>
            <div className="stat-label">Sensitive Elements</div>
          </div>

          <div className="stat-box">
            <div className="stat-value">{stats.pii_tokenized}</div>
            <div className="stat-label">Values Tokenized</div>
          </div>

          <div
            className="stat-box"
            style={{
              gridColumn: "span 2",
              backgroundColor: stats.raw_pii_sent_to_ai > 0 ? "var(--danger-color)" : "rgba(16, 185, 129, 0.1)",
              borderColor: stats.raw_pii_sent_to_ai > 0 ? "var(--danger-color)" : "var(--success-color)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: "0.5rem" }}>
              {stats.raw_pii_sent_to_ai > 0 ? (
                <ShieldAlert color="white" />
              ) : (
                <ShieldCheck color="var(--success-color)" />
              )}
              <div
                className="stat-value"
                style={{ color: stats.raw_pii_sent_to_ai > 0 ? "white" : "var(--success-color)" }}
              >
                {stats.raw_pii_sent_to_ai}
              </div>
            </div>
            <div
              className="stat-label"
              style={{ color: stats.raw_pii_sent_to_ai > 0 ? "rgba(255,255,255,0.8)" : "var(--success-color)" }}
            >
              Raw Secrets Leaked to Cloud
            </div>
          </div>

          <div className="stat-box" style={{ gridColumn: "span 2" }}>
            <div className="stat-value">{stats.blocked_actions}</div>
            <div className="stat-label">Dangerous Actions Blocked</div>
          </div>
        </div>
      )}
    </div>
  );
}
