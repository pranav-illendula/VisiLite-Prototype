import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { PerfStats, PrivacyStats, TaskStatus } from "../types";

export function useTaskPolling(taskId: string | null) {
  const [task, setTask] = useState<TaskStatus | null>(null);
  const [privacy, setPrivacy] = useState<PrivacyStats | null>(null);
  const [perf, setPerf] = useState<PerfStats | null>(null);
  const [audit, setAudit] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let timer: number | undefined;
    let active = true;
    const tick = async () => {
      try {
        const [p, f, a] = await Promise.all([
          api.getPrivacyStats(),
          api.getPerformanceStats(),
          api.getAuditLogs(),
        ]);
        if (!active) return;
        setPrivacy(p);
        setPerf(f);
        setAudit(a);
        if (taskId) {
          setTask(await api.getTask(taskId));
        }
        setError(null);
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to poll backend telemetry.");
      }
      if (active) {
        timer = window.setTimeout(tick, 1500);
      }
    };
    tick();
    return () => {
      active = false;
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [taskId]);

  return { task, privacy, perf, audit, error, setTask };
}
