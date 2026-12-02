const BACKEND_BASE = "http://127.0.0.1:8000/api";
const BACKEND_PORT = "8000";
const ALLOWED_LOCAL_HOSTS = new Set(["localhost", "127.0.0.1"]);
const MAX_AGENT_STEPS = 30;
const ACTIVE_RUN_STORAGE_KEY = "visiliteActiveRun";

let activeRun = null;
let currentAbortController = null;

function isAllowedLocalUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
        if (parsed.username || parsed.password) return false;
        if (parsed.port === BACKEND_PORT) return false;
        return ALLOWED_LOCAL_HOSTS.has(parsed.hostname.toLowerCase());
    } catch {
        return false;
    }
}

async function saveActiveRun(run) {
    activeRun = run;
    if (!chrome.storage?.session) return;
    try {
        if (run) {
            const serializable = {
                runId: run.runId,
                task: run.task,
                tabId: run.tabId,
                step: run.step,
                history: Array.isArray(run.history) ? run.history.slice(-15) : [],
                aborted: Boolean(run.aborted),
                pendingHistoryEntry: run.pendingHistoryEntry || null,
            };
            await chrome.storage.session.set({ [ACTIVE_RUN_STORAGE_KEY]: serializable });
        } else {
            await chrome.storage.session.remove(ACTIVE_RUN_STORAGE_KEY);
        }
    } catch {
        // Ignore storage errors if session storage is unavailable.
    }
}

async function loadActiveRun() {
    if (activeRun) return activeRun;
    if (!chrome.storage?.session) return null;
    try {
        const stored = await chrome.storage.session.get([ACTIVE_RUN_STORAGE_KEY]);
        const loaded = stored?.[ACTIVE_RUN_STORAGE_KEY];
        if (loaded && typeof loaded === "object" && loaded.runId && !loaded.aborted) {
            activeRun = {
                ...loaded,
                history: Array.isArray(loaded.history) ? loaded.history : [],
                pendingTimer: null,
            };
            return activeRun;
        }
    } catch {
        // Ignore storage errors.
    }
    return null;
}

async function commitPendingHistory(run, stepId) {
    if (
        !run ||
        !run.pendingHistoryEntry ||
        run.pendingHistoryEntry.stepId !== stepId ||
        run.pendingHistoryEntry.awaitingConfirmation
    ) {
        return;
    }
    run.history = Array.isArray(run.history) ? run.history : [];
    run.history.push(run.pendingHistoryEntry.text);
    if (run.history.length > 15) {
        run.history = run.history.slice(-15);
    }
    run.pendingHistoryEntry = null;
    await saveActiveRun(run);
}

async function getApiToken() {
    const stored = await chrome.storage.local.get(["apiToken"]);
    return typeof stored.apiToken === "string" ? stored.apiToken.trim() : "";
}

function notifyPopup(message) {
    try {
        chrome.runtime.sendMessage(message, () => {
            void chrome.runtime.lastError;
        });
    } catch {
        // Popup may be closed; ignore cleanly.
    }
}

async function cancelActiveRun(reason = "Cancelled.", notify = true) {
    if (currentAbortController) {
        currentAbortController.abort();
        currentAbortController = null;
    }
    const run = await loadActiveRun();
    if (run) {
        run.aborted = true;
        if (run.pendingTimer) {
            clearTimeout(run.pendingTimer);
            run.pendingTimer = null;
        }
        const tabId = run.tabId;
        const runId = run.runId;
        await saveActiveRun(null);
        if (tabId) {
            try {
                chrome.tabs.sendMessage(tabId, { action: "STOP_AGENT", runId }, () => {
                    void chrome.runtime.lastError;
                });
            } catch {
                // Ignore if tab is gone.
            }
        }
    } else {
        await saveActiveRun(null);
    }
    if (notify) {
        notifyPopup({ type: "LOG", text: reason, level: "system" });
        notifyPopup({ type: "TASK_FAILED", reason });
    }
}

async function readErrorDetail(response) {
    const fallback = `HTTP error (${response.status})`;
    try {
        const text = await response.text();
        if (!text) return fallback;
        try {
            const parsed = JSON.parse(text);
            if (typeof parsed?.detail === "string" && parsed.detail) {
                return `${fallback}: ${parsed.detail}`;
            }
        } catch {
            // Non-JSON body
        }
        return `${fallback}: ${text.slice(0, 180)}`;
    } catch {
        return fallback;
    }
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (!sender || sender.id !== chrome.runtime.id || !request || typeof request !== "object") {
        return false;
    }

    if (request.action === "START_AGENT_FROM_POPUP") {
        (async () => {
            await cancelActiveRun("Previous run superseded.", false);

            const task = typeof request.task === "string" ? request.task.trim() : "";
            const tabId = request.tabId;
            if (!task || !tabId) {
                notifyPopup({ type: "TASK_FAILED", reason: "Invalid task or active tab." });
                return;
            }

            const token = await getApiToken();
            if (!token) {
                notifyPopup({
                    type: "LOG",
                    text: "Missing local API token. Save X-VisiLite-Token in Local Security settings.",
                    level: "error",
                });
                notifyPopup({
                    type: "TASK_FAILED",
                    reason: "Local API token not configured in extension popup.",
                });
                return;
            }

            let tab;
            try {
                tab = await chrome.tabs.get(tabId);
            } catch {
                notifyPopup({ type: "TASK_FAILED", reason: "Active tab is unavailable." });
                return;
            }

            if (!tab || !isAllowedLocalUrl(tab.url)) {
                notifyPopup({
                    type: "LOG",
                    text: "Blocked: VisiLite extension only runs on approved local origins (localhost / 127.0.0.1).",
                    level: "error",
                });
                notifyPopup({
                    type: "TASK_FAILED",
                    reason: "Current tab is outside the approved local origin boundary.",
                });
                return;
            }

            const runId = crypto.randomUUID();
            const newRun = {
                runId,
                task,
                tabId,
                step: 0,
                history: [],
                aborted: false,
                pendingTimer: null,
                pendingHistoryEntry: null,
            };
            await saveActiveRun(newRun);

            chrome.tabs.sendMessage(
                tabId,
                {
                    action: "START_AGENT",
                    runId,
                    stepId: 0,
                    task,
                },
                async () => {
                    if (chrome.runtime.lastError) {
                        notifyPopup({
                            type: "LOG",
                            text: "Error: Please refresh the webpage (F5) to attach the extension.",
                            level: "error",
                        });
                        notifyPopup({
                            type: "TASK_FAILED",
                            reason: "Content script missing. Page needs refresh.",
                        });
                        await saveActiveRun(null);
                    }
                }
            );
        })();
        sendResponse({ started: true });
        return false;
    }

    if (request.action === "CANCEL_AGENT_FROM_POPUP") {
        (async () => {
            await cancelActiveRun("Task cancelled by user.", true);
            sendResponse({ cancelled: true });
        })();
        return true;
    }

    if (request.action === "CALL_BACKEND") {
        (async () => {
            const run = await loadActiveRun();
            if (!run || run.aborted) return;
            if (!sender.tab || sender.tab.id !== run.tabId) return;
            if (request.runId !== run.runId || request.stepId !== run.step) return;

            const domUrl = request.dom?.url || "";
            if (!isAllowedLocalUrl(domUrl)) {
                await cancelActiveRun("Blocked request from unauthorized page URL.", true);
                return;
            }

            if (run.step >= MAX_AGENT_STEPS) {
                await cancelActiveRun(`Stopped after reaching max agent steps (${MAX_AGENT_STEPS}).`, true);
                return;
            }

            const token = await getApiToken();
            if (!token) {
                await cancelActiveRun("Local API token is not configured.", true);
                return;
            }

            if (currentAbortController) {
                currentAbortController.abort();
            }
            const abortController = new AbortController();
            currentAbortController = abortController;

            const runId = run.runId;
            const stepId = run.step;
            const expectedOrigin = new URL(domUrl).origin;

            notifyPopup({ type: "LOG", text: `Planning step ${stepId + 1}...` });

            try {
                const res = await fetch(`${BACKEND_BASE}/plan`, {
                    method: "POST",
                    signal: abortController.signal,
                    headers: {
                        "Content-Type": "application/json",
                        "X-VisiLite-Token": token,
                    },
                    body: JSON.stringify({
                        task: run.task,
                        context: request.dom,
                        history: run.history,
                    }),
                });

                if (!res.ok) {
                    throw new Error(await readErrorDetail(res));
                }

                const data = await res.json();

                // Drop stale or cancelled responses before executing anything.
                const latestRun = await loadActiveRun();
                if (!latestRun || latestRun.aborted || latestRun.runId !== runId || latestRun.step !== stepId) {
                    return;
                }

                // Verify tab has not navigated to a different origin while planning was in flight.
                const currentTab = await chrome.tabs.get(latestRun.tabId);
                if (!currentTab || !isAllowedLocalUrl(currentTab.url) || new URL(currentTab.url).origin !== expectedOrigin) {
                    await cancelActiveRun("Page origin changed while planning; stale action dropped.", true);
                    return;
                }

                notifyPopup({ type: "LOG", text: `Planned: ${data.action}`, level: "success" });

                // Never record action.value in history, and commit history only after execution succeeds.
                latestRun.step += 1;
                const nextStepId = latestRun.step;
                const actionName = data.pending_summary?.action || data.action;
                latestRun.pendingHistoryEntry = {
                    stepId: nextStepId,
                    text: `${actionName} on ${data.element_id || "page"}`,
                    awaitingConfirmation: data.action === "ask_permission",
                };
                await saveActiveRun(latestRun);

                chrome.tabs.sendMessage(
                    latestRun.tabId,
                    {
                        action: "EXECUTE_ACTION",
                        runId,
                        stepId: nextStepId,
                        task: latestRun.task,
                        payload: data,
                    },
                    async (resp) => {
                        if (chrome.runtime.lastError) return;
                        const current = await loadActiveRun();
                        if (!current || current.aborted || current.runId !== runId) return;
                        if (resp && resp.success) {
                            await commitPendingHistory(current, nextStepId);
                        } else if (resp && resp.success === false && current.pendingHistoryEntry?.stepId === nextStepId) {
                            current.pendingHistoryEntry = null;
                            await saveActiveRun(current);
                        }
                    }
                );
            } catch (error) {
                if (error && error.name === "AbortError") return;
                const latestRun = await loadActiveRun();
                if (!latestRun || latestRun.runId !== runId) return;
                const msg = error?.message || "Backend request failed.";
                notifyPopup({ type: "LOG", text: `Backend error: ${msg}`, level: "error" });
                await cancelActiveRun(msg, true);
            }
        })();
        return true;
    }

    if (request.action === "ACTION_EXECUTED") {
        (async () => {
            const run = await loadActiveRun();
            if (!run || run.aborted || !sender.tab || sender.tab.id !== run.tabId) {
                sendResponse({ recorded: false });
                return;
            }
            if (request.runId !== run.runId) {
                sendResponse({ recorded: false });
                return;
            }
            await commitPendingHistory(run, request.stepId);
            sendResponse({ recorded: true });
        })();
        return true;
    }

    if (request.action === "CONFIRM_ACTION") {
        (async () => {
            const run = await loadActiveRun();
            if (!run || run.aborted || !sender.tab || sender.tab.id !== run.tabId) {
                sendResponse({ ok: false, stale: true, reason: "Run is no longer active." });
                return;
            }
            if (request.runId !== run.runId || request.stepId !== run.step) {
                sendResponse({ ok: false, stale: true, reason: "Stale confirmation response ignored." });
                return;
            }
            if (!isAllowedLocalUrl(request.currentUrl)) {
                await cancelActiveRun("Confirmation rejected: disallowed URL.", true);
                sendResponse({ ok: false, reason: "Disallowed URL." });
                return;
            }

            const token = await getApiToken();
            if (!token) {
                await cancelActiveRun("Local API token missing during confirmation.", true);
                sendResponse({ ok: false, reason: "Missing local API token." });
                return;
            }

            const runId = run.runId;
            try {
                const res = await fetch(`${BACKEND_BASE}/actions/confirm`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-VisiLite-Token": token,
                    },
                    body: JSON.stringify({
                        confirmation_id: request.confirmationId,
                        approved: Boolean(request.approved),
                        current_url: request.currentUrl,
                    }),
                });

                if (!res.ok) {
                    throw new Error(await readErrorDetail(res));
                }

                const approvedAction = await res.json();
                const latestRun = await loadActiveRun();
                if (!latestRun || latestRun.aborted || latestRun.runId !== runId) {
                    sendResponse({ ok: false, stale: true, reason: "Task was cancelled." });
                    return;
                }

                if (!request.approved || approvedAction.action === "fail") {
                    latestRun.pendingHistoryEntry = null;
                    await saveActiveRun(latestRun);
                    sendResponse({ ok: false, reason: approvedAction.reason || "Action denied." });
                    return;
                }

                if (latestRun.pendingHistoryEntry && latestRun.pendingHistoryEntry.stepId === request.stepId) {
                    latestRun.pendingHistoryEntry.awaitingConfirmation = false;
                    await saveActiveRun(latestRun);
                }
                sendResponse({ ok: true, approvedAction });
            } catch (error) {
                const msg = error?.message || "Confirmation failed.";
                notifyPopup({ type: "LOG", text: `Confirmation error: ${msg}`, level: "error" });
                sendResponse({ ok: false, reason: msg });
            }
        })();
        return true;
    }

    if (request.type === "TASK_COMPLETE" || request.type === "TASK_FAILED") {
        (async () => {
            const run = await loadActiveRun();
            if (!request.runId || request.runId === run?.runId) {
                if (currentAbortController) {
                    currentAbortController.abort();
                    currentAbortController = null;
                }
                if (run?.pendingTimer) {
                    clearTimeout(run.pendingTimer);
                }
                await saveActiveRun(null);
            }
        })();
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    (async () => {
        const run = await loadActiveRun();
        if (run && tabId === run.tabId) {
            await cancelActiveRun("Active tab was closed.", true);
        }
    })();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    (async () => {
        const run = await loadActiveRun();
        if (!run || run.aborted || tabId !== run.tabId) return;

        if (changeInfo.url && !isAllowedLocalUrl(changeInfo.url)) {
            await cancelActiveRun("Navigation to disallowed origin blocked.", true);
            return;
        }

        if (changeInfo.status === "complete") {
            if (!tab?.url || !isAllowedLocalUrl(tab.url)) {
                await cancelActiveRun("Navigation ended on disallowed origin.", true);
                return;
            }

            if (run.pendingHistoryEntry) {
                if (run.pendingHistoryEntry.awaitingConfirmation) {
                    run.pendingHistoryEntry = null;
                    await saveActiveRun(run);
                } else {
                    await commitPendingHistory(run, run.pendingHistoryEntry.stepId);
                }
            }

            const runId = run.runId;
            const stepId = run.step;
            const task = run.task;

            notifyPopup({ type: "LOG", text: "Page loaded. Resuming task...", level: "system" });

            if (run.pendingTimer) {
                clearTimeout(run.pendingTimer);
            }

            run.pendingTimer = setTimeout(async () => {
                const current = await loadActiveRun();
                if (!current || current.aborted || current.runId !== runId || current.step !== stepId) {
                    return;
                }
                current.pendingTimer = null;
                chrome.tabs.sendMessage(
                    tabId,
                    {
                        action: "START_AGENT",
                        runId,
                        stepId,
                        task,
                    },
                    () => {
                        void chrome.runtime.lastError;
                    }
                );
            }, 800);
        }
    })();
});
