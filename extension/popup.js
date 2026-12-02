const BACKEND_BASE = "http://127.0.0.1:8000/api";

document.addEventListener("DOMContentLoaded", async () => {
    const taskInput = document.getElementById("taskInput");
    const runBtn = document.getElementById("runBtn");
    const cancelBtn = document.getElementById("cancelBtn");
    const btnText = document.getElementById("btnText");
    const btnLoader = document.getElementById("btnLoader");
    const statusLog = document.getElementById("statusLog");

    const apiTokenInput = document.getElementById("apiTokenInput");
    const saveTokenBtn = document.getElementById("saveTokenBtn");
    const vaultStatusText = document.getElementById("vaultStatusText");
    const refreshVaultBtn = document.getElementById("refreshVaultBtn");
    const vaultPassInput = document.getElementById("vaultPassInput");
    const unlockVaultBtn = document.getElementById("unlockVaultBtn");
    const lockVaultBtn = document.getElementById("lockVaultBtn");

    function log(message, type = "system") {
        const p = document.createElement("p");
        p.className = `log-entry ${type}`;
        p.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
        statusLog.appendChild(p);
        statusLog.scrollTop = statusLog.scrollHeight;
    }

    function setRunning(isRunning) {
        runBtn.disabled = isRunning;
        taskInput.disabled = isRunning;
        if (isRunning) {
            btnText.textContent = "Running...";
            btnLoader.classList.remove("hidden");
            cancelBtn.classList.remove("hidden");
        } else {
            btnText.textContent = "Run Agent";
            btnLoader.classList.add("hidden");
            cancelBtn.classList.add("hidden");
        }
    }

    async function getStoredToken() {
        const stored = await chrome.storage.local.get(["apiToken"]);
        return typeof stored.apiToken === "string" ? stored.apiToken.trim() : "";
    }

    async function refreshVaultStatus() {
        const token = await getStoredToken();
        if (!token) {
            vaultStatusText.textContent = "Vault: set API token first";
            return;
        }
        try {
            const res = await fetch(`${BACKEND_BASE}/vault/status`, {
                headers: { "X-VisiLite-Token": token },
            });
            if (!res.ok) {
                vaultStatusText.textContent = `Vault: auth error (${res.status})`;
                return;
            }
            const data = await res.json();
            if (!data.initialized) {
                vaultStatusText.textContent = "Vault: not initialized";
            } else if (data.locked) {
                vaultStatusText.textContent = "Vault: locked";
            } else {
                vaultStatusText.textContent = `Vault: unlocked (${(data.fields || []).length} fields)`;
            }
        } catch {
            vaultStatusText.textContent = "Vault: backend offline";
        }
    }

    const existingToken = await getStoredToken();
    if (existingToken) {
        apiTokenInput.value = existingToken;
        refreshVaultStatus();
    }

    saveTokenBtn.addEventListener("click", async () => {
        const token = apiTokenInput.value.trim();
        await chrome.storage.local.set({ apiToken: token });
        log(token ? "Saved local API token." : "Cleared local API token.", "info");
        await refreshVaultStatus();
    });

    refreshVaultBtn.addEventListener("click", refreshVaultStatus);

    unlockVaultBtn.addEventListener("click", async () => {
        const token = await getStoredToken();
        const password = vaultPassInput.value;
        vaultPassInput.value = "";
        if (!token) {
            log("Save your local API token first.", "error");
            return;
        }
        if (!password) {
            log("Enter master password to unlock vault.", "error");
            return;
        }
        try {
            const res = await fetch(`${BACKEND_BASE}/vault/unlock`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-VisiLite-Token": token,
                },
                body: JSON.stringify({ password }),
            });
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                log(err.detail || `Unlock failed (${res.status})`, "error");
            } else {
                log("Vault unlocked for this session.", "success");
            }
        } catch {
            log("Failed to reach backend for vault unlock.", "error");
        }
        await refreshVaultStatus();
    });

    lockVaultBtn.addEventListener("click", async () => {
        const token = await getStoredToken();
        if (!token) return;
        try {
            const res = await fetch(`${BACKEND_BASE}/vault/lock`, {
                method: "POST",
                headers: { "X-VisiLite-Token": token },
            });
            if (res.ok) {
                log("Vault locked.", "system");
            }
        } catch {
            log("Failed to reach backend to lock vault.", "error");
        }
        await refreshVaultStatus();
    });

    runBtn.addEventListener("click", async () => {
        const task = taskInput.value.trim();
        if (!task) {
            log("Please enter a task.", "error");
            return;
        }

        setRunning(true);
        log(`Starting task: "${task}"`, "info");

        try {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            if (!tab) {
                throw new Error("No active tab found.");
            }

            chrome.runtime.sendMessage({
                action: "START_AGENT_FROM_POPUP",
                task: task,
                tabId: tab.id,
            });
        } catch (error) {
            log(`Error: ${error.message}`, "error");
            setRunning(false);
        }
    });

    cancelBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ action: "CANCEL_AGENT_FROM_POPUP" });
        setRunning(false);
    });

    chrome.runtime.onMessage.addListener((message) => {
        if (message.type === "LOG") {
            log(message.text, message.level || "system");
        } else if (message.type === "TASK_COMPLETE") {
            log("Task completed successfully!", "success");
            setRunning(false);
        } else if (message.type === "TASK_FAILED") {
            log(`Task stopped: ${message.reason}`, "error");
            setRunning(false);
        }
    });
});
