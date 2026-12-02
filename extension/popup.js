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

    const voiceOptInToggle = document.getElementById("voiceOptInToggle");
    const voiceModeBadge = document.getElementById("voiceModeBadge");
    const voiceControls = document.getElementById("voiceControls");
    const voiceDisclosure = document.getElementById("voiceDisclosure");
    const voiceRecordBtn = document.getElementById("voiceRecordBtn");
    const voiceStopBtn = document.getElementById("voiceStopBtn");
    const voiceCancelBtn = document.getElementById("voiceCancelBtn");
    const voiceMicHelpBtn = document.getElementById("voiceMicHelpBtn");
    const voiceLiveStatus = document.getElementById("voiceLiveStatus");
    const voiceErrorBanner = document.getElementById("voiceErrorBanner");
    const voiceReviewBox = document.getElementById("voiceReviewBox");
    const voiceTranscriptInput = document.getElementById("voiceTranscriptInput");
    const voiceConfirmBtn = document.getElementById("voiceConfirmBtn");
    const voiceDiscardBtn = document.getElementById("voiceDiscardBtn");

    let voiceStatus = null;
    let voiceState = "idle"; // idle | recording | transcribing | review | error
    let mediaRecorder = null;
    let mediaStream = null;
    let audioChunks = [];
    let recordingTimer = null;
    let recordingStartedAt = 0;
    let recordCancelled = false;
    let transcribeAbortController = null;
    let agentRunning = false;

    function log(message, type = "system") {
        const p = document.createElement("p");
        p.className = `log-entry ${type}`;
        p.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
        statusLog.appendChild(p);
        statusLog.scrollTop = statusLog.scrollHeight;
    }

    function setRunning(isRunning) {
        agentRunning = isRunning;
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
        renderVoiceControls();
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

    function setVoiceError(message, showMicHelp = false) {
        voiceState = "error";
        voiceErrorBanner.textContent = message;
        voiceErrorBanner.classList.remove("hidden");
        voiceMicHelpBtn.classList.toggle("hidden", !showMicHelp);
        voiceLiveStatus.textContent = "";
        renderVoiceControls();
    }

    function clearVoiceError() {
        voiceErrorBanner.textContent = "";
        voiceErrorBanner.classList.add("hidden");
        voiceMicHelpBtn.classList.add("hidden");
    }

    function stopMediaTracks() {
        if (recordingTimer) {
            clearInterval(recordingTimer);
            recordingTimer = null;
        }
        if (mediaStream) {
            mediaStream.getTracks().forEach((track) => track.stop());
            mediaStream = null;
        }
    }

    function resetVoiceToIdle(statusMsg = "") {
        recordCancelled = true;
        if (transcribeAbortController) {
            transcribeAbortController.abort();
            transcribeAbortController = null;
        }
        if (mediaRecorder && mediaRecorder.state === "recording") {
            try {
                mediaRecorder.stop();
            } catch {
                // Ignore stop errors during cleanup
            }
        }
        mediaRecorder = null;
        audioChunks = [];
        stopMediaTracks();
        voiceTranscriptInput.value = "";
        voiceReviewBox.classList.add("hidden");
        voiceState = "idle";
        voiceLiveStatus.textContent = statusMsg;
        renderVoiceControls();
    }

    function renderVoiceControls() {
        const optedIn = Boolean(voiceOptInToggle.checked);
        voiceControls.classList.toggle("hidden", !optedIn);

        if (!optedIn) {
            voiceModeBadge.textContent = "Off";
            return;
        }

        if (!voiceStatus) {
            voiceModeBadge.textContent = "Offline";
            voiceDisclosure.textContent = "Save your local API token and connect to the backend to inspect Voice Mode status.";
            voiceRecordBtn.disabled = true;
            return;
        }

        voiceModeBadge.textContent = voiceStatus.available
            ? (voiceStatus.provider === "local_whisper" ? "Local" : "Hosted")
            : "Unavailable";
        voiceDisclosure.textContent = voiceStatus.disclosure || "";

        const isRecording = voiceState === "recording";
        const isTranscribing = voiceState === "transcribing";
        const isReview = voiceState === "review";

        voiceRecordBtn.classList.toggle("hidden", isRecording || isTranscribing || isReview);
        voiceRecordBtn.disabled = !voiceStatus.available || agentRunning;
        voiceStopBtn.classList.toggle("hidden", !isRecording);
        voiceCancelBtn.classList.toggle("hidden", !(isRecording || isTranscribing));
        voiceReviewBox.classList.toggle("hidden", !isReview);
    }

    async function refreshVoiceStatus() {
        if (!voiceOptInToggle.checked) {
            renderVoiceControls();
            return;
        }
        const token = await getStoredToken();
        if (!token) {
            voiceStatus = null;
            renderVoiceControls();
            return;
        }
        try {
            const res = await fetch(`${BACKEND_BASE}/voice/status`, {
                headers: { "X-VisiLite-Token": token },
            });
            if (!res.ok) {
                voiceStatus = null;
                setVoiceError(`Voice status unavailable (HTTP ${res.status}).`);
                return;
            }
            voiceStatus = await res.json();
            if (!voiceStatus.available && voiceStatus.unavailable_reason) {
                if (voiceState === "error") {
                    voiceState = "idle";
                }
                clearVoiceError();
                voiceLiveStatus.textContent = voiceStatus.unavailable_reason;
            } else if (voiceState === "idle" || voiceState === "error") {
                voiceState = "idle";
                clearVoiceError();
                voiceLiveStatus.textContent = "Ready. Click Start Recording and speak your task.";
            }
            renderVoiceControls();
        } catch {
            voiceStatus = null;
            setVoiceError("Cannot reach backend for Voice Mode status.");
        }
    }

    const storedSettings = await chrome.storage.local.get(["apiToken", "voiceModeOptIn"]);
    const existingToken = typeof storedSettings.apiToken === "string" ? storedSettings.apiToken.trim() : "";
    voiceOptInToggle.checked = Boolean(storedSettings.voiceModeOptIn);
    if (existingToken) {
        apiTokenInput.value = existingToken;
        refreshVaultStatus();
    }
    renderVoiceControls();
    if (voiceOptInToggle.checked) {
        refreshVoiceStatus();
    }

    saveTokenBtn.addEventListener("click", async () => {
        const token = apiTokenInput.value.trim();
        await chrome.storage.local.set({ apiToken: token });
        log(token ? "Saved local API token." : "Cleared local API token.", "info");
        await refreshVaultStatus();
        await refreshVoiceStatus();
    });

    voiceOptInToggle.addEventListener("change", async () => {
        const enabled = Boolean(voiceOptInToggle.checked);
        await chrome.storage.local.set({ voiceModeOptIn: enabled });
        if (!enabled) {
            clearVoiceError();
            resetVoiceToIdle("");
        } else {
            await refreshVoiceStatus();
        }
        renderVoiceControls();
    });

    voiceMicHelpBtn.addEventListener("click", () => {
        chrome.tabs.create({ url: chrome.runtime.getURL("mic_permission.html") });
    });

    voiceRecordBtn.addEventListener("click", async () => {
        clearVoiceError();
        if (!voiceStatus || !voiceStatus.available) {
            setVoiceError(voiceStatus?.unavailable_reason || "Voice Mode is not enabled on the backend.");
            return;
        }
        if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function" || typeof MediaRecorder === "undefined") {
            setVoiceError("Audio recording (MediaRecorder) is not supported in this browser.");
            return;
        }

        const token = await getStoredToken();
        if (!token) {
            setVoiceError("Save your local API token first.");
            return;
        }

        try {
            mediaStream = await navigator.mediaDevices.getUserMedia({ audio: true });
        } catch (err) {
            const errName = err && err.name ? err.name : "";
            if (errName === "NotAllowedError" || errName === "PermissionDeniedError" || errName === "SecurityError") {
                setVoiceError(
                    "Microphone permission denied or dismissed. Click 'Grant Mic' to allow microphone access for the extension.",
                    true
                );
            } else {
                setVoiceError("Failed to open microphone. Check your audio input device.");
            }
            return;
        }

        recordCancelled = false;
        audioChunks = [];
        const preferredTypes = ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/ogg"];
        const chosenMime = preferredTypes.find((t) => typeof MediaRecorder.isTypeSupported === "function" && MediaRecorder.isTypeSupported(t));

        try {
            mediaRecorder = chosenMime ? new MediaRecorder(mediaStream, { mimeType: chosenMime }) : new MediaRecorder(mediaStream);
        } catch {
            stopMediaTracks();
            setVoiceError("Failed to initialize browser audio recorder.");
            return;
        }

        const maxSeconds = voiceStatus.max_duration_seconds || 30;
        recordingStartedAt = Date.now();
        voiceState = "recording";
        voiceLiveStatus.textContent = `Recording: 0s / ${maxSeconds}s`;
        renderVoiceControls();
        log("Voice: push-to-talk recording started.", "info");

        mediaRecorder.ondataavailable = (ev) => {
            if (ev.data && ev.data.size > 0) {
                audioChunks.push(ev.data);
            }
        };

        mediaRecorder.onerror = () => {
            stopMediaTracks();
            mediaRecorder = null;
            audioChunks = [];
            setVoiceError("Recording error occurred. Please try again.");
        };

        mediaRecorder.onstop = async () => {
            stopMediaTracks();
            const chunksSnapshot = audioChunks;
            audioChunks = [];
            const elapsedMs = Math.max(0, Date.now() - recordingStartedAt);
            const mime = mediaRecorder?.mimeType || chosenMime || "audio/webm";
            mediaRecorder = null;

            if (recordCancelled) {
                return;
            }

            const blob = new Blob(chunksSnapshot, { type: mime });
            if (blob.size === 0) {
                setVoiceError("No audio captured. Please speak clearly and try again.");
                return;
            }
            if (voiceStatus && blob.size > voiceStatus.max_bytes) {
                setVoiceError("Recording exceeds maximum upload size. Please speak a shorter command.");
                return;
            }

            voiceState = "transcribing";
            voiceLiveStatus.textContent = "Transcribing audio...";
            renderVoiceControls();
            log("Voice: transcribing audio...", "info");

            transcribeAbortController = new AbortController();
            const timeoutId = setTimeout(() => {
                if (transcribeAbortController) transcribeAbortController.abort();
            }, 35000);

            try {
                const formData = new FormData();
                formData.append("file", blob, "voice-command.webm");
                formData.append("duration_ms", String(elapsedMs));

                const currentToken = await getStoredToken();
                const res = await fetch(`${BACKEND_BASE}/voice/transcribe`, {
                    method: "POST",
                    signal: transcribeAbortController.signal,
                    headers: { "X-VisiLite-Token": currentToken },
                    body: formData,
                });

                if (!res.ok) {
                    const errPayload = await res.json().catch(() => ({}));
                    const detail = typeof errPayload?.detail === "string" && errPayload.detail
                        ? errPayload.detail
                        : `Transcription failed (HTTP ${res.status}).`;
                    setVoiceError(detail);
                    return;
                }

                const data = await res.json();
                const text = typeof data?.transcript === "string" ? data.transcript.trim() : "";
                if (!text || data?.empty) {
                    setVoiceError("No speech detected in recording. Please try again.");
                    return;
                }

                voiceTranscriptInput.value = text;
                voiceState = "review";
                voiceLiveStatus.textContent = "Review and edit transcript, then click Confirm & Submit.";
                renderVoiceControls();
                log("Voice: transcript ready for review.", "success");
            } catch (err) {
                if (err && err.name === "AbortError") {
                    if (!recordCancelled) {
                        setVoiceError("Transcription timed out. Please try a shorter command.");
                    }
                    return;
                }
                setVoiceError("Network error while transcribing audio.");
            } finally {
                clearTimeout(timeoutId);
                transcribeAbortController = null;
            }
        };

        mediaRecorder.start(250);
        recordingTimer = setInterval(() => {
            const elapsedSec = Math.floor((Date.now() - recordingStartedAt) / 1000);
            voiceLiveStatus.textContent = `Recording: ${elapsedSec}s / ${maxSeconds}s`;
            if (elapsedSec >= maxSeconds && mediaRecorder && mediaRecorder.state === "recording") {
                mediaRecorder.stop();
            }
        }, 250);
    });

    voiceStopBtn.addEventListener("click", () => {
        if (mediaRecorder && mediaRecorder.state === "recording") {
            mediaRecorder.stop();
        }
    });

    voiceCancelBtn.addEventListener("click", () => {
        clearVoiceError();
        resetVoiceToIdle("Voice input cancelled.");
        log("Voice: cancelled by user.", "system");
    });

    voiceDiscardBtn.addEventListener("click", () => {
        clearVoiceError();
        resetVoiceToIdle("Transcript discarded.");
        log("Voice: transcript discarded.", "system");
    });

    async function submitTask(taskText) {
        const task = (taskText || "").trim();
        if (!task) {
            log("Please enter a task.", "error");
            return;
        }

        setRunning(true);
        log("Starting task via guarded extension flow...", "info");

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
    }

    voiceConfirmBtn.addEventListener("click", async () => {
        const confirmedText = voiceTranscriptInput.value.trim();
        if (!confirmedText) {
            setVoiceError("Transcript cannot be empty before submitting.");
            return;
        }
        clearVoiceError();
        taskInput.value = confirmedText;
        resetVoiceToIdle("");
        await submitTask(confirmedText);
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
        await submitTask(taskInput.value);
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
