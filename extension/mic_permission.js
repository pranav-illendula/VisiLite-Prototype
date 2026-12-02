document.addEventListener("DOMContentLoaded", () => {
    const grantBtn = document.getElementById("grantMicBtn");
    const statusEl = document.getElementById("micStatus");

    grantBtn.addEventListener("click", async () => {
        if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
            statusEl.textContent = "Microphone capture is not supported in this browser.";
            return;
        }
        statusEl.textContent = "Requesting microphone permission...";
        try {
            const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
            stream.getTracks().forEach((track) => track.stop());
            statusEl.textContent = "Microphone permission granted. You can close this tab and use Push-to-Talk in the VisiLite popup.";
        } catch (err) {
            const name = err && err.name ? err.name : "";
            if (name === "NotAllowedError" || name === "PermissionDeniedError") {
                statusEl.textContent = "Microphone permission was denied. Enable microphone access for this extension in Chrome site settings.";
            } else {
                statusEl.textContent = "Unable to access microphone. Check your system audio device and permissions.";
            }
        }
    });
});
