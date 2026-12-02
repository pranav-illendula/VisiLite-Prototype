// VisiLite Content Script v2.1
// DOM Grounding Engine — extracts sanitized semantic context and executes validated AI actions

const ALLOWED_LOCAL_HOSTS = new Set(["localhost", "127.0.0.1"]);
const BACKEND_PORT = "8000";
const ALLOWED_ACTIONS = new Set([
    "navigate",
    "click",
    "fill",
    "select",
    "scroll",
    "wait",
    "extract",
    "finish",
    "fail",
    "enter",
    "ask_permission",
]);
const SENSITIVE_FIELD_REGEX = /\b(password|passcode|pin|otp|cvv|cvc|card|account|ssn|aadhaar|aadhar|pan|routing|secret)\b/i;

let currentRunId = null;
let currentStepId = 0;
let pendingNextStepTimer = null;
let activeModalCleanup = null;

function isAllowedLocalUrl(rawUrl, allowRelative = false) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    const trimmed = rawUrl.trim();
    if (!trimmed) return false;
    try {
        const parsed = allowRelative ? new URL(trimmed, window.location.href) : new URL(trimmed);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
        if (parsed.username || parsed.password) return false;
        if (parsed.port === BACKEND_PORT) return false;
        return ALLOWED_LOCAL_HOSTS.has(parsed.hostname.toLowerCase());
    } catch {
        return false;
    }
}

function sanitizeUrlForContext(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return rawUrl;
    const trimmed = rawUrl.trim();
    if (!trimmed) return "";
    try {
        const parsed = new URL(trimmed);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
            const safePath = window.PrivacyScanner
                ? window.PrivacyScanner.scanNodeText(parsed.pathname)
                : parsed.pathname;
            return `${parsed.origin}${safePath}`;
        }
        return `${parsed.protocol}${parsed.pathname}`;
    } catch {
        const noHash = trimmed.split("#")[0];
        const noQuery = noHash.split("?")[0];
        return window.PrivacyScanner ? window.PrivacyScanner.scanNodeText(noQuery) : noQuery;
    }
}

function isUnresolvedToken(value) {
    if (typeof value !== "string") return false;
    const trimmed = value.trim();
    return /^<(?:VAULT_TOKEN:\s*.+|[A-Z_]+_\d{3})>$/.test(trimmed) || /<VAULT_TOKEN:/i.test(trimmed);
}

function isFillableElement(target) {
    if (!target) return false;
    if (target.isContentEditable) return true;
    const tag = target.tagName;
    if (tag === "TEXTAREA" || tag === "SELECT") return true;
    if (tag === "INPUT") {
        const inputType = (target.type || "text").toLowerCase();
        return !["hidden", "file", "submit", "button", "reset", "image"].includes(inputType);
    }
    return false;
}

function isSensitiveFillTarget(target) {
    if (!target) return false;
    if ((target.type || "").toLowerCase() === "password") return true;
    const descriptor = [
        target.id || "",
        target.name || "",
        target.getAttribute("aria-label") || "",
        target.getAttribute("autocomplete") || "",
        target.placeholder || "",
    ]
        .join(" ")
        .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
        .replace(/[_-]+/g, " ");
    return SENSITIVE_FIELD_REGEX.test(descriptor);
}

function isElementInteractable(target) {
    if (!target || !target.isConnected) return false;
    if (target.disabled || target.getAttribute("aria-disabled") === "true") return false;
    const rect = target.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return false;
    const style = window.getComputedStyle(target);
    if (style.visibility === "hidden" || style.display === "none" || style.opacity === "0") return false;
    return true;
}

function clearExecutionState() {
    if (pendingNextStepTimer) {
        clearTimeout(pendingNextStepTimer);
        pendingNextStepTimer = null;
    }
    if (activeModalCleanup) {
        activeModalCleanup(false);
        activeModalCleanup = null;
    }
    if (window.PrivacyScanner) {
        window.PrivacyScanner.stopLiveShield();
    }
    if (ghostCursor) {
        ghostCursor.remove();
        ghostCursor = null;
    }
}

// ──────────────────────────────────────────────
// 1. DOM EXTRACTION
// ──────────────────────────────────────────────
function extractDOM() {
    const perfStart = performance.now();

    const sensitiveElements = window.PrivacyScanner ? window.PrivacyScanner.scanPage() : [];
    const sensitiveNodes = new Set(sensitiveElements.filter(e => e.type === "DOM_HEURISTIC").map(e => e.node));

    if (sensitiveElements.length > 0) {
        const hiddenDetails = sensitiveElements
            .map(e => (e.type === "REGEX_MATCH" ? `${e.label}` : `<${e.node.tagName.toLowerCase()}>`))
            .join(", ");
        chrome.runtime.sendMessage({
            type: "LOG",
            text: `Privacy Shield: Redacted ${sensitiveElements.length} items (${hiddenDetails})`,
            level: "success",
        });
    }

    const elements = [];
    const interactiveSelectors =
        'a, button, input, select, textarea, [role="button"], [role="link"], [role="textbox"], [role="menuitem"], [role="tab"], [role="checkbox"], [role="radio"], [role="combobox"], [role="searchbox"], [contenteditable="true"], [tabindex]:not([tabindex="-1"])';
    const nodes = document.querySelectorAll(interactiveSelectors);

    const labelMap = {};
    document.querySelectorAll("label[for]").forEach(lbl => {
        labelMap[lbl.getAttribute("for")] = (lbl.textContent || "").trim().substring(0, 80);
    });

    nodes.forEach((node) => {
        if (elements.length >= 200) return;

        let elId = node.id || node.getAttribute("data-vlite-id");
        if (!elId) {
            elId = `vlite-el-${Math.random().toString(36).slice(2, 11)}`;
            node.setAttribute("data-vlite-id", elId);
        }

        const rect = node.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;
        const style = window.getComputedStyle(node);
        if (style.visibility === "hidden" || style.display === "none" || style.opacity === "0") return;

        const isSensitive = sensitiveNodes.has(node);
        let rawText = (node.textContent || "").trim().substring(0, 120);
        let rawValue = node.isContentEditable
            ? (node.textContent || "").trim().substring(0, 120)
            : (node.value || "").trim().substring(0, 120);
        let rawPlaceholder = (node.placeholder || "").trim().substring(0, 80);
        let rawName = (node.name || "").trim().substring(0, 128);

        if (isSensitive) {
            rawValue = "[REDACTED_SENSITIVE_INPUT]";
            if (node.isContentEditable || node.tagName === "TEXTAREA") {
                rawText = "[REDACTED_SENSITIVE_INPUT]";
            }
        }
        if (window.PrivacyScanner) {
            rawText = window.PrivacyScanner.scanNodeText(rawText);
            if (!isSensitive) {
                rawValue = window.PrivacyScanner.scanNodeText(rawValue);
            }
            rawPlaceholder = window.PrivacyScanner.scanNodeText(rawPlaceholder);
            rawName = window.PrivacyScanner.scanNodeText(rawName);
        }

        let ariaLabel = node.getAttribute("aria-label") || "";
        const ariaDescribedBy = node.getAttribute("aria-describedby");
        let describedByText = "";
        if (ariaDescribedBy) {
            const descEl = document.getElementById(ariaDescribedBy);
            if (descEl) describedByText = (descEl.textContent || "").trim().substring(0, 80);
        }

        let resolvedLabel = labelMap[node.id] || "";

        if (window.PrivacyScanner) {
            ariaLabel = window.PrivacyScanner.scanNodeText(ariaLabel);
            describedByText = window.PrivacyScanner.scanNodeText(describedByText);
            resolvedLabel = window.PrivacyScanner.scanNodeText(resolvedLabel);
        }

        const owningForm = node.form || (typeof node.closest === "function" ? node.closest("form") : null);
        const rawFormAction =
            node.getAttribute("formaction") ||
            (owningForm ? owningForm.getAttribute("action") : null) ||
            null;
        const safeHref = node.tagName === "A" && node.href ? sanitizeUrlForContext(node.href) : null;
        const safeFormAction = rawFormAction && rawFormAction.trim() ? sanitizeUrlForContext(rawFormAction) : null;

        elements.push({
            id: elId,
            tag: node.tagName.toLowerCase(),
            type: node.type || null,
            role: node.getAttribute("role") || null,
            name: rawName || null,
            text: rawText,
            value: rawValue,
            placeholder: rawPlaceholder,
            ariaLabel: ariaLabel || null,
            label: resolvedLabel || null,
            describedBy: describedByText || null,
            href: safeHref,
            formAction: safeFormAction,
            checked: node.checked !== undefined ? node.checked : null,
            disabled: node.disabled || false,
            visible: true,
        });
    });

    const bodyText = (document.body.textContent || "").trim();
    let pageTextSample = bodyText.substring(0, 500);
    let pageTitle = document.title;
    if (window.PrivacyScanner) {
        pageTextSample = window.PrivacyScanner.scanNodeText(pageTextSample);
        pageTitle = window.PrivacyScanner.scanNodeText(pageTitle);
    }

    const perfEnd = performance.now();
    window.__vlite_perf = window.__vlite_perf || {};
    window.__vlite_perf.lastExtractMs = Math.round(perfEnd - perfStart);
    window.__vlite_perf.elementCount = elements.length;

    if (window.PrivacyScanner) {
        window.PrivacyScanner.drawVisualOverlays(sensitiveElements);
    }

    return {
        url: sanitizeUrlForContext(window.location.href),
        title: pageTitle,
        elements: elements,
        pageTextSample: pageTextSample,
        elementCount: elements.length,
    };
}

// ──────────────────────────────────────────────
// 2. GHOST CURSOR
// ──────────────────────────────────────────────
let ghostCursor = null;
function createGhostCursor() {
    if (ghostCursor) return ghostCursor;
    ghostCursor = document.createElement("div");
    ghostCursor.style.position = "fixed";
    ghostCursor.style.width = "24px";
    ghostCursor.style.height = "24px";

    const cursorSvg =
        "<svg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'><path d='M7 2l12 11.2-5.8.5 3.3 7.3-2.25 1-3.2-7.4-4.4 4.7z' fill='black' stroke='white' stroke-width='1.5'/></svg>";
    ghostCursor.style.backgroundImage = `url("data:image/svg+xml;utf8,${cursorSvg}")`;
    ghostCursor.style.backgroundSize = "contain";
    ghostCursor.style.backgroundRepeat = "no-repeat";
    ghostCursor.style.pointerEvents = "none";
    ghostCursor.style.zIndex = "99999999";
    ghostCursor.style.transition = "top 0.35s ease-in-out, left 0.35s ease-in-out, transform 0.1s";
    ghostCursor.style.top = "50%";
    ghostCursor.style.left = "50%";
    ghostCursor.style.transform = "scale(1)";
    document.body.appendChild(ghostCursor);
    return ghostCursor;
}

function moveCursorTo(element) {
    return new Promise(resolve => {
        const cursor = createGhostCursor();
        const rect = element.getBoundingClientRect();
        cursor.style.top = `${rect.top + rect.height / 2}px`;
        cursor.style.left = `${rect.left + rect.width / 2}px`;
        setTimeout(() => resolve(), 400);
    });
}

// ──────────────────────────────────────────────
// 3. TYPING ENGINE
// ──────────────────────────────────────────────
async function typeText(element, text, runId) {
    if (runId !== currentRunId) return false;
    const isEditable = element.isContentEditable;

    if (isEditable) {
        element.focus();
        document.execCommand("selectAll", false, null);
        document.execCommand("delete", false, null);
    } else {
        element.value = "";
    }

    for (let i = 0; i < text.length; i++) {
        if (runId !== currentRunId) return false;
        if (isEditable) {
            document.execCommand("insertText", false, text[i]);
        } else {
            element.value += text[i];
            element.dispatchEvent(new Event("input", { bubbles: true }));
        }
        await new Promise(r => setTimeout(r, Math.random() * 40 + 25));
        if (runId !== currentRunId) return false;
    }
    element.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
}

// ──────────────────────────────────────────────
// 4. SAFE DOM ACTION GUARD MODAL (CLOSED SHADOW DOM, NO innerHTML)
// ──────────────────────────────────────────────
function showActionGuardModal(summary) {
    return new Promise((resolve) => {
        const host = document.createElement("div");
        host.style.cssText = "all:initial;position:fixed;top:0;left:0;z-index:2147483646;";
        const shadow = host.attachShadow({ mode: "closed" });

        const overlay = document.createElement("div");
        overlay.style.cssText =
            "position:fixed;top:0;left:0;width:100vw;height:100vh;background:rgba(0,0,0,0.6);" +
            "backdrop-filter:blur(4px);z-index:2147483646;display:flex;justify-content:center;" +
            "align-items:center;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;";

        const modal = document.createElement("div");
        modal.setAttribute("role", "dialog");
        modal.setAttribute("aria-modal", "true");
        modal.style.cssText =
            "background:#ffffff;padding:24px;border-radius:12px;box-shadow:0 10px 25px rgba(0,0,0,0.2);" +
            "max-width:420px;width:90%;text-align:left;border:2px solid #ef4444;color:#111827;";

        const header = document.createElement("h2");
        header.style.cssText = "margin:0 0 12px 0;color:#b91c1c;font-size:18px;";
        header.textContent = "Action Guard Confirmation";

        const reasonEl = document.createElement("p");
        reasonEl.style.cssText = "margin:0 0 14px 0;color:#374151;font-size:14px;line-height:1.5;";
        reasonEl.textContent = summary.reason || "Confirm sensitive action before execution.";

        const detailsBox = document.createElement("div");
        detailsBox.style.cssText =
            "background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:10px 12px;" +
            "margin-bottom:18px;font-size:12px;line-height:1.6;word-break:break-word;";

        const rows = [
            ["Action", summary.action || "unknown"],
            ["Target", summary.targetLabel || summary.elementId || "page"],
            ["Destination", summary.destination || window.location.origin],
        ];
        rows.forEach(([k, v]) => {
            const row = document.createElement("div");
            const strong = document.createElement("strong");
            strong.textContent = `${k}: `;
            const span = document.createElement("span");
            span.textContent = String(v);
            row.appendChild(strong);
            row.appendChild(span);
            detailsBox.appendChild(row);
        });

        const btnRow = document.createElement("div");
        btnRow.style.cssText = "display:flex;gap:12px;justify-content:flex-end;";

        const denyBtn = document.createElement("button");
        denyBtn.id = "vlite-deny";
        denyBtn.type = "button";
        denyBtn.style.cssText =
            "padding:8px 16px;border-radius:6px;border:1px solid #d1d5db;background:#f3f4f6;" +
            "color:#374151;cursor:pointer;font-weight:600;";
        denyBtn.textContent = "Deny";

        const approveBtn = document.createElement("button");
        approveBtn.id = "vlite-approve";
        approveBtn.type = "button";
        approveBtn.style.cssText =
            "padding:8px 16px;border-radius:6px;border:none;background:#dc2626;" +
            "color:#ffffff;cursor:pointer;font-weight:600;";
        approveBtn.textContent = "Approve";

        btnRow.appendChild(denyBtn);
        btnRow.appendChild(approveBtn);

        modal.appendChild(header);
        modal.appendChild(reasonEl);
        modal.appendChild(detailsBox);
        modal.appendChild(btnRow);
        overlay.appendChild(modal);
        shadow.appendChild(overlay);
        (document.body || document.documentElement).appendChild(host);

        let settled = false;
        const finish = (decision) => {
            if (settled) return;
            settled = true;
            activeModalCleanup = null;
            if (host.parentNode) {
                host.parentNode.removeChild(host);
            }
            resolve(decision);
        };

        activeModalCleanup = finish;
        approveBtn.addEventListener("click", (e) => {
            if (e && e.isTrusted === false) return;
            finish(true);
        });
        denyBtn.addEventListener("click", (e) => {
            if (e && e.isTrusted === false) return;
            finish(false);
        });
    });
}

// ──────────────────────────────────────────────
// 5. ACTION EXECUTION ENGINE (FAIL-CLOSED)
// ──────────────────────────────────────────────
async function executeAction(action, runId, stepId, options = { confirmed: false }) {
    if (!runId || runId !== currentRunId) {
        return { ok: false, stale: true };
    }
    if (!action || typeof action !== "object" || !ALLOWED_ACTIONS.has(action.action)) {
        chrome.runtime.sendMessage({
            type: "TASK_FAILED",
            runId,
            reason: "Rejected malformed or unsupported action payload.",
        });
        return { ok: false };
    }
    if (!isAllowedLocalUrl(window.location.href)) {
        chrome.runtime.sendMessage({
            type: "TASK_FAILED",
            runId,
            reason: "Current page origin is outside the approved local allowlist.",
        });
        return { ok: false };
    }

    chrome.runtime.sendMessage({
        type: "LOG",
        text: `Executing: ${action.action} on ${action.element_id || "page"}`,
        level: "info",
    });

    if (action.action === "finish") {
        chrome.runtime.sendMessage({ type: "TASK_COMPLETE", runId });
        clearExecutionState();
        currentRunId = null;
        return { ok: true, terminal: true };
    }

    if (action.action === "fail") {
        chrome.runtime.sendMessage({
            type: "TASK_FAILED",
            runId,
            reason: action.reason || "AI determined the task cannot be completed.",
        });
        clearExecutionState();
        currentRunId = null;
        return { ok: true, terminal: true };
    }

    if (action.action === "wait") {
        const ms = Math.min(Math.max(parseInt(action.value, 10) || 400, 100), 2000);
        await new Promise(r => setTimeout(r, ms));
        return { ok: runId === currentRunId };
    }

    if (action.action === "extract") {
        return { ok: true };
    }

    if (action.action === "navigate") {
        if (!action.url || !isAllowedLocalUrl(action.url, false)) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: "Blocked navigation to unauthorized or dangerous URL.",
            });
            return { ok: false };
        }
        window.location.href = action.url;
        return { ok: true };
    }

    if (action.action === "scroll") {
        const amount = parseInt(action.value, 10) || 300;
        window.scrollBy({ top: amount, behavior: "smooth" });
        return { ok: true };
    }

    if (action.action === "ask_permission") {
        if (!action.confirmation_id || typeof action.confirmation_id !== "string") {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: "Action Guard: Missing server confirmation token.",
            });
            return { ok: false };
        }

        const modalUrl = window.location.href;
        const summary = {
            action: action.pending_summary?.action || "sensitive action",
            targetLabel: action.pending_summary?.target_label || action.element_id || "page",
            elementId: action.element_id,
            destination: action.pending_summary?.destination || sanitizeUrlForContext(modalUrl),
            reason: action.reason,
        };

        const approved = await showActionGuardModal(summary);
        if (runId !== currentRunId) {
            return { ok: false, stale: true };
        }
        if (window.location.href !== modalUrl || !isAllowedLocalUrl(window.location.href)) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: "Action Guard: Page URL changed while awaiting confirmation.",
            });
            clearExecutionState();
            currentRunId = null;
            return { ok: false };
        }

        const confirmResult = await new Promise((resolve) => {
            chrome.runtime.sendMessage(
                {
                    action: "CONFIRM_ACTION",
                    runId,
                    stepId,
                    confirmationId: action.confirmation_id,
                    approved,
                    currentUrl: sanitizeUrlForContext(window.location.href),
                },
                (resp) => {
                    if (chrome.runtime.lastError) {
                        resolve({ ok: false, reason: chrome.runtime.lastError.message });
                        return;
                    }
                    resolve(resp);
                }
            );
        });

        if (!approved || !confirmResult || !confirmResult.ok || !confirmResult.approvedAction) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: confirmResult?.reason || "Action Guard: User denied confirmation.",
            });
            clearExecutionState();
            currentRunId = null;
            return { ok: false };
        }

        chrome.runtime.sendMessage({
            type: "LOG",
            text: "Action Guard: User approved action.",
            level: "success",
        });
        return await executeAction(confirmResult.approvedAction, runId, stepId, { confirmed: true });
    }

    if (!action.element_id) {
        return { ok: false };
    }

    const target =
        document.getElementById(action.element_id) ||
        document.querySelector(`[data-vlite-id="${CSS.escape(action.element_id)}"]`);

    if (!isElementInteractable(target)) {
        chrome.runtime.sendMessage({
            type: "TASK_FAILED",
            runId,
            reason: `Target element '${action.element_id}' is missing, hidden, or disabled.`,
        });
        return { ok: false };
    }

    if (action.action === "click") {
        const anchorTarget =
            target.tagName === "A"
                ? target
                : typeof target.closest === "function"
                ? target.closest("a[href]")
                : null;
        if (anchorTarget) {
            const href = anchorTarget.getAttribute("href");
            if (href && !href.trim().startsWith("#") && !isAllowedLocalUrl(href, true)) {
                chrome.runtime.sendMessage({
                    type: "TASK_FAILED",
                    runId,
                    reason: "Blocked click on link pointing outside the approved local allowlist.",
                });
                return { ok: false };
            }
        }
    }

    const owningForm = target.form || (typeof target.closest === "function" ? target.closest("form") : null);
    const rawFormAction =
        target.getAttribute("formaction") ||
        (owningForm ? owningForm.getAttribute("action") : null);
    if (
        ["click", "fill", "select", "enter"].includes(action.action) &&
        rawFormAction &&
        rawFormAction.trim() &&
        !rawFormAction.trim().startsWith("#") &&
        !isAllowedLocalUrl(rawFormAction, true)
    ) {
        chrome.runtime.sendMessage({
            type: "TASK_FAILED",
            runId,
            reason: "Blocked action on form targeting unauthorized destination.",
        });
        return { ok: false };
    }

    if (action.action === "fill" || action.action === "select") {
        if (!isFillableElement(target)) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: `Element '${action.element_id}' is not a valid input target.`,
            });
            return { ok: false };
        }
        if (typeof action.value !== "string" || isUnresolvedToken(action.value)) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: "Rejected autofill containing unresolved or invalid token value.",
            });
            return { ok: false };
        }
        if (isSensitiveFillTarget(target) && !options.confirmed) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId,
                reason: "Action Guard: Refused sensitive autofill without explicit user confirmation.",
            });
            return { ok: false };
        }
    }

    target.scrollIntoView({ behavior: "smooth", block: "center" });
    await new Promise(r => setTimeout(r, 200));
    if (runId !== currentRunId) return { ok: false, stale: true };

    await moveCursorTo(target);
    if (runId !== currentRunId) return { ok: false, stale: true };

    if (action.action === "click") {
        ghostCursor.style.transform = "scale(0.8)";
        await new Promise(r => setTimeout(r, 120));
        if (runId !== currentRunId) return { ok: false, stale: true };
        target.click();
        ghostCursor.style.transform = "scale(1)";
        return { ok: true };
    }

    if (action.action === "fill" || action.action === "select") {
        if (target.tagName === "SELECT") {
            target.value = action.value;
            target.dispatchEvent(new Event("change", { bubbles: true }));
        } else {
            const typed = await typeText(target, action.value, runId);
            if (!typed || runId !== currentRunId) {
                return { ok: false, stale: true };
            }
        }
        return { ok: runId === currentRunId };
    }

    if (action.action === "enter") {
        target.focus();
        target.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true }));
        target.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true }));
        return { ok: true };
    }

    return { ok: false };
}

// ──────────────────────────────────────────────
// 6. MESSAGE ROUTER
// ──────────────────────────────────────────────
chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
    if (!_sender || _sender.id !== chrome.runtime.id) {
        return false;
    }
    if (!request || typeof request !== "object") {
        return false;
    }

    if (request.action === "STOP_AGENT") {
        if (!request.runId || request.runId === currentRunId) {
            currentRunId = null;
            clearExecutionState();
        }
        sendResponse({ stopped: true });
        return true;
    }

    if (request.action === "START_AGENT") {
        clearExecutionState();
        currentRunId = request.runId;
        currentStepId = request.stepId || 0;
        sendResponse({ status: "started", runId: currentRunId });

        if (!isAllowedLocalUrl(window.location.href)) {
            chrome.runtime.sendMessage({
                type: "TASK_FAILED",
                runId: currentRunId,
                reason: "Blocked: Page is outside approved local allowlist.",
            });
            currentRunId = null;
            return true;
        }

        chrome.runtime.sendMessage({ type: "LOG", text: "Extracting DOM state..." });
        if (window.PrivacyScanner) window.PrivacyScanner.startLiveShield();
        const domState = extractDOM();

        chrome.runtime.sendMessage({
            action: "CALL_BACKEND",
            runId: currentRunId,
            stepId: currentStepId,
            task: request.task,
            dom: domState,
        });
        return true;
    }

    if (request.action === "EXECUTE_ACTION") {
        if (!request.runId || request.runId !== currentRunId) {
            sendResponse({ success: false, stale: true });
            return true;
        }

        const runId = request.runId;
        const stepId = request.stepId;
        currentStepId = stepId;
        const stepStart = performance.now();

        executeAction(request.payload, runId, stepId).then(result => {
            sendResponse({ success: Boolean(result?.ok) });

            const stepMs = Math.round(performance.now() - stepStart);
            window.__vlite_perf = window.__vlite_perf || {};
            window.__vlite_perf.lastStepMs = stepMs;

            if (result?.ok && !result?.terminal && runId === currentRunId) {
                chrome.runtime.sendMessage(
                    {
                        action: "ACTION_EXECUTED",
                        runId,
                        stepId,
                    },
                    () => {
                        void chrome.runtime.lastError;
                    }
                );
                const initialUrl = window.location.href;
                if (pendingNextStepTimer) {
                    clearTimeout(pendingNextStepTimer);
                }
                pendingNextStepTimer = setTimeout(() => {
                    pendingNextStepTimer = null;
                    if (runId !== currentRunId) return;
                    if (window.location.href !== initialUrl) {
                        chrome.runtime.sendMessage({
                            type: "LOG",
                            text: "Navigation detected. Yielding to page load handler...",
                            level: "system",
                        });
                        return;
                    }
                    chrome.runtime.sendMessage({ type: "LOG", text: "Re-evaluating page state..." });
                    const newDomState = extractDOM();
                    chrome.runtime.sendMessage({
                        action: "CALL_BACKEND",
                        runId,
                        stepId,
                        task: request.task,
                        dom: newDomState,
                    });
                }, 700);
            } else if (!result?.ok && !result?.stale && runId === currentRunId) {
                clearExecutionState();
                currentRunId = null;
            }
        });
        return true;
    }

    return true;
});
