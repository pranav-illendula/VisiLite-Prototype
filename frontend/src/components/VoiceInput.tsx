import { useEffect, useRef, useState } from "react";
import { Mic, Square, X } from "lucide-react";
import { api, ApiError } from "../services/api";
import type { VoiceStatusResponse } from "../types";

type VoicePhase = "idle" | "recording" | "transcribing" | "review" | "error";

interface VoiceInputProps {
  disabled: boolean;
  onConfirmTranscript: (transcript: string) => Promise<void>;
}

const VOICE_OPT_IN_KEY = "visilite_voice_opt_in";

export function VoiceInput({ disabled, onConfirmTranscript }: VoiceInputProps) {
  const [optedIn, setOptedIn] = useState<boolean>(() => {
    try {
      return window.sessionStorage.getItem(VOICE_OPT_IN_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [status, setStatus] = useState<VoiceStatusResponse | null>(null);
  const [phase, setPhase] = useState<VoicePhase>("idle");
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [transcript, setTranscript] = useState<string>("");
  const [elapsedSec, setElapsedSec] = useState<number>(0);

  const recorderRef = useRef<MediaRecorder | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const chunksRef = useRef<BlobPart[]>([]);
  const timerRef = useRef<number | null>(null);
  const startedAtRef = useRef<number>(0);
  const cancelledRef = useRef<boolean>(false);
  const abortRef = useRef<AbortController | null>(null);

  const stopTracksAndTimer = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
  };

  const resetVoice = (nextMessage = "") => {
    cancelledRef.current = true;
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    if (recorderRef.current && recorderRef.current.state === "recording") {
      try {
        recorderRef.current.stop();
      } catch {
        // Ignore stop errors during cleanup
      }
    }
    recorderRef.current = null;
    chunksRef.current = [];
    stopTracksAndTimer();
    setTranscript("");
    setElapsedSec(0);
    setPhase("idle");
    setStatusMessage(nextMessage);
  };

  useEffect(() => {
    return () => {
      cancelledRef.current = true;
      if (abortRef.current) {
        abortRef.current.abort();
      }
      if (recorderRef.current && recorderRef.current.state === "recording") {
        try {
          recorderRef.current.stop();
        } catch {
          // Ignore unmount cleanup errors
        }
      }
      stopTracksAndTimer();
    };
  }, []);

  useEffect(() => {
    if (!optedIn) {
      setStatus(null);
      setErrorMessage(null);
      resetVoice("");
      return;
    }

    let active = true;
    const loadStatus = async () => {
      try {
        const res = await api.getVoiceStatus();
        if (!active) return;
        setStatus(res);
        setErrorMessage(null);
        setStatusMessage(
          res.available
            ? "Ready. Click Start Recording and speak your task."
            : res.unavailable_reason || "Voice Mode is unavailable."
        );
      } catch (err) {
        if (!active) return;
        setStatus(null);
        if (err instanceof ApiError && err.status === 401) {
          setErrorMessage("Save your local API token in Local Security & Vault to use Voice Mode.");
        } else {
          setErrorMessage(err instanceof Error ? err.message : "Failed to load Voice Mode status.");
        }
      }
    };
    loadStatus();
    return () => {
      active = false;
    };
  }, [optedIn]);

  const handleOptInToggle = (checked: boolean) => {
    setOptedIn(checked);
    try {
      if (checked) {
        window.sessionStorage.setItem(VOICE_OPT_IN_KEY, "1");
      } else {
        window.sessionStorage.removeItem(VOICE_OPT_IN_KEY);
      }
    } catch {
      // Ignore storage errors
    }
  };

  const startRecording = async () => {
    setErrorMessage(null);
    if (!status || !status.available) {
      setPhase("error");
      setErrorMessage(status?.unavailable_reason || "Voice Mode is not enabled on the backend.");
      return;
    }
    if (
      typeof navigator === "undefined" ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== "function" ||
      typeof MediaRecorder === "undefined"
    ) {
      setPhase("error");
      setErrorMessage("Push-to-talk recording is not supported in this browser.");
      return;
    }

    try {
      streamRef.current = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      const name = err && typeof err === "object" && "name" in err ? String((err as { name?: unknown }).name) : "";
      setPhase("error");
      if (name === "NotAllowedError" || name === "PermissionDeniedError" || name === "SecurityError") {
        setErrorMessage("Microphone permission was denied. Allow microphone access in browser settings and retry.");
      } else {
        setErrorMessage("Unable to access microphone. Check your audio input device.");
      }
      return;
    }

    cancelledRef.current = false;
    chunksRef.current = [];
    const preferredTypes = ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/ogg"];
    const chosenMime = preferredTypes.find(
      (t) => typeof MediaRecorder.isTypeSupported === "function" && MediaRecorder.isTypeSupported(t)
    );

    let recorder: MediaRecorder;
    try {
      recorder = chosenMime
        ? new MediaRecorder(streamRef.current, { mimeType: chosenMime })
        : new MediaRecorder(streamRef.current);
    } catch {
      stopTracksAndTimer();
      setPhase("error");
      setErrorMessage("Failed to initialize browser audio recorder.");
      return;
    }

    recorderRef.current = recorder;
    const maxSec = status.max_duration_seconds || 30;
    startedAtRef.current = Date.now();
    setElapsedSec(0);
    setPhase("recording");
    setStatusMessage(`Recording (0s / ${maxSec}s)...`);

    recorder.ondataavailable = (ev: BlobEvent) => {
      if (ev.data && ev.data.size > 0) {
        chunksRef.current.push(ev.data);
      }
    };

    recorder.onerror = () => {
      stopTracksAndTimer();
      recorderRef.current = null;
      chunksRef.current = [];
      setPhase("error");
      setErrorMessage("Audio recording failed. Please try again.");
    };

    recorder.onstop = async () => {
      stopTracksAndTimer();
      const capturedChunks = chunksRef.current;
      chunksRef.current = [];
      const mime = recorder.mimeType || chosenMime || "audio/webm";
      const durationMs = Math.max(0, Date.now() - startedAtRef.current);
      recorderRef.current = null;

      if (cancelledRef.current) {
        return;
      }

      const audioBlob = new Blob(capturedChunks, { type: mime });
      if (audioBlob.size === 0) {
        setPhase("error");
        setErrorMessage("No audio captured. Please speak clearly and try again.");
        return;
      }
      if (status && audioBlob.size > status.max_bytes) {
        setPhase("error");
        setErrorMessage("Recording exceeds maximum upload size. Please speak a shorter command.");
        return;
      }

      setPhase("transcribing");
      setStatusMessage("Transcribing audio...");

      const controller = new AbortController();
      abortRef.current = controller;
      const timeoutId = window.setTimeout(() => controller.abort(), 35000);

      try {
        const res = await api.transcribeVoice(audioBlob, durationMs, controller.signal);
        const text = (res.transcript || "").trim();
        if (!text || res.empty) {
          setPhase("error");
          setErrorMessage("No speech detected in recording. Please try again.");
          return;
        }
        setTranscript(text);
        setPhase("review");
        setStatusMessage("Review and edit transcript before submitting.");
      } catch (err) {
        if (err && typeof err === "object" && "name" in err && (err as { name?: unknown }).name === "AbortError") {
          if (!cancelledRef.current) {
            setPhase("error");
            setErrorMessage("Transcription timed out. Please try a shorter command.");
          }
          return;
        }
        setPhase("error");
        setErrorMessage(err instanceof Error ? err.message : "Transcription failed.");
      } finally {
        window.clearTimeout(timeoutId);
        abortRef.current = null;
      }
    };

    recorder.start(250);
    timerRef.current = window.setInterval(() => {
      const secs = Math.floor((Date.now() - startedAtRef.current) / 1000);
      setElapsedSec(secs);
      setStatusMessage(`Recording (${secs}s / ${maxSec}s)...`);
      if (secs >= maxSec && recorderRef.current && recorderRef.current.state === "recording") {
        recorderRef.current.stop();
      }
    }, 250);
  };

  const stopRecording = () => {
    if (recorderRef.current && recorderRef.current.state === "recording") {
      recorderRef.current.stop();
    }
  };

  const handleConfirm = async () => {
    const cleaned = transcript.trim();
    if (!cleaned) {
      setPhase("error");
      setErrorMessage("Transcript cannot be empty before submitting.");
      return;
    }
    setErrorMessage(null);
    resetVoice("");
    await onConfirmTranscript(cleaned);
  };

  return (
    <div
      style={{
        marginTop: "0.75rem",
        padding: "0.75rem",
        borderRadius: "var(--radius-md)",
        border: "1px solid var(--border-color)",
        backgroundColor: "var(--bg-color)",
        fontSize: "0.85rem",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem" }}>
        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontWeight: 600, cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={optedIn}
            onChange={(e) => handleOptInToggle(e.target.checked)}
          />
          Opt-in Voice Mode (Push-to-Talk)
        </label>
        <span style={{ fontSize: "0.75rem", color: "var(--text-secondary)" }}>
          {!optedIn ? "Off" : status?.available ? status.mode_label : "Unavailable"}
        </span>
      </div>

      {optedIn && (
        <div style={{ marginTop: "0.625rem", display: "flex", flexDirection: "column", gap: "0.5rem" }}>
          {status?.disclosure && (
            <p style={{ color: "var(--text-secondary)", fontSize: "0.78rem", lineHeight: 1.4 }}>
              {status.disclosure}
            </p>
          )}

          <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
            {phase !== "recording" && phase !== "transcribing" && phase !== "review" && (
              <button
                type="button"
                className="btn btn-outline"
                disabled={disabled || !status?.available}
                onClick={startRecording}
                style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem" }}
              >
                <Mic size={15} />
                Start Recording
              </button>
            )}

            {phase === "recording" && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={stopRecording}
                style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem" }}
              >
                <Square size={14} />
                Stop &amp; Transcribe ({elapsedSec}s)
              </button>
            )}

            {(phase === "recording" || phase === "transcribing") && (
              <button
                type="button"
                className="btn btn-outline"
                onClick={() => {
                  setErrorMessage(null);
                  resetVoice("Voice input cancelled.");
                }}
                style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem" }}
              >
                <X size={14} />
                Cancel
              </button>
            )}
          </div>

          {statusMessage && (
            <p role="status" aria-live="polite" style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
              {statusMessage}
            </p>
          )}

          {errorMessage && (
            <p role="alert" aria-live="assertive" style={{ fontSize: "0.8rem", color: "var(--danger-color)" }}>
              {errorMessage}
            </p>
          )}

          {phase === "review" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
              <label htmlFor="voice-review-textarea" style={{ fontWeight: 600, fontSize: "0.8rem" }}>
                Review &amp; edit transcript before submission:
              </label>
              <textarea
                id="voice-review-textarea"
                className="input"
                rows={2}
                value={transcript}
                onChange={(e) => setTranscript(e.target.value)}
              />
              <div style={{ display: "flex", gap: "0.5rem" }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={disabled || !transcript.trim()}
                  onClick={handleConfirm}
                  style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem" }}
                >
                  Confirm &amp; Submit
                </button>
                <button
                  type="button"
                  className="btn btn-outline"
                  onClick={() => {
                    setErrorMessage(null);
                    resetVoice("Transcript discarded.");
                  }}
                  style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem" }}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
