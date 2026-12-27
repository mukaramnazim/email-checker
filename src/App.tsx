import { useCallback, useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { AlertCircle, Loader2, RotateCcw, Shield, Trash2, WifiOff } from "lucide-react";
import { RecentScans } from "./components/RecentScans.tsx";
import { ResultsPanel } from "./components/ResultsPanel.tsx";
import { SpotGuide } from "./components/SpotGuide.tsx";
import { MAX_EMAIL_LENGTH, SAMPLE_EMAILS } from "./data/samples.ts";
import { extractIndicators } from "./utils/extractIndicators.ts";
import {
  MAX_RECENT_SCANS,
  clearRecentScansStorage,
  createSavedScan,
  loadRecentScans,
  saveRecentScans,
} from "./utils/scanHistory.ts";
import type {
  AnalysisErrorState,
  AnalysisResult,
  ExtractedIndicators,
  SampleKey,
  SavedScan,
} from "./types.ts";

const CLIENT_TIMEOUT_MS = 38_000;
const HEALTH_TIMEOUT_MS = 6_000;

function isValidExtracted(value: unknown): value is ExtractedIndicators {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    Array.isArray(candidate.urls) &&
    candidate.urls.every((item) => typeof item === "string") &&
    Array.isArray(candidate.emails) &&
    candidate.emails.every((item) => typeof item === "string") &&
    Array.isArray(candidate.domains) &&
    candidate.domains.every((item) => typeof item === "string")
  );
}

function isValidAnalysisResult(value: unknown): value is AnalysisResult {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  const validRisk =
    candidate.riskLevel === "Low" ||
    candidate.riskLevel === "Medium" ||
    candidate.riskLevel === "High";
  const validVerdict =
    candidate.verdict === "Likely Safe" ||
    candidate.verdict === "Suspicious" ||
    candidate.verdict === "Likely Phishing";
  const validExtracted =
    candidate.extracted === undefined || isValidExtracted(candidate.extracted);
  return (
    validRisk &&
    validVerdict &&
    typeof candidate.score === "number" &&
    Number.isFinite(candidate.score) &&
    Array.isArray(candidate.redFlags) &&
    candidate.redFlags.every((item) => typeof item === "string") &&
    typeof candidate.whyItMatters === "string" &&
    typeof candidate.nextStep === "string" &&
    validExtracted
  );
}

export default function App() {
  const [emailText, setEmailText] = useState("");
  const [activeSample, setActiveSample] = useState<SampleKey | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [extractedFallback, setExtractedFallback] = useState<ExtractedIndicators | null>(null);
  const [analyzedAt, setAnalyzedAt] = useState<string | null>(null);
  const [recentScans, setRecentScans] = useState<SavedScan[]>(() => loadRecentScans());
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [error, setError] = useState<AnalysisErrorState | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [serviceNotice, setServiceNotice] = useState<string | null>(null);
  const [isCheckingHealth, setIsCheckingHealth] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const resultsRef = useRef<HTMLDivElement | null>(null);
  const activeControllerRef = useRef<AbortController | null>(null);
  const userCancelledRef = useRef(false);

  const checkServerHealth = useCallback(async () => {
    setIsCheckingHealth(true);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), HEALTH_TIMEOUT_MS);

    try {
      const response = await fetch("/api/health", {
        method: "GET",
        cache: "no-store",
        signal: controller.signal,
      });

      if (!response.ok) {
        setServiceNotice(
          "The analysis server returned an unexpected response. Try refreshing or checking your connection."
        );
        return;
      }

      const data = (await response.json().catch(() => null)) as {
        ok?: boolean;
        apiConfigured?: boolean;
      } | null;

      if (!data?.ok) {
        setServiceNotice("Unable to confirm the analysis server status right now.");
      } else if (data.apiConfigured === false) {
        setServiceNotice(
          "GEMINI_API_KEY is not configured on the server. Add it in Settings > Secrets to enable analysis."
        );
      } else {
        setServiceNotice(null);
      }
    } catch {
      setServiceNotice(
        "Unable to reach the PhishGuard server. Check your internet connection and click Recheck."
      );
    } finally {
      window.clearTimeout(timer);
      setIsCheckingHealth(false);
    }
  }, []);

  useEffect(() => {
    void checkServerHealth();
  }, [checkServerHealth]);

  useEffect(() => {
    const handleOnline = () => {
      void checkServerHealth();
    };
    const handleOffline = () => {
      setServiceNotice(
        "You appear to be offline. Reconnect to the internet to analyze emails."
      );
    };

    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, [checkServerHealth]);

  useEffect(() => {
    if (!isLoading) {
      setElapsedSeconds(0);
      return;
    }
    const start = Date.now();
    const interval = window.setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - start) / 1000));
    }, 500);
    return () => window.clearInterval(interval);
  }, [isLoading]);

  useEffect(() => {
    return () => {
      activeControllerRef.current?.abort();
    };
  }, []);

  function abortActiveRequest(cancelledByUser: boolean) {
    userCancelledRef.current = cancelledByUser;
    activeControllerRef.current?.abort();
    activeControllerRef.current = null;
  }

  function handleLoadSample(key: SampleKey) {
    const sample = SAMPLE_EMAILS.find((item) => item.key === key);
    if (!sample) return;
    if (isLoading) {
      abortActiveRequest(true);
      setIsLoading(false);
    }
    setEmailText(sample.content);
    setActiveSample(key);
    setSelectedScanId(null);
    setError(null);
    textareaRef.current?.focus();
  }

  function handleTextChange(value: string) {
    if (isLoading) {
      abortActiveRequest(true);
      setIsLoading(false);
    }
    setEmailText(value);
    setActiveSample(null);
    setSelectedScanId(null);
    if (error) setError(null);
  }

  function handleCancel() {
    abortActiveRequest(true);
    setIsLoading(false);
    setError(null);
  }

  function handleClear() {
    if (isLoading) {
      abortActiveRequest(true);
      setIsLoading(false);
    }
    setEmailText("");
    setActiveSample(null);
    setResult(null);
    setExtractedFallback(null);
    setAnalyzedAt(null);
    setSelectedScanId(null);
    setError(null);
    textareaRef.current?.focus();
  }

  function handleSelectScan(scan: SavedScan) {
    if (isLoading) {
      abortActiveRequest(true);
      setIsLoading(false);
    }
    setEmailText(scan.emailText);
    setActiveSample(null);
    setResult(scan.result);
    setExtractedFallback(scan.extracted);
    setAnalyzedAt(scan.analyzedAt);
    setSelectedScanId(scan.id);
    setError(null);
    document.getElementById("analyzer")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function handleClearHistory() {
    clearRecentScansStorage();
    setRecentScans([]);
    setSelectedScanId(null);
  }

  async function handleAnalyze() {
    if (isLoading) return;

    const trimmed = emailText.trim();
    setError(null);

    if (trimmed.length < 10) {
      setError({
        message: "Please paste an email or click a sample button before analyzing.",
        retryable: false,
      });
      textareaRef.current?.focus();
      return;
    }

    if (typeof navigator !== "undefined" && !navigator.onLine) {
      setError({
        message: "You appear to be offline. Reconnect to the internet and try again.",
        retryable: true,
      });
      return;
    }

    const controller = new AbortController();
    userCancelledRef.current = false;
    activeControllerRef.current = controller;

    const timeoutId = window.setTimeout(() => {
      controller.abort();
    }, CLIENT_TIMEOUT_MS);

    setIsLoading(true);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify({ emailText: trimmed }),
        signal: controller.signal,
      });

      const contentType = response.headers.get("content-type") ?? "";
      const payload = contentType.includes("application/json")
        ? ((await response.json().catch(() => null)) as
            | {
                error?: string;
                retryable?: boolean;
                riskLevel?: unknown;
                verdict?: unknown;
                score?: unknown;
                redFlags?: unknown;
                whyItMatters?: unknown;
                nextStep?: unknown;
              }
            | null)
        : null;

      if (!response.ok) {
        const message =
          payload?.error ||
          (response.status === 503 || response.status === 504
            ? "The analysis service is temporarily busy. Please wait a few seconds and retry."
            : response.status >= 500
              ? "The analysis server ran into a problem. Please try again shortly."
              : "Unable to analyze this email. Please check the text and try again.");
        setError({
          message,
          retryable: payload?.retryable ?? response.status >= 429,
        });
        return;
      }

      if (!isValidAnalysisResult(payload)) {
        setError({
          message: "Received an incomplete response from the server. Please retry.",
          retryable: true,
        });
        return;
      }

      const fallbackExtracted = extractIndicators(trimmed);
      setExtractedFallback(fallbackExtracted);
      setResult(payload);
      setServiceNotice(null);

      const newScan = createSavedScan(trimmed, payload, payload.extracted ?? fallbackExtracted);
      setAnalyzedAt(newScan.analyzedAt);
      setSelectedScanId(newScan.id);
      setRecentScans((prev) => {
        const next = [newScan, ...prev].slice(0, MAX_RECENT_SCANS);
        saveRecentScans(next);
        return next;
      });

      if (window.innerWidth < 1024) {
        window.setTimeout(() => {
          resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 60);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        if (!userCancelledRef.current) {
          setError({
            message:
              "The request timed out while waiting for the server. Click Retry to try again.",
            retryable: true,
          });
        }
        return;
      }

      setError({
        message:
          "Unable to reach the PhishGuard server. Check your connection and click Retry.",
        retryable: true,
      });
    } finally {
      window.clearTimeout(timeoutId);
      if (activeControllerRef.current === controller) {
        activeControllerRef.current = null;
        setIsLoading(false);
      }
    }
  }

  function handleTextareaKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      void handleAnalyze();
    }
  }

  const charCount = emailText.length;

  return (
    <div className="min-h-screen flex flex-col">
      {/* Top Bar: clean 3-zone contract */}
      <header className="sticky top-0 z-20 border-b border-[#1C283B] bg-[#0B1120]/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-[1200px] items-center justify-between gap-8 px-6 lg:px-8">
          <a
            href="#top"
            className="inline-flex items-center gap-2.5 text-lg font-bold tracking-tight text-[#F8FAFC] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded-md"
          >
            <Shield className="h-5 w-5 text-blue-400 shrink-0" aria-hidden="true" />
            PhishGuard
          </a>

          <nav
            aria-label="Primary navigation"
            className="hidden sm:flex items-center gap-7 text-sm font-medium text-[#94A3B8]"
          >
            <a
              href="#analyzer"
              className="transition-colors duration-150 hover:text-[#F8FAFC] whitespace-nowrap shrink-0"
            >
              Analyzer
            </a>
            <a
              href="#recent-scans"
              className="transition-colors duration-150 hover:text-[#F8FAFC] whitespace-nowrap shrink-0"
            >
              Recent Scans
            </a>
            <a
              href="#checklist"
              className="transition-colors duration-150 hover:text-[#F8FAFC] whitespace-nowrap shrink-0"
            >
              Quick Checks
            </a>
          </nav>

          <button
            type="button"
            onClick={() => handleLoadSample("bank")}
            className="h-9 rounded-lg bg-[#2563EB] px-4 text-xs font-semibold text-white transition-colors duration-150 hover:bg-[#1D4ED8] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Try Sample
          </button>
        </div>
      </header>

      <main
        id="top"
        className="mx-auto flex w-full max-w-[1200px] flex-1 flex-col gap-10 px-6 py-10 lg:px-8 lg:py-12"
      >
        {/* Connectivity / Config Notice (only shown when degraded or unconfigured) */}
        {serviceNotice && (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-amber-200"
          >
            <div className="flex items-center gap-2.5">
              <WifiOff className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              <span>{serviceNotice}</span>
            </div>
            <button
              type="button"
              onClick={() => void checkServerHealth()}
              disabled={isCheckingHealth}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-amber-400/40 bg-amber-500/15 px-3 text-xs font-medium text-amber-100 transition-colors hover:bg-amber-500/25 disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw
                className={`h-3.5 w-3.5 ${isCheckingHealth ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {isCheckingHealth ? "Checking…" : "Recheck"}
            </button>
          </div>
        )}

        {/* Intro Heading */}
        <section className="max-w-2xl">
          <h1
            className="text-3xl font-bold tracking-tight text-[#F8FAFC] sm:text-[2.5rem] sm:leading-[1.12]"
            style={{ textWrap: "balance" }}
          >
            Check suspicious emails before you click
          </h1>
          <p className="mt-3 text-base leading-relaxed text-[#94A3B8]">
            Paste a practice email with its sender, subject, body, or headers to get a
            beginner-friendly phishing risk breakdown.
          </p>
        </section>

        {/* Main 2-Column Analyzer Workspace */}
        <section
          id="analyzer"
          aria-label="Email phishing analyzer"
          className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-12"
        >
          {/* Left Column: Email Input */}
          <div className="flex flex-col rounded-xl border border-[#243247] bg-[#111827] p-6 lg:col-span-6">
            <div className="flex flex-wrap items-baseline justify-between gap-2 pb-4 border-b border-[#1E2A3D]">
              <label
                htmlFor="email-input"
                className="text-base font-semibold text-[#F1F5F9]"
              >
                Email Content
              </label>
              <span className="text-xs text-[#94A3B8]">
                Sender · Subject · Body · Headers
              </span>
            </div>

            {/* Sample Loader Toolbar */}
            <div className="mt-4">
              <p className="mb-2.5 text-xs font-medium text-[#94A3B8]">
                Load Sample Email
              </p>
              <div className="flex flex-wrap gap-2">
                {SAMPLE_EMAILS.map((sample) => {
                  const isActive = activeSample === sample.key;
                  return (
                    <button
                      key={sample.key}
                      type="button"
                      onClick={() => handleLoadSample(sample.key)}
                      title={sample.senderHint}
                      className={`h-9 rounded-lg border px-3.5 text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 whitespace-nowrap shrink-0 cursor-pointer ${
                        isActive
                          ? "border-blue-500/70 bg-blue-500/15 text-blue-200"
                          : "border-[#2A3950] bg-[#182234] text-[#CBD5E1] hover:border-[#3B5273] hover:bg-[#1E2B42] hover:text-white"
                      }`}
                    >
                      {sample.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Monospace Email Textarea */}
            <textarea
              ref={textareaRef}
              id="email-input"
              value={emailText}
              onChange={(event) => handleTextChange(event.target.value)}
              onKeyDown={handleTextareaKeyDown}
              maxLength={MAX_EMAIL_LENGTH}
              rows={13}
              spellCheck={false}
              placeholder={
                "From: Security Alert <support@example.com>\nSubject: Action required...\n\nPaste the email text here to inspect it for phishing clues."
              }
              className="mt-4 w-full flex-1 resize-y rounded-lg border border-[#243247] bg-[#090E1A] p-4 font-mono text-[13px] leading-relaxed text-[#E2E8F0] placeholder:text-[#64748B] transition-colors duration-150 focus:border-blue-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
            />

            {/* Inline Error Alert with One-Click Retry */}
            {error && (
              <div
                role="alert"
                className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
              >
                <div className="flex items-start gap-2.5">
                  <AlertCircle
                    className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                    aria-hidden="true"
                  />
                  <span>{error.message}</span>
                </div>
                {error.retryable && (
                  <button
                    type="button"
                    onClick={() => void handleAnalyze()}
                    disabled={isLoading}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 text-xs font-medium text-rose-100 transition-colors hover:bg-rose-500/30 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    Retry
                  </button>
                )}
              </div>
            )}

            {/* Action Bar */}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-[#1E2A3D]">
              <div className="flex items-center gap-3 text-xs text-[#94A3B8]">
                <span className="font-mono tabular-nums">
                  {charCount.toLocaleString()} / {MAX_EMAIL_LENGTH.toLocaleString()} chars
                </span>
                <span className="hidden sm:inline text-[#64748B]">·</span>
                <span className="hidden sm:inline text-[#64748B]">Ctrl+Enter to analyze</span>
              </div>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleClear}
                  disabled={!isLoading && emailText.length === 0 && !result && !error}
                  className="inline-flex h-10 items-center gap-1.5 rounded-lg border border-[#2E3F59] bg-transparent px-4 text-sm font-medium text-[#CBD5E1] transition-colors duration-150 hover:bg-[#182234] hover:text-white disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                  Clear
                </button>
                <button
                  type="button"
                  onClick={() => void handleAnalyze()}
                  disabled={isLoading}
                  className="inline-flex h-10 items-center gap-2 rounded-lg bg-[#2563EB] px-5 text-sm font-semibold text-white transition-colors duration-150 hover:bg-[#1D4ED8] disabled:cursor-not-allowed disabled:opacity-65 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {isLoading && (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  )}
                  {isLoading ? "Analyzing…" : "Analyze Email"}
                </button>
              </div>
            </div>
          </div>

          {/* Right Column: Results Dashboard */}
          <div ref={resultsRef} className="flex flex-col lg:col-span-6 scroll-mt-24">
            <ResultsPanel
              result={result}
              extractedFallback={extractedFallback}
              analyzedAt={analyzedAt}
              isLoading={isLoading}
              elapsedSeconds={elapsedSeconds}
              onCancel={handleCancel}
              onTrySample={() => handleLoadSample("bank")}
            />
          </div>
        </section>

        {/* Recent Scans (browser localStorage only, last 10) */}
        <RecentScans
          scans={recentScans}
          selectedScanId={selectedScanId}
          onSelectScan={handleSelectScan}
          onClearHistory={handleClearHistory}
        />

        {/* Beginner Spot-the-Phish Checklist */}
        <SpotGuide />
      </main>

      {/* Bottom Disclaimer Banner */}
      <footer className="mt-8 border-t border-[#1C283B] bg-[#090E1A]">
        <div className="mx-auto max-w-[1200px] px-6 py-5 lg:px-8">
          <p className="text-center text-xs leading-relaxed text-[#94A3B8]">
            Educational tool only — test with fake/practice emails, not private personal mail.
          </p>
        </div>
      </footer>
    </div>
  );
}
