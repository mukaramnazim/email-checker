import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Flag,
  Info,
  Link2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  buildIncidentReportMarkdown,
  copyTextToClipboard,
} from "../utils/formatReport.ts";
import type { AnalysisResult, ExtractedIndicators, RiskLevel } from "../types.ts";

interface ResultsPanelProps {
  result: AnalysisResult | null;
  extractedFallback: ExtractedIndicators | null;
  analyzedAt: string | null;
  isLoading: boolean;
  elapsedSeconds: number;
  onCancel: () => void;
  onTrySample: () => void;
}

const RISK_STYLES: Record<
  RiskLevel,
  {
    label: string;
    badge: string;
    bar: string;
    scoreText: string;
    bullet: string;
  }
> = {
  Low: {
    label: "Low Risk",
    badge: "bg-emerald-500/12 text-emerald-300 border-emerald-500/35",
    bar: "bg-emerald-500",
    scoreText: "text-emerald-300",
    bullet: "bg-emerald-400",
  },
  Medium: {
    label: "Medium Risk",
    badge: "bg-amber-500/12 text-amber-300 border-amber-500/35",
    bar: "bg-amber-400",
    scoreText: "text-amber-300",
    bullet: "bg-amber-400",
  },
  High: {
    label: "High Risk",
    badge: "bg-rose-500/12 text-rose-300 border-rose-500/35",
    bar: "bg-rose-500",
    scoreText: "text-rose-300",
    bullet: "bg-rose-400",
  },
};

function RiskIcon({ level }: { level: RiskLevel }) {
  if (level === "Low") {
    return <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
  if (level === "Medium") {
    return <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
  return <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />;
}

export function ResultsPanel({
  result,
  extractedFallback,
  analyzedAt,
  isLoading,
  elapsedSeconds,
  onCancel,
  onTrySample,
}: ResultsPanelProps) {
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">("idle");
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setCopyStatus("idle");
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, [result, analyzedAt]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);
  if (isLoading) {
    return (
      <div
        className="flex h-full flex-col gap-4"
        aria-live="polite"
        aria-busy="true"
        aria-label="Analyzing email"
      >
        <div className="rounded-xl border border-[#243247] bg-[#111827] p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Loader2 className="h-5 w-5 animate-spin text-blue-400 shrink-0" aria-hidden="true" />
              <div>
                <p className="text-sm font-semibold text-[#F1F5F9]">
                  Checking email for phishing clues…
                </p>
                <p className="mt-0.5 text-xs text-[#94A3B8]">
                  Inspecting sender domain, urgency cues, and links
                  {elapsedSeconds > 0 ? (
                    <span className="font-mono tabular-nums"> · {elapsedSeconds}s</span>
                  ) : null}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onCancel}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#334663] bg-[#182234] px-3 text-xs font-medium text-[#CBD5E1] transition-colors duration-150 hover:bg-[#1E2B42] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
              Cancel
            </button>
          </div>
          {elapsedSeconds >= 8 && (
            <p className="mt-3 text-xs text-amber-300/90">
              Taking a little longer than usual — automatically retrying if the service is busy.
            </p>
          )}
        </div>

        <div className="flex-1 rounded-xl border border-[#243247] bg-[#111827] p-6 space-y-3">
          <div className="h-5 w-32 animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-full animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-11/12 animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-4/5 animate-pulse rounded bg-[#1E293B]" />
        </div>

        <div className="rounded-xl border border-[#243247] bg-[#111827] p-6 space-y-2.5">
          <div className="h-5 w-48 animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-full animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-3/4 animate-pulse rounded bg-[#1E293B]" />
        </div>

        <div className="rounded-xl border border-[#243247] bg-[#111827] p-6 space-y-2.5">
          <div className="h-5 w-32 animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-full animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-5/6 animate-pulse rounded bg-[#1E293B]" />
        </div>

        <div className="rounded-xl border border-[#243247] bg-[#111827] p-6 space-y-2.5">
          <div className="h-5 w-40 animate-pulse rounded bg-[#1E293B]" />
          <div className="h-4 w-10/12 animate-pulse rounded bg-[#1E293B]" />
        </div>
      </div>
    );
  }

  if (!result) {
    return (
      <div className="flex h-full flex-col justify-center rounded-xl border border-[#243247] bg-[#111827] p-8 sm:p-10">
        <div className="mx-auto max-w-md text-center">
          <div className="mx-auto mb-5 flex h-12 w-12 items-center justify-center rounded-xl border border-[#2A3B54] bg-[#182234] text-blue-400">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-[#F1F5F9]">
            Ready to inspect an email
          </h2>
          <p className="mt-2.5 text-sm leading-relaxed text-[#94A3B8]">
            Paste a practice email on the left or pick one of the sample messages.
            PhishGuard will return a risk score, specific clues, a plain-English
            explanation, and one clear next step.
          </p>

          <dl className="mt-7 grid grid-cols-3 gap-4 border-t border-[#1F2D42] pt-6 text-left">
            <div>
              <dt className="text-xs font-medium text-[#94A3B8]">Verdict</dt>
              <dd className="mt-1 text-sm font-semibold text-[#E2E8F0]">Low to High</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-[#94A3B8]">Score</dt>
              <dd className="mt-1 font-mono text-sm font-semibold tabular-nums text-[#E2E8F0]">
                0–100
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-[#94A3B8]">Guidance</dt>
              <dd className="mt-1 text-sm font-semibold text-[#E2E8F0]">Next Step</dd>
            </div>
          </dl>

          <button
            type="button"
            onClick={onTrySample}
            className="mt-7 inline-flex h-10 items-center gap-2 rounded-lg border border-[#334663] bg-[#182234] px-4 text-sm font-medium text-[#F1F5F9] transition-colors duration-150 hover:border-blue-500/60 hover:bg-[#1E2B42] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Load Bank Scam Sample
            <ArrowRight className="h-4 w-4 text-blue-400" aria-hidden="true" />
          </button>
        </div>
      </div>
    );
  }

  const style = RISK_STYLES[result.riskLevel];
  const clampedScore = Math.max(0, Math.min(100, Math.round(result.score)));
  const extracted = result.extracted ?? extractedFallback ?? { urls: [], emails: [], domains: [] };
  const hasIndicators =
    extracted.urls.length > 0 || extracted.emails.length > 0 || extracted.domains.length > 0;

  async function handleCopyReport() {
    if (!result) return;
    const markdown = buildIncidentReportMarkdown(result, extracted, analyzedAt);
    const copied = await copyTextToClipboard(markdown);

    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }

    setCopyStatus(copied ? "copied" : "failed");
    copyTimerRef.current = window.setTimeout(() => {
      setCopyStatus("idle");
      copyTimerRef.current = null;
    }, 2200);
  }

  return (
    <div className="flex h-full flex-col gap-4" aria-live="polite">
      {/* Summary & Risk Score Card */}
      <article className="rounded-xl border border-[#243247] bg-[#111827] p-6">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-2.5">
            <span
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold tracking-wide ${style.badge}`}
            >
              <RiskIcon level={result.riskLevel} />
              {style.label}
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-[#F8FAFC] sm:text-[1.7rem]">
              {result.verdict}
            </h2>
          </div>

          <div className="w-full sm:w-56">
            <div className="mb-2 flex items-baseline justify-between text-xs font-medium text-[#94A3B8]">
              <span>Risk Score</span>
              <span
                className={`font-mono text-base font-semibold tabular-nums ${style.scoreText}`}
              >
                {clampedScore}
                <span className="text-xs font-normal text-[#64748B]"> / 100</span>
              </span>
            </div>
            <div
              className="h-2.5 w-full overflow-hidden rounded-full bg-[#090E1A]"
              role="progressbar"
              aria-label="Phishing risk score"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={clampedScore}
            >
              <div
                className={`h-full w-full origin-left rounded-full transition-transform duration-500 ease-out ${style.bar}`}
                style={{ transform: `scaleX(${clampedScore / 100})` }}
              />
            </div>
            <div className="mt-1.5 flex justify-between text-[11px] font-mono tabular-nums text-[#64748B]">
              <span>0 Safe</span>
              <span>50</span>
              <span>100 Phishing</span>
            </div>
          </div>
        </div>

        <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[#1E2A3D] pt-4">
          <span className="text-xs text-[#94A3B8]">
            Export a clean Markdown summary with defanged links
          </span>
          <button
            type="button"
            onClick={() => void handleCopyReport()}
            aria-live="polite"
            className={`inline-flex h-9 items-center gap-1.5 rounded-lg border px-3.5 text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 whitespace-nowrap shrink-0 cursor-pointer ${
              copyStatus === "copied"
                ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-200"
                : copyStatus === "failed"
                  ? "border-rose-500/50 bg-rose-500/15 text-rose-200"
                  : "border-[#334663] bg-[#182234] text-[#E2E8F0] hover:border-blue-500/60 hover:bg-[#1E2B42]"
            }`}
          >
            {copyStatus === "copied" ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
                Copied!
              </>
            ) : copyStatus === "failed" ? (
              <>Copy Failed</>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
                Copy Incident Report
              </>
            )}
          </button>
        </div>
      </article>

      {/* Red Flags Card */}
      <article className="flex-1 rounded-xl border border-[#243247] bg-[#111827] p-6">
        <div className="mb-3.5 flex items-center gap-2">
          <Flag className="h-4 w-4 text-[#94A3B8]" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-[#F1F5F9]">
            {result.riskLevel === "Low" ? "Clues Observed" : "Red Flags Found"}
          </h3>
        </div>
        <ul className="space-y-2.5">
          {result.redFlags.map((flag, idx) => (
            <li
              key={`${idx}-${flag.slice(0, 16)}`}
              className="flex items-start gap-3 text-sm leading-relaxed text-[#CBD5E1]"
            >
              <span
                className={`mt-2 h-1.5 w-1.5 shrink-0 rounded-full ${style.bullet}`}
                aria-hidden="true"
              />
              <span>{flag}</span>
            </li>
          ))}
        </ul>
      </article>

      {/* Extracted Links & Domains Card (deterministic, defanged, non-clickable plain text) */}
      <article className="rounded-xl border border-[#243247] bg-[#111827] p-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3.5">
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-[#94A3B8]" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-[#F1F5F9]">
              Extracted Links &amp; Domains
            </h3>
          </div>
          <span className="text-xs text-[#94A3B8]">
            Defanged plain text · non-clickable
          </span>
        </div>

        {!hasIndicators ? (
          <p className="text-sm text-[#94A3B8]">
            No URLs or email addresses detected in this email text.
          </p>
        ) : (
          <div className="space-y-4">
            {extracted.domains.length > 0 && (
              <div>
                <p className="mb-1.5 text-xs font-medium text-[#94A3B8]">
                  Domains{" "}
                  <span className="font-mono tabular-nums text-[#64748B]">
                    ({extracted.domains.length})
                  </span>
                </p>
                <ul className="space-y-1.5">
                  {extracted.domains.map((domain) => (
                    <li
                      key={`domain-${domain}`}
                      className="break-all font-mono text-xs leading-relaxed text-[#E2E8F0] select-all"
                    >
                      {domain}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {extracted.emails.length > 0 && (
              <div className={extracted.domains.length > 0 ? "border-t border-[#1E2A3D] pt-3.5" : ""}>
                <p className="mb-1.5 text-xs font-medium text-[#94A3B8]">
                  Email Addresses{" "}
                  <span className="font-mono tabular-nums text-[#64748B]">
                    ({extracted.emails.length})
                  </span>
                </p>
                <ul className="space-y-1.5">
                  {extracted.emails.map((email) => (
                    <li
                      key={`email-${email}`}
                      className="break-all font-mono text-xs leading-relaxed text-[#E2E8F0] select-all"
                    >
                      {email}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {extracted.urls.length > 0 && (
              <div
                className={
                  extracted.domains.length > 0 || extracted.emails.length > 0
                    ? "border-t border-[#1E2A3D] pt-3.5"
                    : ""
                }
              >
                <p className="mb-1.5 text-xs font-medium text-[#94A3B8]">
                  Links{" "}
                  <span className="font-mono tabular-nums text-[#64748B]">
                    ({extracted.urls.length})
                  </span>
                </p>
                <ul className="space-y-1.5">
                  {extracted.urls.map((url) => (
                    <li
                      key={`url-${url}`}
                      className="break-all font-mono text-xs leading-relaxed text-[#CBD5E1] select-all"
                    >
                      {url}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </article>

      {/* Why It Matters Card */}
      <article className="rounded-xl border border-[#243247] bg-[#111827] p-6">
        <div className="mb-2.5 flex items-center gap-2">
          <Info className="h-4 w-4 text-[#94A3B8]" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-[#F1F5F9]">Why It Matters</h3>
        </div>
        <p className="text-sm leading-relaxed text-[#CBD5E1]">{result.whyItMatters}</p>
      </article>

      {/* Recommended Next Step Card */}
      <article className="rounded-xl border border-blue-500/30 bg-[#131F36] p-6">
        <div className="mb-2.5 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-blue-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-[#F8FAFC]">
            Recommended Next Step
          </h3>
        </div>
        <p className="text-sm leading-relaxed text-[#E2E8F0]">{result.nextStep}</p>
      </article>
    </div>
  );
}
