import type { AnalysisResult, ExtractedIndicators, SavedScan } from "../types.ts";
import { extractIndicators } from "./extractIndicators.ts";

const STORAGE_KEY = "phishguard_recent_scans_v1";
export const MAX_RECENT_SCANS = 10;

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

function isValidResult(value: unknown): value is AnalysisResult {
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
  return (
    validRisk &&
    validVerdict &&
    typeof candidate.score === "number" &&
    Number.isFinite(candidate.score) &&
    Array.isArray(candidate.redFlags) &&
    candidate.redFlags.every((item) => typeof item === "string") &&
    typeof candidate.whyItMatters === "string" &&
    typeof candidate.nextStep === "string"
  );
}

function isValidSavedScan(value: unknown): value is SavedScan {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.id === "string" &&
    candidate.id.length > 0 &&
    typeof candidate.label === "string" &&
    typeof candidate.emailText === "string" &&
    typeof candidate.analyzedAt === "string" &&
    isValidResult(candidate.result) &&
    isValidExtracted(candidate.extracted)
  );
}

/**
 * Derive a short, human-readable label for a scan from its Subject line or first line.
 */
export function buildScanLabel(emailText: string): string {
  const subjectMatch = emailText.match(/^subject:\s*(.+)$/im);
  const rawCandidate = subjectMatch?.[1]?.trim()
    ? subjectMatch[1].trim()
    : emailText
        .split(/\r?\n/)
        .map((line) => line.trim())
        .find((line) => line.length > 0) ?? "Untitled email";

  const singleLine = rawCandidate.replace(/\s+/g, " ").trim();
  if (singleLine.length <= 58) return singleLine;
  return `${singleLine.slice(0, 57).trimEnd()}…`;
}

export function loadRecentScans(): SavedScan[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isValidSavedScan).slice(0, MAX_RECENT_SCANS);
  } catch {
    return [];
  }
}

export function saveRecentScans(scans: SavedScan[]): void {
  try {
    window.localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify(scans.slice(0, MAX_RECENT_SCANS))
    );
  } catch {
    // Ignore storage quota or private browsing errors gracefully.
  }
}

export function clearRecentScansStorage(): void {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors gracefully.
  }
}

export function createSavedScan(
  emailText: string,
  result: AnalysisResult,
  extractedOverride?: ExtractedIndicators
): SavedScan {
  const extracted = extractedOverride ?? result.extracted ?? extractIndicators(emailText);
  const id =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

  return {
    id,
    label: buildScanLabel(emailText),
    emailText,
    result: {
      riskLevel: result.riskLevel,
      verdict: result.verdict,
      score: Math.max(0, Math.min(100, Math.round(result.score))),
      redFlags: result.redFlags,
      whyItMatters: result.whyItMatters,
      nextStep: result.nextStep,
      extracted,
    },
    extracted,
    analyzedAt: new Date().toISOString(),
  };
}
