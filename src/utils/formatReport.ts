import type { AnalysisResult, ExtractedIndicators } from "../types.ts";

/**
 * Build a clean, copy-ready Markdown incident report for a completed PhishGuard scan.
 * All links, email addresses, and domains included in the report are already defanged.
 */
export function buildIncidentReportMarkdown(
  result: AnalysisResult,
  extracted: ExtractedIndicators,
  analyzedAt?: string | null
): string {
  const timestampDate = analyzedAt ? new Date(analyzedAt) : new Date();
  const formattedTime = Number.isNaN(timestampDate.getTime())
    ? new Date().toISOString()
    : `${timestampDate.toLocaleString()} (${timestampDate.toISOString()})`;

  const clampedScore = Math.max(0, Math.min(100, Math.round(result.score)));
  const flagsHeading = result.riskLevel === "Low" ? "Clues Observed" : "Red Flags";

  const lines: string[] = [
    "# PhishGuard Incident Report",
    "",
    `- **Timestamp:** ${formattedTime}`,
    `- **Risk Level:** ${result.riskLevel}`,
    `- **Verdict:** ${result.verdict}`,
    `- **Risk Score:** ${clampedScore} / 100`,
    "",
    `## ${flagsHeading}`,
    ...result.redFlags.map((flag) => `- ${flag}`),
    "",
    "## Why It Matters",
    result.whyItMatters,
    "",
    "## Recommended Next Step",
    result.nextStep,
  ];

  const hasIndicators =
    extracted.urls.length > 0 ||
    extracted.emails.length > 0 ||
    extracted.domains.length > 0;

  if (hasIndicators) {
    lines.push("", "## Extracted Links & Domains (Defanged)");
    if (extracted.domains.length > 0) {
      lines.push("", "**Domains:**");
      extracted.domains.forEach((domain) => lines.push(`- \`${domain}\``));
    }
    if (extracted.emails.length > 0) {
      lines.push("", "**Email Addresses:**");
      extracted.emails.forEach((email) => lines.push(`- \`${email}\``));
    }
    if (extracted.urls.length > 0) {
      lines.push("", "**Links:**");
      extracted.urls.forEach((url) => lines.push(`- \`${url}\``));
    }
  }

  lines.push(
    "",
    "---",
    "_Educational tool only — generated with PhishGuard._"
  );

  return lines.join("\n");
}

/**
 * Copy plain text to the clipboard with a fallback for sandboxed iframe environments.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback below.
    }
  }

  let temp: HTMLTextAreaElement | null = null;
  try {
    temp = document.createElement("textarea");
    temp.value = text;
    temp.setAttribute("readonly", "true");
    temp.style.position = "fixed";
    temp.style.opacity = "0";
    temp.style.pointerEvents = "none";
    document.body.appendChild(temp);
    temp.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    if (temp && temp.parentNode) {
      temp.parentNode.removeChild(temp);
    }
  }
}
