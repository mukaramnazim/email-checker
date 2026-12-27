export interface ExtractedIndicators {
  urls: string[];
  emails: string[];
  domains: string[];
}

const MAX_ITEMS_PER_GROUP = 50;

// Simple linear-time patterns to avoid backtracking on large pasted emails.
const URL_REGEX = /(?:https?|hxxps?):\/\/[^\s<>"']+|www\.[^\s<>"']+/gi;
const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9-]+(?:(?:\[\.\]|\.)[a-zA-Z0-9-]+)+/g;

function stripTrailingPunctuation(raw: string): string {
  let value = raw.trim();
  while (value.length > 0) {
    const last = value[value.length - 1];
    if (
      last === "." ||
      last === "," ||
      last === ";" ||
      last === ":" ||
      last === "!" ||
      last === "?" ||
      last === ")" ||
      last === ">" ||
      last === "}" ||
      last === '"' ||
      last === "'"
    ) {
      value = value.slice(0, -1);
      continue;
    }
    if (last === "]" && !value.endsWith("[.]")) {
      value = value.slice(0, -1);
      continue;
    }
    break;
  }
  return value;
}

/**
 * Defang a URL, email address, or domain so it is safe to display as plain text.
 * Replaces "http" with "hxxp" (preserving "s" in "https") and "." with "[.]".
 */
export function defangIndicator(value: string): string {
  return value
    .replace(/http/gi, (match) => {
      if (match === "HTTP") return "HXXP";
      if (match === "Http") return "Hxxp";
      return "hxxp";
    })
    .replace(/\[\.\]|\./g, "[.]");
}

function extractHostname(rawUrl: string): string | null {
  const normalizedForParse = rawUrl
    .replace(/^hxxps?:\/\//i, (prefix) => (prefix.toLowerCase().startsWith("hxxps") ? "https://" : "http://"))
    .replace(/\[\.\]/g, ".");

  const candidate = /^https?:\/\//i.test(normalizedForParse)
    ? normalizedForParse
    : `http://${normalizedForParse}`;

  try {
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!host || !host.includes(".")) return null;
    return host;
  } catch {
    return null;
  }
}

function addUnique(target: string[], seen: Set<string>, value: string): void {
  if (!value || target.length >= MAX_ITEMS_PER_GROUP) return;
  const key = value.toLowerCase();
  if (seen.has(key)) return;
  seen.add(key);
  target.push(value);
}

/**
 * Deterministically extract URLs, email addresses, and domains from raw email text
 * and return every indicator in defanged plain-text form.
 */
export function extractIndicators(rawText: string): ExtractedIndicators {
  if (!rawText) {
    return { urls: [], emails: [], domains: [] };
  }

  const urls: string[] = [];
  const emails: string[] = [];
  const domains: string[] = [];

  const seenUrls = new Set<string>();
  const seenEmails = new Set<string>();
  const seenDomains = new Set<string>();

  const rawUrlMatches = rawText.match(URL_REGEX) ?? [];
  for (const match of rawUrlMatches) {
    const cleaned = stripTrailingPunctuation(match);
    if (!cleaned || cleaned.length < 4) continue;

    const defangedUrl = defangIndicator(cleaned);
    addUnique(urls, seenUrls, defangedUrl);

    const hostname = extractHostname(cleaned);
    if (hostname) {
      addUnique(domains, seenDomains, defangIndicator(hostname));
    }
  }

  const rawEmailMatches = rawText.match(EMAIL_REGEX) ?? [];
  for (const match of rawEmailMatches) {
    const cleaned = stripTrailingPunctuation(match);
    if (!cleaned || !cleaned.includes("@")) continue;

    const defangedEmail = defangIndicator(cleaned);
    addUnique(emails, seenEmails, defangedEmail);

    const atIndex = cleaned.lastIndexOf("@");
    const emailDomain = cleaned
      .slice(atIndex + 1)
      .replace(/\[\.\]/g, ".")
      .toLowerCase()
      .replace(/\.$/, "");
    if (emailDomain && emailDomain.includes(".")) {
      addUnique(domains, seenDomains, defangIndicator(emailDomain));
    }
  }

  return { urls, emails, domains };
}
