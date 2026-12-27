export type RiskLevel = "Low" | "Medium" | "High";
export type Verdict = "Likely Safe" | "Suspicious" | "Likely Phishing";

export interface ExtractedIndicators {
  urls: string[];
  emails: string[];
  domains: string[];
}

export interface AnalysisResult {
  riskLevel: RiskLevel;
  verdict: Verdict;
  score: number;
  redFlags: string[];
  whyItMatters: string;
  nextStep: string;
  extracted?: ExtractedIndicators;
}

export type SampleKey = "bank" | "delivery" | "newsletter";

export interface SampleEmail {
  key: SampleKey;
  label: string;
  senderHint: string;
  content: string;
}

export interface AnalysisErrorState {
  message: string;
  retryable: boolean;
}

export interface SavedScan {
  id: string;
  label: string;
  emailText: string;
  result: AnalysisResult;
  extracted: ExtractedIndicators;
  analyzedAt: string;
}
