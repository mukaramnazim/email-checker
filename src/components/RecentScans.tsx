import {
  AlertTriangle,
  ChevronRight,
  Clock,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type { RiskLevel, SavedScan } from "../types.ts";

interface RecentScansProps {
  scans: SavedScan[];
  selectedScanId: string | null;
  onSelectScan: (scan: SavedScan) => void;
  onClearHistory: () => void;
}

const BADGE_STYLES: Record<RiskLevel, { badge: string; label: string; score: string }> = {
  Low: {
    badge: "bg-emerald-500/12 text-emerald-300 border-emerald-500/35",
    label: "Low Risk",
    score: "text-emerald-300",
  },
  Medium: {
    badge: "bg-amber-500/12 text-amber-300 border-amber-500/35",
    label: "Medium Risk",
    score: "text-amber-300",
  },
  High: {
    badge: "bg-rose-500/12 text-rose-300 border-rose-500/35",
    label: "High Risk",
    score: "text-rose-300",
  },
};

function RiskIcon({ level }: { level: RiskLevel }) {
  if (level === "Low") {
    return <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
  }
  if (level === "Medium") {
    return <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
  }
  return <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
}

function formatScanTime(isoString: string): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return "";
  const now = new Date();
  const isSameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();

  const timePart = date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (isSameDay) return `Today · ${timePart}`;
  const datePart = date.toLocaleDateString([], { month: "short", day: "numeric" });
  return `${datePart} · ${timePart}`;
}

export function RecentScans({
  scans,
  selectedScanId,
  onSelectScan,
  onClearHistory,
}: RecentScansProps) {
  return (
    <section
      id="recent-scans"
      aria-labelledby="recent-scans-heading"
      className="rounded-xl border border-[#243247] bg-[#111827] overflow-hidden"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2A3D] px-6 py-4">
        <div className="flex items-center gap-2.5">
          <Clock className="h-4 w-4 text-[#94A3B8] shrink-0" aria-hidden="true" />
          <h2
            id="recent-scans-heading"
            className="text-base font-semibold text-[#F1F5F9]"
          >
            Recent Scans
          </h2>
          <span className="text-xs text-[#94A3B8]">
            · Saved locally in your browser (last 10)
          </span>
        </div>

        <button
          type="button"
          onClick={onClearHistory}
          disabled={scans.length === 0}
          className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#2E3F59] bg-transparent px-3 text-xs font-medium text-[#CBD5E1] transition-colors duration-150 hover:bg-[#182234] hover:text-white disabled:cursor-not-allowed disabled:opacity-40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          Clear History
        </button>
      </div>

      {scans.length === 0 ? (
        <div className="px-6 py-8 text-center">
          <p className="text-sm text-[#94A3B8]">
            No recent scans yet. Analyze an email above to keep a local history of your
            last 10 checks.
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-[#1E2A3D]">
          {scans.map((scan) => {
            const style = BADGE_STYLES[scan.result.riskLevel];
            const isSelected = scan.id === selectedScanId;
            const timeLabel = formatScanTime(scan.analyzedAt);

            return (
              <li key={scan.id}>
                <button
                  type="button"
                  onClick={() => onSelectScan(scan)}
                  aria-current={isSelected ? "true" : undefined}
                  className={`flex w-full flex-wrap items-center justify-between gap-3 px-6 py-3.5 text-left transition-colors duration-150 sm:flex-nowrap sm:gap-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500 cursor-pointer ${
                    isSelected
                      ? "bg-blue-500/10 hover:bg-blue-500/14"
                      : "hover:bg-[#182234]"
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-[#F1F5F9]">
                      {scan.label}
                    </p>
                    <p className="mt-0.5 flex items-center gap-2 text-xs text-[#94A3B8]">
                      <span>{scan.result.verdict}</span>
                      {timeLabel && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>{timeLabel}</span>
                        </>
                      )}
                    </p>
                  </div>

                  <div className="flex items-center gap-3.5 shrink-0">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold whitespace-nowrap ${style.badge}`}
                    >
                      <RiskIcon level={scan.result.riskLevel} />
                      {style.label}
                    </span>
                    <span
                      className={`w-14 text-right font-mono text-sm font-semibold tabular-nums whitespace-nowrap ${style.score}`}
                    >
                      {scan.result.score}
                      <span className="text-[11px] font-normal text-[#64748B]">/100</span>
                    </span>
                    <ChevronRight
                      className="h-4 w-4 text-[#64748B] shrink-0"
                      aria-hidden="true"
                    />
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
