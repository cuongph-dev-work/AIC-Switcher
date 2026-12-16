import type { QuotaWindow } from "../types";
import { formatQuotaTooltip, formatResetCountdown, type QuotaPresentation } from "../utils/quota";

interface QuotaBarProps {
  presentation: QuotaPresentation;
  window: QuotaWindow | null | undefined;
  quotaError?: string | null;
  markerPct?: number;
  showResetCountdown?: boolean;
}

export function QuotaBar({
  presentation,
  window,
  quotaError,
  markerPct,
  showResetCountdown = true,
}: QuotaBarProps) {
  const tooltip = formatQuotaTooltip(window, quotaError);
  const resetText = showResetCountdown
    ? formatResetCountdown(window?.resetAt)
    : null;

  return (
    <div className="quota-cell" title={tooltip}>
      <div className="quota-top">
        <span
          className={`quota-pct mono tabular quota-pct--${presentation.tone}`}
          style={{ color: presentation.textColor }}
        >
          {presentation.label}
        </span>
        {resetText ? <span className="quota-reset">{resetText}</span> : null}
      </div>
      <div className="quota-track" aria-label={tooltip}>
        <div
          className={`quota-fill quota-fill--${presentation.tone}`}
          style={{
            width: `${presentation.barPct}%`,
            backgroundColor: presentation.fillColor,
          }}
        />
        {markerPct !== undefined && markerPct > 0 ? (
          <div
            className="quota-threshold-marker"
            style={{ left: `${markerPct}%` }}
            aria-hidden="true"
          />
        ) : null}
      </div>
    </div>
  );
}
