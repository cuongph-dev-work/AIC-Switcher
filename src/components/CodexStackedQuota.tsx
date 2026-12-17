import type { QuotaWindow } from "../types";
import {
  formatCompactResetCountdown,
  formatQuotaTooltip,
  type QuotaPresentation,
} from "../utils/quota";

interface CodexStackedQuotaProps {
  accountId: string;
  fiveHourPresentation: QuotaPresentation;
  fiveHourWindow: QuotaWindow | null | undefined;
  weeklyPresentation: QuotaPresentation;
  weeklyWindow: QuotaWindow | null | undefined;
  quotaError?: string | null;
  failoverRemainingPct: number;
  nowMs: number;
}

export function CodexStackedQuota({
  accountId,
  fiveHourPresentation,
  fiveHourWindow,
  weeklyPresentation,
  weeklyWindow,
  quotaError,
  failoverRemainingPct,
  nowMs,
}: CodexStackedQuotaProps) {
  const showMarker = failoverRemainingPct > 0;
  const clampedMarker = Math.min(100, Math.max(0, failoverRemainingPct));
  const fiveHourHasPct =
    fiveHourWindow?.remainingPct != null && !Number.isNaN(fiveHourWindow.remainingPct);
  const weeklyHasPct =
    weeklyWindow?.remainingPct != null && !Number.isNaN(weeklyWindow.remainingPct);
  const fiveHourReset = formatCompactResetCountdown(fiveHourWindow, {
    showIdleWhenFull: true,
    nowMs,
  });
  const weeklyReset = formatCompactResetCountdown(weeklyWindow, {
    showIdleWhenFull: false,
    nowMs,
  });

  return (
    <div className="stacked-quota" data-testid={`codex-row-${accountId}-quota`}>
      <div
        className="stacked-quota-row"
        data-testid={`codex-row-${accountId}-quota-5h`}
        title={formatQuotaTooltip(fiveHourWindow, quotaError)}
      >
        <span className="stacked-quota-tag mono">5h</span>
        <div
          className="stacked-quota-track"
          role="progressbar"
          aria-label={`5-hour quota: ${fiveHourPresentation.label}`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={fiveHourHasPct ? Math.round(fiveHourPresentation.barPct) : undefined}
        >
          <div
            className="stacked-quota-fill"
            style={{
              width: `${fiveHourPresentation.barPct}%`,
              backgroundColor: fiveHourPresentation.fillColor,
            }}
          />
          {showMarker ? (
            <span
              className="stacked-quota-marker"
              data-testid={`codex-row-${accountId}-failover-marker`}
              style={{ left: `${clampedMarker}%` }}
              title={`Failover threshold: ${failoverRemainingPct}%`}
            />
          ) : null}
        </div>
        <span
          className="stacked-quota-pct mono tabular"
          style={{ color: fiveHourPresentation.textColor }}
        >
          {fiveHourPresentation.label}
        </span>
        <span className="stacked-quota-reset mono tabular">{fiveHourReset}</span>
      </div>

      <div
        className="stacked-quota-row"
        data-testid={`codex-row-${accountId}-quota-7d`}
        title={formatQuotaTooltip(weeklyWindow, quotaError)}
      >
        <span className="stacked-quota-tag mono">7d</span>
        <div
          className="stacked-quota-track"
          role="progressbar"
          aria-label={`Weekly quota: ${weeklyPresentation.label}`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={weeklyHasPct ? Math.round(weeklyPresentation.barPct) : undefined}
        >
          <div
            className="stacked-quota-fill"
            style={{
              width: `${weeklyPresentation.barPct}%`,
              backgroundColor: weeklyPresentation.fillColor,
            }}
          />
        </div>
        <span
          className="stacked-quota-pct mono tabular"
          style={{ color: weeklyPresentation.textColor }}
        >
          {weeklyPresentation.label}
        </span>
        <span className="stacked-quota-reset mono tabular">{weeklyReset}</span>
      </div>
    </div>
  );
}
