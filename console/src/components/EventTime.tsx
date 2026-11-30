import { eventTime } from "../plain";

// The family's time cell (Janus's EventTime): local wall clock, older rows
// dimmed, raw ISO in the tooltip for correlation with logs and the audit API.
export function EventTime({ iso }: { iso: string | null | undefined }) {
  const time = eventTime(iso);
  if (!time) return <span className="muted">—</span>;
  return (
    <span className="event-time" title={iso ?? undefined} data-today={time.today ? "true" : "false"}>
      {time.label}
    </span>
  );
}
