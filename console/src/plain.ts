// Plain-text rendering contract (design §3): every item/field/notes string is
// rendered as a React text child. This module exists so the rule has a name
// and one place to check: never build markup from agent-authored content.
//
// There is deliberately no HTML helper here — if you need one, the answer is
// "no" (§3 forbids dangerouslySetInnerHTML and markdown-to-HTML).

/** Long identifiers truncate for display but keep the full value in `title`. */
export function truncate(text: string, max = 48): string {
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

/** Mask a secret for display. The real value only ever arrives from a reveal
 *  response and is rendered by the component that asked for it. */
export const MASK = "••••••";

export function maskSecret(): string {
  return MASK;
}

// Intl formatters are expensive to construct; one set serves every cell.
// Intl formatters are expensive to construct; one serves every cell. Only the
// clock needs Intl (locale-shaped); the numeric date parts are locale-free.
const TIME_FORMAT = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});
const pad2 = (n: number) => String(n).padStart(2, "0");

/** A display-only time label in the browser's zone — the family convention
 *  (Janus): APIs and storage stay UTC, the console shows the operator's wall
 *  clock, "HH:MM:SS" for today, "MM-DD HH:MM:SS" for older rows this year and
 *  "YYYY-MM-DD HH:MM:SS" for other years, so the column reads at a glance and
 *  an old entry is never mistaken for a recent one; the raw ISO stays available
 *  for the tooltip. Explicit locales keep the label identical in every browser.
 *  Returns null for a missing value. */
export function eventTime(
  iso: string | null | undefined,
): { label: string; today: boolean } | null {
  if (!iso) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return { label: iso, today: false };
  const now = new Date();
  const today =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  const time = TIME_FORMAT.format(date);
  if (today) return { label: time, today };
  const month = pad2(date.getMonth() + 1);
  const day = pad2(date.getDate());
  const year = date.getFullYear();
  const datePart = year === now.getFullYear() ? `${month}-${day}` : `${year}-${month}-${day}`;
  return { label: `${datePart} ${time}`, today };
}

/** Containers that must never be rendered through an HTML sink. */
export const PLAIN_ONLY =
  "item names, field names, field values, notes and audit detail render as text";
