// Backup-card state, free of React so node:test can pin every branch
// (§13, spec rev 52): the host stamp's age decides ok / warn / fail, and a
// missing stamp is its own state, not an error.

export type BackupStatus = "ok" | "warn" | "fail";

/** ok under a day plus slack, warn under two days plus slack, fail beyond —
 *  a nightly job that missed one run is amber, two is red. */
export function backupStatus(ageSeconds: number | null): BackupStatus {
  if (ageSeconds === null) return "fail";
  const hours = ageSeconds / 3600;
  if (hours < 26) return "ok";
  if (hours < 50) return "warn";
  return "fail";
}

export function backupAgeLabel(ageSeconds: number | null): string | null {
  if (ageSeconds === null) return null;
  const hours = ageSeconds / 3600;
  if (hours < 1) return "less than an hour ago";
  return `${Math.floor(hours)} h ago`;
}
