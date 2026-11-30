// Client pagination in the sibling's shape (Janus): the whole list is loaded
// once, then sliced — numbered pages, a rows-per-page choice, and a
// "N rows · page X / Y" caption. React-free so the windowing and slicing are
// unit-tested; the component is a thin wrapper over these.

import type { Page } from "./types";

export const PAGE_SIZES = [20, 50, 100, 200] as const;
export const DEFAULT_PAGE_SIZE: number = 20;

/** Sliding page-number window. Small lists show every page; long ones keep
 *  the first, the last and the pages around the current one, with "gap". */
export function pageWindow(page: number, pageCount: number): (number | "gap")[] {
  if (pageCount <= 7) return Array.from({ length: pageCount }, (_, i) => i + 1);
  const out: (number | "gap")[] = [1];
  const from = Math.max(2, page - 1);
  const to = Math.min(pageCount - 1, page + 1);
  if (from > 2) out.push("gap");
  for (let p = from; p <= to; p += 1) out.push(p);
  if (to < pageCount - 1) out.push("gap");
  out.push(pageCount);
  return out;
}

export type Slice<T> = {
  slice: T[];
  /** 1-based, clamped into range (a deleted last row must not strand page N+1) */
  page: number;
  pageCount: number;
  total: number;
  /** 1-based bounds of the visible rows, 0 when the list is empty */
  from: number;
  to: number;
};

export function paginate<T>(rows: T[], page: number, pageSize: number): Slice<T> {
  const total = rows.length;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, Math.trunc(page) || 1), pageCount);
  const start = (safePage - 1) * pageSize;
  return {
    slice: rows.slice(start, start + pageSize),
    page: safePage,
    pageCount,
    total,
    from: total === 0 ? 0 : start + 1,
    to: Math.min(total, start + pageSize),
  };
}

/** Walk a keyset-paginated endpoint to the end so the client can paginate.
 *  Bounded by both a row cap and a request cap, so a huge table can never
 *  turn into an unbounded fetch loop; `truncated` says whether a cap bit —
 *  a list that ends exactly on the cap is complete, not truncated. Rows are
 *  de-duplicated by `key` (a racing page must never repeat a row). */
export async function fetchAll<T>(
  fetchPage: (cursor: string | null) => Promise<Page<T>>,
  key: (row: T) => string,
  { maxRows = 2000, maxRequests = 20 }: { maxRows?: number; maxRequests?: number } = {},
): Promise<{ rows: T[]; truncated: boolean }> {
  const rows: T[] = [];
  const seen = new Set<string>();
  let cursor: string | null = null;
  let truncated = false;
  for (let request = 0; request < maxRequests; request += 1) {
    const page = await fetchPage(cursor);
    for (const row of page.items) {
      const id = key(row);
      if (seen.has(id)) continue;
      seen.add(id);
      rows.push(row);
    }
    if (!page.next_cursor) break; // the end: complete even if rows === maxRows
    if (rows.length >= maxRows) {
      truncated = true;
      break;
    }
    if (request === maxRequests - 1) {
      truncated = true; // more pages exist, but the request budget is spent
      break;
    }
    cursor = page.next_cursor;
  }
  if (rows.length > maxRows) truncated = true; // the row cap bit inside one page
  return { rows: rows.slice(0, maxRows), truncated };
}
