import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_PAGE_SIZE,
  PAGE_SIZES,
  fetchAll,
  pageWindow,
  paginate,
} from "../src/pagination.ts";

test("paginate slices by page size and clamps the page into range", () => {
  const rows = Array.from({ length: 45 }, (_, i) => i);
  assert.deepEqual(paginate(rows, 1, 20).slice, rows.slice(0, 20));
  assert.equal(paginate(rows, 1, 20).to, 20);
  assert.deepEqual(paginate(rows, 3, 20).slice, rows.slice(40, 45));
  assert.equal(paginate(rows, 3, 20).from, 41);
  // a page past the end (the last rows were deleted) lands on the last page
  assert.equal(paginate(rows, 9, 20).page, 3);
  assert.equal(paginate(rows, 0, 20).page, 1);
  // an empty list is page 1 of 1 with 0..0 bounds, never NaN
  const empty = paginate([], 1, 20);
  assert.deepEqual([empty.page, empty.pageCount, empty.from, empty.to], [1, 1, 0, 0]);
  assert.equal(DEFAULT_PAGE_SIZE, 20);
  assert.deepEqual([...PAGE_SIZES], [20, 50, 100, 200]);
});

test("pageWindow keeps first, last and the pages around the current one", () => {
  assert.deepEqual(pageWindow(1, 1), [1]);
  assert.deepEqual(pageWindow(2, 5), [1, 2, 3, 4, 5]);
  assert.deepEqual(pageWindow(1, 10), [1, 2, "gap", 10]);
  assert.deepEqual(pageWindow(5, 10), [1, "gap", 4, 5, 6, "gap", 10]);
  assert.deepEqual(pageWindow(10, 10), [1, "gap", 9, 10]);
});

test("fetchAll follows cursors to the end, de-duplicates, and reports truncation", async () => {
  const pages: { items: number[]; next_cursor: string | null }[] = [
    { items: [1, 2, 3], next_cursor: "c2" },
    { items: [3, 4], next_cursor: "c3" }, // 3 repeats across a page boundary
    { items: [5], next_cursor: null },
  ];
  const seenCursors: (string | null)[] = [];
  const out = await fetchAll(
    async (cursor) => {
      seenCursors.push(cursor);
      return pages[seenCursors.length - 1]!;
    },
    (row) => String(row),
  );
  assert.deepEqual(out, { rows: [1, 2, 3, 4, 5], truncated: false });
  assert.deepEqual(seenCursors, [null, "c2", "c3"]);

  // the row cap wins over a cursor that still has more: truncated
  const capped = await fetchAll(async () => ({ items: [1, 2, 3, 4], next_cursor: "more" }), (r) => String(r), { maxRows: 3 });
  assert.deepEqual(capped, { rows: [1, 2, 3], truncated: true });
  // a list that ends exactly on the cap is complete, NOT truncated
  const exactCap = await fetchAll(async () => ({ items: [1, 2, 3], next_cursor: null }), (r) => String(r), { maxRows: 3 });
  assert.deepEqual(exactCap, { rows: [1, 2, 3], truncated: false });
  // the request cap: the endpoint still offers a cursor when we must stop
  const looped = await fetchAll(async () => ({ items: [1], next_cursor: "again" }), (r) => String(r), { maxRequests: 3 });
  assert.deepEqual(looped, { rows: [1], truncated: true });
  // a keyset that ends exactly on the request cap is NOT truncated
  const exact = await fetchAll(async () => ({ items: [1], next_cursor: null }), (r) => String(r), { maxRequests: 1 });
  assert.equal(exact.truncated, false);
});
