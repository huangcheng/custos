import assert from "node:assert/strict";
import test from "node:test";
import { MASK, eventTime, maskSecret, truncate } from "../src/plain.ts";

test("truncate keeps short text and shortens long text", () => {
  assert.equal(truncate("abc", 10), "abc");
  assert.equal(truncate("abcdefghij", 5), "abcd…");
});

test("maskSecret returns the shared mask", () => {
  assert.equal(maskSecret(), MASK);
  assert.equal(MASK, "••••••");
});

test("eventTime labels the browser's wall clock: time-only today, MM-DD otherwise, year for other years", () => {
  assert.equal(eventTime(""), null);
  assert.equal(eventTime(undefined), null);
  // a past date this year, built from local components so the test is zone-independent
  const now = new Date();
  const past = new Date(now.getFullYear(), 0, 27, 8, 15, 30);
  assert.deepEqual(eventTime(past.toISOString()), { label: "01-27 08:15:30", today: false });
  // an entry from another year carries its year
  const old = new Date(2020, 11, 1, 23, 59, 59);
  assert.deepEqual(eventTime(old.toISOString()), { label: "2020-12-01 23:59:59", today: false });
  // today: the label is the bare time and the today flag is set
  const nowLabel = eventTime(new Date().toISOString());
  assert.equal(nowLabel?.today, true);
  assert.match(nowLabel?.label ?? "", /^[0-9]{2}:[0-9]{2}:[0-9]{2}$/);
  // midnight must read 00, never 24 (en-GB defaults to h24 at midnight)
  const midnight = new Date(2026, 10, 27, 0, 5, 0);
  assert.equal(eventTime(midnight.toISOString())?.label, "11-27 00:05:00");
  // an unparsable value is shown verbatim rather than as a broken date
  assert.deepEqual(eventTime("not a date"), { label: "not a date", today: false });
});
