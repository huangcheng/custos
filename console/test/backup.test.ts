import assert from "node:assert/strict";
import test from "node:test";
import { backupAgeLabel, backupStatus } from "../src/backup.ts";

test("backupStatus: nightly slack, one missed run amber, two red, none red", () => {
  assert.equal(backupStatus(0), "ok");
  assert.equal(backupStatus(25 * 3600), "ok");
  assert.equal(backupStatus(26 * 3600), "warn");
  assert.equal(backupStatus(49 * 3600), "warn");
  assert.equal(backupStatus(50 * 3600), "fail");
  assert.equal(backupStatus(null), "fail");
});

test("backupAgeLabel reads hours, and nothing when there is no stamp", () => {
  assert.equal(backupAgeLabel(null), null);
  assert.equal(backupAgeLabel(60), "less than an hour ago");
  assert.equal(backupAgeLabel(30 * 3600), "30 h ago");
});
