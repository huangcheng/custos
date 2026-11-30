import assert from "node:assert/strict";
import test from "node:test";
import {
  diffLines,
  emptyForm,
  fieldDisplay,
  formFromItem,
  HISTORY_ACTIONS,
  historyActionLabel,
  historyEventLabel,
  itemEditBody,
} from "../src/items.ts";
import { MASK } from "../src/plain.ts";

test("itemEditBody omits unchanged secret values", () => {
  const body = itemEditBody({
    name: "svc",
    notes: "n",
    fields: [
      { name: "TOKEN", secret: true, value: "", untouched: true },
      { name: "REGION", secret: false, value: "eu", untouched: false },
    ],
  });
  assert.deepEqual(body.fields, [
    { name: "TOKEN", secret: true },
    { name: "REGION", secret: false, value: "eu" },
  ]);
  assert.ok(!("value" in (body.fields[0] as object)));
});

test("itemEditBody includes an edited secret value", () => {
  const body = itemEditBody({
    name: "svc",
    notes: "",
    fields: [{ name: "TOKEN", secret: true, value: "cu-test-new", untouched: false }],
  });
  assert.deepEqual(body.fields, [{ name: "TOKEN", secret: true, value: "cu-test-new" }]);
});

test("itemEditBody includes notes always", () => {
  assert.equal(itemEditBody(emptyForm()).notes, "");
});

test("fieldDisplay masks secrets until revealed", () => {
  assert.equal(fieldDisplay({ secret: true, value: "cu-test-hidden" }), MASK);
  assert.equal(fieldDisplay({ secret: false, value: "eu" }), "eu");
  assert.equal(fieldDisplay({ secret: true, unavailable: true }), "unavailable");
});

test("formFromItem marks secrets untouched and keeps plain values", () => {
  const form = formFromItem({
    name: "svc",
    notes: "hello",
    fields: [
      { name: "TOKEN", secret: true },
      { name: "REGION", secret: false, value: "eu" },
    ],
  });
  assert.deepEqual(form.fields, [
    { name: "TOKEN", secret: true, value: "", untouched: true },
    { name: "REGION", secret: false, value: "eu", untouched: false },
  ]);
});

test("historyActionLabel names every write, and reads never enter the history", () => {
  assert.equal(historyActionLabel("create"), "Created");
  assert.equal(historyActionLabel("put"), "Updated");
  assert.equal(historyActionLabel("patch"), "Updated");
  assert.equal(historyActionLabel("field.rename"), "Field renamed");
  assert.equal(historyActionLabel("restore"), "Restored");
  assert.equal(historyActionLabel("purge"), "Purged permanently");
  // an unknown/new action is still shown, verbatim
  assert.equal(historyActionLabel("something.new"), "something.new");
  assert.ok(HISTORY_ACTIONS.has("create") && HISTORY_ACTIONS.has("field.rename"));
  assert.ok(!HISTORY_ACTIONS.has("reveal") && !HISTORY_ACTIONS.has("history") && !HISTORY_ACTIONS.has("list"));
});

test("historyEventLabel says what changed, using names only", () => {
  assert.equal(
    historyEventLabel({ action: "create", detail: { fields: ["TOKEN", "REGION"] } }),
    "Created with 2 fields: TOKEN, REGION",
  );
  assert.equal(historyEventLabel({ action: "put", detail: { fields: ["REGION"] } }), "Updated REGION");
  assert.equal(historyEventLabel({ action: "put", detail: { fields: [] } }), "Updated");
  assert.equal(
    historyEventLabel({ action: "rename", item_name: "googlemaps", detail: { from: "google-map" } }),
    "Renamed google-map → googlemaps",
  );
  assert.equal(
    historyEventLabel({ action: "field.rename", detail: { from: "TOKEN", field: "ACCESS_KEY" } }),
    "Field renamed TOKEN → ACCESS_KEY",
  );
  // old rows without detail still render
  assert.equal(historyEventLabel({ action: "create" }), "Created");
  assert.equal(historyEventLabel({ action: "delete" }), "Soft-deleted");
  // a long field list is summarised, not dumped
  assert.match(
    historyEventLabel({ action: "put", detail: { fields: ["A", "B", "C", "D", "E", "F", "G"] } }),
    /\+1 more$/,
  );
});

test("diffLines marks removed, added and unchanged lines", () => {
  // a single-line secret change is one − and one +
  assert.deepEqual(diffLines("cu-test-old", "cu-test-new"), [
    { kind: "del", text: "cu-test-old" },
    { kind: "add", text: "cu-test-new" },
  ]);
  // multi-line values keep the shared lines in place
  assert.deepEqual(diffLines("a\nb\nc", "a\nB\nc"), [
    { kind: "same", text: "a" },
    { kind: "del", text: "b" },
    { kind: "add", text: "B" },
    { kind: "same", text: "c" },
  ]);
  // an emptied field is all removals; a new value is all additions
  assert.deepEqual(diffLines("a\nb", ""), [
    { kind: "del", text: "a" },
    { kind: "del", text: "b" },
  ]);
  assert.deepEqual(diffLines("", "a"), [{ kind: "add", text: "a" }]);
  assert.deepEqual(diffLines("", ""), []);
});
