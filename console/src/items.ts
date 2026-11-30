// Item form ⇄ API body (§6). The rule that makes masked round-trips safe:
// a secret field whose value the operator did not touch is sent WITHOUT
// `value`, which the server reads as "keep the stored ciphertext".
//
// Kept free of React so node:test can pin it.

import { MASK } from "./plain.ts";

export type FieldDraft = {
  name: string;
  secret: boolean;
  value: string;
  /** true when the value came from the server masked and was not edited */
  untouched: boolean;
};

export type ItemForm = {
  name: string;
  notes: string;
  fields: FieldDraft[];
};

export function itemEditBody(form: ItemForm): {
  notes: string;
  fields: Record<string, unknown>[];
} {
  return {
    notes: form.notes, // §6: required on PUT/PATCH — absent would drop notes
    fields: form.fields.map((field) => {
      if (field.secret && field.untouched) {
        return { name: field.name, secret: true };
      }
      return { name: field.name, secret: field.secret, value: field.value };
    }),
  };
}

export function fieldDisplay(field: {
  secret: boolean;
  value?: string;
  unavailable?: boolean;
}): string {
  if (field.unavailable) return "unavailable";
  if (field.secret) return MASK;
  return field.value ?? "";
}

// The history panel (drawer) is two things: what happened to the item (audit
// writes — retroactive, so an item that was only ever created still has a
// history) and the superseded field values, each comparable with the value
// that is live now. Kept free of React so node:test can pin it.

/** Only writes belong in an item's history: a reveal/list is a read, not an
 *  event in the item's life. */
export const HISTORY_ACTIONS: ReadonlySet<string> = new Set([
  "create", "put", "patch", "rename", "field.rename",
  "delete", "restore", "purge", "force_drop",
]);

export function historyActionLabel(action: string): string {
  switch (action) {
    case "create": return "Created";
    case "put":
    case "patch": return "Updated";
    case "rename": return "Renamed";
    case "field.rename": return "Field renamed";
    case "delete": return "Soft-deleted";
    case "restore": return "Restored";
    case "purge": return "Purged permanently";
    case "force_drop": return "Unreadable values dropped";
    default: return action;
  }
}

export type DiffRow = { kind: "same" | "add" | "del"; text: string };

export function diffSign(kind: DiffRow["kind"]): string {
  if (kind === "add") return "+";
  if (kind === "del") return "−";
  return "";
}

/** Line diff (LCS) between a superseded value and the live one. Values are
 *  short, so the exact quadratic table beats a heuristic; single-line secrets
 *  collapse to one "−" and one "+" row. Over a quarter-million cells the exact
 *  answer is not worth the memory: report both values wholesale instead. */
export function diffLines(before: string, after: string): DiffRow[] {
  const a = before === "" ? [] : before.split("\n");
  const b = after === "" ? [] : after.split("\n");
  if (a.length * b.length > 250_000) {
    return [
      ...a.map((text) => ({ kind: "del" as const, text })),
      ...b.map((text) => ({ kind: "add" as const, text })),
    ];
  }
  const dp: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i -= 1) {
    // the loops only ever address indices they just filled: ! is the LCS
    // invariant, not a cast over a maybe-missing value
    const row = dp[i]!;
    const next = dp[i + 1]!;
    for (let j = b.length - 1; j >= 0; j -= 1) {
      row[j] = a[i] === b[j] ? next[j + 1]! + 1 : Math.max(next[j]!, row[j + 1]!);
    }
  }
  const out: DiffRow[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ai = a[i]!;
    const bj = b[j]!;
    if (ai === bj) { out.push({ kind: "same", text: ai }); i += 1; j += 1; }
    else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) { out.push({ kind: "del", text: ai }); i += 1; }
    else { out.push({ kind: "add", text: bj }); j += 1; }
  }
  while (i < a.length) { out.push({ kind: "del", text: a[i]! }); i += 1; }
  while (j < b.length) { out.push({ kind: "add", text: b[j]! }); j += 1; }
  return out;
}

/** The activity line for one audit row: the event plus WHAT it touched, from
 *  the row's detail (names, never values). Old rows without detail fall back
 *  to the bare event name. */
export function historyEventLabel(row: {
  action: string;
  item_name?: string | null;
  detail?: Record<string, unknown>;
}): string {
  const detail = row.detail ?? {};
  const from = typeof detail.from === "string" ? detail.from : null;
  const field = typeof detail.field === "string" ? detail.field : null;
  const fields = Array.isArray(detail.fields)
    ? detail.fields.filter((f): f is string => typeof f === "string")
    : [];
  // a long field list is summarised, not wrapped into a wall of names
  const FIELD_SUMMARY_MAX = 6;
  const shown = fields.slice(0, FIELD_SUMMARY_MAX).join(", ");
  const more = fields.length > FIELD_SUMMARY_MAX ? ` +${fields.length - FIELD_SUMMARY_MAX} more` : "";
  switch (row.action) {
    case "create":
      return fields.length
        ? `Created with ${fields.length} field${fields.length === 1 ? "" : "s"}: ${shown}${more}`
        : historyActionLabel(row.action);
    case "put":
    case "patch":
      // the write set includes a removed field's name: an update that removes
      // REGION is still "Updated …" (the snapshot's diff shows the removal)
      return fields.length ? `Updated ${shown}${more}` : historyActionLabel(row.action);
    case "rename":
      return from && row.item_name ? `Renamed ${from} → ${row.item_name}` : historyActionLabel(row.action);
    case "field.rename":
      return from && field ? `Field renamed ${from} → ${field}` : historyActionLabel(row.action);
    default:
      return historyActionLabel(row.action);
  }
}

export function revisionEtag(revision: number): string {
  return String(revision);
}

export function emptyForm(): ItemForm {
  return { name: "", notes: "", fields: [] };
}

export function formFromItem(item: {
  name: string;
  notes: string;
  fields: { name: string; secret: boolean; value?: string }[];
}): ItemForm {
  return {
    name: item.name,
    notes: item.notes,
    fields: item.fields.map((field) => ({
      name: field.name,
      secret: field.secret,
      value: field.secret ? "" : (field.value ?? ""),
      untouched: field.secret,
    })),
  };
}