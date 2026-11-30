import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api } from "../api";
import { Button, Notice, SelectField, TextField } from "../components/Field";
import { EmptyState } from "../components/EmptyState";
import { EventTime } from "../components/EventTime";
import { PageHeader } from "../components/PageHeader";
import { Pagination } from "../components/Pagination";
import { IconAudit, IconChevron } from "../components/icons";
import { auditQuery, type AuditFilters } from "../keys";
import { fetchAll } from "../pagination";
import { usePagination } from "../usePagination";
import { truncate } from "../plain";
import type { AuditRow, Page } from "../types";

const ACTIONS = [
  "",
  "list",
  "get",
  "env",
  "create",
  "put",
  "patch",
  "delete",
  "restore", "rename", "field.rename",
  "purge",
  "force_drop",
  "history",
  "reveal",
  "key.mint",
  "key.revoke",
  "key.list",
  "token.mint",
  "token.revoke",
  "token.list",
  "operator.login",
  "operator.logout",
  "operator.step_up",
  "operator.password_change",
  "operator.totp_change",
  "operator.passkey_change",
  "operator.recovery_regen",
  "operator.setup",
  "account.unlock",
  "rekey",
  "rekey_verify",
  "retention",
  "auth.failure",
  "device.login",
  "search",
];

// the trail can be long: the client pulls the newest rows up to this cap
// (the API pages newest first) and paginates those
const AUDIT_CAP = 500;

export function Audit() {
  const [filters, setFilters] = useState<AuditFilters>({});
  const [draft, setDraft] = useState({ actor: "", action: "", item: "", from: "", to: "" });
  const [rows, setRows] = useState<AuditRow[]>([]);
  // the client paginates (sibling idiom): the matching trail is loaded once,
  // bounded to the newest rows, then sliced into numbered pages
  const [truncated, setTruncated] = useState(false);
  // the loaded window: the newest AUDIT_CAP rows first, widened on demand so
  // older entries stay reachable ("not visible" must never read as "did not
  // happen")
  const [cap, setCap] = useState(AUDIT_CAP);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  // a failed fetch must never read as a filter miss
  const [loadFailed, setLoadFailed] = useState(false);
  const [open, setOpen] = useState<number | null>(null);

  // A new filter set must never be answered by a stale response, so every
  // load carries a generation stamp. The audit trail can be long: the client
  // pulls the newest rows up to a cap and paginates those.
  const generation = useRef(0);

  const load = useCallback(
    async (active: AuditFilters) => {
      const mine = (generation.current += 1);
      setLoading(true);
      setError("");
      try {
        const result = await fetchAll(
          (cursor) =>
            // the server accepts up to 100 rows per page: half the round trips
            api<Page<AuditRow>>("GET", `/api/admin/audit?${auditQuery({ ...active, cursor, limit: 100 })}`),
          (row) => String(row.id),
          { maxRows: cap },
        );
        if (generation.current !== mine) return; // superseded
        setLoadFailed(false);
        setRows(result.rows);
        setTruncated(result.truncated);
      } catch (err) {
        if (generation.current !== mine) return;
        setLoadFailed(true);
        setError(err instanceof ApiError ? err.message : "cannot load the audit log");
      } finally {
        if (generation.current === mine) setLoading(false);
      }
    },
    [cap],
  );

  useEffect(() => {
    void load(filters);
  }, [load, filters]);

  // a trail that has not loaded yet must never read as "nothing matched", and
  // a failed fetch must never read as an empty trail
  const emptyState = () => {
    if (loading) return <EmptyState loading title="Loading entries…" />;
    if (loadFailed) return <EmptyState title="Cannot load the audit log" />;
    return (
      <EmptyState mark={<IconAudit size={22} />} title="No entries match these filters">
        Widen the time window or clear the filters to see the whole trail.
      </EmptyState>
    );
  };

  // a new filter set lands on page 1
  const { setPage, pageSize, setPageSize, paged } = usePagination(rows);
  useEffect(() => setPage(1), [filters, setPage]);

  return (
    <>
      <PageHeader
        kicker="Audit trail"
        title="Audit"
        lede="Metadata only — never a secret value, notes text, or search term."
      />
      {error ? <Notice kind="error">{error}</Notice> : null}
      <form
        className="card stack"
        onSubmit={(event) => {
          event.preventDefault();
          setFilters({ ...draft });
        }}
      >
        <div className="filter-grid">
          <TextField
            label="Actor ID"
            name="actor"
            value={draft.actor}
            onChange={(next) => setDraft((prev) => ({ ...prev, actor: next }))}
            hint="Exact actor id (a 12-hex key id or the session uuid), not the label"
          />
          <TextField
            label="Item"
            name="item"
            value={draft.item}
            onChange={(next) => setDraft((prev) => ({ ...prev, item: next }))}
          />
          <SelectField
            label="Action"
            name="action"
            value={draft.action}
            options={ACTIONS.map((action) => ({ value: action, label: action || "any" }))}
            onChange={(next) => setDraft((prev) => ({ ...prev, action: next }))}
          />
          <TextField
            label="From"
            name="from"
            value={draft.from}
            onChange={(next) => setDraft((prev) => ({ ...prev, from: next }))}
            hint="ISO 8601 with timezone"
          />
          <TextField
            label="To"
            name="to"
            value={draft.to}
            onChange={(next) => setDraft((prev) => ({ ...prev, to: next }))}
            hint="ISO 8601 with timezone"
          />
        </div>
        <div className="form-actions">
          <Button
            label="Clear"
            variant="ghost"
            type="button"
            onClick={() => {
              setDraft({ actor: "", action: "", item: "", from: "", to: "" });
              setFilters({});
            }}
          />
          <Button label="Apply" variant="primary" type="submit" />
        </div>
      </form>
      <div className="card flush">
        {rows.length === 0 ? (
          emptyState()
        ) : (
          <>
            <div className="table-scroll" tabIndex={0} role="region" aria-label="Audit">
              <table>
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Item</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {paged.slice.map((row) => (
                    <Fragment key={row.id}>
                      <tr
                        className="clickable"
                        onClick={() => setOpen((prev) => (prev === row.id ? null : row.id))}
                      >
                        <td data-label="When">
                          {/* a real button so the disclosure works from the keyboard */}
                          <button
                            type="button"
                            className="ghost row-toggle"
                            aria-expanded={open === row.id}
                            onClick={(event) => {
                              event.stopPropagation();
                              setOpen((prev) => (prev === row.id ? null : row.id));
                            }}
                          >
                            <IconChevron size={12} />
                            <EventTime iso={row.ts} />
                          </button>
                        </td>
                        <td data-label="Actor">
                          <div className="cell-col">
                            <span className="cell-main" title={row.actor_label}>
                              {truncate(row.actor_label, 20)}
                            </span>
                            <span className="cell-sub mono">{row.actor_kind}</span>
                          </div>
                        </td>
                        <td data-label="Action">
                          <span className="mono">{row.action}</span>
                        </td>
                        <td data-label="Item">
                          <span className="mono">{row.item_name ? truncate(row.item_name, 24) : "—"}</span>
                        </td>
                        <td data-label="Result">
                          <span className={`status ${row.ok ? "ok" : "fail"}`}>
                            {row.ok ? "ok" : "fail"}
                          </span>
                        </td>
                      </tr>
                      {open === row.id ? (
                        <tr className="detail-row">
                          <td colSpan={5}>
                            {/* the sibling idiom: key=value rows, not a JSON blob —
                                plain values read at a glance, structured ones
                                stay compact JSON in the value column */}
                            {Object.keys(row.detail).length === 0 ? (
                              // a list/read action records no detail: say so
                              // rather than rendering an empty sunk row
                              <p className="detail-empty">No detail recorded for this entry.</p>
                            ) : (
                              <dl className="detail-kv">
                                {Object.entries(row.detail).map(([key, value]) => (
                                  <Fragment key={key}>
                                    <dt>{key}</dt>
                                    <dd>{typeof value === "string" ? value : JSON.stringify(value)}</dd>
                                  </Fragment>
                                ))}
                              </dl>
                            )}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={paged.page}
              pageCount={paged.pageCount}
              total={paged.total}
              pageSize={pageSize}
              onPageChange={setPage}
              onPageSizeChange={setPageSize}
              note={truncated ? `newest ${rows.length} entries` : undefined}
              onLoadMore={truncated ? () => setCap((c) => c + AUDIT_CAP) : undefined}
            />
          </>
        )}
      </div>
    </>
  );
}