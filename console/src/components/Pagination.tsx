import { IconChevron } from "./icons";
import { PAGE_SIZES, pageWindow } from "../pagination";

// The sibling's pager (Janus): "N rows · page X / Y", a rows-per-page choice,
// previous/next arrows and a sliding window of page numbers. Buttons are the
// 36px ghost class so they never read as primary actions.
export function Pagination({
  page,
  pageCount,
  total,
  pageSize,
  onPageChange,
  onPageSizeChange,
  note,
  onLoadMore,
}: {
  page: number;
  pageCount: number;
  total: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (size: number) => void;
  /** shown beside the count when the list was capped client-side */
  note?: string;
  /** widens a capped window (the audit trail): without it, "not visible"
   *  would read as "did not happen" */
  onLoadMore?: () => void;
}) {
  const rows = `${total.toLocaleString("en-US")} row${total === 1 ? "" : "s"}`;
  return (
    <div className="pagination" role="group" aria-label="Pagination">
      <span className="pagination-caption">
        {rows}
        {pageCount > 1 ? (
          <>
            {" "}
            · page <strong>{page}</strong> / {pageCount}
          </>
        ) : null}
        {note ? <span className="muted"> · {note}</span> : null}
        {onLoadMore ? (
          <>
            {" "}
            <button type="button" className="ghost page-more" onClick={onLoadMore}>
              Load older entries
            </button>
          </>
        ) : null}
      </span>
      <span className="spacer" />
      {onPageSizeChange ? (
        <select
          className="page-size"
          aria-label="Rows per page"
          value={String(pageSize)}
          onChange={(event) => onPageSizeChange(Number(event.target.value))}
        >
          {PAGE_SIZES.map((size) => (
            <option key={size} value={String(size)}>
              {size} / page
            </option>
          ))}
        </select>
      ) : null}
      {pageCount > 1 ? (
        <span className="page-buttons">
          <button
            type="button"
            className="ghost page-btn page-prev"
            aria-label="Previous page"
            disabled={page <= 1}
            onClick={() => onPageChange(page - 1)}
          >
            <IconChevron size={14} />
          </button>
          {pageWindow(page, pageCount).map((p, index) =>
            p === "gap" ? (
              <span key={`gap-${index}`} className="page-gap" aria-hidden="true">
                …
              </span>
            ) : (
              <button
                key={p}
                type="button"
                className="ghost page-btn"
                aria-current={p === page ? "page" : undefined}
                aria-label={`Page ${p}`}
                onClick={() => onPageChange(p)}
              >
                {p}
              </button>
            ),
          )}
          <button
            type="button"
            className="ghost page-btn page-next"
            aria-label="Next page"
            disabled={page >= pageCount}
            onClick={() => onPageChange(page + 1)}
          >
            <IconChevron size={14} />
          </button>
        </span>
      ) : null}
    </div>
  );
}
