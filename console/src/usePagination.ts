import { useCallback, useEffect, useState } from "react";
import { DEFAULT_PAGE_SIZE, paginate, type Slice } from "./pagination";

// One pager state per list: the page and the rows-per-page choice, the derived
// slice, and a size change that always returns to page 1 (staying on page 7 of
// a list that now fits on two pages would otherwise clamp silently). The stored
// page is synced back to the clamped value, so a page that disappeared when the
// rows shrank cannot resurface once the list grows again.
export function usePagination<T>(rows: T[]) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSizeState] = useState(DEFAULT_PAGE_SIZE);
  const paged: Slice<T> = paginate(rows, page, pageSize);
  useEffect(() => {
    if (paged.page !== page) setPage(paged.page);
  }, [paged.page, page]);
  const setPageSize = useCallback((size: number) => {
    setPageSizeState(size);
    setPage(1);
  }, []);
  return { setPage, pageSize, setPageSize, paged };
}
