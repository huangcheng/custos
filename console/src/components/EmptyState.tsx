import type { ReactNode } from "react";

// An empty state is a destination, not a grey line: mark, title, what to do,
// and the action that does it. `mark` is omitted for transient (failed)
// states so they do not announce themselves as a real empty vault; those carry
// role="status" so the in-flight request is announced. A loading state is the
// sibling's skeleton — bars where the rows will be — with the text kept for
// assistive tech only, never a sentence the operator has to read.
export function EmptyState({
  mark,
  title,
  children,
  action,
  loading,
}: {
  mark?: ReactNode;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  loading?: boolean;
}) {
  if (loading) {
    return (
      <div className="empty loading" role="status">
        <span className="sr-only">{title}</span>
        <div className="skeleton-lines" aria-hidden="true">
          <span />
          <span />
          <span />
        </div>
      </div>
    );
  }
  return (
    <div className="empty" role={mark ? undefined : "status"}>
      {mark ? <span className="empty-mark">{mark}</span> : null}
      <strong>{title}</strong>
      {children ? <p>{children}</p> : null}
      {action ? <div className="row">{action}</div> : null}
    </div>
  );
}
