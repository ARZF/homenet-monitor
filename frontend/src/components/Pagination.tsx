export function Pagination({
  total,
  limit,
  offset,
  onChange,
  unit = "items",
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
  unit?: string;
}) {
  if (total === 0) return null;
  const from = Math.min(offset + 1, total);
  const to = Math.min(offset + limit, total);
  const canPrev = offset > 0;
  const canNext = offset + limit < total;
  return (
    <nav className="flex flex-wrap items-center justify-between gap-3 pt-3" aria-label="Pagination">
      <p className="mono-data text-xs text-muted">
        {from}–{to} of {total} {unit}
      </p>
      <div className="flex items-center gap-2">
        <button
          type="button"
          className="btn btn--outline btn--sm"
          disabled={!canPrev}
          onClick={() => onChange(Math.max(0, offset - limit))}
        >
          Previous
        </button>
        <button
          type="button"
          className="btn btn--outline btn--sm"
          disabled={!canNext}
          onClick={() => onChange(offset + limit)}
        >
          Next
        </button>
      </div>
    </nav>
  );
}
