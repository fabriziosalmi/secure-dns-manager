/** rustcd's skeleton widths (ux.js), cycled across rows and columns so the placeholder does not read as a grid. */
const WIDTHS = ['160px', '112px', '72px', '112px', '40px', '72px'];

export interface SkeletonColumn { label: string; className?: string }

/**
 * Placeholder rows shown while the first page of a table loads, as in
 * rustcd's ux.js: grey bars in the table's own columns instead of a
 * "Loading" line, so the page does not jump when the rows arrive. They are
 * static (no animation) and hidden from assistive technology; the table area
 * is marked aria-busy and a polite status line, visually hidden, says what
 * is loading. The page replaces this with the rows, or with the error when
 * the read fails, so it never stays on screen after the request is over.
 */
export function TableSkeleton({ columns, label, rows = 4 }: { columns: readonly SkeletonColumn[]; label: string; rows?: number }) {
  return <div data-table-skeleton className="pb-3">
    <p role="status" aria-live="polite" className="sr-only">{label}</p>
    <div aria-busy="true" className="data-table overflow-hidden">
      <table aria-hidden="true" className="w-full table-fixed text-left text-sm">
        <thead className="max-md:hidden"><tr>{columns.map((column, index) => <th key={index} scope="col" className={column.className}>{column.label}</th>)}</tr></thead>
        <tbody className="divide-y divide-line-subtle">{Array.from({ length: rows }, (_, row) => <tr key={row} data-skeleton-row>
          {columns.map((_, column) => <td key={column}><span className="block h-3 max-w-[90%] rounded-[6px] bg-line" style={{ width: WIDTHS[(row + column) % WIDTHS.length] }} /></td>)}
        </tr>)}</tbody>
      </table>
    </div>
  </div>;
}
