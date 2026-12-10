/**
 * CSV helpers for exports that contain attacker-controlled text.
 *
 * Every string cell is quoted (embedded quotes doubled), and a cell that
 * starts with a character a spreadsheet would read as a formula
 * (= + - @ tab CR) is prefixed with a single quote so Excel and LibreOffice
 * show it as text instead of evaluating it.
 */

const FORMULA_START = /^[=+\-@\t\r]/;

export type CsvValue = string | number | boolean | null | undefined | readonly string[];

/** Encode one value as a safe CSV cell. */
export function csvCell(value: CsvValue): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') {
    return Number.isFinite(value) ? String(value) : '';
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';

  let text = Array.isArray(value) ? value.join('; ') : String(value);
  if (FORMULA_START.test(text)) {
    text = `'${text}`;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

/** Encode a row of values. */
export function csvRow(values: readonly CsvValue[]): string {
  return values.map(csvCell).join(',');
}

/** Build a whole CSV document (CRLF line endings, as RFC 4180 specifies). */
export function csvDocument(rows: readonly (readonly CsvValue[])[]): string {
  return rows.map(csvRow).join('\r\n') + '\r\n';
}

/**
 * Trigger a browser download of `content`. The anchor is attached to the
 * document before clicking (Firefox ignores clicks on detached anchors) and
 * the object URL is revoked only after the click has been handled.
 */
export function downloadCsv(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
