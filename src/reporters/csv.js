import { escapeCsvCell } from '../core/utils.js';

const HEADERS = [
  'severity',
  'riskSeverity',
  'ruleId',
  'category',
  'engine',
  'dialect',
  'file',
  'line',
  'message',
  'remediation',
];

export function formatCsv(report) {
  const rows = [HEADERS.map(escapeCsvCell).join(',')];
  for (const f of report.findings || []) {
    rows.push(
      [
        f.severity || '',
        f.riskSeverity || '',
        f.ruleId || '',
        f.category || '',
        f.engine || '',
        f.dialect || '',
        f.file || '',
        f.line ?? 1,
        f.message || '',
        f.remediation || '',
      ]
        .map(escapeCsvCell)
        .join(','),
    );
  }
  // RFC 4180 CRLF line endings
  return `${rows.join('\r\n')}\r\n`;
}
