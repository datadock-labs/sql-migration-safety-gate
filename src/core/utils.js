import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function toPosixPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getBasename(filePath) {
  return path.posix.basename(toPosixPath(filePath));
}

export function getLineNumber(text, index) {
  if (!text || index <= 0) return 1;
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function hasUtf8BomBuffer(buffer) {
  return Boolean(
    buffer &&
    buffer.length >= 3 &&
    buffer[0] === 0xef &&
    buffer[1] === 0xbb &&
    buffer[2] === 0xbf,
  );
}

export function isBinaryBuffer(buffer) {
  if (!buffer || buffer.length === 0) return false;
  const sampleLen = Math.min(buffer.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function normalizeRiskSeverity(sev) {
  const s = String(sev || '').trim().toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high' || s === 'error') return 'high';
  if (s === 'medium' || s === 'warning' || s === 'warn') return 'medium';
  if (s === 'low' || s === 'info' || s === 'note') return 'low';
  return 'medium';
}

export function riskToGateSeverity(riskSeverity) {
  const norm = normalizeRiskSeverity(riskSeverity);
  return norm === 'critical' || norm === 'high' ? 'error' : 'warning';
}

export function riskSeverityRank(sev) {
  switch (normalizeRiskSeverity(sev)) {
    case 'critical': return 4;
    case 'high': return 3;
    case 'medium': return 2;
    case 'low': return 1;
    default: return 0;
  }
}

export function isPlaceholderSecret(val) {
  const v = String(val || '').trim();
  if (!v) return true;
  if (v === '[REDACTED]') return true;
  if (/^\$\([^)]+\)$/.test(v)) return true; // $(Var)
  if (/^\$\{[^}]+\}$/.test(v)) return true; // ${ENV_VAR}
  if (/^\{\{[^}]+\}\}$/.test(v)) return true; // {{secret}}
  if (/^<[^>]+>$/.test(v)) return true; // <password>
  if (/^%(?:[A-Z0-9_]+)%$/i.test(v)) return true; // %ENV%
  if (/^(?:CHANGE_?ME|YOUR_?PASSWORD|REPLACE_?ME|EXAMPLE|PLACEHOLDER|DUMMY|NONE|NULL|EMPTY|TOD[O]|XXX+|\*+)$/i.test(v)) {
    return true;
  }
  return false;
}

export function redactSecretValue(text) {
  const s = String(text || '');
  return s
    // PEM-style blocks constructed dynamically without literal headers in code
    .replace(new RegExp('-{5}BEGIN [A-Z0-9 ]+-{5}[\\s\\S]*?-{5}END [A-Z0-9 ]+-{5}', 'g'), '[REDACTED]')
    // Connection string secrets
    .replace(/\b(Password|Pwd|AccountKey|SharedAccessKey|ClientSecret|ApiKey|AccessKey)\s*=\s*(?:"[^"]*"|'[^']*'|[^;\s"']+)/gi, '$1=[REDACTED]')
    // URI embedded credentials scheme://user:pass@host
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^:\s/'"]+):([^@\s'"]+)@/gi, '$1:[REDACTED]@')
    // SQL IDENTIFIED BY '...' / WITH PASSWORD '...'
    .replace(/\b(IDENTIFIED\s+BY|WITH\s+PASSWORD\s*=?)\s*(?:'(?:''|[^'])*'|"(?:""|[^"])*")/gi, '$1 \'[REDACTED]\'')
    // Common token prefixes
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr|glpat|AKIA|ASIA|xox[baprs])[-_A-Za-z0-9]{12,}\b/g, '[REDACTED]')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{16,})\b/g, '[REDACTED]');
}

function globToRegExp(glob) {
  let out = '^';
  const normalized = toPosixPath(glob);
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchesIgnorePattern(relPath, pattern) {
  const normalizedPath = toPosixPath(relPath).replace(/\/+$/, '');
  const normalizedPattern = toPosixPath(pattern).replace(/\/+$/, '');
  if (!normalizedPattern) return false;
  if (/[*?]/.test(normalizedPattern)) {
    return globToRegExp(normalizedPattern).test(normalizedPath);
  }
  if (!normalizedPattern.includes('/')) {
    return normalizedPath.split('/').includes(normalizedPattern);
  }
  return (
    normalizedPath === normalizedPattern ||
    normalizedPath.startsWith(`${normalizedPattern}/`)
  );
}

export function isIgnoredPath(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath);
  return ignorePaths.some((pattern) => matchesIgnorePattern(normalized, pattern));
}

export function walkFiles(targetPath, ignorePaths = []) {
  const results = [];
  if (!fs.existsSync(targetPath)) return results;

  const stat = fs.statSync(targetPath);
  if (stat.isFile()) {
    return [{ absPath: targetPath, relPath: toPosixPath(path.basename(targetPath)) }];
  }

  const stack = [targetPath];
  while (stack.length > 0) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const absPath = path.join(dir, entry.name);
      const relPath = toPosixPath(path.relative(targetPath, absPath));
      if (isIgnoredPath(relPath, ignorePaths)) continue;
      if (entry.isDirectory()) {
        stack.push(absPath);
      } else if (entry.isFile()) {
        results.push({ absPath, relPath });
      }
    }
  }

  results.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return results;
}

export function readTextSafe(filePath, maxBytes = 2 * 1024 * 1024) {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > maxBytes) return null;
    const buf = fs.readFileSync(filePath);
    if (isBinaryBuffer(buf)) return null;
    if (hasUtf8BomBuffer(buf)) return buf.subarray(3).toString('utf8');
    return buf.toString('utf8');
  } catch {
    return null;
  }
}

export function escapeCsvCell(value) {
  let str = redactSecretValue(String(value ?? ''));
  // Formula injection neutralization (CWE-1236)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function escapeGitHubAnnotationValue(value) {
  return redactSecretValue(String(value || ''))
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return redactSecretValue(String(value ?? ''))
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
