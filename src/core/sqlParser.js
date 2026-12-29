import { getBasename, getLineNumber } from './utils.js';

export function blankPreserveNewlines(str) {
  return str.replace(/[^\n]/g, ' ');
}

/**
 * Masks SQL comments (--, /* * /) and optionally single-quoted string literals
 * while preserving exact character lengths and newline positions.
 */
function maskSql(sql, { maskStrings = true } = {}) {
  const src = String(sql || '');
  const out = new Array(src.length);
  let i = 0;

  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];

    // Line comment: -- ...
    if (ch === '-' && next === '-') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < src.length && src[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }

    // Block comment: /* ... */
    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < src.length) {
        if (src[i] === '*' && src[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = src[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    // Single-quoted string literal (handles '' and \')
    if (maskStrings && ch === "'") {
      out[i] = ' ';
      i += 1;
      while (i < src.length) {
        if (src[i] === '\\' && i + 1 < src.length) {
          out[i] = ' ';
          out[i + 1] = src[i + 1] === '\n' ? '\n' : ' ';
          i += 2;
          continue;
        }
        if (src[i] === "'" && src[i + 1] === "'") {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (src[i] === "'") {
          out[i] = ' ';
          i += 1;
          break;
        }
        out[i] = src[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

export function stripSqlCommentsOnly(sql) {
  return maskSql(sql, { maskStrings: false });
}

export function stripSqlCommentsAndStrings(sql) {
  return maskSql(sql, { maskStrings: true });
}

/**
 * Splits SQL into statements using ';' and standalone T-SQL 'GO' lines.
 * Uses masked text to avoid splitting inside comments/strings.
 */
export function splitSqlStatements(rawSql) {
  const raw = String(rawSql || '');
  const masked = stripSqlCommentsAndStrings(raw);
  const statements = [];

  let start = 0;
  let i = 0;

  const pushStmt = (endIdx) => {
    const segMasked = masked.slice(start, endIdx);
    const trimmedOffset = segMasked.search(/\S/);
    if (trimmedOffset !== -1) {
      const actualStart = start + trimmedOffset;
      const segRaw = raw.slice(actualStart, endIdx).trimEnd();
      const segClean = masked.slice(actualStart, endIdx).trimEnd();
      statements.push({
        raw: segRaw,
        masked: segClean,
        startOffset: actualStart,
        line: getLineNumber(raw, actualStart),
      });
    }
    start = endIdx;
  };

  while (i < masked.length) {
    if (masked[i] === ';') {
      pushStmt(i);
      start = i + 1;
      i += 1;
      continue;
    }

    // Standalone T-SQL GO batch separator
    if ((i === 0 || masked[i - 1] === '\n') && /^[ \t]*GO[ \t]*(?:\r?\n|$)/i.test(masked.slice(i, i + 32))) {
      const lineEnd = masked.indexOf('\n', i);
      const goEnd = lineEnd === -1 ? masked.length : lineEnd;
      pushStmt(i);
      start = goEnd + 1;
      i = goEnd + 1;
      continue;
    }

    i += 1;
  }

  if (start < masked.length) {
    pushStmt(masked.length);
  }

  return statements;
}

export function splitTopLevelCommas(str) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      parts.push({ text: str.slice(start, i), offset: start });
      start = i + 1;
    }
  }
  if (start <= str.length) {
    parts.push({ text: str.slice(start), offset: start });
  }
  return parts;
}

export function extractDynamicSqlLiterals(rawSql) {
  const out = [];
  const noComments = stripSqlCommentsOnly(rawSql);
  const re = /\b(?:EXEC|EXECUTE|sp_executesql)\s*(?:\(\s*)?N?'((?:''|[^'])*)'/gi;
  let match;
  while ((match = re.exec(noComments)) !== null) {
    const sqlText = match[1].replace(/''/g, "'");
    out.push({
      sql: sqlText,
      line: getLineNumber(rawSql, match.index),
    });
  }
  return out;
}

export function detectDialect(relPath, content, override = 'auto') {
  if (override && override !== 'auto') return override;
  const lowerPath = String(relPath || '').toLowerCase();
  if (lowerPath.endsWith('.tsql')) return 'tsql';
  if (lowerPath.endsWith('.psql') || lowerPath.endsWith('.pgsql')) return 'postgres';

  const sample = String(content || '');
  if (
    /\b(?:NVARCHAR|VARCHAR\s*\(\s*MAX\s*\)|sp_rename|sp_executesql|SET\s+LOCK_TIMEOUT|NOCHECK\s+CONSTRAINT|IDENTITY\s*\(\s*\d+\s*,\s*\d+\s*\)|OBJECT_ID\s*\(|ONLINE\s*=\s*ON)\b/i.test(sample) ||
    /^\s*GO\s*$/im.test(sample) ||
    /\[dbo\]\./i.test(sample)
  ) {
    return 'tsql';
  }
  if (
    /\b(?:ENGINE\s*=\s*InnoDB|AUTO_INCREMENT|ALGORITHM\s*=\s*INPLACE|LOCK\s*=\s*NONE|FOREIGN_KEY_CHECKS|MODIFY\s+COLUMN|TINYINT\s*\(\s*1\s*\)|MEDIUMTEXT|LONGTEXT)\b/i.test(sample) ||
    /`[a-zA-Z_][a-zA-Z0-9_]*`/.test(sample)
  ) {
    return 'mysql';
  }
  if (
    /\b(?:SERIAL|BIGSERIAL|TIMESTAMPTZ|JSONB|BYTEA|CONCURRENTLY|SET\s+(?:LOCAL\s+)?lock_timeout|session_replication_role|::[a-z_][a-z0-9_]*)\b/i.test(sample)
  ) {
    return 'postgres';
  }
  return 'generic';
}

export function isFlywayUndoFile(relPath) {
  const base = getBasename(relPath);
  return /^U[0-9._-]+__.*\.sql$/i.test(base);
}

export function classifyFile(relPath, content) {
  const lower = String(relPath || '').toLowerCase();
  const base = getBasename(lower);

  if (/\.(?:sql|psql|pgsql|tsql|ddl)$/.test(lower)) {
    return 'sql';
  }

  if (lower.endsWith('.cs')) {
    if (/\b(?:MigrationBuilder|migrationBuilder\s*\.)\b/.test(content) || /\bprotected\s+override\s+void\s+Up\s*\(/.test(content)) {
      return 'efcore';
    }
    return null;
  }

  if (lower.endsWith('.py')) {
    if (
      /\bfrom\s+alembic\s+import\s+op\b/.test(content) ||
      /\bimport\s+alembic\b/.test(content) ||
      (/\bdef\s+upgrade\s*\(/.test(content) && /\bop\.(?:drop_|execute|create_|alter_)/.test(content))
    ) {
      return 'alembic';
    }
    return null;
  }

  if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) {
    if (
      /\$(?:executeRaw|executeRawUnsafe|queryRawUnsafe)\b/.test(content) ||
      /\bdrizzle-orm\b/.test(content) ||
      /\bdb\.execute\s*\(\s*sql`/.test(content) ||
      (/\b(?:migration|migrate)\b/i.test(lower) && /\bsql`/.test(content))
    ) {
      return 'orm-js';
    }
    return null;
  }

  if (lower.endsWith('.xml')) {
    if (/<\s*(?:databaseChangeLog|changeSet)\b/i.test(content)) {
      return 'liquibase-xml';
    }
    if (/(?:liquibase|changelog|migration)/i.test(base) || (/<!(?:DOCTYPE|ENTITY)\b/i.test(content) && /(?:liquibase|changelog|migration)/i.test(lower))) {
      return 'liquibase-xml';
    }
    return null;
  }

  if (/\.(?:yaml|yml)$/.test(lower)) {
    if (/^\s*databaseChangeLog\s*:/m.test(content)) {
      return 'liquibase-yaml';
    }
    return null;
  }

  return null;
}
