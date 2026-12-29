import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG_FILENAME = '.datadock-policy.json';

export const DEFAULT_IGNORE_PATHS = [
  '.git',
  'node_modules',
  'vendor',
  'target',
  'dist',
  'build',
  'out',
  'bin',
  'obj',
  '__pycache__',
  '.venv',
  'venv',
  '.next',
  '.cache',
  '.terraform',
];

export const VALID_DIALECTS = new Set(['auto', 'postgres', 'mysql', 'tsql']);
export const VALID_FAIL_ON = new Set(['error', 'warning', 'critical', 'high', 'medium', 'none']);
const VALID_SEVERITIES = new Set(['error', 'warning', 'critical', 'high', 'medium', 'low', 'off']);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    failOn: 'error',
    strict: false,
    dialect: 'auto',
    disableRules: [],
    ruleSeverities: {},
    requireRollbackInLiquibase: true,
    requireLockTimeout: true,
    allowDropInUndo: false,
  };
}

function normalizeStringList(value, fieldName) {
  if (value === undefined || value === null || value === '') return undefined;
  if (Array.isArray(value)) {
    return value
      .map((item) => String(item).trim())
      .filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  throw new ConfigError(`Invalid '${fieldName}' value: expected array or comma-separated string.`);
}

export function resolveConfig({
  rootDir = process.cwd(),
  configPath = '',
  overrides = {},
} = {}) {
  const config = createDefaultConfig();

  const resolvedRoot = fs.existsSync(rootDir) && fs.statSync(rootDir).isFile()
    ? path.dirname(rootDir)
    : rootDir;

  let fileToRead = '';
  if (configPath) {
    fileToRead = path.isAbsolute(configPath)
      ? configPath
      : path.resolve(resolvedRoot, configPath);
    if (!fs.existsSync(fileToRead)) {
      throw new ConfigError(`Config file not found: '${fileToRead}'.`);
    }
  } else {
    const candidate = path.join(resolvedRoot, DEFAULT_CONFIG_FILENAME);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      fileToRead = candidate;
    }
  }

  let fileConfig = {};
  if (fileToRead) {
    let raw;
    try {
      raw = fs.readFileSync(fileToRead, 'utf8');
    } catch (err) {
      throw new ConfigError(`Failed to read config file '${fileToRead}': ${err.message}`);
    }
    try {
      fileConfig = JSON.parse(raw);
    } catch (err) {
      throw new ConfigError(`Invalid JSON in config file '${fileToRead}': ${err.message}`);
    }
    if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) {
      throw new ConfigError(`Config file '${fileToRead}' must contain a JSON object.`);
    }
  }

  const mergeLayer = (layer) => {
    if (!layer || typeof layer !== 'object') return;

    const ignorePaths = normalizeStringList(
      layer.ignorePaths ?? layer.ignoredPaths,
      'ignorePaths',
    );
    if (ignorePaths !== undefined) {
      config.ignorePaths = [...new Set([...DEFAULT_IGNORE_PATHS, ...ignorePaths])];
    }

    const disableRules = normalizeStringList(
      layer.disableRules ?? layer.ignoredRules,
      'disableRules',
    );
    if (disableRules !== undefined) {
      config.disableRules = [
        ...new Set([...config.disableRules, ...disableRules.map((s) => s.toUpperCase())]),
      ];
    }

    for (const key of ['requireRollbackInLiquibase', 'requireLockTimeout', 'allowDropInUndo', 'strict']) {
      if (layer[key] !== undefined) {
        config[key] = Boolean(layer[key]);
      }
    }

    const rawDialect = layer.dialect ?? layer.defaultDialect;
    if (rawDialect !== undefined && rawDialect !== '') {
      const d = String(rawDialect).trim().toLowerCase();
      if (!VALID_DIALECTS.has(d)) {
        throw new ConfigError(
          `Invalid 'dialect' value: '${rawDialect}'. Expected 'auto', 'postgres', 'mysql', or 'tsql'.`,
        );
      }
      config.dialect = d;
    }

    if (layer.failOn !== undefined && layer.failOn !== '') {
      const failOn = String(layer.failOn).trim().toLowerCase();
      if (!VALID_FAIL_ON.has(failOn)) {
        throw new ConfigError(
          `Invalid 'failOn' value: '${layer.failOn}'. Expected 'error', 'warning', 'critical', 'high', 'medium', or 'none'.`,
        );
      }
      config.failOn = failOn;
    }

    if (layer.ruleSeverities && typeof layer.ruleSeverities === 'object' && !Array.isArray(layer.ruleSeverities)) {
      for (const [key, val] of Object.entries(layer.ruleSeverities)) {
        const sev = String(val).trim().toLowerCase();
        if (!VALID_SEVERITIES.has(sev)) {
          throw new ConfigError(
            `Invalid severity '${val}' for rule '${key}'. Expected 'error', 'warning', 'critical', 'high', 'medium', 'low', or 'off'.`,
          );
        }
        config.ruleSeverities[key.toUpperCase()] = sev;
      }
    }
  };

  mergeLayer(fileConfig);
  mergeLayer(overrides);

  return config;
}

export function shouldFailGate({
  errors = 0,
  warnings = 0,
  critical = 0,
  high = 0,
  medium = 0,
  failOn = 'error',
  strict = false,
}) {
  const mode = String(failOn || 'error').toLowerCase();
  if (mode === 'none') return false;
  if (strict || mode === 'warning') return errors > 0 || warnings > 0;
  if (mode === 'critical') return critical > 0;
  if (mode === 'high') return critical > 0 || high > 0;
  if (mode === 'medium') return critical > 0 || high > 0 || medium > 0;
  return errors > 0;
}
