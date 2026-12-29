import { sha256Hex } from '../core/utils.js';

export function formatJson(report) {
  const payload = {
    ...report,
    externalEgress: false,
    piiCollected: false,
  };
  delete payload.integrity;
  const digest = sha256Hex(JSON.stringify(payload));
  const envelope = {
    ...payload,
    integrity: {
      algorithm: 'SHA-256',
      sha256: digest,
    },
  };
  return `${JSON.stringify(envelope, null, 2)}\n`;
}
