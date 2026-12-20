// Supabase keys come in two generations:
//  - legacy JWTs: the payload says role "anon" (public) or "service_role" (secret)
//  - new keys: sb_publishable_... (public) and sb_secret_... (secret)

export const JWT_PATTERN = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}/g;
export const SECRET_KEY_PATTERN = /sb_secret_[A-Za-z0-9_-]{16,}/g;
export const PUBLISHABLE_KEY_PATTERN = /sb_publishable_[A-Za-z0-9_-]{16,}/g;
export const PROJECT_URL_PATTERN = /https:\/\/([a-z0-9]{20})\.supabase\.co\b/g;

export function decodeJwtPayload(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return payload && typeof payload === 'object' ? payload : null;
  } catch {
    return null;
  }
}

/** @returns {'secret'|'publishable'|'unknown'|'missing'} */
export function classifyKey(key) {
  if (!key) return 'missing';
  const k = String(key).trim();
  if (k.startsWith('sb_secret_')) return 'secret';
  if (k.startsWith('sb_publishable_')) return 'publishable';
  const payload = decodeJwtPayload(k);
  if (!payload) return 'unknown';
  if (payload.role === 'service_role' || payload.role === 'supabase_admin') return 'secret';
  if (payload.role === 'anon') return 'publishable';
  return 'unknown';
}

/** Never print a whole key. */
export function redact(key) {
  const k = String(key);
  return k.length <= 20 ? '***' : `${k.slice(0, 12)}…${k.slice(-4)}`;
}
