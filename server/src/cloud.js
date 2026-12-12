// Optional free cloud persistence using Supabase Storage (REST API, no extra packages).
// If SUPABASE_URL / SUPABASE_SERVICE_KEY are not set, the app uses local disk only.
const BASE = process.env.SUPABASE_URL?.replace(/\/+$/, '');
const KEY = process.env.SUPABASE_SERVICE_KEY;
const BUCKET = process.env.SUPABASE_BUCKET || 'trustvault';
export const cloudEnabled = !!(BASE && KEY);

const headers = (extra = {}) => ({
  apikey: KEY,
  ...(KEY?.startsWith('eyJ') ? { Authorization: `Bearer ${KEY}` } : {}),
  ...extra
});
const enc = key => key.split('/').map(encodeURIComponent).join('/');

export async function putObject(key, body, contentType = 'application/octet-stream') {
  const r = await fetch(`${BASE}/storage/v1/object/${BUCKET}/${enc(key)}`, {
    method: 'POST', headers: headers({ 'Content-Type': contentType, 'x-upsert': 'true' }), body
  });
  if (!r.ok) throw new Error(`Cloud upload failed (${r.status}): ${await r.text()}`);
}

// Returns a fetch Response, or null ONLY when the object genuinely does not exist.
export async function getObject(key) {
  const r = await fetch(`${BASE}/storage/v1/object/authenticated/${BUCKET}/${enc(key)}`, { headers: headers() });
  if (r.ok) return r;
  const text = await r.text();
  if (r.status === 404 || /object not found/i.test(text)) return null;
  throw new Error(`Cloud download failed (${r.status}): ${text}`);
}

export async function deleteObject(key) {
  const r = await fetch(`${BASE}/storage/v1/object/${BUCKET}/${enc(key)}`, { method: 'DELETE', headers: headers() });
  if (!r.ok && r.status !== 404) throw new Error(`Cloud delete failed (${r.status})`);
}
