import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import { cloudEnabled, getObject, putObject } from './cloud.js';

const isProd = process.env.NODE_ENV === 'production';
export const dataDir = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.resolve('data');
fs.mkdirSync(dataDir, { recursive: true });
const dbFile = path.join(dataDir, 'trustvault.sqlite');
const SNAPSHOT_KEY = 'db/trustvault.sqlite';
// On start, restore the database from cloud storage if there is no local copy.
// If the cloud is unreachable this throws, so we never start empty and overwrite good data.
if (cloudEnabled && !fs.existsSync(dbFile)) {
  const r = await getObject(SNAPSHOT_KEY);
  if (r) { fs.writeFileSync(dbFile, Buffer.from(await r.arrayBuffer())); console.log('Database restored from cloud storage.'); }
  else console.log('No cloud snapshot yet; starting a new database.');
}
export const db = new DatabaseSync(dbFile);
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
 id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
 original_name TEXT NOT NULL, stored_name TEXT NOT NULL, mime_type TEXT NOT NULL,
 size INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shares (
 id TEXT PRIMARY KEY, document_id TEXT NOT NULL REFERENCES documents(id),
 user_id TEXT NOT NULL REFERENCES users(id), permission TEXT NOT NULL CHECK(permission IN ('view','download')),
 active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, revoked_at TEXT,
 UNIQUE(document_id,user_id)
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT, actor_email TEXT NOT NULL,
 action TEXT NOT NULL, document_id TEXT, details TEXT NOT NULL,
 created_at TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_logs
 BEGIN SELECT RAISE(ABORT, 'Audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_logs
 BEGIN SELECT RAISE(ABORT, 'Audit log is append-only'); END;
`);

let timer = null, running = false, again = false;
export function markDirty() { if (!cloudEnabled) return; clearTimeout(timer); timer = setTimeout(backupNow, 2000); }
export async function backupNow() {
  if (!cloudEnabled) return;
  if (running) { again = true; return; }
  running = true;
  const tmp = path.join(dataDir, 'snapshot.sqlite');
  try {
    fs.rmSync(tmp, { force: true });
    db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
    await putObject(SNAPSHOT_KEY, fs.readFileSync(tmp));
  } catch (e) { console.error('Cloud backup failed:', e.message); }
  finally { fs.rmSync(tmp, { force: true }); running = false; if (again) { again = false; markDirty(); } }
}
// Called on shutdown: wait for any running backup, then save the latest state.
export async function flushBackup() {
  if (!cloudEnabled) return;
  clearTimeout(timer);
  for (let i = 0; i < 100 && running; i++) await new Promise(r => setTimeout(r, 100));
  await backupNow();
}
const hash = (v) => crypto.createHash('sha256').update(v).digest('hex');
export function audit(actor, action, documentId = null, details = {}) {
 const previous = db.prepare('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1').get()?.entry_hash || 'GENESIS';
 const created = new Date().toISOString();
 const actorId = actor?.id || null;
 const email = actor?.email || 'anonymous';
 const payload = JSON.stringify({ actorId, email, action, documentId, details, created, previous });
 const entryHash = hash(payload);
 db.prepare(`INSERT INTO audit_logs(actor_id,actor_email,action,document_id,details,created_at,previous_hash,entry_hash)
 VALUES(?,?,?,?,?,?,?,?)`).run(actorId, email, action, documentId, JSON.stringify(details), created, previous, entryHash);
 markDirty();
}
export function verifyAuditChain() {
 const rows = db.prepare('SELECT * FROM audit_logs ORDER BY id').all();
 let previous = 'GENESIS';
 for (const row of rows) {
   const payload = JSON.stringify({
     actorId: row.actor_id, email: row.actor_email, action: row.action,
     documentId: row.document_id, details: JSON.parse(row.details),
     created: row.created_at, previous
   });
   if (row.previous_hash !== previous || hash(payload) !== row.entry_hash) return false;
   previous = row.entry_hash;
 }
 return true;
}
const now = () => new Date().toISOString();
// Demo accounts only outside production. In production, optionally create one admin from env vars.
const seed = isProd
 ? (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD
     ? [[process.env.ADMIN_EMAIL.trim().toLowerCase(),'Admin',process.env.ADMIN_PASSWORD,'admin']] : [])
 : [
 ['admin@trustvault.local','Admin User','Admin123!','admin'],
 ['alice@trustvault.local','Alice Owner','Alice123!','user'],
 ['bob@trustvault.local','Bob Recipient','Bob123!','user']
];
for (const [email,name,password,role] of seed) {
 if (!db.prepare('SELECT id FROM users WHERE email=?').get(email)) {
  db.prepare('INSERT INTO users(id,name,email,password_hash,role,created_at) VALUES(?,?,?,?,?,?)')
   .run(crypto.randomUUID(), name, email, bcrypt.hashSync(password, 12), role, now());
 }
}
markDirty();
