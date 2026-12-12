import 'dotenv/config';
import express from 'express';
import session from 'express-session';
import { DatabaseSync } from 'node:sqlite';
import cors from 'cors';
import helmet from 'helmet';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { db, audit, verifyAuditChain, dataDir, flushBackup } from './db.js';
import { cloudEnabled, putObject, getObject, deleteObject } from './cloud.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const isProd = process.env.NODE_ENV === 'production';
if (isProd && (process.env.SESSION_SECRET || '').length < 32) { console.error('Set SESSION_SECRET (32+ characters) in production.'); process.exit(1); }
const storage = process.env.DATA_DIR ? path.join(dataDir, 'storage') : path.resolve(__dirname, '../storage');
fs.mkdirSync(storage, { recursive: true });
const app = express();
if (isProd) app.set('trust proxy', 1);

// Session store on Node's built-in SQLite (no native packages to compile).
class SQLiteStore extends session.Store {
  constructor(file) {
    super();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec('CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, sess TEXT NOT NULL, expires INTEGER NOT NULL)');
  }
  get(sid, cb) {
    try {
      const r = this.db.prepare('SELECT sess, expires FROM sessions WHERE sid=?').get(sid);
      if (!r || r.expires < Date.now()) return cb(null, null);
      cb(null, JSON.parse(r.sess));
    } catch (e) { cb(e); }
  }
  set(sid, sess, cb) {
    try {
      const exp = sess.cookie?.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + 8 * 3600 * 1000;
      this.db.prepare('INSERT OR REPLACE INTO sessions(sid,sess,expires) VALUES(?,?,?)').run(sid, JSON.stringify(sess), exp);
      cb?.(null);
    } catch (e) { cb?.(e); }
  }
  destroy(sid, cb) {
    try { this.db.prepare('DELETE FROM sessions WHERE sid=?').run(sid); cb?.(null); } catch (e) { cb?.(e); }
  }
  touch(sid, sess, cb) { this.set(sid, sess, cb); }
}
const PORT = process.env.PORT || 4000;
const origin = process.env.CLIENT_ORIGIN || 'http://localhost:5173';

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin, credentials: true }));
app.use(express.json({ limit: '1mb' }));
app.use(session({
  store: new SQLiteStore(path.join(process.env.DATA_DIR ? dataDir : path.resolve(__dirname, '../data'), 'sessions.sqlite')),
  secret: process.env.SESSION_SECRET || 'local-development-secret-change-me',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 8 * 60 * 60 * 1000 }
}));

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, storage),
    filename: (_req, _file, cb) => cb(null, crypto.randomUUID())
  }),
  limits: { fileSize: 15 * 1024 * 1024 }
});
const now = () => new Date().toISOString();
const publicUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });
const getUser = req => req.session.user || null;
function requireAuth(req,res,next) {
  if (!getUser(req)) return res.status(401).json({ error: 'Please log in.' });
  next();
}
function requireAdmin(req,res,next) {
  if (getUser(req)?.role !== 'admin') return res.status(403).json({ error: 'Admin only.' });
  next();
}
function documentAccess(user, docId) {
  const doc = db.prepare('SELECT * FROM documents WHERE id=?').get(docId);
  if (!doc) return { doc: null, permission: null, owner: false };
  if (user.role === 'admin' || doc.owner_id === user.id) return { doc, permission: 'owner', owner: true };
  const share = db.prepare('SELECT permission FROM shares WHERE document_id=? AND user_id=? AND active=1').get(docId,user.id);
  return { doc, permission: share?.permission || null, owner: false };
}
function ownerOnly(req,res,next) {
  const doc = db.prepare('SELECT * FROM documents WHERE id=?').get(req.params.id);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  if (doc.owner_id !== getUser(req).id && getUser(req).role !== 'admin')
    return res.status(403).json({ error: 'Only the owner or an admin can do that.' });
  req.doc = doc; next();
}
function safeDoc(d) {
 return { id:d.id, original_name:d.original_name, mime_type:d.mime_type, size:d.size, created_at:d.created_at };
}

app.get('/api/health', (_req,res) => res.json({ ok:true }));
app.post('/api/auth/signup', loginLimiter, async (req,res) => {
 const { name,email,password } = req.body || {};
 if (!name?.trim() || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email||'') || (password||'').length < 8)
   return res.status(400).json({ error:'Enter a name, valid email and password of at least 8 characters.' });
 const normalized = email.trim().toLowerCase();
 if (db.prepare('SELECT id FROM users WHERE email=?').get(normalized)) return res.status(409).json({ error:'Email already registered.' });
 const user = { id:crypto.randomUUID(), name:name.trim(), email:normalized, role:'user' };
 db.prepare('INSERT INTO users(id,name,email,password_hash,role,created_at) VALUES(?,?,?,?,?,?)')
  .run(user.id,user.name,user.email,await bcrypt.hash(password,12),user.role,now());
 req.session.user = user;
 audit(user,'signup');
 res.json({ user:publicUser(user) });
});
const attempts = new Map();
function loginLimiter(req,res,next) {
 const k=req.ip, t=Date.now(), a=(attempts.get(k)||[]).filter(x=>t-x<15*60*1000);
 if (a.length>=10) return res.status(429).json({error:'Too many attempts. Try again in 15 minutes.'});
 a.push(t); attempts.set(k,a); next();
}
app.post('/api/auth/login', loginLimiter, async (req,res) => {
 const email = (req.body?.email || '').trim().toLowerCase();
 const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
 if (!user || !(await bcrypt.compare(req.body?.password || '', user.password_hash))) {
   audit(null,'login_failed',null,{ email }); return res.status(401).json({ error:'Invalid email or password.' });
 }
 req.session.regenerate(err => {
  if (err) return res.status(500).json({error:'Could not create session.'});
  const sessionUser = publicUser(user);
  req.session.user = sessionUser;
  audit(sessionUser,'login');
  res.json({ user:sessionUser });
 });
});
app.post('/api/auth/logout', requireAuth, (req,res) => {
 const user=getUser(req); audit(user,'logout');
 req.session.destroy(() => res.json({ ok:true }));
});
app.get('/api/auth/me', (req,res) => res.json({ user:getUser(req) }));

app.get('/api/users', requireAuth, (req,res) => {
 const q = `%${(req.query.q||'').toString().toLowerCase()}%`;
 const users = db.prepare('SELECT id,name,email FROM users WHERE id<>? AND (lower(email) LIKE ? OR lower(name) LIKE ?) LIMIT 15')
  .all(getUser(req).id,q,q);
 res.json({ users });
});

// Open a stored file as a readable stream (cloud or local). Returns null if it is missing.
async function openStored(doc) {
 if (cloudEnabled) {
  const r = await getObject(`files/${doc.stored_name}`);
  return r ? Readable.fromWeb(r.body) : null;
 }
 const p = path.join(storage, doc.stored_name);
 return fs.existsSync(p) ? fs.createReadStream(p) : null;
}
app.post('/api/documents', requireAuth, upload.single('file'), async (req,res,next) => {
 if (!req.file) return res.status(400).json({error:'Choose a file.'});
 if (cloudEnabled) {
  try { await putObject(`files/${req.file.filename}`, fs.readFileSync(req.file.path)); }
  catch (e) { fs.rmSync(req.file.path,{force:true}); return next(e); }
  fs.rmSync(req.file.path,{force:true});
 }
 const id=crypto.randomUUID();
 db.prepare(`INSERT INTO documents(id,owner_id,original_name,stored_name,mime_type,size,created_at)
 VALUES(?,?,?,?,?,?,?)`).run(id,getUser(req).id,req.file.originalname,req.file.filename,req.file.mimetype,req.file.size,now());
 audit(getUser(req),'upload',id,{ name:req.file.originalname, size:req.file.size });
 res.status(201).json({ document:{id,original_name:req.file.originalname,mime_type:req.file.mimetype,size:req.file.size,created_at:now()} });
});
app.get('/api/documents/owned', requireAuth, (req,res) => {
 const docs=db.prepare('SELECT * FROM documents WHERE owner_id=? ORDER BY created_at DESC').all(getUser(req).id);
 res.json({ documents:docs.map(d=>({...safeDoc(d),shares:db.prepare('SELECT s.permission,s.active,s.created_at,s.revoked_at,u.name,u.email,u.id AS user_id FROM shares s JOIN users u ON u.id=s.user_id WHERE s.document_id=?').all(d.id)})) });
});
app.get('/api/documents/shared', requireAuth, (req,res) => {
 const docs=db.prepare(`SELECT d.*,s.permission,s.created_at AS shared_at,u.name AS owner_name
 FROM shares s JOIN documents d ON d.id=s.document_id JOIN users u ON u.id=d.owner_id
 WHERE s.user_id=? AND s.active=1 ORDER BY s.created_at DESC`).all(getUser(req).id);
 res.json({ documents:docs.map(d=>({...safeDoc(d),permission:d.permission,shared_at:d.shared_at,owner_name:d.owner_name})) });
});
app.post('/api/documents/:id/share', requireAuth, ownerOnly, (req,res) => {
 const { userId, permission }=req.body||{};
 if (!userId || !['view','download'].includes(permission)) return res.status(400).json({error:'Select a recipient and valid permission.'});
 const target=db.prepare('SELECT id,email FROM users WHERE id=?').get(userId);
 if (!target) return res.status(404).json({error:'Recipient not found.'});
 if (target.id===getUser(req).id) return res.status(400).json({error:'You already own this document.'});
 const existing=db.prepare('SELECT id FROM shares WHERE document_id=? AND user_id=?').get(req.params.id,userId);
 if (existing) db.prepare('UPDATE shares SET permission=?,active=1,created_at=?,revoked_at=NULL WHERE id=?').run(permission,now(),existing.id);
 else db.prepare('INSERT INTO shares(id,document_id,user_id,permission,active,created_at) VALUES(?,?,?,?,1,?)').run(crypto.randomUUID(),req.params.id,userId,permission,now());
 audit(getUser(req),'share',req.params.id,{ recipient:target.email,permission });
 res.json({ok:true});
});
app.post('/api/documents/:id/revoke', requireAuth, ownerOnly, (req,res) => {
 const { userId }=req.body||{};
 const result=db.prepare('UPDATE shares SET active=0,revoked_at=? WHERE document_id=? AND user_id=? AND active=1').run(now(),req.params.id,userId);
 if (!result.changes) return res.status(404).json({error:'Active share not found.'});
 const target=db.prepare('SELECT email FROM users WHERE id=?').get(userId);
 audit(getUser(req),'revoke',req.params.id,{recipient:target?.email||userId});
 res.json({ok:true});
});
app.delete('/api/documents/:id', requireAuth, ownerOnly, async (req,res) => {
 const d=req.doc;
 db.prepare('DELETE FROM shares WHERE document_id=?').run(d.id);
 db.prepare('DELETE FROM documents WHERE id=?').run(d.id);
 fs.rmSync(path.join(storage,d.stored_name),{force:true});
 if (cloudEnabled) { try { await deleteObject(`files/${d.stored_name}`); } catch (e) { console.error(e.message); } }
 audit(getUser(req),'delete',d.id,{name:d.original_name});
 res.json({ok:true});
});
app.get('/api/documents/:id/view', requireAuth, async (req,res,next) => {
 const {doc,permission}=documentAccess(getUser(req),req.params.id);
 if (!doc || !permission) { audit(getUser(req),'access_denied',req.params.id,{attempt:'view'}); return res.status(404).json({error:'Document not found or access denied.'}); }
 if (!/^(application\/pdf|image\/(png|jpe?g|gif|webp)|text\/plain|application\/vnd\.openxmlformats-officedocument\.wordprocessingml\.document)/.test(doc.mime_type))
  return res.status(415).json({error:'Preview not supported for this file type.'});
 audit(getUser(req),'view',doc.id);
 try {
 const stream = await openStored(doc);
 if (!stream) return res.status(404).json({error:'File data is missing.'});
 // Allow this response (and only this one) to be framed by the app; default helmet headers block it.
 res.removeHeader('X-Frame-Options');
 res.setHeader('Content-Security-Policy',`frame-ancestors 'self' ${origin}`);
 res.setHeader('Content-Type',doc.mime_type);
 res.setHeader('Content-Disposition',`inline; filename*=UTF-8''${encodeURIComponent(doc.original_name)}`);
 res.setHeader('Cache-Control','no-store, private, max-age=0');
 res.setHeader('X-Content-Type-Options','nosniff');
 stream.pipe(res);
 } catch (e) { next(e); }
});
app.get('/api/documents/:id/download', requireAuth, async (req,res,next) => {
 const {doc,permission}=documentAccess(getUser(req),req.params.id);
 if (!doc || !permission || permission==='view') {
  audit(getUser(req),'download_denied',req.params.id);
  return res.status(403).json({error:'Download permission required.'});
 }
 audit(getUser(req),'download',doc.id);
 res.setHeader('Cache-Control','no-store, private, max-age=0');
 try {
 const stream = await openStored(doc);
 if (!stream) return res.status(404).json({error:'File data is missing.'});
 res.attachment(doc.original_name);
 stream.pipe(res);
 } catch (e) { next(e); }
});
app.get('/api/audit', requireAuth, (req,res) => {
 const user=getUser(req);
 const rows = user.role==='admin'
  ? db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 500').all()
  : db.prepare(`SELECT a.* FROM audit_logs a
      WHERE a.document_id IN (SELECT id FROM documents WHERE owner_id=?)
      OR (a.document_id IS NULL AND a.actor_id=?)
      ORDER BY a.id DESC LIMIT 500`).all(user.id,user.id);
 res.json({ logs:rows.map(r=>({id:r.id,actor_email:r.actor_email,action:r.action,document_id:r.document_id,details:JSON.parse(r.details),created_at:r.created_at,entry_hash:r.entry_hash})), chain_valid:verifyAuditChain() });
});
app.get('/api/admin/users', requireAuth, requireAdmin, (_req,res) => {
 res.json({users:db.prepare('SELECT id,name,email,role,created_at FROM users ORDER BY created_at DESC').all()});
});
app.use('/api', (_req,res) => res.status(404).json({error:'Not found.'}));
const clientDist = path.resolve(__dirname, '../../client/dist');
if (fs.existsSync(path.join(clientDist,'index.html'))) {
 app.use(express.static(clientDist));
 app.get('*', (_req,res) => res.sendFile(path.join(clientDist,'index.html')));
}
app.use((err,_req,res,_next) => {
 console.error(err);
 if (err.code==='LIMIT_FILE_SIZE') return res.status(413).json({error:'Maximum upload size is 15 MB.'});
 res.status(500).json({error:'Server error.'});
});
const server = app.listen(PORT,()=>console.log(`TrustVault API running at http://localhost:${PORT}${cloudEnabled?' (cloud persistence on)':''}`));
for (const sig of ['SIGTERM','SIGINT']) process.on(sig, async () => {
 server.close();
 try { await flushBackup(); } catch (e) { console.error(e.message); }
 process.exit(0);
});
