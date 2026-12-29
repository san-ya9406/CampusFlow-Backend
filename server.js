/* CampusFlow backend v2
   - Server-side login (PBKDF2 hashes never leave the server) + signed session tokens
   - One shared database for every device (phone, laptop, ...)
   - Role based access: students only see/write their own attendance, professors their classes, admin everything
   - Storage: DATABASE_URL set -> Postgres (Neon / Supabase / Render Postgres); otherwise data/campusflow.json (local use)
   Run:  node server.js   (settings in backend/.env or environment variables, see .env.example)           */
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// ---------- tiny .env loader (no packages needed) ----------
try {
  const envText = fs.readFileSync(path.join(__dirname, '.env'), 'utf8');
  for (const line of envText.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
} catch {
  /* no .env file - defaults are used */
}

const HOSTED = Boolean(process.env.PORT); // Render / Railway always set PORT
const PORT = Number(process.env.PORT) || 4000;
const HOST = process.env.HOST || (HOSTED ? '0.0.0.0' : '127.0.0.1');
const DATABASE_URL = process.env.DATABASE_URL || '';
// Demo accounts (admin/professor/student) are created automatically for local use only.
// On a hosted server they are OFF unless SEED_DEMO=true.
const SEED_DEMO = process.env.SEED_DEMO ? process.env.SEED_DEMO === 'true' : !HOSTED && !DATABASE_URL;
const ALLOWED_ORIGINS = (
  process.env.ALLOWED_ORIGINS ||
  'http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173'
)
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);
const ANY_ORIGIN = ALLOWED_ORIGINS.includes('*');
const TRUST_PROXY = process.env.TRUST_PROXY
  ? process.env.TRUST_PROXY === 'true'
  : Boolean(process.env.RENDER || process.env.RAILWAY_ENVIRONMENT || process.env.RAILWAY_PROJECT_ID);
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'campusflow.json');
const MAX_BODY_BYTES = 12 * 1024 * 1024; // photos travel as data-URLs
const MAX_RECORD_BYTES = 4 * 1024 * 1024;
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PBKDF2_ITERATIONS = 150000; // must match the browser format so old hashes keep working

const TABLES = {
  // prepend = the app shows newest first, so the server returns newest first too
  users: { prepend: false },
  departments: { prepend: false },
  courses: { prepend: false },
  semesters: { prepend: false },
  sections: { prepend: false },
  subjects: { prepend: false },
  classrooms: { prepend: false },
  enrollments: { prepend: false },
  professorAssignments: { prepend: true },
  attendanceSessions: { prepend: true },
  attendanceRecords: { prepend: true },
  notifications: { prepend: true },
  auditLogs: { prepend: true },
  databaseBackups: { prepend: true }
};
const TABLE_NAMES = Object.keys(TABLES);

// ============================================================================
// Storage adapters: load() -> {rows, meta};  save(changes, meta)
// row = {tbl, id, seq, data}; change = {tbl, id, seq, data|null (null = delete)}
// ============================================================================
function fileAdapter() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const rows = new Map(); // `${tbl}\u0000${id}` -> row
  let meta = {};
  return {
    name: `file ${DATA_FILE}`,
    async load() {
      let parsed = null;
      try {
        parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
      } catch {
        /* first run */
      }
      if (parsed && Array.isArray(parsed.rows)) {
        for (const r of parsed.rows) rows.set(`${r.tbl}\u0000${r.id}`, r);
        meta = parsed.meta || {};
      }
      const legacySnapshot = parsed && !Array.isArray(parsed.rows) && parsed.snapshot ? parsed.snapshot : null;
      return { rows: [...rows.values()], meta, legacySnapshot };
    },
    async save(changes, newMeta) {
      for (const c of changes) {
        const key = `${c.tbl}\u0000${c.id}`;
        if (c.data === null) rows.delete(key);
        else rows.set(key, { tbl: c.tbl, id: c.id, seq: c.seq, data: c.data });
      }
      meta = newMeta;
      const tmp = DATA_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify({ meta, rows: [...rows.values()] }));
      try {
        if (fs.existsSync(DATA_FILE)) fs.copyFileSync(DATA_FILE, DATA_FILE + '.bak');
      } catch {
        /* backup is best-effort */
      }
      fs.renameSync(tmp, DATA_FILE); // a crash can never leave a half-written database
    }
  };
}

function postgresAdapter(url) {
  let Pool;
  try {
    ({ Pool } = require('pg'));
  } catch {
    console.error('DATABASE_URL is set but the "pg" package is missing. Run:  npm install');
    process.exit(1);
  }
  const local = /localhost|127\.0\.0\.1/.test(url) || process.env.PGSSLMODE === 'disable';
  const pool = new Pool({
    connectionString: url,
    ssl: local ? undefined : { rejectUnauthorized: false },
    max: 4
  });
  return {
    name: 'Postgres (DATABASE_URL)',
    async load() {
      await pool.query(
        `CREATE TABLE IF NOT EXISTS cf_records (
           tbl text NOT NULL, id text NOT NULL, seq bigint NOT NULL, data jsonb NOT NULL,
           PRIMARY KEY (tbl, id))`
      );
      await pool.query(`CREATE TABLE IF NOT EXISTS cf_meta (key text PRIMARY KEY, value jsonb NOT NULL)`);
      const recs = await pool.query('SELECT tbl, id, seq, data FROM cf_records');
      const metaRes = await pool.query(`SELECT value FROM cf_meta WHERE key = 'main'`);
      return {
        rows: recs.rows.map((r) => ({ tbl: r.tbl, id: r.id, seq: Number(r.seq), data: r.data })),
        meta: metaRes.rows[0] ? metaRes.rows[0].value : {},
        legacySnapshot: null
      };
    },
    async save(changes, meta) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const c of changes) {
          if (c.data === null) {
            await client.query('DELETE FROM cf_records WHERE tbl = $1 AND id = $2', [c.tbl, c.id]);
          } else {
            await client.query(
              `INSERT INTO cf_records (tbl, id, seq, data) VALUES ($1, $2, $3, $4::jsonb)
               ON CONFLICT (tbl, id) DO UPDATE SET data = EXCLUDED.data`,
              [c.tbl, c.id, c.seq, JSON.stringify(c.data)]
            );
          }
        }
        await client.query(
          `INSERT INTO cf_meta (key, value) VALUES ('main', $1::jsonb)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
          [JSON.stringify(meta)]
        );
        await client.query('COMMIT');
      } catch (e) {
        try {
          await client.query('ROLLBACK');
        } catch {
          /* ignore */
        }
        throw e;
      } finally {
        client.release();
      }
    }
  };
}

// ============================================================================
// In-memory store with serialized, all-or-nothing transactions
// ============================================================================
const store = {
  adapter: null,
  tables: Object.fromEntries(TABLE_NAMES.map((t) => [t, new Map()])), // tbl -> id -> {seq, data}
  meta: {},
  seq: 0,
  version: 0,
  queue: Promise.resolve()
};

function makeTx() {
  const overlay = new Map(); // key -> {tbl,id,seq,data|null}
  let nextSeq = store.seq;
  const key = (tbl, id) => `${tbl}\u0000${id}`;
  return {
    changes: overlay,
    get(tbl, id) {
      const o = overlay.get(key(tbl, id));
      if (o) return o.data === null ? null : o.data;
      const row = store.tables[tbl].get(id);
      return row ? row.data : null;
    },
    all(tbl) {
      const out = [];
      for (const [id, row] of store.tables[tbl]) {
        const o = overlay.get(key(tbl, id));
        if (o) {
          if (o.data !== null) out.push(o.data);
        } else out.push(row.data);
      }
      for (const o of overlay.values()) {
        if (o.tbl === tbl && o.data !== null && !store.tables[tbl].has(o.id)) out.push(o.data);
      }
      return out;
    },
    put(tbl, record) {
      const k = key(tbl, record.id);
      const existingOverlay = overlay.get(k);
      const existingRow = store.tables[tbl].get(record.id);
      const seq = existingOverlay && existingOverlay.seq ? existingOverlay.seq : existingRow ? existingRow.seq : ++nextSeq;
      overlay.set(k, { tbl, id: record.id, seq, data: record });
    },
    del(tbl, id) {
      const existingRow = store.tables[tbl].get(id);
      const existingOverlay = overlay.get(key(tbl, id));
      if (!existingRow && !existingOverlay) return;
      overlay.set(key(tbl, id), { tbl, id, seq: 0, data: null });
    }
  };
}

// run fn(tx) alone; nothing is applied unless fn finishes AND the database write succeeds
function transact(fn) {
  const run = async () => {
    const tx = makeTx();
    const result = await fn(tx);
    // records created and deleted inside the same transaction need no write
    const changes = [...tx.changes.values()].filter((c) => !(c.data === null && !store.tables[c.tbl].has(c.id)));
    if (changes.length === 0) return result;
    const newMeta = { ...store.meta, version: store.version + 1 };
    await store.adapter.save(changes, newMeta);
    for (const c of changes) {
      if (c.data === null) store.tables[c.tbl].delete(c.id);
      else store.tables[c.tbl].set(c.id, { seq: c.seq, data: c.data });
      if (c.seq > store.seq) store.seq = c.seq;
    }
    store.meta = newMeta;
    store.version = newMeta.version;
    return result;
  };
  const p = store.queue.then(run, run);
  store.queue = p.catch(() => {});
  return p;
}

// ============================================================================
// Passwords + tokens
// ============================================================================
const pbkdf2 = (plain, salt, iter) =>
  new Promise((resolve, reject) =>
    crypto.pbkdf2(String(plain || ''), salt, iter, 32, 'sha256', (err, key) => (err ? reject(err) : resolve(key)))
  );

async function hashPassword(plain) {
  const salt = crypto.randomBytes(16);
  const hash = await pbkdf2(plain, salt, PBKDF2_ITERATIONS);
  return `pbkdf2$${PBKDF2_ITERATIONS}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function safeEqualText(a, b) {
  const x = Buffer.from(String(a), 'utf8');
  const y = Buffer.from(String(b), 'utf8');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

async function verifyPassword(plain, stored) {
  const saved = String(stored || '');
  if (saved.startsWith('pbkdf2$')) {
    const [, iter, saltHex, hashHex] = saved.split('$');
    const derived = await pbkdf2(plain, Buffer.from(saltHex || '', 'hex'), Number(iter) || PBKDF2_ITERATIONS);
    return { ok: safeEqualText(derived.toString('hex'), hashHex || ''), upgrade: false };
  }
  if (!saved) return { ok: false, upgrade: false };
  // very old accounts: salted SHA-256, upgraded to PBKDF2 on the next successful login
  const legacy = crypto.createHash('sha256').update(`campusflow_salt_v1::${String(plain || '')}`).digest('hex');
  const ok = safeEqualText(legacy, saved);
  return { ok, upgrade: ok };
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', store.meta.secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function readToken(token) {
  const [body, sig] = String(token || '').split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', store.meta.secret).update(body).digest('base64url');
  if (!safeEqualText(sig, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload || typeof payload.uid !== 'string' || !(payload.exp > Date.now())) return null;
    return payload;
  } catch {
    return null;
  }
}
function issueToken(user) {
  return signToken({ uid: user.id, iat: Date.now(), exp: Date.now() + TOKEN_TTL_MS });
}
function userFromRequest(req) {
  const header = String(req.headers.authorization || '');
  const payload = readToken(header.startsWith('Bearer ') ? header.slice(7) : '');
  if (!payload) return null;
  const row = store.tables.users.get(payload.uid);
  const user = row && row.data;
  if (!user || user.status !== 'active') return null;
  if (user.pwChangedAt && payload.iat < Date.parse(user.pwChangedAt)) return null; // password changed -> old sessions end
  return user;
}

// ============================================================================
// Validation helpers (same rules as the app)
// ============================================================================
const cleanText = (value, max = 200) =>
  String(value ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .trim()
    .slice(0, max);
const EMAIL_PATTERN = /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9\-_/]{2,24}$/;
const RECORD_ID_PATTERN = /^[A-Za-z0-9_\-:.]{1,120}$/;
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const nowIso = () => new Date().toISOString();
const newId = (prefix) => `${prefix}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ============================================================================
// Seed data
// ============================================================================
function referenceData() {
  return {
    departments: [
      { id: 'dept-cs', code: 'CSE', name: 'Computer Science & Engineering' },
      { id: 'dept-it', code: 'IT', name: 'Information Technology' },
      { id: 'dept-ec', code: 'ECE', name: 'Electronics & Communication' }
    ],
    courses: [
      { id: 'crs-btech', departmentId: 'dept-cs', code: 'B.Tech', name: 'B.Tech Computer Science' },
      { id: 'crs-bca', departmentId: 'dept-cs', code: 'BCA', name: 'Bachelor of Computer Applications' }
    ],
    semesters: [
      { id: 'sem-1', name: 'Semester 1', yearLabel: '1st Year' },
      { id: 'sem-3', name: 'Semester 3', yearLabel: '2nd Year' },
      { id: 'sem-5', name: 'Semester 5', yearLabel: '3rd Year' },
      { id: 'sem-7', name: 'Semester 7', yearLabel: '4th Year' }
    ],
    sections: [
      { id: 'sec-a', name: 'Section A' },
      { id: 'sec-b', name: 'Section B' }
    ],
    subjects: [
      { id: 'sub-dbms', code: 'CS-501', name: 'Database Management Systems', departmentId: 'dept-cs', courseId: 'crs-btech', semesterId: 'sem-5' },
      { id: 'sub-os', code: 'CS-502', name: 'Operating Systems', departmentId: 'dept-cs', courseId: 'crs-btech', semesterId: 'sem-5' },
      { id: 'sub-cn', code: 'CS-503', name: 'Computer Networks', departmentId: 'dept-cs', courseId: 'crs-btech', semesterId: 'sem-5' }
    ],
    classrooms: [
      {
        id: 'cls-room-1',
        name: 'JNCT Main Block — CS Lab 101',
        lat: 24.54751,
        lng: 81.34745,
        radiusMeters: 200,
        area: 'Ratahara, Near Bypass Crossing, Rewa',
        pincode: '486001'
      }
    ]
  };
}

async function bootstrap(legacySnapshot) {
  let adminEmail = cleanText(process.env.ADMIN_EMAIL, 120).toLowerCase();
  let adminPassword = String(process.env.ADMIN_PASSWORD || '');
  let adminName = cleanText(process.env.ADMIN_NAME, 80) || 'Administrator';
  if (!adminEmail && !adminPassword && SEED_DEMO) {
    adminEmail = 'admin@campusflow.edu';
    adminPassword = 'Admin@2026';
    adminName = 'Dr. R. K. Tiwari (Admin)';
  }
  const adminHashPromise = adminPassword.length >= 8 ? hashPassword(adminPassword) : null;
  const demoHashes = SEED_DEMO ? await Promise.all([hashPassword('Prof@2026'), hashPassword('Student@2026')]) : null;
  await transact(async (tx) => {
    // 1) one-time import of the old single-file database (v1 format)
    if (legacySnapshot && Array.isArray(legacySnapshot.users) && !store.meta.imported) {
      for (const t of TABLE_NAMES) {
        const list = Array.isArray(legacySnapshot[t]) ? legacySnapshot[t].slice() : [];
        if (TABLES[t].prepend) list.reverse(); // oldest first so seq order matches
        for (const rec of list) if (isPlainObject(rec) && RECORD_ID_PATTERN.test(String(rec.id))) tx.put(t, rec);
      }
      store.meta = { ...store.meta, imported: true };
      console.log('Imported the old campusflow.json database.');
    }
    // 2) reference tables (departments, courses, ...) on first run
    if (!tx.all('departments').length) {
      const ref = referenceData();
      for (const t of Object.keys(ref)) for (const rec of ref[t]) tx.put(t, rec);
    }
    // 3) first administrator comes from environment variables (no public "become admin" page)
    const hasAdmin = tx.all('users').some((u) => u.role === 'admin');
    if (!hasAdmin && adminHashPromise && EMAIL_PATTERN.test(adminEmail)) {
      tx.put('users', {
        id: newId('usr-admin'),
        role: 'admin',
        name: adminName,
        email: adminEmail,
        passwordHash: await adminHashPromise,
        codeId: 'ADM-001',
        departmentId: 'dept-cs',
        courseId: 'crs-btech',
        semesterId: 'sem-5',
        sectionId: 'sec-a',
        status: 'active',
        createdAt: nowIso()
      });
      console.log(`Administrator account created for ${adminEmail}`);
    } else if (!hasAdmin) {
      console.warn('WARNING: no administrator exists. Set ADMIN_EMAIL and ADMIN_PASSWORD (min 8 chars) and restart.');
    }
    // 4) optional demo accounts (professor + student + one live session)
    if (demoHashes && !tx.all('users').some((u) => u.email === 'professor@campusflow.edu')) {
      const created = nowIso();
      const prof = {
        id: 'usr-prof-seed', role: 'professor', name: 'Prof. Vivek Mishra', email: 'professor@campusflow.edu',
        passwordHash: demoHashes[0], codeId: 'FAC-CS-104', departmentId: 'dept-cs',
        courseId: 'crs-btech', semesterId: 'sem-5', sectionId: 'sec-a', status: 'active', createdAt: created
      };
      const stu = {
        id: 'usr-stu-seed-1', role: 'student', name: 'Sanya Chaturvedi', email: 'sanya@campusflow.edu',
        passwordHash: demoHashes[1], codeId: '0101CS231084', departmentId: 'dept-cs',
        courseId: 'crs-btech', semesterId: 'sem-5', sectionId: 'sec-a', status: 'active', createdAt: created
      };
      tx.put('users', prof);
      tx.put('users', stu);
      tx.put('professorAssignments', {
        id: 'asg-1', professorId: prof.id, courseId: 'crs-btech', semesterId: 'sem-5', sectionId: 'sec-a',
        subjectId: 'sub-dbms', schedule: 'Mon / Wed / Fri • 11:00 AM Entry / Exit'
      });
      tx.put('enrollments', {
        id: 'enr-1', studentId: stu.id, subjectId: 'sub-dbms', courseId: 'crs-btech', semesterId: 'sem-5', sectionId: 'sec-a'
      });
      tx.put('attendanceSessions', {
        id: 'sess-live-1', sessionCode: 'CF-DBMS-11AM', professorId: prof.id, professorName: prof.name,
        courseId: 'crs-btech', semesterId: 'sem-5', sectionId: 'sec-a', subjectId: 'sub-dbms',
        subjectName: 'Database Management Systems', subjectCode: 'CS-501', date: created.slice(0, 10),
        slotLabel: '11:00 AM Entry & Exit Window', durationMinutes: 480, classroomId: 'cls-room-1',
        classroomName: 'Live GPS Verified Campus Zone', targetLat: null, targetLng: null, radiusMeters: 500000,
        status: 'active', createdAt: created, expiresAt: new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString()
      });
    }
  });
}

// ============================================================================
// Role based views
// ============================================================================
const publicUser = (u) => {
  const { passwordHash, pwChangedAt, ...rest } = u; // eslint-disable-line no-unused-vars
  return rest;
};

function sortedRows(tbl) {
  const rows = [...store.tables[tbl].values()].sort((a, b) => a.seq - b.seq);
  if (TABLES[tbl].prepend) rows.reverse();
  return rows.map((r) => r.data);
}

function snapshotFor(user) {
  const snap = { schemaVersion: 3 };
  for (const t of TABLE_NAMES) snap[t] = sortedRows(t);
  snap.users = snap.users.map(publicUser);
  if (user.role === 'admin') return snap;

  snap.databaseBackups = [];
  if (user.role === 'professor') {
    snap.auditLogs = snap.auditLogs.filter((l) => l.actorId === user.id);
    snap.notifications = snap.notifications.filter(
      (n) => n.targetUserId === user.id || n.targetUserId === 'ALL' || (n.targetRole === 'professor' && !n.targetUserId)
    );
    return snap;
  }
  // student: only their own data
  snap.users = snap.users.filter((u) => u.id === user.id);
  snap.attendanceRecords = snap.attendanceRecords.filter((r) => r.studentId === user.id);
  snap.enrollments = snap.enrollments.filter((e) => e.studentId === user.id);
  snap.auditLogs = [];
  snap.notifications = snap.notifications.filter(
    (n) => n.targetUserId === user.id || n.targetUserId === 'ALL' || (n.targetRole === 'student' && !n.targetUserId)
  );
  return snap;
}

// ============================================================================
// Write permissions
// ============================================================================
function duplicateUserError(tx, rec, selfId) {
  const email = String(rec.email || '').toLowerCase();
  const code = String(rec.codeId || '').toUpperCase();
  for (const u of tx.all('users')) {
    if (u.id === selfId) continue;
    if (email && String(u.email).toLowerCase() === email) return 'An account with this email already exists.';
    if (code && String(u.codeId).toUpperCase() === code) return 'This Enrollment / Faculty ID is already registered.';
  }
  return null;
}

// returns the record to store, or throws Error(reason)
function authorizePut(tx, actor, tbl, rec, existing) {
  if (actor.role === 'admin') {
    if (tbl === 'users') {
      const dup = duplicateUserError(tx, rec, rec.id);
      if (dup) throw new Error(dup);
      if (!['student', 'professor', 'admin'].includes(rec.role)) throw new Error('Invalid role.');
      // passwords can never be written through the sync API
      const next = { ...rec, passwordHash: existing ? existing.passwordHash : '' };
      if (existing && existing.pwChangedAt) next.pwChangedAt = existing.pwChangedAt;
      else delete next.pwChangedAt;
      return next;
    }
    return rec;
  }

  if (actor.role === 'professor') {
    if (tbl === 'attendanceSessions') {
      if (rec.professorId !== actor.id || (existing && existing.professorId !== actor.id)) throw new Error('Not your session.');
      return rec;
    }
    if (tbl === 'attendanceRecords') {
      if (!existing) throw new Error('Professors cannot create attendance records.');
      // only the correction fields can change
      return {
        ...existing,
        status: cleanText(rec.status, 40) || existing.status,
        correctionReason: cleanText(rec.correctionReason, 500)
      };
    }
    if (tbl === 'notifications') {
      if (existing) throw new Error('Notifications cannot be edited.');
      return rec;
    }
    if (tbl === 'auditLogs') {
      if (existing || rec.actorId !== actor.id) throw new Error('Invalid audit entry.');
      return rec;
    }
    throw new Error('Not allowed for professors.');
  }

  // student
  if (tbl === 'attendanceRecords') {
    if (existing) throw new Error('Attendance records cannot be edited.');
    if (rec.studentId !== actor.id) throw new Error('You can only mark your own attendance.');
    if (!['ENTRY', 'EXIT'].includes(rec.punchType)) throw new Error('Invalid punch type.');
    if (typeof rec.lat !== 'number' || typeof rec.lng !== 'number' || !Number.isFinite(rec.lat) || !Number.isFinite(rec.lng)) {
      throw new Error('Location is missing.');
    }
    if (rec.photoDataUrl != null && !(typeof rec.photoDataUrl === 'string' && rec.photoDataUrl.startsWith('data:image/'))) {
      throw new Error('Invalid photo.');
    }
    const timestamp = nowIso(); // the server clock decides the time, not the phone
    const today = timestamp.slice(0, 10);
    const dup = tx
      .all('attendanceRecords')
      .some((r) => r.studentId === actor.id && r.punchType === rec.punchType && String(r.timestamp || '').slice(0, 10) === today);
    if (dup) throw new Error(`Duplicate ${rec.punchType} attendance already recorded for today (${today}).`);
    return {
      ...rec,
      studentId: actor.id,
      studentName: actor.name,
      studentCodeId: actor.codeId,
      status: 'Present',
      correctionReason: '',
      timestamp
    };
  }
  if (tbl === 'notifications') {
    if (existing || rec.targetUserId !== actor.id) throw new Error('Invalid notification.');
    return rec;
  }
  if (tbl === 'auditLogs') {
    if (existing || rec.actorId !== actor.id) throw new Error('Invalid audit entry.');
    return rec;
  }
  throw new Error('Not allowed for students.');
}

function applyOps(tx, actor, ops) {
  const rejected = [];
  ops.forEach((op, index) => {
    try {
      if (!isPlainObject(op) || !Object.prototype.hasOwnProperty.call(TABLES, op.table)) throw new Error('Unknown table.');
      const tbl = op.table;
      if (op.type === 'put') {
        const rec = op.record;
        if (!isPlainObject(rec) || !RECORD_ID_PATTERN.test(String(rec.id))) throw new Error('Invalid record.');
        if (Buffer.byteLength(JSON.stringify(rec)) > MAX_RECORD_BYTES) throw new Error('Record too large.');
        const existing = tx.get(tbl, rec.id);
        tx.put(tbl, authorizePut(tx, actor, tbl, rec, existing));
      } else if (op.type === 'delete') {
        if (actor.role !== 'admin') throw new Error('Only the administrator can delete.');
        if (!RECORD_ID_PATTERN.test(String(op.id))) throw new Error('Invalid id.');
        if (tbl === 'users' && op.id === actor.id) throw new Error('You cannot delete your own account.');
        tx.del(tbl, op.id);
      } else {
        throw new Error('Unknown operation.');
      }
    } catch (e) {
      rejected.push({ index, table: op && op.table, error: e.message });
    }
  });
  return rejected;
}

// ============================================================================
// Rate limiting (in memory)
// ============================================================================
const RATE_WINDOW_MS = 60 * 1000;
const hits = new Map(); // key -> timestamps
function limited(key, max, windowMs = RATE_WINDOW_MS) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  list.push(now);
  hits.set(key, list);
  return list.length > max;
}
const loginFails = new Map(); // email -> {count,last}
const LOGIN_MAX_FAILS = 5;
const LOGIN_LOCK_MS = 60 * 1000;
setInterval(() => {
  const now = Date.now();
  for (const [k, list] of hits) if (!list.some((t) => now - t < 3600 * 1000)) hits.delete(k);
  for (const [k, rec] of loginFails) if (now - rec.last > 10 * 60 * 1000) loginFails.delete(k);
}, 60 * 1000).unref();

function loginLockSeconds(email) {
  const rec = loginFails.get(email);
  if (!rec || rec.count < LOGIN_MAX_FAILS) return 0;
  const left = rec.last + LOGIN_LOCK_MS - Date.now();
  if (left <= 0) {
    loginFails.delete(email);
    return 0;
  }
  return Math.ceil(left / 1000);
}
const recordLoginFailure = (email) => {
  const rec = loginFails.get(email) || { count: 0, last: 0 };
  loginFails.set(email, { count: rec.count + 1, last: Date.now() });
};

// ============================================================================
// HTTP plumbing
// ============================================================================
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=15552000'
};

function corsHeaders(origin) {
  if (origin && (ANY_ORIGIN || ALLOWED_ORIGINS.includes(origin))) {
    return {
      'Access-Control-Allow-Origin': origin,
      Vary: 'Origin',
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '600'
    };
  }
  return { Vary: 'Origin' };
}

function send(res, req, status, payload, extra = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...SECURITY_HEADERS,
    ...corsHeaders(req.headers.origin),
    ...extra
  });
  res.end(body);
}

function clientIp(req) {
  if (TRUST_PROXY) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (fwd) return fwd;
  }
  return req.socket.remoteAddress || 'unknown';
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
      reject(new HttpError(415, 'Content-Type must be application/json'));
      return;
    }
    const chunks = [];
    let size = 0;
    let failed = false;
    req.on('data', (c) => {
      if (failed) return;
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        failed = true;
        reject(new HttpError(413, 'Payload too large'));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (failed) return;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!isPlainObject(parsed)) throw new Error('not an object');
        resolve(parsed);
      } catch {
        reject(new HttpError(400, 'Body must be a valid JSON object'));
      }
    });
    req.on('error', reject);
  });
}

// a dummy hash so unknown e-mails cost the same time as real ones
const DUMMY_HASH = `pbkdf2$${PBKDF2_ITERATIONS}$${'00'.repeat(16)}$${'00'.repeat(32)}`;

function loginPayload(user) {
  return { ok: true, token: issueToken(user), userId: user.id, version: store.version, snapshot: snapshotFor(user) };
}

// ---------- route handlers ----------
async function handleLogin(req, res, ip) {
  if (limited('login:' + ip, 20)) throw new HttpError(429, 'Too many login attempts. Please wait a minute.');
  const body = await readJson(req);
  const email = cleanText(body.email, 120).toLowerCase();
  const password = String(body.password || '').slice(0, 200);
  const role = String(body.role || '');
  const lock = loginLockSeconds(email);
  if (lock > 0) throw new HttpError(429, `Too many failed attempts. Please wait ${lock} seconds and try again.`);

  const user = [...store.tables.users.values()].map((r) => r.data).find((u) => String(u.email).toLowerCase() === email);
  const verdict = await verifyPassword(password, user ? user.passwordHash : DUMMY_HASH);
  if (!user || !verdict.ok) {
    recordLoginFailure(email);
    throw new HttpError(401, 'Incorrect email or password. Please try again or reset your password.');
  }
  loginFails.delete(email);
  if (user.role !== role) {
    throw new HttpError(403, `Role mismatch: This email is registered as ${user.role.toUpperCase()}. Switch to the ${user.role.toUpperCase()} tab.`);
  }
  if (user.status === 'pending') throw new HttpError(403, 'Your faculty account is awaiting Administrator approval.');
  if (user.status !== 'active') throw new HttpError(403, 'This account is currently deactivated. Contact Administration.');

  const upgradedHash = verdict.upgrade ? await hashPassword(password) : null;
  await transact(async (tx) => {
    const fresh = tx.get('users', user.id);
    if (upgradedHash && fresh) tx.put('users', { ...fresh, passwordHash: upgradedHash });
    tx.put('auditLogs', {
      id: newId('aud'),
      actorId: user.id,
      actorName: user.name,
      actorRole: user.role,
      action: 'USER_LOGIN',
      details: `${user.role.toUpperCase()} login verified (PBKDF2, server).`,
      createdAt: nowIso()
    });
  });
  send(res, req, 200, loginPayload(store.tables.users.get(user.id).data));
}

async function handleRegister(req, res, ip) {
  if (limited('register:' + ip, 10)) throw new HttpError(429, 'Too many registrations. Please wait a minute.');
  const body = await readJson(req);
  const role = String(body.role || '');
  if (!['student', 'professor'].includes(role)) throw new HttpError(400, 'Invalid role.');
  const password = String(body.password || '');
  if (password.length < 8) throw new HttpError(400, 'Password must be at least 8 characters long.');
  if (password.length > 200) throw new HttpError(400, 'Password is too long.');
  const name = cleanText(body.name, 80);
  const email = cleanText(body.email, 120).toLowerCase();
  const codeId = cleanText(body.codeId, 25).toUpperCase();
  if (name.length < 2) throw new HttpError(400, 'Please enter your full name (at least 2 characters).');
  if (!EMAIL_PATTERN.test(email)) throw new HttpError(400, 'Please enter a valid email address.');
  if (!ID_PATTERN.test(codeId)) throw new HttpError(400, 'Enrollment / Faculty ID must be 3-25 letters, numbers, - or /.');

  const passwordHash = await hashPassword(password);
  const created = nowIso();
  const user = await transact(async (tx) => {
    const pick = (tbl, id, label) => {
      if (!tx.get(tbl, String(id))) throw new HttpError(400, `Invalid ${label}.`);
      return String(id);
    };
    const departmentId = pick('departments', body.departmentId, 'department');
    const courseId = pick('courses', body.courseId, 'course');
    const semesterId = pick('semesters', body.semesterId, 'semester');
    const sectionId = pick('sections', body.sectionId, 'section');
    // checked inside the transaction, so two simultaneous registrations can never both succeed
    const dup = duplicateUserError(tx, { email, codeId }, null);
    if (dup) throw new HttpError(409, dup);

    const newUser = {
      id: newId('usr'),
      role, name, email, passwordHash, codeId, departmentId, courseId, semesterId, sectionId,
      status: role === 'professor' ? 'pending' : 'active',
      createdAt: created
    };
    tx.put('users', newUser);
    if (role === 'student') {
      for (const s of tx.all('subjects').filter((x) => x.courseId === courseId && x.semesterId === semesterId)) {
        tx.put('enrollments', {
          id: `${newId('enr')}-${s.id}`,
          studentId: newUser.id, subjectId: s.id, courseId, semesterId, sectionId
        });
      }
    }
    tx.put('auditLogs', {
      id: newId('aud'),
      actorId: newUser.id, actorName: newUser.name, actorRole: newUser.role, action: 'USER_REGISTERED',
      details: `Registered ${newUser.role} (${newUser.codeId}) with status: ${newUser.status}.`,
      createdAt: created
    });
    return newUser;
  });
  if (user.status === 'active') return send(res, req, 200, { ...loginPayload(user), status: 'active' });
  send(res, req, 200, { ok: true, status: 'pending' });
}

async function handleResetPassword(req, res, ip) {
  if (limited('reset:' + ip, 10, 60 * 60 * 1000)) throw new HttpError(429, 'Too many reset attempts. Try again later.');
  const body = await readJson(req);
  const email = cleanText(body.email, 120).toLowerCase();
  const codeId = cleanText(body.codeId, 25).toUpperCase();
  const newPassword = String(body.newPassword || '');
  if (newPassword.length < 8) throw new HttpError(400, 'New password must be at least 8 characters.');
  if (newPassword.length > 200) throw new HttpError(400, 'Password is too long.');
  const lock = loginLockSeconds('reset:' + email);
  if (lock > 0) throw new HttpError(429, `Too many attempts. Please wait ${lock} seconds.`);

  const target = [...store.tables.users.values()]
    .map((r) => r.data)
    .find((u) => String(u.email).toLowerCase() === email && String(u.codeId).toUpperCase() === codeId);
  if (!target) {
    recordLoginFailure('reset:' + email);
    throw new HttpError(404, 'No matching account found for that Email and Enrollment/Faculty ID.');
  }
  if (target.role === 'admin') {
    throw new HttpError(403, 'Administrator passwords cannot be reset here. Contact the system owner.');
  }
  const newHash = await hashPassword(newPassword);
  await transact(async (tx) => {
    const fresh = tx.get('users', target.id);
    tx.put('users', { ...fresh, passwordHash: newHash, pwChangedAt: nowIso() });
    tx.put('auditLogs', {
      id: newId('aud'),
      actorId: target.id, actorName: target.name, actorRole: target.role, action: 'PASSWORD_RESET',
      details: 'Password reset completed after ID verification.', createdAt: nowIso()
    });
  });
  send(res, req, 200, { ok: true, role: target.role, email: target.email });
}

async function route(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  const ip = clientIp(req);

  if (req.method === 'GET' && (pathname === '/' || pathname === '/api' || pathname === '/api/health')) {
    return send(res, req, 200, { ok: true, service: 'campusflow-backend', version: 2 });
  }
  if (req.method === 'POST' && pathname === '/api/auth/login') return handleLogin(req, res, ip);
  if (req.method === 'POST' && pathname === '/api/auth/register') return handleRegister(req, res, ip);
  if (req.method === 'POST' && pathname === '/api/auth/reset-password') return handleResetPassword(req, res, ip);

  // everything below needs a valid session token
  const actor = userFromRequest(req);
  if (!actor) throw new HttpError(401, 'Session expired. Please sign in again.');

  if (req.method === 'GET' && pathname === '/api/db') {
    const since = url.searchParams.has('since') ? Number(url.searchParams.get('since')) : NaN;
    if (Number.isFinite(since) && since === store.version) {
      return send(res, req, 200, { ok: true, unchanged: true, version: store.version });
    }
    return send(res, req, 200, { ok: true, version: store.version, userId: actor.id, snapshot: snapshotFor(actor) });
  }

  if (req.method === 'POST' && pathname === '/api/ops') {
    if (limited('write:' + ip, 90)) throw new HttpError(429, 'Too many requests. Slow down.');
    const body = await readJson(req);
    if (!Array.isArray(body.ops) || body.ops.length === 0 || body.ops.length > 500) {
      throw new HttpError(400, 'ops must be a list of 1-500 operations.');
    }
    const rejected = await transact(async (tx) => applyOps(tx, actor, body.ops));
    return send(res, req, 200, { ok: true, version: store.version, rejected });
  }

  throw new HttpError(404, 'Not found');
}

const server = http.createServer(async (req, res) => {
  try {
    const origin = req.headers.origin;
    if (origin && !ANY_ORIGIN && !ALLOWED_ORIGINS.includes(origin)) {
      return send(res, req, 403, { ok: false, error: 'Origin not allowed' });
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(204, { ...SECURITY_HEADERS, ...corsHeaders(origin) });
      return res.end();
    }
    if (limited('all:' + clientIp(req), 600)) {
      return send(res, req, 429, { ok: false, error: 'Too many requests. Slow down.' }, { 'Retry-After': '60' });
    }
    await route(req, res);
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    if (status === 500) console.error('Server error:', err);
    if (!res.headersSent) {
      send(res, req, status, { ok: false, error: status === 500 ? 'Internal server error' : err.message });
    }
  }
});

server.headersTimeout = 15000;
server.requestTimeout = 60000;
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 50;
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use. Try: PORT=4001 node server.js`);
  else console.error(err);
  process.exit(1);
});

(async () => {
  store.adapter = DATABASE_URL ? postgresAdapter(DATABASE_URL) : fileAdapter();
  const loaded = await store.adapter.load();
  for (const row of loaded.rows) {
    if (!store.tables[row.tbl]) continue;
    store.tables[row.tbl].set(row.id, { seq: row.seq, data: row.data });
    if (row.seq > store.seq) store.seq = row.seq;
  }
  store.meta = loaded.meta || {};
  store.version = Number(store.meta.version) || 0;
  if (process.env.AUTH_SECRET) {
    store.meta = { ...store.meta, secret: crypto.createHash('sha256').update(process.env.AUTH_SECRET).digest('hex') };
  } else if (!store.meta.secret) {
    store.meta = { ...store.meta, secret: crypto.randomBytes(32).toString('hex') };
    await store.adapter.save([], store.meta); // saved once so sessions survive restarts
  }
  await bootstrap(loaded.legacySnapshot);
  server.listen(PORT, HOST, () => {
    console.log(`CampusFlow backend running on ${HOST}:${PORT}`);
    console.log(`Database: ${store.adapter.name}`);
    if (!DATABASE_URL && HOSTED) console.warn('WARNING: no DATABASE_URL on a hosted server - data will be lost on every restart.');
  });
})().catch((err) => {
  console.error('Could not start:', err);
  process.exit(1);
});
