// JIITUU backend — Express REST API with JSON-file storage (swap for MongoDB later)
const express = require('express'), fs = require('fs'), crypto = require('crypto'), path = require('path');
const app = express(), DB = path.join(__dirname, 'data.json');
const { load, save } = require('./db'); // JSON file or MongoDB, chosen by MONGODB_URI
// ---- Security: scrypt password hashing, HMAC-signed tokens, TOTP two-factor ----
const SF = path.join(__dirname, '.secret'); if (!process.env.JWT_SECRET && !fs.existsSync(SF)) fs.writeFileSync(SF, crypto.randomBytes(32).toString('hex'));
const SECRET = process.env.JWT_SECRET || fs.readFileSync(SF, 'utf8');
const hash = p => { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + crypto.scryptSync(String(p), salt, 32).toString('hex'); };
const checkPw = (p, h) => { if (!h || !h.includes(':')) return false; const [salt, k] = h.split(':'); return crypto.timingSafeEqual(Buffer.from(k, 'hex'), crypto.scryptSync(String(p), salt, 32)); };
const hm = b => crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
const sign = p => { const b = Buffer.from(JSON.stringify({ ...p, exp: Date.now() + 8 * 3600e3 })).toString('base64url'); return b + '.' + hm(b); };
const verify = t => { const [b, s] = String(t || '').split('.'); if (!b || !s || hm(b) !== s) return null; const p = JSON.parse(Buffer.from(b, 'base64url')); return p.exp > Date.now() ? p : null; };
const fails = {}, hits = {}; // login lockout (5 wrong passwords = 15 minutes) and request rate limiting
const limited = (ip, key, max, ms) => { const k = key + ip, now = Date.now(); hits[k] = (hits[k] || []).filter(t => now - t < ms); hits[k].push(now); return hits[k].length > max; };
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32enc = buf => [...buf].map(x => x.toString(2).padStart(8, '0')).join('').match(/.{1,5}/g).map(c => B32[parseInt(c.padEnd(5, '0'), 2)]).join('');
const b32dec = s => Buffer.from([...s].map(c => B32.indexOf(c).toString(2).padStart(5, '0')).join('').match(/.{8}/g).map(x => parseInt(x, 2)));
const totp = (sec, step) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(step)); const h = crypto.createHmac('sha1', b32dec(sec)).update(b).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); };
const totpOk = (sec, code) => { const t = Math.floor(Date.now() / 30000); return [-1, 0, 1].some(i => totp(sec, t + i) === String(code).trim()); };
const PRIV = path.join(__dirname, 'private'); fs.mkdirSync(PRIV, { recursive: true }); // private documents: never served statically
const MAGIC = { 'application/pdf': [0x25, 0x50, 0x44, 0x46], 'image/png': [0x89, 0x50, 0x4e, 0x47], 'image/jpeg': [0xff, 0xd8, 0xff] };
const checkContent = (buf, type) => { if (!MAGIC[type] || !MAGIC[type].every((b, i) => buf[i] === b)) throw new Error('The file content does not match its type');
  if (process.env.CLAMAV === '1') { const tmp = path.join(require('os').tmpdir(), 'scan-' + Date.now()); fs.writeFileSync(tmp, buf); // optional antivirus: install ClamAV and set CLAMAV=1
    try { require('child_process').execFileSync('clamscan', ['--no-summary', tmp]); } catch (e) { if (e.status === 1) throw new Error('Virus detected: file rejected'); } finally { fs.unlinkSync(tmp); } } };
const saveFile = (dataUrl, name, types) => { const m = /^data:([\w/+.-]+);base64,(.+)$/.exec(dataUrl || ''); if (!m || !types.includes(m[1])) throw new Error('File type not allowed');
  const buf = Buffer.from(m[2], 'base64'); if (buf.length > 10e6) throw new Error('File is larger than 10 MB'); checkContent(buf, m[1]);
  const f = Date.now() + '-' + String(name || 'file').replace(/[^\w.-]/g, '_'); fs.writeFileSync(path.join(PRIV, f), buf); return f; };
{ const d = load(), seed = require('./seed.js'); let ch = 0; for (const k in seed) if (!(k in d)) { d[k] = seed[k]; ch = 1; } 
  d.students.forEach(x => x.schoolId ??= 'S1'); d.permissions.forEach(x => x.schoolId ??= 'S1');
  d.users.forEach(x => { if (x.role !== 'superadmin') x.schoolId ??= 'S1'; if (x.password && !x.password.includes(':')) x.password = hash(x.password); });
  d.fees.forEach(f => f.due ??= '2026-11-30'); d.settings.responseDays ??= 3; d.settings.attendanceMode ??= 'day';
  Object.entries({ school: { name: 'JIITUU Demo School', contact: '' }, academicYear: '2026/27', semesters: ['Semester 1', 'Semester 2'], semester: 'Semester 1',
    components: [{ name: 'Test', weight: 20 }, { name: 'Assignment', weight: 10 }, { name: 'Mid-term', weight: 20 }, { name: 'Final', weight: 50 }], tieBreak: 'Mathematics',
    grades: ['KG', ...Array.from({ length: 12 }, (_, i) => String(i + 1))], sections: ['A', 'B', 'C'], departments: ['Natural Science', 'Social Science'],
    subjects: ['Mathematics', 'English', 'Physics', 'Chemistry', 'Biology', 'Afaan Oromoo', 'IT', 'Civics', 'History', 'Geography'] }).forEach(([k, v]) => d.settings[k] ??= v);
  d.celebrations ??= []; d.transcriptIssues ??= []; d.students.forEach(x => x.transcript ??= { records: [], exams: [] }); d.library.forEach(b => b.schoolId ??= '*');
  d.classes ??= [...new Set(d.students.map(x => x.schoolId + '|' + x.grade + x.section))].map(k => { const [schoolId, cls] = k.split('|'), st = d.students.find(x => x.schoolId === schoolId && x.grade + x.section === cls);
    return { id: schoolId + '-' + cls, cls, schoolId, grade: st.grade, section: st.section, homeroom: null }; }); d.markChanges ??= [];
  d.schools.forEach(x => { x.maxAdmins ??= 3; if (x.id === 'S1') { x.lat ??= 9.6009; x.lng ??= 41.8501; } if (x.id === 'S2') { x.lat ??= 9.3126; x.lng ??= 42.1181; } }); d.exams ??= []; d.settings.retention ??= { audit: 365, notifications: 180 };
  d.settings.libraryCategories ??= ['Mathematics', 'Physics', 'Chemistry', 'Biology', 'English Language', 'Afaan Oromoo', 'Computer Science', 'Past papers']; d.settings.permissionCategories ??= ['Absence', 'Early leave', 'Medical', 'Event participation', 'Other']; d.settings.feeStructures ??= [];
  d.assignments ??= [{ teacher: 'teacher', cls: '10A', subject: 'Mathematics' }, { teacher: 'teacher', cls: '10B', subject: 'Mathematics' }]; d.students.forEach(x => x.consent ??= true);
  if (!d.slots) { d.slots = []; Object.entries(d.timetable.days).forEach(([day, l]) => l.forEach((subject, period) => d.slots.push({ id: day + period, cls: '10A', day, period, subject, teacher: subject === 'Mathematics' ? 'Abdi Gemechu' : '', room: 'R1' }))); } save(d); } // add new modules to old data
if (process.env.TRUST_PROXY) app.set('trust proxy', 1); // set when behind nginx / a hosting proxy
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' });
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  else if (process.env.FORCE_HTTPS === '1') return res.redirect(301, 'https://' + req.headers.host + req.url); next(); });
app.use(express.json({ limit: '30mb' })); fs.mkdirSync(path.join(__dirname, 'uploads'), { recursive: true });
app.use('/files', express.static(path.join(__dirname, 'uploads'))); app.use(express.static(path.join(__dirname, 'public')));

const auth = (...roles) => (req, res, next) => {
  const u = verify((req.headers.authorization || '').replace('Bearer ', '') || req.query.t);
  if (!u) return res.status(401).json({ error: 'Please sign in' });
  if (u.role !== 'student') { const db = load().users.find(x => x.username === u.username); // withdrawal takes effect immediately
    if (!db || db.suspended) return res.status(401).json({ error: 'Your access has been suspended or withdrawn' });
    if (['superadmin', 'admin'].includes(u.role) && !db.totp && process.env.REQUIRE_2FA !== 'false' && !req.path.startsWith('/api/2fa'))
      return res.status(403).json({ error: 'Set up two-factor authentication to continue', setup2fa: true }); } // required for administrators (section 13)
  if (u.role !== 'student') { const db = load().users.find(x => x.username === u.username), area = req.path.split('/')[2];
    if ((db.denied || []).some(k => k === area || k === area + ':' + (req.method === 'GET' ? 'read' : 'write'))) return res.status(403).json({ error: 'This area was switched off for your account' }); // per-permission switch
    if (roles.length) { const m = [u.role, ...(db.extraRoles || [])].find(r => roles.includes(r)); if (!m) return res.status(403).json({ error: 'Not allowed for your role' }); u.role = m; } } // a person can hold several roles
  else if (roles.length && !roles.includes(u.role)) return res.status(403).json({ error: 'Not allowed for your role' });
  u.ip = req.ip; req.user = u; next();
};
const myClasses = (d, u) => d.assignments.filter(a => a.teacher === u.username);
const attClasses = (d, u) => { const me = d.users.find(x => x.username === u.username) || {}; if (me.attendanceAll) return null; // null = every class
  return [...new Set([...myClasses(d, u).map(a => a.cls), ...d.classes.filter(c => c.homeroom === u.username).map(c => c.cls)])]; };
const mySchools = (d, u) => { if (u.role === 'superadmin') return null; const m = (d.users.find(x => x.username === u.username) || {}).schoolIds; return m && m.length ? m : [u.schoolId]; };
const today = () => new Date().toISOString().slice(0, 10);
const sch = (u, list) => u.role === 'superadmin' ? list : list.filter(x => x.schoolId === u.schoolId); // school data isolation
const streams = new Set(); // real-time notifications (Server-Sent Events)
const push = (to, text) => streams.forEach(c => { if (to === '*' || c.u.username === to || c.u.studentId === to) c.res.write(`data: ${JSON.stringify({ text })}\n\n`); });
// Email (SMTP via nodemailer) and SMS (HTTP provider) — configured with environment variables, see README
let mailer = null; try { if (process.env.SMTP_HOST) mailer = require('nodemailer').createTransport({ host: process.env.SMTP_HOST, port: +process.env.SMTP_PORT || 587,
  secure: process.env.SMTP_PORT === '465', auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } }); } catch { console.warn('Run npm install to enable email'); }
const sendEmail = (to, subject, text) => { if (!to) return; if (!mailer) return console.log(`[email to ${to}] ${subject}: ${text}`);
  mailer.sendMail({ from: process.env.MAIL_FROM || process.env.SMTP_USER, to, subject, text }).catch(e => console.error('Email failed:', e.message)); };
const sendSms = (to, text) => { if (!to || !process.env.SMS_URL) return;
  fetch(process.env.SMS_URL, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + (process.env.SMS_TOKEN || '') }, body: JSON.stringify({ to, message: text, sender: process.env.SMS_SENDER || 'JIITUU' }) })
    .catch(e => console.error('SMS failed:', e.message)); };
const notify = (d, to, text) => { d.notifications.unshift({ id: Date.now() + Math.random(), to, text, date: today() }); push(to, text);
  const u = d.users.find(x => x.username === to); if (u && u.notifyEmail !== false) sendEmail(u.email, 'JIITUU notification', text); if (u && u.notifySms) sendSms(u.phone, 'JIITUU: ' + text); };
const log = (d, u, action) => d.audit.unshift({ who: u.name, role: u.role, action, ip: u.ip, at: new Date().toISOString().slice(0, 16).replace('T', ' '), schoolId: u.schoolId });
const notifyAdmins = (d, schoolId, text) => d.users.filter(u => u.role === 'admin' && u.schoolId === schoolId).forEach(u => notify(d, u.username, text));
const parentsOf = (d, id) => d.users.filter(x => x.children?.includes(id)).map(x => x.username);
// Weighted assessment components per subject and semester; legacy single scores count only when no components exist
const subjScores = (s, c, sem = c.semester) => { const comp = {}, plain = {}, W = Object.fromEntries(c.components.map(x => [x.name, x.weight / 100]));
  s.marks.filter(m => (m.semester || 'Semester 1') === sem).forEach(m => m.comp ? comp[m.subject] = (comp[m.subject] || 0) + m.score * (W[m.comp] || 0) : plain[m.subject] = m.score);
  return { ...plain, ...comp }; };
const avgOf = (s, c, sem) => { const v = Object.values(subjScores(s, c, sem)); return v.length ? +(v.reduce((a, b) => a + b, 0) / v.length).toFixed(1) : 0; };
const yearAvg = (s, c) => { const v = c.semesters.map(x => avgOf(s, c, x)).filter(Boolean); return v.length ? +(v.reduce((a, b) => a + b, 0) / v.length).toFixed(1) : 0; };
const avg = s => avgOf(s, load().settings);
const ranking = (d, list, year, sem) => { const c = d.settings, r = list.map(s => ({ id: s.id, name: s.name, grade: s.grade, section: s.section, consent: s.consent,
    average: year ? yearAvg(s, c) : avgOf(s, c, sem), tie: subjScores(s, c, sem)[c.tieBreak] || 0 })).sort((a, b) => b.average - a.average || b.tie - a.tie);
  r.forEach((x, i) => x.rank = i && r[i - 1].average === x.average && r[i - 1].tie === x.tie ? r[i - 1].rank : i + 1); return r; }; // tie-break by chosen subject

app.post('/api/login', (req, res) => {
  const { username, password } = req.body, d = load(), key = String(username || '').toLowerCase();
  if (limited(req.ip, 'login', 20, 60e3)) return res.status(429).json({ error: 'Too many requests. Please wait a minute.' });
  const f = fails[key]; if (f && f.until > Date.now()) return res.status(429).json({ error: `Too many wrong attempts. Try again in ${Math.ceil((f.until - Date.now()) / 60e3)} minutes.` });
  const fail = (msg, extra) => { const n = ((fails[key] || {}).n || 0) + 1; fails[key] = { n, until: n >= 5 ? Date.now() + 15 * 60e3 : 0 };
    if (n === 5) { log(d, { name: String(username), role: '—', ip: req.ip }, 'Account locked for 15 minutes after 5 wrong attempts'); save(d); } return res.status(401).json({ error: msg, ...extra }); };
  let u = d.users.find(x => x.username === username && checkPw(password, x.password));
  const st = d.students.find(s => s.id === username && s.id === password); // students: ID number as user & password
  if (!u && st) u = { username: st.id, name: st.name, role: 'student', studentId: st.id, schoolId: st.schoolId };
  if (!u) return fail('Wrong username or password');
  if (u.suspended) return res.status(403).json({ error: 'Your account is suspended' });
  if (u.totp && !totpOk(u.totp, req.body.code || '')) return req.body.code ? fail('Wrong authenticator code', { need2fa: true }) : res.status(401).json({ need2fa: true, error: 'Enter your 6-digit authenticator code' });
  delete fails[key];
  const { password: _, totp: __, totpPending: ___, loc: ____, ...safe } = u; res.json({ token: sign(safe), user: { ...safe, has2fa: !!u.totp } });
});

app.get('/api/stats', auth(), (req, res) => {
  const d = load();
  res.json({ students: d.students.length, pending: d.permissions.filter(p => p.status === 'Pending').length,
    books: d.library.filter(b => b.status === 'Published').length, attendance: 94 });
});

app.get('/api/students', auth(), (req, res) => {
  const d = load(), u = req.user;
  let list = sch(u, d.students);
  if (u.role === 'student') list = list.filter(s => s.id === u.studentId);
  if (u.role === 'teacher') { const c = req.query.for === 'attendance' ? attClasses(d, u) : myClasses(d, u).map(a => a.cls); if (c) list = list.filter(s => c.includes(s.grade + s.section)); }
  if (req.query.for === 'attendance') return res.json(list.map(s => ({ id: s.id, name: s.name, grade: s.grade, section: s.section }))); // no marks exposed
  if (u.role === 'parent') list = list.filter(s => u.children.includes(s.id));
  res.json(list.map(s => ({ ...s, photoPending: s.photoPending ? { at: s.photoPending.at } : undefined, average: avg(s) })));
});
app.post('/api/students', auth('superadmin', 'admin'), (req, res) => {
  const d = load(), { name, grade, section } = req.body;
  if (!name || !grade) return res.status(400).json({ error: 'Name and grade are required' });
  const s = { schoolId: req.user.schoolId || req.body.schoolId || 'S1', id: 'JT-' + (1000 + d.students.length + 1), name, grade, section: section || 'A', status: 'Active',
    qr: crypto.randomBytes(8).toString('hex'), marks: [] };
  d.students.push(s); log(d, req.user, 'Registered student ' + s.name); save(d); res.json(s);
});

app.get('/api/top3', auth(), (req, res) => {
  const d = load(); res.json(ranking(d, sch(req.user, d.students).filter(s => (!req.query.grade || s.grade === req.query.grade) && (!req.query.section || s.section === req.query.section))).filter(x => x.consent).slice(0, 3));
});

app.get('/api/permissions', auth(), (req, res) => {
  const d = load(), u = req.user;
  const lim = Date.now() - d.settings.responseDays * 864e5;
  res.json((['admin', 'superadmin'].includes(u.role) ? sch(u, d.permissions) : d.permissions.filter(p => p.by === u.username)).map(p => ({ ...p, overdue: ['Pending', 'Under Review'].includes(p.status) && new Date(p.date) < lim })));
});
app.post('/api/permissions', auth('student', 'parent'), (req, res) => {
  const d = load(), { category, details } = req.body;
  if (!details) return res.status(400).json({ error: 'Please describe your request' });
  const p = { schoolId: req.user.schoolId, id: Date.now(), by: req.user.username, name: req.user.name, category, details, status: 'Pending', date: new Date().toISOString().slice(0, 10) };
  try { if (req.body.file) p.file = saveFile(req.body.file, req.body.fileName, ['application/pdf', 'image/png', 'image/jpeg']); } catch (e) { return res.status(400).json({ error: e.message }); }
  d.permissions.unshift(p); notifyAdmins(d, p.schoolId, `New ${p.category} permission from ${p.name}`); save(d); res.json(p);
});
app.patch('/api/permissions/:id', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), p = d.permissions.find(x => x.id == req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found' });
  p.status = req.body.status; if (req.body.comment) p.comment = req.body.comment;
  if (p.status === 'Approved' && ['Absence', 'Medical'].includes(p.category)) { const sid = p.by.startsWith('JT-') ? p.by : (d.users.find(x => x.username === p.by)?.children || [])[0];
    if (sid) { d.attendance = d.attendance.filter(a => !(a.studentId === sid && a.date === p.date)); d.attendance.push({ studentId: sid, date: p.date, status: 'Excused' }); } }
  notify(d, p.by, 'Your ' + p.category + ' permission was ' + p.status.toLowerCase());
  log(d, req.user, p.status + ' permission #' + p.id); save(d); res.json(p);
});

app.get('/api/library', auth(), (req, res) => { const d = load(), u = req.user, ms = mySchools(d, u), staff = ['admin', 'superadmin', 'librarian'].includes(u.role);
  res.json(d.library.filter(b => !ms || b.schoolId === '*' || ms.includes(b.schoolId)).filter(b => staff || b.status === 'Published')); });
const libSchool = (d, req) => { const ms = mySchools(d, req.user), w = req.body.schoolId; return !ms ? (w || '*') : ms.includes(w) ? w : ms[0]; };
const owns = (d, u, b) => { const ms = mySchools(d, u); return !ms || ms.includes(b.schoolId); };

app.post('/api/library', auth('admin', 'superadmin', 'librarian'), (req, res) => {
  const d = load(), { title, author, category, description, file, fileName, downloadAllowed } = req.body;
  if (!title) return res.status(400).json({ error: 'Title is required' });
  let fileUrl = null;
  if (file) { // validate type and size before saving
    const m = /^data:application\/pdf;base64,(.+)$/.exec(file); if (!m) return res.status(400).json({ error: 'Only PDF files are allowed' });
    const buf = Buffer.from(m[1], 'base64'); if (buf.length > 20e6) return res.status(400).json({ error: 'File is larger than 20 MB' });
    try { checkContent(buf, 'application/pdf'); } catch (e) { return res.status(400).json({ error: e.message }); }
    const name = Date.now() + '-' + String(fileName || 'book.pdf').replace(/[^\w.-]/g, '_'); fs.writeFileSync(path.join(__dirname, 'uploads', name), buf); fileUrl = '/files/' + name; }
  const b = { schoolId: libSchool(d, req), id: Date.now(), title, author, category, description, fileUrl, downloadAllowed: downloadAllowed !== false, status: req.body.publish === false ? 'Draft' : 'Published', cover: (() => { const m = /^data:image\/(png|jpeg);base64,(.+)$/.exec(req.body.cover || ''); if (!m) return null;
    const buf = Buffer.from(m[2], 'base64'); if (buf.length > 2e6) return null; const n = 'cover-' + Date.now() + '.' + (m[1] === 'png' ? 'png' : 'jpg'); fs.writeFileSync(path.join(__dirname, 'uploads', n), buf); return '/files/' + n; })(), uploadedBy: req.user.name, date: new Date().toISOString().slice(0, 10) };
  d.library.unshift(b); save(d); res.json(b);
});

app.get('/api/announcements', auth(), (req, res) => res.json(load().announcements));
app.get('/api/verify/:qr', auth('admin', 'superadmin', 'teacher'), (req, res) => {
  const s = load().students.find(x => x.qr === req.params.qr && x.status === 'Active');
  res.json(s ? { valid: true, name: s.name, grade: s.grade, school: (load().schools.find(x => x.id === s.schoolId) || {}).name, photo: !!s.photo, id: s.id } : { valid: false });
});

// students & parents see only their own / linked records
const mine = (u, id) => !['student', 'parent'].includes(u.role) || (u.role === 'student' ? u.studentId === id : u.children.includes(id));
const nameOf = (d, id) => (d.students.find(s => s.id === id) || {}).name;

app.get('/api/attendance', auth(), (req, res) => {
  const d = load(); res.json(d.attendance.filter(a => mine(req.user, a.studentId)).map(a => ({ ...a, name: nameOf(d, a.studentId) })).reverse());
});
app.post('/api/attendance', auth('teacher', 'admin', 'superadmin'), (req, res) => {
  const d = load(), date = new Date().toISOString().slice(0, 10);
  (req.body.records || []).filter(r => req.user.role !== 'teacher' || (ac => ac === null || ac.includes((d.students.find(x => x.id === r.studentId) || {}).grade + (d.students.find(x => x.id === r.studentId) || {}).section))(attClasses(d, req.user))).forEach(r => { const per = req.body.period === undefined || req.body.period === '' ? null : Number(req.body.period);
    d.attendance = d.attendance.filter(a => !(a.studentId === r.studentId && a.date === date && (a.period ?? null) === per)); d.attendance.push({ studentId: r.studentId, date, period: per, status: r.status });
    if (r.status === 'Absent') parentsOf(d, r.studentId).forEach(pu => notify(d, pu, nameOf(d, r.studentId) + ' was absent on ' + date)); });
  save(d); res.json({ ok: true, date });
});

app.get('/api/fees', auth('admin', 'superadmin', 'student', 'parent'), (req, res) => {
  const d = load(); res.json(d.fees.filter(f => mine(req.user, f.studentId)).map(f => ({ ...f, name: nameOf(d, f.studentId), overdue: !f.paid && f.due < today() })));
});
app.post('/api/fees/:id/pay', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), f = d.fees.find(x => x.id == req.params.id);
  if (!f) return res.status(404).json({ error: 'Not found' });
  f.paid = true; f.paidDate = today(); f.receipt = 'RC-2026-' + String(d.fees.filter(x => x.receipt).length + 1).padStart(3, '0'); save(d); res.json(f);
});

app.get('/api/timetable', auth(), (req, res) => {
  const d = load(), u = req.user, own = d.students.find(s => s.id === (u.studentId || (u.children || [])[0]));
  const cls = req.query.cls || (own ? own.grade + own.section : '10A');
  res.json({ cls, periods: d.timetable.periods, days: Object.keys(d.timetable.days), slots: u.role === 'teacher' && !req.query.cls ? d.slots.filter(x => x.teacher === u.name) : d.slots.filter(x => x.cls === cls), teacherView: u.role === 'teacher' && !req.query.cls });
});
app.post('/api/slots', auth('admin', 'superadmin'), (req, res) => { // conflict detection: a teacher or room cannot be used twice in one period
  const d = load(), { cls, day, period, subject, teacher, room } = req.body, p = Number(period);
  const clash = d.slots.find(x => x.day === day && x.period === p && x.cls !== cls && ((teacher && x.teacher === teacher) || (room && x.room === room)));
  if (clash) return res.status(409).json({ error: `Conflict: ${clash.teacher === teacher ? teacher : 'room ' + room} is already in ${clash.cls} at that time` });
  d.slots = d.slots.filter(x => !(x.cls === cls && x.day === day && x.period === p)); d.slots.push({ id: Date.now(), cls, day, period: p, subject, teacher, room });
  log(d, req.user, `Timetable ${cls} ${day} P${p + 1}: ${subject}`); push('*', `Timetable for ${cls} was updated`); save(d); res.json({ ok: true });
});

const card = (d, u, id, sem0) => { const c = d.settings, sem = c.semesters.includes(sem0) ? sem0 : c.semester, s = d.students.find(x => x.id === id); if (!s) return null;
  const ranked = ranking(d, sch(u, d.students), false, sem), att = d.attendance.filter(x => x.studentId === s.id);
  return { ...s, scores: subjScores(s, c, sem), semester: sem, year: c.academicYear, school: c.school.name, average: avgOf(s, c, sem), rank: (ranked.find(r => r.id === s.id) || {}).rank, of: ranked.length,
    present: att.filter(x => x.status !== 'Absent').length, days: att.length, history: c.semesters.map(x => ({ semester: x, average: avgOf(s, c, x) })) }; };
app.get('/api/reportcard/:id', auth(), (req, res) => { if (!mine(req.user, req.params.id)) return res.status(403).json({ error: 'Not allowed' });
  const r = card(load(), req.user, req.params.id, req.query.semester); r ? res.json(r) : res.status(404).json({ error: 'Not found' }); });
// Server-generated report card PDF (plain Latin text, no extra packages)
const makePdf = (title, rows) => { const e = t => String(t).replace(/[^\x20-\x7E]/g, '?').replace(/([\\()])/g, '\\$1'), per = 50, pages = [];
  for (let i = 0; i < rows.length || !pages.length; i += per) pages.push(rows.slice(i, i + per));
  const objs = ['<</Type/Catalog/Pages 2 0 R>>', `<</Type/Pages/Kids[${pages.map((_, i) => (5 + i * 2) + ' 0 R').join(' ')}]/Count ${pages.length}>>`, '<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold>>', '<</Type/Font/Subtype/Type1/BaseFont/Courier>>'];
  pages.forEach((pg, n) => { let y = 800, c = `BT /F1 15 Tf 50 ${y} Td (${e(title)}${pages.length > 1 ? ` - page ${n + 1}/${pages.length}` : ''}) Tj ET\n`; y -= 14;
    pg.forEach(r => { y -= 14; const bold = String(r).startsWith('**'); c += `BT /${bold ? 'F1 11' : 'F2 9.5'} Tf 50 ${y} Td (${e(bold ? r.slice(2) : r)}) Tj ET\n`; });
    objs.push(`<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents ${6 + n * 2} 0 R/Resources<</Font<</F1 3 0 R/F2 4 0 R>>>>>>`, `<</Length ${Buffer.byteLength(c)}>>\nstream\n${c}endstream`); });
  let out = '%PDF-1.4\n'; const off = objs.map((o, i) => { const at = Buffer.byteLength(out); out += `${i + 1} 0 obj\n${o}\nendobj\n`; return at; }), x = Buffer.byteLength(out);
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + off.map(o => String(o).padStart(10, '0') + ' 00000 n \n').join('') + `trailer\n<</Size ${objs.length + 1}/Root 1 0 R>>\nstartxref\n${x}\n%%EOF`; return Buffer.from(out, 'latin1'); };
app.get('/api/reportcard/:id/pdf', auth(), (req, res) => { if (!mine(req.user, req.params.id)) return res.status(403).json({ error: 'Not allowed' });
  const r = card(load(), req.user, req.params.id, req.query.semester); if (!r) return res.status(404).json({ error: 'Not found' });
  const rows = [`${r.school}`, `Academic year ${r.year} - ${r.semester}`, '', `Student: ${r.name} (${r.id})`, `Grade ${r.grade}${r.section}`, '', 'Subject                         Score',
    ...Object.entries(r.scores).map(([k, v]) => k.padEnd(32, ' ') + (+v.toFixed(1))), '', `Average: ${r.average}     Rank: ${r.rank} of ${r.of}`, `Days present: ${r.present} / ${r.days}`, '', 'Class teacher: ______________    Director: ______________'];
  res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="report-card-${r.id}.pdf"` }); res.send(makePdf('JIITUU Report Card', rows)); });


// Super admin: schools and staff accounts
app.get('/api/schools', auth(), (req, res) => res.json(load().schools));
app.post('/api/schools', auth('superadmin'), (req, res) => {
  const d = load(); if (!req.body.name) return res.status(400).json({ error: 'School name is required' });
  const sc = { id: 'S' + (d.schools.length + 1), name: req.body.name, city: req.body.city || '', maxAdmins: Number(req.body.maxAdmins) || 3, lat: Number(req.body.lat) || null, lng: Number(req.body.lng) || null };
  d.schools.push(sc); log(d, req.user, 'Registered school ' + sc.name); save(d); res.json(sc);
});
app.get('/api/users', auth('superadmin'), (req, res) => res.json(load().users.map(({ password, totp, totpPending, ...u }) => u)));
app.post('/api/users', auth('superadmin', 'admin'), (req, res) => {
  const d = load(), { name, username, password, role, email, phone } = req.body, schoolId = req.user.role === 'admin' ? req.user.schoolId : req.body.schoolId;
  if (req.user.role === 'admin' && role !== 'parent') return res.status(403).json({ error: 'School administrators can create parent accounts only' });
  if (role === 'admin') { if (req.user.role !== 'superadmin') return res.status(403).json({ error: 'Only the Super Administrator registers school administrators' });
    const sc = d.schools.find(x => x.id === schoolId); if (!sc) return res.status(400).json({ error: 'Choose a school' });
    if (d.users.filter(x => x.role === 'admin' && x.schoolId === schoolId).length >= (sc.maxAdmins || 3)) return res.status(400).json({ error: `${sc.name} already has the maximum of ${sc.maxAdmins || 3} school administrators` }); }
  if (!name || !username || !password) return res.status(400).json({ error: 'Name, username and password are required' });
  if (d.users.some(u => u.username === username)) return res.status(400).json({ error: 'Username already exists' });
  d.users.push({ name, username, email, phone, notifySms: !!phone, password: hash(password), role, schoolId, ...(role === 'parent' ? { children: [] } : {}) });
  log(d, req.user, 'Created ' + role + ' account ' + username); save(d); res.json({ ok: true });
});

// Marks entry with locking and audit
app.get('/api/settings', auth(), (req, res) => res.json(load().settings));
app.post('/api/settings/lock', auth('admin', 'superadmin'), (req, res) => {
  const d = load(); d.settings.marksLocked = !d.settings.marksLocked;
  log(d, req.user, d.settings.marksLocked ? 'Locked marks' : 'Unlocked marks'); save(d); res.json(d.settings);
});
app.post('/api/marks', auth('teacher', 'admin', 'superadmin'), (req, res) => {
  const d = load(), r = applyMark(d, req.user, req.body);
  if (r.error) return res.status(r.code || 400).json({ error: r.error });
  if (r.pending) { notifyAdmins(d, r.schoolId, 'Mark change waiting for your approval: ' + r.label); log(d, req.user, 'Requested mark change ' + r.label); save(d); return res.json({ pending: true }); }
  log(d, req.user, `${req.body.subject} ${req.body.comp} for ${r.s.name}: ${r.old ?? '—'} → ${r.n}`);
  parentsOf(d, r.s.id).concat(r.s.id).forEach(to => notify(d, to, `New ${req.body.subject} mark for ${r.s.name}: ${r.n}`)); save(d); res.json({ ok: true });
});

app.get('/api/audit', auth('admin', 'superadmin'), (req, res) => res.json(sch(req.user, load().audit).slice(0, 100)));

// Document verification and general services
app.get('/api/requests', auth(), (req, res) => {
  const d = load(), u = req.user;
  res.json(['admin', 'superadmin'].includes(u.role) ? sch(u, d.requests) : d.requests.filter(r => r.by === u.username));
});
app.post('/api/requests', auth('student', 'parent'), (req, res) => {
  const d = load(), { kind, type, note } = req.body; if (!type) return res.status(400).json({ error: 'Please name the document or service' });
  let file = null; try { if (req.body.file) file = saveFile(req.body.file, req.body.fileName, ['application/pdf', 'image/png', 'image/jpeg']); } catch (e) { return res.status(400).json({ error: e.message }); }
  const r = { id: Date.now(), schoolId: req.user.schoolId || 'S1', by: req.user.username, name: req.user.name, kind, type, note, file, status: kind === 'Document verification' ? 'Submitted' : 'Pending', date: today() };
  d.requests.unshift(r); notifyAdmins(d, r.schoolId, `New ${r.kind} request from ${r.name}`); save(d); res.json(r);
});
app.patch('/api/requests/:id', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), r = d.requests.find(x => x.id == req.params.id); if (!r) return res.status(404).json({ error: 'Not found' });
  if (r.kind === 'Student registration' && req.body.status === 'Verified' && !r.studentId) { const [g, sec] = String(r.note || '').split(/[ ,/]+/).filter(Boolean);
    const st = { schoolId: r.schoolId, id: 'JT-' + (1000 + d.students.length + 1), name: r.type, grade: g || '1', section: (sec || 'A').toUpperCase(), status: 'Active', qr: crypto.randomBytes(8).toString('hex'), marks: [], consent: true };
    d.students.push(st); r.studentId = st.id; const par = d.users.find(x => x.username === r.by && x.role === 'parent'); if (par) par.children = [...(par.children || []), st.id]; }
  r.status = req.body.status; r.reason = req.body.reason || ''; notify(d, r.by, `${r.type}: ${r.status}${r.reason ? ' — ' + r.reason : ''}`); log(d, req.user, `${r.status} request ${r.type}`); save(d); res.json(r);
});

app.get('/api/notifications', auth(), (req, res) => res.json(load().notifications.filter(n => n.to === req.user.username || n.to === req.user.studentId).slice(0, 50)));

// Bulk import from Excel (rows parsed in the browser)
app.post('/api/students/bulk', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), rows = (req.body.rows || []).filter(r => r.name && r.grade); let n = 0;
  rows.forEach(r => { d.students.push({ schoolId: req.user.schoolId || 'S1', id: 'JT-' + (1000 + d.students.length + 1), name: String(r.name), grade: String(r.grade),
    section: String(r.section || 'A'), status: 'Active', qr: crypto.randomBytes(8).toString('hex'), marks: [] }); n++; });
  log(d, req.user, 'Imported ' + n + ' students from Excel'); save(d); res.json({ imported: n, skipped: (req.body.rows || []).length - n });
});

// Reports and analytics
app.get('/api/reports', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), st = sch(req.user, d.students), ids = st.map(s => s.id), grades = [...new Set(st.map(s => s.grade))].sort();
  const att = d.attendance.filter(a => ids.includes(a.studentId)), fees = d.fees.filter(f => ids.includes(f.studentId));
  res.json({
    byGrade: grades.map(g => { const gs = st.filter(s => s.grade === g), av = gs.map(avg).filter(Boolean);
      const ga = att.filter(a => gs.some(s => s.id === a.studentId));
      return { grade: g, students: gs.length, average: av.length ? +(av.reduce((a, b) => a + b, 0) / av.length).toFixed(1) : 0,
        attendance: ga.length ? Math.round(ga.filter(a => a.status !== 'Absent').length / ga.length * 100) : 0 }; }),
    fees: { collected: fees.filter(f => f.paid).reduce((a, f) => a + f.amount, 0), outstanding: fees.filter(f => !f.paid).reduce((a, f) => a + f.amount, 0) },
    permissions: ['Pending', 'Approved', 'Rejected', 'Additional Information Required'].map(k => ({ status: k, count: sch(req.user, d.permissions).filter(p => p.status === k).length })),
    totals: { students: st.length, teachers: sch(req.user, d.users).filter(u => u.role === 'teacher').length, parents: sch(req.user, d.users).filter(u => u.role === 'parent').length,
      idCards: st.filter(s => s.status === 'Active').length, overdueFees: fees.filter(f => !f.paid && f.due < today()).length },
    bySection: [...new Set(st.map(s => s.grade + s.section))].sort().map(k => ({ class: k, students: st.filter(s => s.grade + s.section === k).length })),
    bySchool: d.schools.filter(x => req.user.role === 'superadmin' || x.id === req.user.schoolId).map(x => ({ school: x.name, students: d.students.filter(s => s.schoolId === x.id).length })),
    bySubject: d.settings.subjects.map(sub => { const v = st.map(s => subjScores(s, d.settings)[sub]).filter(x => x !== undefined);
      return { subject: sub, students: v.length, average: v.length ? +(v.reduce((a, b) => a + b, 0) / v.length).toFixed(1) : 0 }; }).filter(x => x.students),
    attendance: ['Present', 'Absent', 'Late', 'Excused'].map(k => ({ status: k, count: att.filter(a => a.status === k).length })),
    documents: ['Submitted', 'Under Review', 'Verified', 'Rejected', 'Resubmission Required'].map(k => ({ status: k, count: sch(req.user, d.requests).filter(r => r.status === k).length })),
    library: [...new Set(d.library.map(b => b.category))].map(c => ({ category: c, resources: d.library.filter(b => b.category === c).length, downloads: d.library.filter(b => b.category === c).reduce((a, b) => a + (b.downloads || 0), 0) })),
    topStudents: ranking(d, st).slice(0, 10).map(({ rank, name, grade, section, average }) => ({ rank, name, class: grade + section, average })),
    activity: Object.entries(sch(req.user, d.audit).reduce((m, a) => (m[a.who] = (m[a.who] || 0) + 1, m), {})).map(([user, actions]) => ({ user, actions }))
  });
});

const canOpen = (d, u, f) => { const r = d.requests.find(x => x.file === f) || d.permissions.find(x => x.file === f);
  return r && (r.by === u.username || (u.role === 'parent' && u.children.includes(r.by)) || u.role === 'superadmin' || (u.role === 'admin' && u.schoolId === r.schoolId)); };
app.get('/api/filelink/:f', auth(), (req, res) => { const f = path.basename(req.params.f); if (!canOpen(load(), req.user, f)) return res.status(403).json({ error: 'Not allowed' });
  const exp = Date.now() + 10 * 60e3; res.json({ url: `/api/files/${f}?exp=${exp}&sig=${hm(f + exp)}` }); }); // link works for 10 minutes only
app.get('/api/files/:f', (req, res) => { const f = path.basename(req.params.f);
  if (!(req.query.exp > Date.now() && hm(f + req.query.exp) === req.query.sig)) return res.status(403).json({ error: 'Link expired. Open the file again from the app.' });
  res.sendFile(path.join(PRIV, f)); });

// Delegation of authority: suspend, restore, withdraw; the last super admin is protected
app.patch('/api/users/:username', auth('superadmin'), (req, res) => {
  const d = load(), t = d.users.find(x => x.username === req.params.username); if (!t) return res.status(404).json({ error: 'Not found' });
  const supers = d.users.filter(x => x.role === 'superadmin' && !x.suspended);
  if (t.role === 'superadmin' && supers.length <= 1 && !['restore', 'access', 'reset2fa'].includes(req.body.action)) return res.status(400).json({ error: 'The last active Super Administrator cannot be suspended or removed' });
  if (req.body.action === 'access') { t.extraRoles = (req.body.extraRoles || []).filter(r => ['admin', 'teacher', 'librarian', 'parent'].includes(r) && r !== t.role); t.denied = req.body.denied || []; t.schoolIds = (req.body.schoolIds || []).filter(id => d.schools.some(x => x.id === id)); }
    else if (req.body.action === 'reset2fa') { delete t.totp; delete t.totpPending; }
  else if (req.body.action === 'withdraw') d.users = d.users.filter(x => x !== t); else t.suspended = req.body.action === 'suspend';
  log(d, req.user, `${req.body.action} authority of ${t.username}`); save(d); res.json({ ok: true });
});

// Two-factor authentication (TOTP, works with Google Authenticator)
app.post('/api/2fa/setup', auth(), (req, res) => {
  const d = load(), u = d.users.find(x => x.username === req.user.username); if (!u) return res.status(400).json({ error: 'Not available for this account' });
  u.totpPending = b32enc(crypto.randomBytes(20)); save(d);
  res.json({ secret: u.totpPending, url: `otpauth://totp/JIITUU:${u.username}?secret=${u.totpPending}&issuer=JIITUU` });
});
app.post('/api/2fa/enable', auth(), (req, res) => {
  const d = load(), u = d.users.find(x => x.username === req.user.username);
  if (!u?.totpPending || !totpOk(u.totpPending, req.body.code)) return res.status(400).json({ error: 'Wrong code, try again' });
  u.totp = u.totpPending; delete u.totpPending; log(d, req.user, 'Enabled two-factor authentication'); save(d); res.json({ ok: true });
});

app.get('/api/stream', auth(), (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' }); res.flushHeaders();
  const c = { res, u: req.user }; streams.add(c); req.on('close', () => streams.delete(c));
});

// Settings: school profile, academic year, semesters, grading components, tie-break, structure
app.put('/api/settings', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), b = req.body, keys = ['school', 'academicYear', 'semesters', 'semester', 'components', 'tieBreak', 'grades', 'sections', 'departments', 'subjects', 'responseDays', 'libraryCategories', 'attendanceMode', 'retention', 'permissionCategories'];
  if (b.components && b.components.reduce((a, c) => a + Number(c.weight), 0) !== 100) return res.status(400).json({ error: 'Component weights must add up to 100' });
  keys.forEach(k => { if (b[k] !== undefined) d.settings[k] = b[k]; }); log(d, req.user, 'Updated settings'); save(d); res.json(d.settings);
});

app.post('/api/announcements', auth('admin', 'superadmin'), (req, res) => {
  const d = load(); if (!req.body.title) return res.status(400).json({ error: 'Title is required' });
  d.announcements.unshift({ title: req.body.title, date: today() }); push('*', '📢 ' + req.body.title); log(d, req.user, 'Announcement: ' + req.body.title); save(d); res.json({ ok: true });
});

// Parents and guardian links; consent for publication
app.get('/api/parents', auth('admin', 'superadmin'), (req, res) => { const d = load();
  res.json(sch(req.user, d.users).filter(u => u.role === 'parent').map(u => ({ name: u.name, username: u.username, children: (u.children || []).map(id => ({ id, name: nameOf(d, id) })) }))); });
app.post('/api/parents/link', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), p = d.users.find(u => u.username === req.body.username && u.role === 'parent'), s = sch(req.user, d.students).find(x => x.id === req.body.studentId);
  if (!p || !s) return res.status(404).json({ error: 'Parent or student not found' });
  p.children = [...new Set([...(p.children || []), s.id])]; log(d, req.user, `Linked ${p.username} to ${s.name}`); save(d); res.json({ ok: true });
});
app.post('/api/consent/:id', auth('parent', 'admin', 'superadmin'), (req, res) => {
  const d = load(), s = d.students.find(x => x.id === req.params.id); if (!s || !mine(req.user, s.id)) return res.status(403).json({ error: 'Not allowed' });
  s.consent = !!req.body.consent; log(d, req.user, `Consent for ${s.name}: ${s.consent ? 'given' : 'withdrawn'}`); save(d); res.json({ ok: true });
});

// Celebrations: admin creates, approves, then it is published and kept as history
app.get('/api/celebrations', auth(), (req, res) => { const d = load(), u = req.user;
  res.json(sch(u, d.celebrations).filter(c => c.approved || ['admin', 'superadmin'].includes(u.role))); });
app.post('/api/celebrations', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), year = req.body.kind === 'Student of the Year', top = ranking(d, sch(req.user, d.students), year).filter(x => x.consent).slice(0, year ? 1 : 3);
  const c = { id: Date.now(), schoolId: req.user.schoolId || 'S1', kind: req.body.kind, period: year ? d.settings.academicYear : d.settings.semester + ' ' + d.settings.academicYear, top, approved: false, date: today() };
  d.celebrations.unshift(c); log(d, req.user, 'Prepared celebration: ' + c.kind); save(d); res.json(c);
});
app.post('/api/celebrations/:id/approve', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), c = d.celebrations.find(x => x.id == req.params.id); if (!c) return res.status(404).json({ error: 'Not found' });
  c.approved = true; c.top.forEach(t => { notify(d, t.id, `Congratulations! ${c.kind}, rank ${t.rank}`); parentsOf(d, t.id).forEach(p => notify(d, p, `${t.name}: ${c.kind}, rank ${t.rank}`)); });
  log(d, req.user, 'Published celebration: ' + c.kind); save(d); res.json(c);
});

// Library download statistics
app.get('/api/library/:id/file', auth(), (req, res) => { const d = load(), b = d.library.find(x => x.id == req.params.id);
  if (!b || !b.fileUrl || (b.status !== 'Published' && !['admin', 'superadmin', 'librarian'].includes(req.user.role))) return res.status(404).json({ error: 'Not found' });
  if (req.query.download) { if (!b.downloadAllowed) return res.status(403).json({ error: 'Download is not allowed for this resource' }); b.downloads = (b.downloads || 0) + 1; save(d); }
  res.redirect(b.fileUrl); });

// Password recovery by email
const resets = {};
app.post('/api/forgot', (req, res) => {
  if (limited(req.ip, 'forgot', 5, 10 * 60e3)) return res.status(429).json({ error: 'Too many requests. Try again later.' });
  const d = load(), u = d.users.find(x => x.username === req.body.username);
  if (u && u.email) { const t = crypto.randomBytes(24).toString('hex'); resets[crypto.createHash('sha256').update(t).digest('hex')] = { user: u.username, exp: Date.now() + 30 * 60e3 };
    sendEmail(u.email, 'Reset your JIITUU password', `Open this link within 30 minutes: ${process.env.BASE_URL || 'http://localhost:3000'}/#reset=${t}`); }
  res.json({ ok: true, message: 'If the account has an email address, a reset link has been sent.' }); // same answer either way
});
app.post('/api/reset', (req, res) => {
  const k = crypto.createHash('sha256').update(String(req.body.token)).digest('hex'), r = resets[k];
  if (!r || r.exp < Date.now()) return res.status(400).json({ error: 'This link is invalid or expired' });
  if (String(req.body.password || '').length < 8) return res.status(400).json({ error: 'Use at least 8 characters' });
  const d = load(), u = d.users.find(x => x.username === r.user); u.password = hash(req.body.password); delete resets[k];
  log(d, { name: u.name, role: u.role, schoolId: u.schoolId }, 'Reset password by email'); save(d); res.json({ ok: true });
});
app.put('/api/profile', auth(), (req, res) => { const d = load(), u = d.users.find(x => x.username === req.user.username); if (!u) return res.status(400).json({ error: 'Not available' });
  ['email', 'phone'].forEach(k => { if (req.body[k] !== undefined) u[k] = req.body[k]; }); u.notifyEmail = !!req.body.notifyEmail; u.notifySms = !!req.body.notifySms; save(d); res.json({ ok: true }); });

// Automatic daily backups (kept 14 days) and restore by Super Admin
const BK = path.join(__dirname, 'backups'); fs.mkdirSync(BK, { recursive: true });
const backup = () => { const f = 'data-' + new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-') + '.json'; fs.writeFileSync(path.join(BK, f), JSON.stringify(load()));
  fs.readdirSync(BK).sort().reverse().slice(14).forEach(x => fs.unlinkSync(path.join(BK, x))); return f; };
backup(); setInterval(backup, 24 * 3600e3);
const purge = () => { const d = load(), c = d.settings.retention, cut = n => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10); // data retention
  d.audit = d.audit.filter(a => a.at.slice(0, 10) >= cut(c.audit)); d.notifications = d.notifications.filter(n => n.date >= cut(c.notifications)); save(d); };
purge(); setInterval(purge, 24 * 3600e3);
app.get('/api/backups', auth('superadmin'), (req, res) => res.json(fs.readdirSync(BK).sort().reverse()));
app.post('/api/backups', auth('superadmin'), (req, res) => { const f = backup(); const d = load(); log(d, req.user, 'Created backup ' + f); save(d); res.json({ file: f }); });
app.post('/api/backups/:f/restore', auth('superadmin'), (req, res) => { const f = path.join(BK, path.basename(req.params.f));
  if (!fs.existsSync(f)) return res.status(404).json({ error: 'Backup not found' }); const snap = JSON.parse(fs.readFileSync(f)); backup(); save(snap);
  const d = load(); log(d, req.user, 'Restored backup ' + req.params.f); save(d); res.json({ ok: true }); });

// Teacher assignments to classes and subjects
app.get('/api/assignments', auth('admin', 'superadmin', 'teacher'), (req, res) => { const d = load(), u = req.user;
  res.json({ list: u.role === 'teacher' ? myClasses(d, u) : d.assignments.filter(a => sch(u, d.users).some(t => t.username === a.teacher)), teachers: sch(u, d.users).filter(t => t.role === 'teacher').map(t => ({ username: t.username, name: t.name })) }); });
app.post('/api/assignments', auth('admin', 'superadmin'), (req, res) => { const d = load(), { teacher, cls, subject } = req.body;
  if (!sch(req.user, d.users).some(t => t.username === teacher && t.role === 'teacher')) return res.status(400).json({ error: 'Teacher not found' });
  if (d.assignments.some(a => a.cls === cls && a.subject === subject)) return res.status(409).json({ error: `${subject} in ${cls} is already assigned` });
  d.assignments.push({ teacher, cls, subject }); log(d, req.user, `Assigned ${teacher} to ${cls} ${subject}`); save(d); res.json({ ok: true }); });
app.delete('/api/assignments', auth('admin', 'superadmin'), (req, res) => { const d = load(), { cls, subject } = req.body;
  d.assignments = d.assignments.filter(a => !(a.cls === cls && a.subject === subject)); log(d, req.user, `Removed assignment ${cls} ${subject}`); save(d); res.json({ ok: true }); });

// Edit student, status, photo, ID reissue
app.patch('/api/students/:id', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), s = sch(req.user, d.students).find(x => x.id === req.params.id); if (!s) return res.status(404).json({ error: 'Not found' });
  ['name', 'grade', 'section'].forEach(k => { if (req.body[k]) s[k] = req.body[k]; });
  if (['Active', 'Transferred', 'Graduated', 'Suspended'].includes(req.body.status)) s.status = req.body.status; // non-active IDs verify as invalid
  try { if (req.body.photo) s.photo = saveFile(req.body.photo, s.id + '.jpg', ['image/png', 'image/jpeg']); } catch (e) { return res.status(400).json({ error: e.message }); }
  log(d, req.user, `Updated student ${s.name} (${s.status})`); save(d); res.json(s);
});
app.post('/api/students/:id/reissue', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), s = sch(req.user, d.students).find(x => x.id === req.params.id); if (!s) return res.status(404).json({ error: 'Not found' });
  s.qr = crypto.randomBytes(8).toString('hex'); log(d, req.user, `Reissued ID card for ${s.name} (old QR revoked)`); save(d); res.json({ ok: true });
});
app.get('/api/photolink/:id', auth(), (req, res) => { const d = load(), u = req.user, s = sch(u, d.students).find(x => x.id === req.params.id), pend = req.query.pending === '1';
  if (!s || !mine(u, s.id) || (pend ? !s.photoPending || !['admin', 'superadmin', 'student', 'parent'].includes(u.role) : !s.photo)) return res.status(404).json({ error: 'No photo' });
  const exp = Date.now() + 10 * 60e3; res.json({ url: `/api/photo/${s.id}?exp=${exp}&sig=${hm('photo' + s.id + exp + (pend ? 'p' : ''))}${pend ? '&p=1' : ''}` }); });
app.get('/api/photo/:id', (req, res) => { const s = load().students.find(x => x.id === req.params.id), pend = req.query.p === '1', f = s && (pend ? s.photoPending && s.photoPending.file : s.photo);
  if (!f || !(req.query.exp > Date.now() && hm('photo' + s.id + req.query.exp + (pend ? 'p' : '')) === req.query.sig)) return res.status(403).end(); res.sendFile(path.join(PRIV, f)); });
// A student (or parent) uploads a photo; it appears on the ID card only after the school administrator approves it
app.post('/api/students/:id/photo-request', auth('student', 'parent'), (req, res) => { const d = load(), s = d.students.find(x => x.id === req.params.id);
  if (!s || !mine(req.user, s.id)) return res.status(403).json({ error: 'Not allowed' });
  let file; try { file = saveFile(req.body.photo, s.id + '.jpg', ['image/png', 'image/jpeg']); } catch (e) { return res.status(400).json({ error: e.message }); }
  if (s.photoPending) try { fs.unlinkSync(path.join(PRIV, s.photoPending.file)); } catch {}
  s.photoPending = { file, by: req.user.username, byName: req.user.name, at: today() }; delete s.photoDecision;
  notifyAdmins(d, s.schoolId, `New photo of ${s.name} waits for your approval`); log(d, req.user, `Uploaded ID photo of ${s.name} for approval`); save(d); res.json({ ok: true }); });
app.get('/api/photo-requests', auth('admin', 'superadmin'), (req, res) => res.json(sch(req.user, load().students).filter(s => s.photoPending).map(s => ({ id: s.id, name: s.name, cls: s.grade + s.section, by: s.photoPending.by, byName: s.photoPending.byName, at: s.photoPending.at }))));
app.patch('/api/photo-requests/:id', auth('admin', 'superadmin'), (req, res) => { const d = load(), s = sch(req.user, d.students).find(x => x.id === req.params.id);
  if (!s || !s.photoPending || !['Approved', 'Rejected'].includes(req.body.status)) return res.status(404).json({ error: 'No photo is waiting for this student' });
  const p = s.photoPending, ok = req.body.status === 'Approved', to = [s.id, ...parentsOf(d, s.id)];
  if (ok) { if (s.photo) try { fs.unlinkSync(path.join(PRIV, s.photo)); } catch {} s.photo = p.file; delete s.photoDecision; }
  else { try { fs.unlinkSync(path.join(PRIV, p.file)); } catch {} s.photoDecision = { status: 'Rejected', reason: req.body.reason || '', at: today() }; }
  delete s.photoPending; to.forEach(t => notify(d, t, ok ? `The ID photo of ${s.name} was approved` : `The ID photo of ${s.name} was not accepted${req.body.reason ? ': ' + req.body.reason : ''}. Please upload another picture.`));
  log(d, req.user, `${req.body.status} ID photo of ${s.name}`); save(d); res.json({ ok: true }); });
// Fee structures per grade and year, reminders
app.post('/api/fees/generate', auth('admin', 'superadmin'), (req, res) => {
  const d = load(), { grade, term, amount, due } = req.body, n = Number(amount); if (!grade || !term || !(n > 0) || !due) return res.status(400).json({ error: 'Grade, term, amount and due date are required' });
  d.settings.feeStructures.push({ grade, year: d.settings.academicYear, term, amount: n, due }); let c = 0;
  sch(req.user, d.students).filter(s => s.grade === grade && s.status === 'Active' && !d.fees.some(f => f.studentId === s.id && f.term === term))
    .forEach(s => { d.fees.push({ id: Date.now() + c, studentId: s.id, term, amount: n, due, paid: false, receipt: null }); c++; });
  log(d, req.user, `Fee structure Grade ${grade} ${term}: ${n} ETB (${c} students)`); save(d); res.json({ created: c });
});
const remind = d => { d.fees.filter(f => !f.paid && f.due < today()).forEach(f => [f.studentId, ...parentsOf(d, f.studentId)].forEach(to => notify(d, to, `Fee reminder: ${f.term} ${f.amount} ETB for ${nameOf(d, f.studentId)} is overdue`))); };
app.post('/api/fees/remind', auth('admin', 'superadmin'), (req, res) => { const d = load(); remind(d); log(d, req.user, 'Sent fee reminders'); save(d); res.json({ ok: true }); });
setInterval(() => { const d = load(); remind(d); save(d); }, 7 * 24 * 3600e3); // weekly automatic reminders

// Library management: publish/unpublish, edit, delete
const libAuth = auth('admin', 'superadmin', 'librarian');
app.patch('/api/library/:id', libAuth, (req, res) => { const d = load(), b = d.library.find(x => x.id == req.params.id); if (!b || !owns(d, req.user, b)) return res.status(404).json({ error: 'Not found' });
  ['title', 'author', 'category', 'description'].forEach(k => { if (req.body[k]) b[k] = req.body[k]; }); if (['Draft', 'Published', 'Unpublished'].includes(req.body.status)) b.status = req.body.status;
  log(d, req.user, `Library: ${b.title} → ${b.status}`); save(d); res.json(b); });
app.delete('/api/library/:id', libAuth, (req, res) => { const d = load(), b = d.library.find(x => x.id == req.params.id); if (!b || !owns(d, req.user, b)) return res.status(404).json({ error: 'Not found' });
  d.library = d.library.filter(x => x !== b); log(d, req.user, 'Library: deleted ' + b.title); save(d); res.json({ ok: true }); });

// Bulk marks from Excel
// Mark rules: only assigned class+subject, only active students, valid subject/component, unlocked period.
// A teacher can enter a mark once; changing an existing mark needs administrator approval.
const applyMark = (d, u, { studentId, subject, comp, score }) => { const n = Number(score), c = d.settings;
  if (c.marksLocked && u.role === 'teacher') return { error: 'Marks are locked. Ask an administrator.', code: 403 };
  if (!(n >= 0 && n <= 100)) return { error: 'Score must be 0–100' };
  if (!c.subjects.includes(subject) || !c.components.some(x => x.name === comp)) return { error: 'Unknown subject or assessment component' };
  const s = sch(u, d.students).find(x => x.id === studentId); if (!s) return { error: 'Student not found: ' + studentId, code: 404 };
  if (u.role === 'teacher') { if (s.status !== 'Active') return { error: s.name + ' is not an active student' };
    if (!myClasses(d, u).some(a => a.cls === s.grade + s.section && a.subject === subject)) return { error: `You are not assigned to ${s.grade}${s.section} ${subject}`, code: 403 }; }
  const sem = c.semester, m = s.marks.find(x => x.subject === subject && x.comp === comp && (x.semester || 'Semester 1') === sem), old = m ? m.score : null;
  if (m && u.role === 'teacher' && m.score !== n) {
    if (!d.markChanges.some(x => x.status === 'Pending' && x.studentId === s.id && x.subject === subject && x.comp === comp))
      d.markChanges.unshift({ id: Date.now(), schoolId: s.schoolId, studentId: s.id, name: s.name, subject, comp, semester: sem, oldScore: m.score, newScore: n, by: u.username, byName: u.name, status: 'Pending', date: today() });
    return { pending: true, schoolId: s.schoolId, label: `${s.name} ${subject} ${comp}: ${m.score} → ${n}` }; }
  m ? m.score = n : s.marks.push({ subject, comp, semester: sem, score: n }); return { ok: true, s, old, n }; };
app.post('/api/marks/bulk', auth('teacher', 'admin', 'superadmin'), (req, res) => { const d = load(), errors = []; let ok = 0, pend = 0;
  (req.body.rows || []).forEach(r => { const x = applyMark(d, req.user, r); x.error ? errors.push(x.error) : x.pending ? pend++ : ok++; }); if (pend) notifyAdmins(d, req.user.schoolId, pend + ' mark changes await your approval');
  log(d, req.user, `Imported ${ok} marks from Excel`); save(d); res.json({ imported: ok, pending: pend, errors: errors.slice(0, 5), failed: errors.length }); });

// Exam schedule
app.get('/api/exams', auth(), (req, res) => { const d = load(), u = req.user, own = d.students.find(s => s.id === (u.studentId || (u.children || [])[0]));
  let l = ['student', 'parent'].includes(u.role) ? d.exams.filter(e => own && e.cls === own.grade + own.section) : sch(u, d.exams); res.json(l.sort((a, b) => a.date.localeCompare(b.date))); });
app.post('/api/exams', auth('admin', 'superadmin'), (req, res) => { const d = load(), { cls, subject, date, time, room } = req.body;
  if (d.exams.some(e => e.cls === cls && e.date === date && e.time === time)) return res.status(409).json({ error: 'This class already has an exam at that time' });
  d.exams.push({ id: Date.now(), schoolId: req.user.schoolId || 'S1', cls, subject, date, time, room }); log(d, req.user, `Exam ${cls} ${subject} ${date}`); push('*', `Exam scheduled: ${subject} for ${cls} on ${date}`); save(d); res.json({ ok: true }); });
app.delete('/api/exams/:id', auth('admin', 'superadmin'), (req, res) => { const d = load(); d.exams = d.exams.filter(e => e.id != req.params.id); save(d); res.json({ ok: true }); });

// Invite by email: the invited person sets their own password
app.post('/api/invite', auth('superadmin', 'admin'), (req, res) => { const d = load(), { name, email, role } = req.body, schoolId = req.user.role === 'admin' ? req.user.schoolId : req.body.schoolId;
  if (!name || !email) return res.status(400).json({ error: 'Name and email are required' }); if (req.user.role === 'admin' && role !== 'parent') return res.status(403).json({ error: 'School administrators can invite parents only' });
  if (role === 'admin') { if (req.user.role !== 'superadmin') return res.status(403).json({ error: 'Only the Super Administrator registers school administrators' });
    const sc = d.schools.find(x => x.id === schoolId); if (!sc) return res.status(400).json({ error: 'Choose a school' });
    if (d.users.filter(x => x.role === 'admin' && x.schoolId === schoolId).length >= (sc.maxAdmins || 3)) return res.status(400).json({ error: `${sc.name} already has the maximum of ${sc.maxAdmins || 3} school administrators` }); }
  if (d.users.some(u => u.username === email)) return res.status(400).json({ error: 'This email is already registered' });
  d.users.push({ name, username: email, email, role, schoolId, password: hash(crypto.randomBytes(16).toString('hex')), ...(role === 'parent' ? { children: [] } : {}) });
  const t = crypto.randomBytes(24).toString('hex'); resets[crypto.createHash('sha256').update(t).digest('hex')] = { user: email, exp: Date.now() + 7 * 864e5 };
  sendEmail(email, 'You are invited to JIITUU', `Hello ${name}, set your password within 7 days: ${process.env.BASE_URL || 'http://localhost:3000'}/#reset=${t}`);
  log(d, req.user, `Invited ${email} as ${role}`); save(d); res.json({ ok: true }); });

// Mark change approvals
app.get('/api/mark-changes', auth('admin', 'superadmin'), (req, res) => res.json(sch(req.user, load().markChanges)));
app.patch('/api/mark-changes/:id', auth('admin', 'superadmin'), (req, res) => { const d = load(), c = sch(req.user, d.markChanges).find(x => x.id == req.params.id && x.status === 'Pending');
  if (!c || !['Approved', 'Rejected'].includes(req.body.status)) return res.status(404).json({ error: 'Pending request not found' });
  c.status = req.body.status; if (c.status === 'Approved') { const m = d.students.find(x => x.id === c.studentId).marks.find(x => x.subject === c.subject && x.comp === c.comp && (x.semester || 'Semester 1') === c.semester); if (m) m.score = c.newScore; }
  c.decidedBy = req.user.name; notify(d, c.by, `Your mark change for ${c.name} (${c.subject}) was ${c.status.toLowerCase()}`); log(d, req.user, `${c.status} mark change ${c.name} ${c.subject}: ${c.oldScore} → ${c.newScore}`); save(d); res.json(c); });

// Staff map: teachers and administrators who agreed to share their location are shown to the Super Administrator
app.post('/api/location/consent', auth('admin', 'teacher'), (req, res) => { const d = load(), u = d.users.find(x => x.username === req.user.username);
  u.shareLocation = !!req.body.share; if (!u.shareLocation) delete u.loc; log(d, req.user, u.shareLocation ? 'Agreed to share location' : 'Stopped sharing location'); save(d); res.json({ ok: true }); });
app.post('/api/location', auth('admin', 'teacher'), (req, res) => { const d = load(), u = d.users.find(x => x.username === req.user.username), { lat, lng, acc } = req.body;
  if (!u.shareLocation) return res.status(403).json({ error: 'Location sharing is off' }); if (!(Math.abs(lat) <= 90 && Math.abs(lng) <= 180)) return res.status(400).json({ error: 'Invalid position' });
  u.loc = { lat: +lat, lng: +lng, acc: Math.round(acc || 0), at: new Date().toISOString() }; save(d); res.json({ ok: true }); });
app.get('/api/staff-map', auth('superadmin'), (req, res) => { const d = load();
  res.json({ schools: d.schools.filter(x => x.lat), staff: d.users.filter(u => ['admin', 'teacher'].includes(u.role)).map(u => ({ name: u.name, role: u.role, school: (d.schools.find(x => x.id === u.schoolId) || {}).name, sharing: !!u.shareLocation, loc: u.loc || null })) }); });

// ---- Transcripts: Grades 7-8 (special boarding school admission) and Grades 9-12 (university admission)
const TYPES = { boarding: { grades: ['7', '8'], label: 'Special boarding school admission (Grades 7-8)', exams: [], examGrades: ['8'] },
  university: { grades: ['9', '10', '11', '12'], label: 'University admission (Grades 9-12)', exams: ['10'], examGrades: ['10', '12'] } };
const SEMS = d => d.settings.semesters.slice(0, 2);
const tsStudent = (d, u, id) => { const s = d.students.find(x => x.id === id); if (!s) return null;
  if (['admin', 'superadmin'].includes(u.role)) return u.role === 'superadmin' || s.schoolId === u.schoolId ? s : null; return ['student', 'parent'].includes(u.role) && mine(u, id) ? s : null; };
const buildTranscript = (d, s, type) => { const T = TYPES[type]; if (!T) return null; const tr = s.transcript || { records: [], exams: [] };
  const records = tr.records.filter(r => T.grades.includes(String(r.grade))).sort((a, b) => Number(a.grade) - Number(b.grade) || a.year.localeCompare(b.year)), exams = tr.exams.filter(x => T.examGrades.includes(String(x.grade))), missing = [];
  T.grades.forEach(g => { const r = records.find(x => String(x.grade) === g); if (!r) return missing.push(`Grade ${g} record`); SEMS(d).forEach(sem => { if (!Object.keys(r.semesters[sem] || {}).length) missing.push(`Grade ${g} ${sem}`); }); });
  T.exams.forEach(g => { if (!exams.some(x => String(x.grade) === g)) missing.push(`Grade ${g} national examination result`); });
  return { type, label: T.label, school: (d.schools.find(x => x.id === s.schoolId) || {}).name || '', student: { id: s.id, name: s.name, grade: s.grade, section: s.section, status: s.status }, records, exams, missing, sems: SEMS(d) }; };
const parseScores = txt => { const o = {}; for (const line of String(txt || '').split('\n').filter(l => l.trim())) { const [k, v] = line.split(':'), n = Number(v); if (!k || !k.trim() || v === undefined || !(n >= 0 && n <= 100)) throw new Error(`Use "Subject: score" with score 0-100. Problem: "${line.trim()}"`); o[k.trim()] = n; } return o; };
app.get('/api/transcript/:id', auth(), (req, res) => { const d = load(), s = tsStudent(d, req.user, req.params.id); if (!s) return res.status(403).json({ error: 'Not allowed' });
  const t = buildTranscript(d, s, req.query.type); t ? res.json(t) : res.status(400).json({ error: 'Choose boarding or university' }); });
app.post('/api/transcripts/archive', auth('admin', 'superadmin'), (req, res) => { const d = load(), c = d.settings, list = sch(req.user, d.students).filter(s => s.status === 'Active');
  const recs = list.map(s => ({ s, avg: yearAvg(s, c), sem: Object.fromEntries(c.semesters.map(x => [x, Object.fromEntries(Object.entries(subjScores(s, c, x)).map(([k, v]) => [k, +v.toFixed(1)]))]).filter(([, v]) => Object.keys(v).length)) }));
  recs.forEach(r => { const cl = recs.filter(o => o.s.schoolId === r.s.schoolId && o.s.grade + o.s.section === r.s.grade + r.s.section); r.rank = cl.filter(o => o.avg > r.avg).length + 1; r.of = cl.length; });
  recs.forEach(r => { const st = r.s, att = d.attendance.filter(a => a.studentId === st.id); st.transcript ??= { records: [], exams: [] }; st.transcript.records = st.transcript.records.filter(x => x.year !== c.academicYear);
    st.transcript.records.push({ year: c.academicYear, grade: st.grade, section: st.section, semesters: r.sem, average: r.avg, rank: r.rank, of: r.of, conduct: 'A', remarks: '', attendance: { present: att.filter(a => a.status !== 'Absent').length, days: att.length }, result: r.avg >= 50 ? 'Promoted' : 'Not promoted' }); });
  log(d, req.user, `Archived ${c.academicYear} results for ${recs.length} students into transcripts`); save(d); res.json({ archived: recs.length }); });
app.put('/api/transcripts/:id/record', auth('admin', 'superadmin'), (req, res) => { const d = load(), s = tsStudent(d, req.user, req.params.id); if (!s) return res.status(404).json({ error: 'Student not found' });
  const b = req.body; if (!/^\d{4}\/\d{2,4}$/.test(b.year || '') || !b.grade) return res.status(400).json({ error: 'Year like 2024/25 and a grade are required' });
  let sem = {}; try { SEMS(d).forEach((x, i) => { const sc = parseScores(b['s' + (i + 1)]); if (Object.keys(sc).length) sem[x] = sc; }); } catch (e) { return res.status(400).json({ error: e.message }); }
  const all = Object.values(sem).map(m => Object.values(m)).filter(a => a.length).map(a => a.reduce((x, y) => x + y, 0) / a.length), avg = all.length ? +(all.reduce((x, y) => x + y, 0) / all.length).toFixed(1) : 0;
  s.transcript ??= { records: [], exams: [] }; s.transcript.records = s.transcript.records.filter(x => x.year !== b.year);
  s.transcript.records.push({ year: b.year, grade: String(b.grade), section: b.section || '', semesters: sem, average: avg, rank: Number(b.rank) || null, of: Number(b.of) || null, conduct: b.conduct || 'A', remarks: b.remarks || '', attendance: { present: Number(b.present) || 0, days: Number(b.days) || 0 }, result: b.result || (avg >= 50 ? 'Promoted' : 'Not promoted') });
  log(d, req.user, `Transcript record ${b.year} Grade ${b.grade} for ${s.name}`); save(d); res.json({ ok: true, average: avg }); });
app.put('/api/transcripts/:id/exam', auth('admin', 'superadmin'), (req, res) => { const d = load(), s = tsStudent(d, req.user, req.params.id); if (!s) return res.status(404).json({ error: 'Student not found' }); const b = req.body;
  if (!['8', '10', '12'].includes(String(b.grade)) || !b.name) return res.status(400).json({ error: 'Grade 8, 10 or 12 and the examination name are required' });
  let results; try { results = parseScores(b.results); } catch (e) { return res.status(400).json({ error: e.message }); }
  s.transcript ??= { records: [], exams: [] }; s.transcript.exams = s.transcript.exams.filter(x => !(String(x.grade) === String(b.grade))); s.transcript.exams.push({ grade: String(b.grade), name: b.name, year: b.year || '', results, total: b.total === '' || b.total === undefined ? null : Number(b.total), note: b.note || '' });
  log(d, req.user, `National exam result Grade ${b.grade} for ${s.name}`); save(d); res.json({ ok: true }); });
app.delete('/api/transcripts/:id/record/:year', auth('admin', 'superadmin'), (req, res) => { const d = load(), s = tsStudent(d, req.user, req.params.id); if (!s) return res.status(404).json({ error: 'Not found' });
  s.transcript.records = s.transcript.records.filter(x => x.year !== decodeURIComponent(req.params.year)); log(d, req.user, `Deleted transcript record ${req.params.year} of ${s.name}`); save(d); res.json({ ok: true }); });
app.get('/api/transcript/:id/pdf', auth(), (req, res) => { const d = load(), s = tsStudent(d, req.user, req.params.id); if (!s) return res.status(403).json({ error: 'Not allowed' });
  const t = buildTranscript(d, s, req.query.type); if (!t) return res.status(400).json({ error: 'Choose boarding or university' });
  const official = ['admin', 'superadmin'].includes(req.user.role) && req.query.official === '1';
  if (official && t.missing.length && req.query.force !== '1') return res.status(409).json({ error: 'The transcript is incomplete: ' + t.missing.join(', '), missing: t.missing });
  let code = null; if (official) { code = crypto.randomBytes(5).toString('hex').toUpperCase(); d.transcriptIssues.unshift({ code, studentId: s.id, name: s.name, type: t.type, school: t.school, issuedAt: today(), by: req.user.name, incomplete: t.missing }); log(d, req.user, `Issued official ${t.type} transcript ${code} for ${s.name}`); save(d); }
  const f = (v, w) => String(v ?? '-').padStart(w), rows = [t.school, t.label, '', `Student: ${s.name}    ID: ${s.id}`, code ? `OFFICIAL TRANSCRIPT   Code: ${code}   Issued: ${today()}` : 'UNOFFICIAL COPY - not valid for admission. Ask the school for the official copy.'];
  if (t.missing.length) rows.push(`INCOMPLETE: ${t.missing.join('; ')}`);
  t.records.forEach(r => { const subs = [...new Set(t.sems.flatMap(x => Object.keys(r.semesters[x] || {})))]; rows.push('', `**Academic year ${r.year} - Grade ${r.grade}${r.section || ''}`, 'Subject'.padEnd(30) + t.sems.map(x => x.replace('Semester ', 'Sem ').slice(0, 8).padStart(10)).join('') + '   Average');
    subs.forEach(sub => { const v = t.sems.map(x => r.semesters[x] && r.semesters[x][sub]), got = v.filter(x => x !== undefined); rows.push(sub.slice(0, 29).padEnd(30) + v.map(x => f(x, 10)).join('') + f(got.length ? (got.reduce((a, b) => a + b, 0) / got.length).toFixed(1) : '-', 10)); });
    rows.push(`Year average ${r.average}   Rank ${r.rank || '-'} of ${r.of || '-'}   Attendance ${r.attendance ? r.attendance.present + '/' + r.attendance.days : '-'}   Conduct ${r.conduct}   Result: ${r.result}`); if (r.remarks) rows.push('Remarks: ' + r.remarks); });
  if (t.exams.length) rows.push('', '**National / regional examinations'); t.exams.forEach(x => rows.push(`Grade ${x.grade} ${x.name} ${x.year}: ` + Object.entries(x.results).map(([k, v]) => `${k} ${v}`).join(', ') + (x.total != null ? `  TOTAL ${x.total}` : '') + (x.note ? `  (${x.note})` : '')));
  rows.push('', 'Registrar: ______________    Director: ______________    School stamp:'); if (code) rows.push(`Verify this transcript: ${process.env.BASE_URL || 'http://localhost:3000'}/#verify=${code}`);
  res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="transcript-${t.type}-${s.id}.pdf"` }); res.send(makePdf('JIITUU Academic Transcript', rows)); });
app.get('/api/transcript-verify/:code', (req, res) => { if (limited(req.ip, 'verify', 20, 60e3)) return res.status(429).json({ error: 'Too many requests' });
  const i = load().transcriptIssues.find(x => x.code === String(req.params.code).toUpperCase()); res.json(i ? { valid: true, name: i.name, school: i.school, type: i.type, issuedAt: i.issuedAt, complete: !i.incomplete.length } : { valid: false }); });
app.get('/api/transcript-issues', auth('admin', 'superadmin'), (req, res) => { const d = load(); res.json(d.transcriptIssues.filter(i => req.user.role === 'superadmin' || d.students.some(x => x.id === i.studentId && x.schoolId === req.user.schoolId))); });

const PORT = process.env.PORT || 3000;
if (process.env.SSL_KEY && process.env.SSL_CERT) require('https').createServer({ key: fs.readFileSync(process.env.SSL_KEY), cert: fs.readFileSync(process.env.SSL_CERT) }, app).listen(PORT, () => console.log('JIITUU (https) on port ' + PORT));
else app.post('/api/requests/:id/resubmit', auth('student', 'parent'), (req, res) => { const d = load(), r = d.requests.find(x => x.id == req.params.id && x.by === req.user.username);
  if (!r || r.status !== 'Resubmission Required') return res.status(400).json({ error: 'This request is not waiting for a new document' });
  try { r.file = saveFile(req.body.file, req.body.fileName, ['application/pdf', 'image/png', 'image/jpeg']); } catch (e) { return res.status(400).json({ error: e.message }); }
  (r.history ||= []).push({ at: today(), reason: r.reason }); r.status = 'Submitted'; r.reason = ''; if (req.body.note) r.note = req.body.note;
  notifyAdmins(d, r.schoolId, `${r.name} resubmitted: ${r.type}`); save(d); res.json(r); });

// Classes, homeroom teachers, departments, attendance duty
app.get('/api/classes', auth('admin', 'superadmin'), (req, res) => { const d = load(), u = req.user;
  res.json({ classes: sch(u, d.classes).map(c => ({ ...c, students: d.students.filter(s => s.schoolId === c.schoolId && s.grade + s.section === c.cls).length })), departments: d.settings.departments,
    staff: sch(u, d.users).filter(x => ['teacher', 'librarian'].includes(x.role)).map(x => ({ username: x.username, name: x.name, role: x.role, department: x.department || '', attendanceAll: !!x.attendanceAll })) }); });
app.post('/api/classes', auth('admin', 'superadmin'), (req, res) => { const d = load(), { grade, section, homeroom } = req.body, schoolId = req.user.schoolId || req.body.schoolId || 'S1';
  if (!grade || !section) return res.status(400).json({ error: 'Grade and section are required' }); const cls = String(grade) + String(section).toUpperCase(), id = schoolId + '-' + cls;
  if (d.classes.some(c => c.id === id)) return res.status(409).json({ error: cls + ' already exists' }); d.classes.push({ id, cls, schoolId, grade: String(grade), section: String(section).toUpperCase(), homeroom: homeroom || null });
  log(d, req.user, 'Added class ' + cls); save(d); res.json({ ok: true }); });
app.patch('/api/classes/:id', auth('admin', 'superadmin'), (req, res) => { const d = load(), c = sch(req.user, d.classes).find(x => x.id === req.params.id); if (!c) return res.status(404).json({ error: 'Not found' });
  c.homeroom = req.body.homeroom || null; log(d, req.user, `Homeroom of ${c.cls}: ${c.homeroom || 'none'}`); save(d); res.json({ ok: true }); });
app.delete('/api/classes/:id', auth('admin', 'superadmin'), (req, res) => { const d = load(), c = sch(req.user, d.classes).find(x => x.id === req.params.id); if (!c) return res.status(404).json({ error: 'Not found' });
  if (d.students.some(s => s.schoolId === c.schoolId && s.grade + s.section === c.cls)) return res.status(400).json({ error: 'Move the students out of this class first' });
  d.classes = d.classes.filter(x => x !== c); log(d, req.user, 'Deleted class ' + c.cls); save(d); res.json({ ok: true }); });
app.patch('/api/staff/:username', auth('admin', 'superadmin'), (req, res) => { const d = load(), t = sch(req.user, d.users).find(x => x.username === req.params.username && ['teacher', 'librarian'].includes(x.role)); if (!t) return res.status(404).json({ error: 'Not found' });
  if (req.body.department !== undefined) t.department = d.settings.departments.includes(req.body.department) ? req.body.department : '';
  if (req.body.attendanceAll !== undefined) t.attendanceAll = !!req.body.attendanceAll; log(d, req.user, `Staff ${t.name}: department ${t.department || '—'}, attendance for all classes ${!!t.attendanceAll}`); save(d); res.json({ ok: true }); });

app.listen(PORT, () => console.log('JIITUU running at http://localhost:' + PORT));
