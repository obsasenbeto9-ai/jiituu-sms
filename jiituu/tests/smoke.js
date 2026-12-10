const B = (process.env.BASE || 'http://localhost:3999') + '/api'; let pass = 0, fail = 0;
const call = async (m, p, body, tok) => { const r = await fetch(B + p, { method: m, headers: { 'Content-Type': 'application/json', ...(tok ? { Authorization: 'Bearer ' + tok } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const ct = r.headers.get('content-type') || ''; return { s: r.status, d: ct.includes('json') ? await r.json() : await r.text() }; };
const ok = (name, c, extra = '') => { c ? pass++ : (fail++, console.log('FAIL', name, extra)); };
const login = async (u, p) => (await call('POST', '/login', { username: u, password: p })).d.token;
(async () => {
  const sa = await login('super', 'super123'), ad = await login('admin', 'admin123'), te = await login('teacher', 'teach123'), li = await login('librarian', 'lib123'), pa = await login('parent', 'parent123'), st = await login('JT-1001', 'JT-1001');
  ok('logins', sa && ad && te && li && pa && st);
  let r = await call('GET', '/stats', 0, ad); ok('stats', r.s === 200 && r.d.students >= 4, JSON.stringify(r));
  r = await call('GET', '/students', 0, te); ok('teacher sees only assigned classes', r.s === 200 && r.d.every(s => ['10A', '10B'].includes(s.grade + s.section)), JSON.stringify(r.d).slice(0, 200));
  r = await call('GET', '/students', 0, st); ok('student sees only self', r.d.length === 1 && r.d[0].id === 'JT-1001');
  r = await call('GET', '/students', 0, pa); ok('parent sees child', r.d.length === 1);
  r = await call('GET', '/students?for=attendance', 0, te); ok('attendance list has no marks', r.s === 200 && !('average' in (r.d[0] || {})));
  // marks rules
  r = await call('POST', '/marks', { studentId: 'JT-1001', subject: 'Mathematics', comp: 'Test', score: 88 }, te); ok('teacher first mark', r.s === 200 && r.d.ok, JSON.stringify(r));
  r = await call('POST', '/marks', { studentId: 'JT-1001', subject: 'Mathematics', comp: 'Test', score: 99 }, te); ok('teacher change goes pending', r.d.pending === true, JSON.stringify(r));
  r = await call('POST', '/marks', { studentId: 'JT-1004', subject: 'Mathematics', comp: 'Test', score: 70 }, te); ok('teacher other class blocked', r.s === 403, JSON.stringify(r));
  r = await call('GET', '/mark-changes', 0, ad); ok('admin sees approvals', r.d.length === 1); const mc = r.d[0];
  r = await call('PATCH', '/mark-changes/' + mc.id, { status: 'Approved' }, ad); ok('approve change', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/top3', 0, ad); ok('top3', r.s === 200 && r.d.length === 3, JSON.stringify(r).slice(0, 150));
  // report card + pdf
  r = await call('GET', '/reportcard/JT-1001?semester=Semester%201', 0, st); ok('report card', r.s === 200 && r.d.rank >= 1 && r.d.history.length === 2, JSON.stringify(r).slice(0, 200));
  r = await call('GET', '/reportcard/JT-1002', 0, st); ok('report card other student blocked', r.s === 403);
  r = await call('GET', '/reportcard/JT-1001/pdf', 0, st); ok('pdf', r.s === 200 && String(r.d).startsWith('%PDF'));
  // attendance
  r = await call('POST', '/attendance', { records: [{ studentId: 'JT-1001', status: 'Absent' }, { studentId: 'JT-1004', status: 'Present' }] }, te); ok('attendance post', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/attendance', 0, pa); ok('parent attendance', r.s === 200 && r.d.some(a => a.status === 'Absent'));
  r = await call('GET', '/notifications', 0, pa); ok('parent absence notification', r.d.some(n => /absent/i.test(n.text)), JSON.stringify(r.d).slice(0, 150));
  // classes
  r = await call('GET', '/classes', 0, ad); ok('classes', r.s === 200 && r.d.classes.length >= 3, JSON.stringify(r).slice(0, 150));
  r = await call('POST', '/classes', { grade: '11', section: 'a', homeroom: 'teacher' }, ad); ok('add class', r.s === 200, JSON.stringify(r));
  r = await call('PATCH', '/staff/teacher', { attendanceAll: true, department: 'Natural Science' }, ad); ok('staff patch', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/students?for=attendance', 0, te); ok('teacher with attendanceAll sees all', r.d.length >= 4, String(r.d.length));
  // admin registration restrictions
  r = await call('POST', '/users', { name: 'X', username: 'x1', password: 'pw123456', role: 'admin', schoolId: 'S1' }, ad); ok('school admin cannot create admin', r.s === 403);
  r = await call('POST', '/users', { name: 'Y', username: 'y1', password: 'pw123456', role: 'admin', schoolId: 'S2' }, sa); ok('super admin creates admin', r.s === 200, JSON.stringify(r));
  for (const n of ['y2', 'y3']) await call('POST', '/users', { name: n, username: n, password: 'pw123456', role: 'admin', schoolId: 'S2' }, sa);
  r = await call('POST', '/users', { name: 'Z', username: 'z9', password: 'pw123456', role: 'admin', schoolId: 'S2' }, sa); ok('admin cap enforced', r.s === 400 && /maximum/.test(r.d.error), JSON.stringify(r));
  // 2FA required for new admin y1 (REQUIRE_2FA=false in sandbox, skip)
  // map
  r = await call('POST', '/location/consent', { share: true }, te); ok('consent', r.s === 200, JSON.stringify(r));
  r = await call('POST', '/location', { lat: 9.6, lng: 41.85, acc: 20 }, te); ok('location post', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/staff-map', 0, sa); ok('staff map', r.s === 200 && r.d.staff.some(x => x.loc), JSON.stringify(r).slice(0, 200));
  r = await call('GET', '/staff-map', 0, ad); ok('staff map super admin only', r.s === 403);
  // fees
  r = await call('GET', '/fees', 0, st); ok('fees student', r.s === 200 && r.d.length === 1);
  r = await call('POST', '/fees/generate', { grade: '10', term: 'Semester 2', amount: 5000, due: '2027-02-01' }, ad); ok('fee structure', r.s === 200 && r.d.created >= 1, JSON.stringify(r));
  r = await call('POST', '/fees/remind', {}, ad); ok('fee reminders', r.s === 200);
  // permissions, requests, resubmission
  r = await call('POST', '/permissions', { category: 'Medical', details: 'Clinic' }, st); ok('permission create', r.s === 200, JSON.stringify(r)); const pid = r.d.id;
  r = await call('PATCH', '/permissions/' + pid, { status: 'Approved' }, ad); ok('permission approve', r.s === 200, JSON.stringify(r));
  const pdf = 'data:application/pdf;base64,' + Buffer.from('%PDF-1.4 test').toString('base64');
  r = await call('POST', '/requests', { kind: 'Document verification', type: 'Certificate', file: pdf, fileName: 'c.pdf' }, st); ok('request w/ file', r.s === 200 && r.d.file, JSON.stringify(r)); const rid = r.d.id, fname = r.d.file;
  r = await call('PATCH', '/requests/' + rid, { status: 'Resubmission Required', reason: 'Blurry' }, ad); ok('ask resubmission', r.s === 200);
  r = await call('POST', '/requests/' + rid + '/resubmit', { file: pdf, fileName: 'c2.pdf' }, st); ok('resubmit', r.s === 200 && r.d.status === 'Submitted', JSON.stringify(r)); const fname2 = r.d.file;
  r = await call('POST', '/requests', { kind: 'Document verification', type: 'Fake', file: 'data:application/pdf;base64,' + Buffer.from('not a pdf').toString('base64'), fileName: 'x.pdf' }, st); ok('fake pdf rejected', r.s === 400, JSON.stringify(r));
  r = await call('GET', '/filelink/' + fname2, 0, st); ok('signed link', r.s === 200 && r.d.url, JSON.stringify(r));
  const fr = await fetch((process.env.BASE || 'http://localhost:3999') + r.d.url); ok('signed link opens', fr.status === 200);
  r = await call('GET', '/filelink/' + fname2, 0, li); ok('unrelated user blocked from file', r.s === 403, JSON.stringify(r));
  // library
  r = await call('POST', '/library', { title: 'Bio', author: 'A', category: 'Biology', file: pdf, schoolId: 'S1' }, li); ok('library upload', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/library', 0, st); ok('student library', r.s === 200 && r.d.length >= 3); const bk = r.d.find(b => b.title === 'Bio'); ok('uploaded book has pdf', bk && bk.fileUrl, JSON.stringify(bk));
  // exams, timetable, settings, celebrations, reports, backups, audit
  r = await call('POST', '/exams', { cls: '10A', subject: 'Physics', date: '2027-01-15', time: '9:00', room: 'R2' }, ad); ok('exam', r.s === 200);
  r = await call('GET', '/exams', 0, st); ok('student exams', r.d.length === 1);
  r = await call('POST', '/slots', { cls: '10B', day: 'Monday', period: 0, subject: 'Physics', teacher: 'Abdi Gemechu', room: 'R1' }, ad); ok('timetable conflict detected', r.s === 409, JSON.stringify(r));
  r = await call('GET', '/timetable', 0, st); ok('timetable', r.s === 200 && r.d.slots.length > 0);
  r = await call('PUT', '/settings', { attendanceMode: 'period' }, ad); ok('settings put', r.s === 200);
  r = await call('POST', '/celebrations', { kind: 'Top 3 Students' }, ad); ok('celebration', r.s === 200, JSON.stringify(r)); const cid = r.d.id;
  r = await call('POST', '/celebrations/' + cid + '/approve', {}, ad); ok('celebration approve', r.s === 200);
  r = await call('GET', '/reports', 0, ad); ok('reports', r.s === 200 && r.d.byGrade && r.d.totals, JSON.stringify(r).slice(0, 150));
  r = await call('GET', '/audit', 0, ad); ok('audit has ip', r.s === 200 && r.d.length > 3 && r.d[0].ip, JSON.stringify(r.d[0]));
  r = await call('POST', '/backups', {}, sa); ok('backup', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/backups', 0, sa); ok('backup list', r.d.length >= 1);
  r = await call('POST', '/invite', { name: 'Inv', email: 'inv@x.com', role: 'parent' }, ad); ok('invite parent', r.s === 200, JSON.stringify(r));
  r = await call('PATCH', '/users/parent', { action: 'access', extraRoles: ['librarian'], denied: ['fees:write'], schoolIds: ['S1'] }, sa); ok('access patch', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/library', 0, pa); ok('parent still works with denied fees write', r.s === 200);
  // transcripts
  r = await call('GET', '/transcript/JT-1001?type=boarding', 0, st); ok('boarding transcript complete', r.s === 200 && r.d.records.length === 2 && r.d.missing.length === 0, JSON.stringify(r).slice(0, 200));
  r = await call('GET', '/transcript/JT-1001?type=university', 0, st); ok('university transcript shows missing years', r.s === 200 && r.d.missing.length >= 3, JSON.stringify(r.d.missing));
  r = await call('GET', '/transcript/JT-1002?type=boarding', 0, st); ok('student cannot open another transcript', r.s === 403);
  r = await call('GET', '/transcript/JT-1001?type=boarding', 0, pa); ok('parent opens child transcript', r.s === 200);
  r = await call('GET', '/transcript/JT-1001?type=boarding', 0, te); ok('teacher blocked from transcripts', r.s === 403);
  r = await call('GET', '/transcript/JT-1001/pdf?type=boarding', 0, st); ok('student gets unofficial pdf', r.s === 200 && String(r.d).startsWith('%PDF') && /UNOFFICIAL COPY/.test(r.d));
  r = await call('GET', '/transcript/JT-1001/pdf?type=boarding&official=1', 0, st); ok('student cannot issue official', /UNOFFICIAL COPY/.test(r.d) && !/Code:/.test(r.d));
  r = await call('GET', '/transcript/JT-1001/pdf?type=boarding&official=1', 0, ad); const code = (/Code: ([0-9A-F]{10})/.exec(r.d) || [])[1]; ok('admin issues official pdf', r.s === 200 && code, String(r.d).slice(0, 120));
  r = await call('GET', '/transcript-verify/' + code); ok('public verification', r.s === 200 && r.d.valid && r.d.name === 'Boontu Lemma' && r.d.complete, JSON.stringify(r));
  r = await call('GET', '/transcript-verify/ZZZZZZZZZZ'); ok('fake code rejected', r.d.valid === false);
  r = await call('GET', '/transcript/JT-1001/pdf?type=university&official=1', 0, ad); ok('incomplete official blocked', r.s === 409, JSON.stringify(r).slice(0, 120));
  r = await call('GET', '/transcript/JT-1001/pdf?type=university&official=1&force=1', 0, ad); ok('force issue works and says incomplete', r.s === 200 && /INCOMPLETE/.test(r.d));
  r = await call('PUT', '/transcripts/JT-1002/record', { year: '2024/25', grade: '9', s1: 'Math 85' }, ad); ok('bad score line rejected', r.s === 400, JSON.stringify(r));
  for (const [y, g] of [['2023/24', '9'], ['2024/25', '10'], ['2025/26', '11'], ['2026/27', '12']]) { r = await call('PUT', '/transcripts/JT-1002/record', { year: y, grade: g, section: 'A', s1: 'Mathematics: 80\nEnglish: 75', s2: 'Mathematics: 90\nEnglish: 85', rank: 3, of: 40 }, ad); ok('save record ' + g, r.s === 200 && r.d.average === 82.5, JSON.stringify(r)); }
  r = await call('PUT', '/transcripts/JT-1002/exam', { grade: '10', name: 'EGSECE', year: '2025', results: 'Mathematics: 88\nEnglish: 79', total: 400 }, ad); ok('save national exam', r.s === 200, JSON.stringify(r));
  r = await call('GET', '/transcript/JT-1002/pdf?type=university&official=1', 0, ad); ok('complete university transcript issued without force', r.s === 200 && /EGSECE/.test(r.d) && /Grade 12/.test(r.d), String(r.d).slice(0, 100));
  r = await call('POST', '/transcripts/archive', {}, ad); ok('archive year', r.s === 200 && r.d.archived >= 4, JSON.stringify(r));
  r = await call('GET', '/transcript/JT-1001?type=university', 0, st); ok('archived grade 10 appears', r.d.records.some(x => x.grade === '10' && x.rank >= 1), JSON.stringify(r.d.records.map(x => x.year + ':' + x.grade)));
  r = await call('GET', '/transcript-issues', 0, ad); ok('issue log', r.d.length >= 3);
  r = await call('POST', '/requests', { kind: 'Transcript request', type: 'Official transcript Grades 7-8', note: 'JT-1001' }, st); ok('transcript request', r.s === 200);
  // lockout
  for (let i = 0; i < 5; i++) await call('POST', '/login', { username: 'admin', password: 'bad' });
  r = await call('POST', '/login', { username: 'admin', password: 'admin123' }); ok('lockout after 5 failures', r.s === 429, JSON.stringify(r));
  // unauth
  r = await call('GET', '/students'); ok('unauth blocked', r.s === 401);
  console.log(`\n${pass} passed, ${fail} failed`);
})().catch(e => console.log('TEST CRASH', e));
