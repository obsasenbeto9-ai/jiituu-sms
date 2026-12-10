const { totp } = require('./totp.js'); const B = 'http://localhost:3999/api';
const call = async (m, p, b, t) => { const r = await fetch(B + p, { method: m, headers: { 'Content-Type': 'application/json', ...(t ? { Authorization: 'Bearer ' + t } : {}) }, body: b ? JSON.stringify(b) : undefined }); return { s: r.status, d: await r.json() }; };
(async () => {
  let r = await call('POST', '/login', { username: 'admin', password: 'admin123' }); const t = r.d.token;
  r = await call('GET', '/stats', 0, t); console.log('admin without 2FA blocked:', r.s === 403 && r.d.setup2fa === true);
  r = await call('POST', '/2fa/setup', 0, t); const sec = r.d.secret; console.log('setup gives secret:', /^[A-Z2-7]{32}$/.test(sec));
  r = await call('POST', '/2fa/enable', { code: '000000' }, t); console.log('wrong code rejected:', r.s === 400);
  r = await call('POST', '/2fa/enable', { code: totp(sec, Math.floor(Date.now() / 30000)) }, t); console.log('enable with real code:', r.s === 200);
  r = await call('GET', '/stats', 0, t); console.log('admin now allowed:', r.s === 200);
  r = await call('POST', '/login', { username: 'admin', password: 'admin123' }); console.log('login asks for code:', r.s === 401 && r.d.need2fa === true);
  r = await call('POST', '/login', { username: 'admin', password: 'admin123', code: totp(sec, Math.floor(Date.now() / 30000)) }); console.log('login with code:', r.s === 200 && !!r.d.token);
  r = await call('POST', '/users', { name: 'N', username: 'n1', password: 'pw12345678', role: 'teacher', schoolId: 'S1' }, (await call('POST', '/login', { username: 'super', password: 'super123' })).d.token);
  console.log('super admin blocked until 2FA too:', r.s === 403);
})();
