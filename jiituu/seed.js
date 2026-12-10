const m = (a, b, c, d) => [['Mathematics', a], ['English', b], ['Physics', c], ['Afaan Oromoo', d]].map(([subject, score]) => ({ subject, score }));
const hist = (year, grade, base) => { const sub = ['Mathematics', 'English', 'Afaan Oromoo', 'General Science', 'Social Studies', 'Civics'], sc = k => Object.fromEntries(sub.map((x, i) => [x, Math.min(100, base + ((i * 3 + k) % 7))])), a = Object.values(sc(0)), b = Object.values(sc(2));
  const avg = +(([...a, ...b].reduce((x, y) => x + y, 0)) / 12).toFixed(1); return { year, grade, section: 'A', semesters: { 'Semester 1': sc(0), 'Semester 2': sc(2) }, average: avg, rank: 2, of: 40, conduct: 'A', remarks: '', attendance: { present: 170, days: 176 }, result: 'Promoted' }; };
module.exports = {
  schools: [{ id: 'S1', name: 'JIITUU Demo School', city: 'Dire Dawa' }, { id: 'S2', name: 'Harar Secondary School', city: 'Harar' }],
  settings: { marksLocked: false }, notifications: [], requests: [], audit: [],
  users: [
    { username: 'super', password: 'super123', name: 'Obsa Temesgen', role: 'superadmin' },
    { username: 'admin', password: 'admin123', name: 'Chaltu Bekele', role: 'admin' },
    { username: 'teacher', password: 'teach123', name: 'Abdi Gemechu', role: 'teacher' },
    { username: 'librarian', password: 'lib123', name: 'Hawi Tolera', role: 'librarian' },
    { username: 'parent', password: 'parent123', name: 'Lemma Dida', role: 'parent', children: ['JT-1001'] }
  ],
  students: [
    { id: 'JT-1001', name: 'Boontu Lemma', grade: '10', section: 'A', status: 'Active', qr: 'a1f93c0de2b4', marks: m(96, 91, 94, 98), transcript: { records: [hist('2022/23', '7', 82), hist('2023/24', '8', 86)], exams: [] } },
    { id: 'JT-1002', name: 'Gemechis Adugna', grade: '10', section: 'A', status: 'Active', qr: 'b7c21e9f04aa', marks: m(88, 92, 90, 87) },
    { id: 'JT-1003', name: 'Sena Mulugeta', grade: '10', section: 'B', status: 'Active', qr: 'c3d88a17e5f0', marks: m(93, 95, 89, 92) },
    { id: 'JT-1004', name: 'Kenenisa Tufa', grade: '9', section: 'A', status: 'Active', qr: 'd9e04b6c71a2', marks: m(78, 84, 80, 90) }
  ],
  permissions: [
    { id: 1, by: 'JT-1001', name: 'Boontu Lemma', category: 'Medical', details: 'Dental appointment on Friday morning.', status: 'Pending', date: '2026-12-07' },
    { id: 2, by: 'parent', name: 'Lemma Dida', category: 'Early leave', details: 'Family travel to Adama.', status: 'Approved', date: '2026-12-02' }
  ],
  library: [
    { id: 1, title: 'Grade 10 Mathematics', author: 'Ministry of Education', category: 'Mathematics', status: 'Published', uploadedBy: 'Hawi Tolera', date: '2026-11-20' },
    { id: 2, title: 'Seenaa Afaan Oromoo', author: 'JIITUU Library', category: 'Afaan Oromoo', status: 'Published', uploadedBy: 'Hawi Tolera', date: '2026-11-28' },
    { id: 3, title: 'Physics Past Papers 2025', author: 'Exam Office', category: 'Physics', status: 'Published', uploadedBy: 'Chaltu Bekele', date: '2026-12-01' }
  ],
  attendance: [
    { studentId: 'JT-1001', date: '2026-12-07', status: 'Present' }, { studentId: 'JT-1002', date: '2026-12-07', status: 'Late' },
    { studentId: 'JT-1003', date: '2026-12-07', status: 'Absent' }, { studentId: 'JT-1004', date: '2026-12-07', status: 'Present' }
  ],
  fees: [
    { id: 1, studentId: 'JT-1001', term: 'Semester 1', amount: 4500, paid: true, receipt: 'RC-2026-001' },
    { id: 2, studentId: 'JT-1002', term: 'Semester 1', amount: 4500, paid: false, receipt: null },
    { id: 3, studentId: 'JT-1003', term: 'Semester 1', amount: 4500, paid: true, receipt: 'RC-2026-002' },
    { id: 4, studentId: 'JT-1004', term: 'Semester 1', amount: 4000, paid: false, receipt: null }
  ],
  timetable: {
    periods: ['8:00', '8:50', '9:40', '10:50', '11:40'],
    days: { Monday: ['Mathematics', 'English', 'Physics', 'Afaan Oromoo', 'Biology'], Tuesday: ['Physics', 'Mathematics', 'Chemistry', 'English', 'IT'],
      Wednesday: ['Afaan Oromoo', 'Biology', 'Mathematics', 'Civics', 'Sports'], Thursday: ['English', 'Chemistry', 'Physics', 'Mathematics', 'Geography'],
      Friday: ['Mathematics', 'Afaan Oromoo', 'IT', 'English', 'History'] }
  },
  announcements: [
    { title: 'Semester 1 exams begin 15 January', date: '2026-12-05' },
    { title: 'Parent meeting this Saturday at 9:00', date: '2026-12-03' }
  ]
};
