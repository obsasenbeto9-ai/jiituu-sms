# JIITUU — Student Management & Digital Services System

## Project structure
```
jiituu/
├── client/            Browser app (what users see): index.html, app.js, style.css
├── server/            Node.js + Express API, database layer, tests
│   ├── server.js      all API routes and rules
│   ├── db.js          MongoDB or data.json storage
│   ├── index.js       starts the server
│   ├── seed.js        demo data
│   ├── tests/         automatic checks (npm test)
│   └── .env.example   copy to server/.env and fill in
├── docker-compose.yml local MongoDB (optional)
└── package.json       root shortcuts: npm install, npm start, npm test
```
The server serves the `client/` folder, so one command starts both: `npm install` then `npm start` in this folder, then open http://localhost:3000. The `.env` file lives in `server/`.

Full-stack web app built from the JIITUU project documentation (Node.js + Express API, HTML/CSS/JS frontend, light & dark themes).

## Run in VS Code with a database
1. Install **Node.js 18+** and open this folder in VS Code (install the recommended extensions: *MongoDB for VS Code*).
2. Get MongoDB: free **MongoDB Atlas** cluster, or locally with `docker compose up -d`.
3. Copy `server/.env.example` to `server/.env`; set `MONGODB_URI` (Atlas: Connect → Drivers → copy the string) and a long random `JWT_SECRET`.
4. Terminal: `npm install` then `npm start` (or press F5 → "Run JIITUU"). Open http://localhost:3000
5. In the MongoDB extension, connect with the same URI: database `jiituu`, collection `store`.

First start seeds demo data, or imports your existing `data.json` automatically. Without `MONGODB_URI` the app keeps using `data.json`.
Data model: one document per collection in `store` (`students`, `users`, `fees`, `audit`, ...). The app keeps a live copy in memory and writes only changed collections to MongoDB. This suits a pilot; for very large schools split each collection into its own MongoDB collection.
Uploaded files still live in `private/` and `uploads/` on the server disk. On a cloud host use a persistent disk or move them to object storage (Cloudinary/S3).

## Demo accounts
| Role | Username | Password |
|---|---|---|
| Super admin | super | super123 |
| School admin | admin | admin123 |
| Teacher | teacher | teach123 |
| Librarian | librarian | lib123 |
| Parent | parent | parent123 |
| Student | JT-1001 | JT-1001 (ID number is username and password) |

Data is saved to `data.json` (delete it to reset). For production, replace the JSON store with MongoDB (MERN) and hash passwords.

## New modules
Attendance (teachers take daily attendance), Fees (payments with receipt numbers), Timetable, and Report card (use **Download PDF** → "Save as PDF" in the print dialog).
Also: multiple schools with data isolation, Super Admin school & account management, teacher marks entry with locking and audit log, printable ID card with real QR code, document verification & general services, and notifications (absence, marks, decisions).
Also: Reports & analytics (Excel + PDF export), PDF upload to the digital library (preview/download), bulk student import from Excel, and Certificates of Achievement for the Top 3. Uploaded files are stored in `uploads/`.

## Security & governance (v3)
- Passwords hashed with scrypt (old plain passwords are converted automatically on start). Signed login tokens (8 h). Set `JWT_SECRET` in production.
- Two-factor authentication (Google Authenticator) from the dashboard; required for administrators.
- Super Admin can suspend, restore or withdraw authority instantly; the last active Super Admin is protected.
- Student documents are stored in `private/` and open only for the owner, linked parent and same-school admins. Statuses: Submitted, Under Review, Verified, Rejected (with reason), Resubmission Required.
- Permissions: "More info" with comments, overdue flag, approved absence/medical marks attendance as Excused. Fees show overdue.

## v4
Settings (school profile, academic year, semesters, weighted assessment components, tie-break subject, grades, sections, departments, subjects), announcements, parents & guardian linking, publication consent, timetable builder with teacher/room conflict detection, celebration approval with Student of the Year and history, and real-time notifications (Server-Sent Events).

## v5 — email, SMS, password recovery, backups, full reports
Set these environment variables (e.g. in a `.env` loaded by your host):
| Variable | Purpose |
|---|---|
| `JWT_SECRET` | Secret for signing login tokens |
| `BASE_URL` | Public site address, used in password-reset links |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` | Email (nodemailer). Without them, emails are printed in the server console |
| `SMS_URL`, `SMS_TOKEN`, `SMS_SENDER` | SMS provider HTTP endpoint; receives JSON `{ to, message, sender }` |

- Users add email/phone and choose email/SMS notifications in **My profile**.
- **Forgot password?** on the sign-in screen sends a 30-minute reset link.
- Backups: automatic daily copy in `backups/` (14 kept); Super Admin can back up now or restore.
- Reports: totals, students by school/class, performance by subject, attendance, documents, library uploads & downloads, top-10 ranking, user activity — all exportable to Excel and PDF.

## v6
- Teacher assignments (class + subject); teachers see, mark and take attendance only for assigned classes.
- 2FA is required for Super Admins and School Admins (set `REQUIRE_2FA=false` only for local testing).
- Edit students, status (Active/Transferred/Graduated/Suspended), student photo, ID reissue that revokes the old QR; verification shows the photo.
- Permission categories from Settings, attachments, admins notified of new requests.
- Fee structures per grade/term, PDF receipts, overdue reminders (manual + weekly).
- Top 3 by grade and section. Dark theme is black & gold (section 16).

## v7
Library management (draft/publish/unpublish, edit, delete, covers, categories from Settings), 10-minute signed links for private files, exam schedule, marks import/export with Excel, parent-initiated student registration, invitations by email, audit log with IP address, data retention settings, and "show all" pagination for long tables.

## v8
Per-period attendance (Settings → Attendance mode), several roles per person and per-area switches (Accounts → Roles & access), file content checks (PDF/PNG/JPEG signatures) with optional ClamAV scanning (`CLAMAV=1`, needs `clamscan` installed), 10-minute signed links for student photos, award cards for celebrations.

## v9
- **Staff map (Super Admin):** teachers and school admins who tick "Share my location with the Super Administrator" in My profile appear on an OpenStreetMap (Leaflet) map with school positions. Browsers allow location only on https or localhost.
- **School administrators:** only the Super Admin can register them (Accounts / Invite), with a limit per school (default 3, set in Schools).
- **Marks:** teachers can enter marks only for their assigned class+subject, only for active students, with a valid component and score 0–100. A mark can be entered once; a later change goes to **Mark approvals** for the school admin. Locked periods stay locked. All actions are in the audit log.

## v10
- **Classes & staff** (admin): add/delete classes, homeroom teacher per class, department per teacher, and "takes attendance for all classes" per teacher. Homeroom teachers can take attendance for their own class.
- **Several roles:** all pages honour extra roles. **Switches** can be whole areas (`fees`) or only reading/changing (`fees:write`, `marks:read`).
- **Librarians** can serve several schools; library resources belong to one school or to all schools.
- **Resubmission:** when a document is "Resubmission Required", the owner uploads a new file on the same request; history is kept.
- **Report card:** choose a previous semester; **Download PDF** is generated by the server (Latin text only).
- **Security:** login lockout (5 wrong passwords = 15 min), rate limiting on sign-in and password reset, security headers, HTTPS redirect/HSTS and optional built-in https (see `.env.example`). Lockout counters are kept in memory and reset when the server restarts.

## Testing (v11)
`tests/smoke.js` runs 60 checks against a running server (sign-in for every role, role limits, marks rules and approvals, attendance, fees, documents and resubmission, signed file links, library upload, timetable conflicts, celebrations, reports, backups, map, admin limits, lockout).
1. Use an empty database: delete `data.json` (or use an empty MongoDB database).
2. Start the server: `PORT=3999 REQUIRE_2FA=false npm start` (on Windows PowerShell: `$env:PORT=3999; $env:REQUIRE_2FA="false"; npm start`).
3. In a second terminal: `npm test`.
`tests/twofa.js` checks the two-factor flow and must run against a fresh database with 2FA required (do not set `REQUIRE_2FA`): `PORT=3999 npm start`, then `npm run test:2fa`.

## v12 — Transcripts (Ethiopia)
Menu **Transcripts**: two official formats.
- **Special boarding school admission:** Grades 7–8 (both semesters of each year; Grade 8 regional exam shown if entered).
- **University admission:** Grades 9–12 and the Grade 10 national examination (Grade 12 examination shown if entered).
School admin: *Archive results* saves the current year of all active students into their transcripts; *Add or correct a yearly record* is for earlier years and students who joined from other schools; *National or regional examination result* for Grade 8/10/12.
**Issue official PDF** creates a unique code, logged under the student; anyone can check it at `/#verify=CODE` (no sign-in). Incomplete transcripts need confirmation and say INCOMPLETE. Students and parents see their own record, download an *unofficial* PDF and send "Request official copy" to the school.
Demo: JT-1001 has Grades 7–8 records.
