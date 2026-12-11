const express = require('express'), multer = require('multer'), Database = require('better-sqlite3');
const bcrypt = require('bcryptjs'), crypto = require('crypto'), path = require('path'), fs = require('fs');

const PORT = process.env.PORT || 3000;
const ADMIN_PHONE = process.env.ADMIN_PHONE || '';
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data'), UP = path.join(DATA, 'uploads');
fs.mkdirSync(UP, { recursive: true });

const db = new Database(path.join(DATA, 'site.db'));
db.exec(`
create table if not exists users(id integer primary key, first text, last text, phone text unique, role text, pass text, is_admin integer default 0, created integer);
create table if not exists sessions(token text primary key, user_id integer);
create table if not exists media(id integer primary key, user_id integer, title text, caption text, type text, file text, hidden integer default 0, created integer);`);

const norm = s => {
  let p = String(s || '').replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/\D/g, '');
  if (p.length === 10 && p[0] === '9') p = '0' + p;
  return p;
};
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  const m = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  req.user = m ? db.prepare('select u.* from sessions s join users u on u.id=s.user_id where s.token=?').get(m[1]) : null;
  next();
});
const need = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'ابتدا وارد شوید' });
const adm = (req, res, next) => req.user && req.user.is_admin ? next() : res.status(403).json({ error: 'دسترسی ندارید' });
const pub = u => ({ id: u.id, first: u.first, last: u.last, phone: u.phone, role: u.role, admin: !!u.is_admin });
const err = (res, code, error) => res.status(code).json({ error });

function startSession(res, id) {
  const t = crypto.randomBytes(32).toString('hex');
  db.prepare('insert into sessions values(?,?)').run(t, id);
  res.setHeader('Set-Cookie', `sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000` + (process.env.COOKIE_SECURE ? '; Secure' : ''));
}

app.post('/api/register', (req, res) => {
  const b = req.body || {}, first = String(b.first || '').trim(), last = String(b.last || '').trim();
  const role = String(b.role || '').trim(), phone = norm(b.phone), pw = String(b.password || '');
  if (!first || !last || !role) return err(res, 400, 'همه‌ی فیلدها را پر کنید');
  if (phone.length < 10 || phone.length > 13) return err(res, 400, 'شماره تلفن معتبر نیست');
  if (pw.length < 6) return err(res, 400, 'رمز عبور حداقل ۶ کاراکتر باشد');
  if (db.prepare('select 1 from users where phone=?').get(phone)) return err(res, 409, 'این شماره قبلاً ثبت شده است');
  const first_user = db.prepare('select count(*) c from users').get().c === 0;
  const isAdmin = ADMIN_PHONE ? (norm(ADMIN_PHONE) === phone ? 1 : 0) : (first_user ? 1 : 0);
  const r = db.prepare('insert into users(first,last,phone,role,pass,is_admin,created) values(?,?,?,?,?,?,?)')
    .run(first, last, phone, role, bcrypt.hashSync(pw, 10), isAdmin, Date.now());
  startSession(res, r.lastInsertRowid);
  res.json(pub(db.prepare('select * from users where id=?').get(r.lastInsertRowid)));
});

app.post('/api/login', (req, res) => {
  const u = db.prepare('select * from users where phone=?').get(norm((req.body || {}).phone));
  if (!u || !bcrypt.compareSync(String((req.body || {}).password || ''), u.pass)) return err(res, 401, 'شماره یا رمز عبور اشتباه است');
  startSession(res, u.id);
  res.json(pub(u));
});
app.post('/api/logout', (req, res) => {
  const m = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  if (m) db.prepare('delete from sessions where token=?').run(m[1]);
  res.setHeader('Set-Cookie', 'sid=; Path=/; Max-Age=0');
  res.json({ ok: true });
});
app.get('/api/me', need, (req, res) => res.json(pub(req.user)));

const up = multer({
  storage: multer.diskStorage({
    destination: UP,
    filename: (q, f, cb) => cb(null, crypto.randomBytes(12).toString('hex') + path.extname(f.originalname).toLowerCase().replace(/[^.a-z0-9]/g, ''))
  }),
  limits: { fileSize: (+process.env.MAX_MB || 500) * 1048576 },
  fileFilter: (q, f, cb) => cb(null, /^(image\/(jpeg|png|gif|webp)|video\/(mp4|webm|quicktime))$/.test(f.mimetype))
});

app.post('/api/media', need, up.single('file'), (req, res) => {
  const title = String(req.body.title || '').trim();
  if (!req.file) return err(res, 400, 'فقط عکس (jpg، png، gif، webp) یا ویدیو (mp4، webm، mov) مجاز است');
  if (!title) { fs.unlink(req.file.path, () => {}); return err(res, 400, 'عنوان را وارد کنید'); }
  db.prepare('insert into media(user_id,title,caption,type,file,created) values(?,?,?,?,?,?)')
    .run(req.user.id, title, String(req.body.caption || '').trim(), req.file.mimetype.startsWith('video') ? 'video' : 'image', req.file.filename, Date.now());
  res.json({ ok: true });
});

app.get('/api/media', need, (req, res) => {
  const rows = db.prepare('select m.*,u.first,u.last,u.role from media m join users u on u.id=m.user_id order by m.created desc').all()
    .filter(m => !m.hidden || req.user.is_admin || m.user_id === req.user.id)
    .map(m => ({ id: m.id, title: m.title, caption: m.caption, type: m.type, url: '/uploads/' + m.file, hidden: !!m.hidden, owner: m.user_id, name: m.first + ' ' + m.last, role: m.role, created: m.created }));
  res.json(rows);
});

app.delete('/api/media/:id', need, (req, res) => {
  const m = db.prepare('select * from media where id=?').get(req.params.id);
  if (!m) return err(res, 404, 'یافت نشد');
  if (!req.user.is_admin && m.user_id !== req.user.id) return err(res, 403, 'دسترسی ندارید');
  fs.unlink(path.join(UP, m.file), () => {});
  db.prepare('delete from media where id=?').run(m.id);
  res.json({ ok: true });
});

app.post('/api/media/:id/hide', adm, (req, res) => {
  db.prepare('update media set hidden=1-hidden where id=?').run(req.params.id);
  res.json({ ok: true });
});

app.delete('/api/admin/users/:id/media', adm, (req, res) => {
  db.prepare('select file from media where user_id=?').all(req.params.id).forEach(m => fs.unlink(path.join(UP, m.file), () => {}));
  db.prepare('delete from media where user_id=?').run(req.params.id);
  res.json({ ok: true });
});

const members = () => db.prepare(`select u.id,u.first,u.last,u.phone,u.role,
  coalesce(sum(m.type='image'),0) im, coalesce(sum(m.type='video'),0) vi, count(m.id) n
  from users u left join media m on m.user_id=u.id group by u.id order by n desc`).all();

app.get('/api/admin/overview', adm, (req, res) => {
  const t0 = new Date().setHours(0, 0, 0, 0), day = 864e5;
  const times = db.prepare('select created from media').all().map(r => r.created);
  const days = [...Array(7)].map((_, k) => { const s = t0 - (6 - k) * day; return { t: s, n: times.filter(t => t >= s && t < s + day).length }; });
  const hidden = db.prepare('select count(*) c from media where hidden=1').get().c;
  res.json({ members: members(), days, hidden });
});

app.get('/api/admin/export.csv', adm, (req, res) => {
  const c = v => '"' + String(v).replace(/"/g, '""') + '"';
  const rows = [['نام', 'نام خانوادگی', 'سمت', 'تلفن', 'عکس', 'ویدیو', 'مجموع']]
    .concat(members().map(m => [m.first, m.last, m.role, m.phone, m.im, m.vi, m.n]));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="members.csv"');
  res.send('\ufeff' + rows.map(r => r.map(c).join(',')).join('\n'));
});

// فایل‌های بارگذاری‌شده فقط برای کاربران واردشده قابل دسترسی است
app.use('/uploads', need, (req, res, next) => { res.setHeader('X-Content-Type-Options', 'nosniff'); next(); }, express.static(UP));
app.use(express.static(path.join(__dirname, 'public')));
app.use((e, req, res, next) => err(res, 400, e.code === 'LIMIT_FILE_SIZE' ? 'حجم فایل بیش از حد مجاز است' : 'خطا در پردازش درخواست'));

app.listen(PORT, () => console.log('Azna Khabar running on port ' + PORT));
