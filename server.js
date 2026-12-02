const express = require('express');
const { createClient } = require('@libsql/client');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');

const PORT = process.env.PORT || 3000;

if (!process.env.TURSO_DATABASE_URL) {
  console.warn('Warning: TURSO_DATABASE_URL is not set.');
}

const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN,
});

// ---------- DAILY CHALLENGE HELPERS ----------
const TZ = 'Africa/Cairo';
const MAX_QUEUE = Number(process.env.MAX_QUEUE) || 365; // max quizzes waiting in the queue
const todayStr = () => new Date().toLocaleDateString('en-CA', { timeZone: TZ }); // YYYY-MM-DD

function secondsLeftToday() {
  const p = Object.fromEntries(
    new Intl.DateTimeFormat('en-GB', {
      timeZone: TZ, hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    }).formatToParts(new Date()).map((x) => [x.type, x.value])
  );
  return 86400 - (+p.hour * 3600 + +p.minute * 60 + +p.second);
}

// Assign the next queued quiz to today if none is scheduled yet
async function ensureToday() {
  const today = todayStr();
  const has = await db.execute({ sql: 'SELECT 1 FROM quizzes WHERE scheduled_date=? LIMIT 1', args: [today] });
  if (has.rows.length) return;
  try {
    await db.execute({
      sql: `UPDATE quizzes SET scheduled_date=? WHERE id=(
              SELECT id FROM quizzes WHERE scheduled_date IS NULL AND active=1
              ORDER BY queue_pos, id LIMIT 1)`,
      args: [today],
    });
  } catch (e) {
    if (!String(e?.message || '').includes('UNIQUE')) throw e; // another request already assigned it
  }
}

const hasEn = (q) => !!(q.title_en && String(q.title_en).trim());
const canPlay = (q) => q.scheduled_date === todayStr() || Number(q.reopened) === 1; // today's quiz, or reopened by admin

// ---------- DATABASE ----------
async function initDb() {
  await db.batch(
    [
      `CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('student','admin')),
        points INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS quizzes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        passage_ref TEXT,
        passage_text TEXT NOT NULL,
        bonus_points INTEGER NOT NULL DEFAULT 5,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS questions(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        quiz_id INTEGER NOT NULL REFERENCES quizzes(id) ON DELETE CASCADE,
        text TEXT NOT NULL,
        options TEXT NOT NULL,
        correct_index INTEGER NOT NULL,
        points INTEGER NOT NULL DEFAULT 10,
        position INTEGER NOT NULL DEFAULT 0
      )`,
      `CREATE TABLE IF NOT EXISTS attempts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        quiz_id INTEGER NOT NULL REFERENCES quizzes(id) ON DELETE CASCADE,
        score INTEGER NOT NULL,
        bonus INTEGER NOT NULL DEFAULT 0,
        finish_rank INTEGER NOT NULL,
        submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id, quiz_id)
      )`,
      `CREATE TABLE IF NOT EXISTS answers(
        attempt_id INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
        question_id INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
        chosen_index INTEGER NOT NULL,
        is_correct INTEGER NOT NULL,
        PRIMARY KEY(attempt_id, question_id)
      )`,
    ],
    'write'
  );

  // ---------- DAILY QUEUE MIGRATION ----------
  for (const sql of [
    'ALTER TABLE quizzes ADD COLUMN scheduled_date TEXT',
    'ALTER TABLE quizzes ADD COLUMN queue_pos INTEGER NOT NULL DEFAULT 0',
    // ---- bilingual + reopen migration (existing columns are the Arabic version) ----
    'ALTER TABLE quizzes ADD COLUMN title_en TEXT',
    'ALTER TABLE quizzes ADD COLUMN passage_ref_en TEXT',
    'ALTER TABLE quizzes ADD COLUMN passage_text_en TEXT',
    'ALTER TABLE quizzes ADD COLUMN reopened INTEGER NOT NULL DEFAULT 0',
    'ALTER TABLE questions ADD COLUMN text_en TEXT',
    'ALTER TABLE questions ADD COLUMN options_en TEXT',
    'ALTER TABLE attempts ADD COLUMN lang TEXT',
  ]) {
    try { await db.execute(sql); } catch (_) { /* column already exists */ }
  }
  await db.execute(`CREATE TABLE IF NOT EXISTS quiz_lang(
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    quiz_id INTEGER NOT NULL REFERENCES quizzes(id) ON DELETE CASCADE,
    lang TEXT NOT NULL CHECK(lang IN ('ar','en')),
    chosen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(user_id, quiz_id)
  )`);
  await db.execute(
    'CREATE UNIQUE INDEX IF NOT EXISTS one_quiz_per_day ON quizzes(scheduled_date) WHERE scheduled_date IS NOT NULL'
  );

  // ---------- THE ONE ADMIN ACCOUNT (created from env vars, never via signup) ----------
  const adminCheck = await db.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1");
  if (!adminCheck.rows.length) {
    const u = process.env.ADMIN_USER || 'admin';
    const p = process.env.ADMIN_PASS || 'admin123';
    await db.execute({
      sql: "INSERT INTO users(name,username,password_hash,role) VALUES(?,?,?,'admin')",
      args: ['مدرس الفصل', u, bcrypt.hashSync(p, 10)],
    });
    console.log(`Admin created -> username: ${u}  (CHANGE THE PASSWORD via ADMIN_PASS env var before first run!)`);
  }
}

// ---------- APP ----------
const app = express();
app.use(express.json({ limit: '200kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const cookie = (req, k) =>
  (req.headers.cookie || '')
    .split(';')
    .map((s) => s.trim().split('='))
    .find((x) => x[0] === k)?.[1];

async function auth(req, res, next) {
  try {
    const t = cookie(req, 'sid');
    if (!t) return res.status(401).json({ error: 'سجّل الدخول أولاً' });

    const r = await db.execute({
      sql: 'SELECT u.id,u.name,u.username,u.role,u.points FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?',
      args: [t],
    });
    const u = r.rows[0];
    if (!u) return res.status(401).json({ error: 'سجّل الدخول أولاً' });

    req.user = u;
    next();
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
}

const adminOnly = (req, res, next) =>
  req.user.role === 'admin' ? next() : res.status(403).json({ error: 'للمدرس فقط' });

async function login(res, id) {
  const t = crypto.randomBytes(32).toString('hex');
  await db.execute({
    sql: 'INSERT INTO sessions(token,user_id) VALUES(?,?)',
    args: [t, id],
  });
  res.setHeader(
    'Set-Cookie',
    `sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${60 * 60 * 24 * 30}`
  );
}

app.post('/api/signup', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (name.length < 2 || username.length < 3 || password.length < 4) {
      return res.status(400).json({ error: 'تأكد من الاسم (٢+) واسم المستخدم (٣+) وكلمة السر (٤+)' });
    }

    const exists = await db.execute({
      sql: 'SELECT 1 FROM users WHERE username=? LIMIT 1',
      args: [username],
    });
    if (exists.rows.length) {
      return res.status(409).json({ error: 'اسم المستخدم مأخوذ، جرب غيره' });
    }

    const r = await db.execute({
      sql: "INSERT INTO users(name,username,password_hash,role) VALUES(?,?,?,'student')",
      args: [name, username, bcrypt.hashSync(password, 10)],
    });

    await login(res, Number(r.lastInsertRowid));
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const r = await db.execute({
      sql: 'SELECT * FROM users WHERE username=? LIMIT 1',
      args: [username],
    });
    const u = r.rows[0];
    if (!u || !bcrypt.compareSync(password, u.password_hash)) {
      return res.status(401).json({ error: 'اسم المستخدم أو كلمة السر غلط' });
    }

    await login(res, Number(u.id));
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.post('/api/logout', async (req, res) => {
  try {
    const sid = cookie(req, 'sid') || '';
    if (sid) {
      await db.execute({
        sql: 'DELETE FROM sessions WHERE token=?',
        args: [sid],
      });
    }
    res.setHeader('Set-Cookie', 'sid=; Max-Age=0; Path=/');
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.get('/api/me', auth, (req, res) => res.json(req.user));

// ---- student side ----
app.get('/api/quizzes', auth, async (req, res) => {
  try {
    await ensureToday();
    const today = todayStr();
    const isAdmin = req.user.role === 'admin';
    const r = await db.execute({
      sql: `
        SELECT q.id,q.title,q.title_en,q.passage_ref,q.bonus_points,q.active,q.created_at,q.scheduled_date,q.reopened,
          (q.title_en IS NOT NULL AND q.title_en<>'') AS has_en,
          (SELECT COUNT(*) FROM questions WHERE quiz_id=q.id) AS n_questions,
          (SELECT COALESCE(SUM(points),0) FROM questions WHERE quiz_id=q.id) AS max_score,
          (SELECT COUNT(*) FROM attempts WHERE quiz_id=q.id) AS n_attempts,
          a.score AS my_score, a.bonus AS my_bonus, a.finish_rank AS my_rank,
          COALESCE(ql.lang, a.lang, CASE WHEN a.id IS NOT NULL THEN 'ar' END) AS my_lang
        FROM quizzes q
        LEFT JOIN attempts a ON a.quiz_id=q.id AND a.user_id=?
        LEFT JOIN quiz_lang ql ON ql.quiz_id=q.id AND ql.user_id=?
        ${isAdmin ? '' : 'WHERE q.active=1 AND (q.scheduled_date=? OR q.reopened=1 OR a.id IS NOT NULL)'}
        ORDER BY (q.scheduled_date IS NULL) DESC, q.scheduled_date DESC, q.queue_pos, q.id`,
      args: isAdmin ? [req.user.id, req.user.id] : [req.user.id, req.user.id, today],
    });
    res.json(r.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.get('/api/today', auth, (req, res) =>
  res.json({ date: todayStr(), seconds_left: secondsLeftToday() })
);

app.get('/api/quizzes/:id', auth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const qRes = await db.execute({ sql: 'SELECT * FROM quizzes WHERE id=? LIMIT 1', args: [req.params.id] });
    const q = qRes.rows[0];
    if (!q || (!q.active && !isAdmin)) return res.status(404).json({ error: 'الدرس غير موجود' });

    const attRes = await db.execute({
      sql: 'SELECT * FROM attempts WHERE quiz_id=? AND user_id=? LIMIT 1',
      args: [q.id, req.user.id],
    });
    const att = attRes.rows[0];
    if (!isAdmin && !att && !canPlay(q)) return res.status(404).json({ error: 'التحدي غير متاح اليوم' });

    // language: admin previews any; a student only ever gets the language they locked in
    let lang;
    if (isAdmin) {
      lang = req.query.lang === 'en' ? 'en' : 'ar';
    } else {
      const lr = await db.execute({ sql: 'SELECT lang FROM quiz_lang WHERE quiz_id=? AND user_id=? LIMIT 1', args: [q.id, req.user.id] });
      lang = lr.rows[0]?.lang || (att ? att.lang || 'ar' : null);
      if (!lang) return res.json({ needs_language: true, id: q.id, has_en: hasEn(q) });
    }
    if (lang === 'en' && !hasEn(q)) return res.status(404).json({ error: 'لا توجد نسخة إنجليزية لهذا الدرس' });
    const en = lang === 'en';

    const qsRes = await db.execute({ sql: 'SELECT * FROM questions WHERE quiz_id=? ORDER BY position,id', args: [q.id] });
    let mine = {};
    if (att) {
      const ansRes = await db.execute({ sql: 'SELECT question_id,chosen_index FROM answers WHERE attempt_id=?', args: [att.id] });
      mine = Object.fromEntries(ansRes.rows.map((a) => [a.question_id, a.chosen_index]));
    }

    res.json({
      id: q.id,
      lang,
      title: en ? q.title_en : q.title,
      passage_ref: en ? q.passage_ref_en || '' : q.passage_ref,
      passage_text: en ? q.passage_text_en : q.passage_text,
      bonus_points: q.bonus_points,
      attempt: att ? { score: att.score, bonus: att.bonus, rank: att.finish_rank } : null,
      questions: qsRes.rows.map((x) => ({
        id: x.id,
        text: en ? x.text_en : x.text,
        options: JSON.parse(en ? x.options_en : x.options),
        points: x.points,
        ...(att ? { correct_index: x.correct_index, chosen_index: mine[x.id] } : {}),
      })),
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

// student picks ONE language for a quiz; it is locked forever (INSERT OR IGNORE on the primary key)
app.post('/api/quizzes/:id/language', auth, async (req, res) => {
  try {
    if (req.user.role === 'admin') return res.status(403).json({ error: 'المدرس لا يحل الأسئلة' });
    const lang = req.body?.lang;
    if (lang !== 'ar' && lang !== 'en') return res.status(400).json({ error: 'لغة غير صحيحة' });
    const qRes = await db.execute({ sql: 'SELECT * FROM quizzes WHERE id=? AND active=1 LIMIT 1', args: [req.params.id] });
    const q = qRes.rows[0];
    if (!q || !canPlay(q)) return res.status(404).json({ error: 'التحدي غير متاح اليوم' });
    if (lang === 'en' && !hasEn(q)) return res.status(400).json({ error: 'لا توجد نسخة إنجليزية لهذا الدرس' });
    const done = await db.execute({ sql: 'SELECT 1 FROM attempts WHERE quiz_id=? AND user_id=? LIMIT 1', args: [q.id, req.user.id] });
    if (done.rows.length) return res.status(409).json({ error: 'لقد حللت هذا الاختبار من قبل' });
    await db.execute({ sql: 'INSERT OR IGNORE INTO quiz_lang(user_id,quiz_id,lang) VALUES(?,?,?)', args: [req.user.id, q.id, lang] });
    const r = await db.execute({ sql: 'SELECT lang FROM quiz_lang WHERE user_id=? AND quiz_id=?', args: [req.user.id, q.id] });
    res.json({ lang: r.rows[0].lang, locked: r.rows[0].lang !== lang });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.post('/api/quizzes/:id/submit', auth, async (req, res) => {
  if (req.user.role === 'admin') {
    return res.status(403).json({ error: 'المدرس لا يحل الأسئلة' });
  }

  let tx;
  try {
    tx = await db.transaction('write');

    const qRes = await tx.execute({
      sql: 'SELECT * FROM quizzes WHERE id=? AND active=1 AND (scheduled_date=? OR reopened=1) LIMIT 1',
      args: [req.params.id, todayStr()],
    });
    const q = qRes.rows[0];
    if (!q) {
      await tx.rollback();
      return res.status(404).json({ error: 'انتهى وقت هذا التحدي' });
    }

    const dupRes = await tx.execute({
      sql: 'SELECT 1 FROM attempts WHERE quiz_id=? AND user_id=? LIMIT 1',
      args: [q.id, req.user.id],
    });
    if (dupRes.rows.length) {
      await tx.rollback();
      return res.status(409).json({ error: 'لقد حللت هذا الاختبار من قبل' });
    }

    const lgRes = await tx.execute({
      sql: 'SELECT lang FROM quiz_lang WHERE quiz_id=? AND user_id=? LIMIT 1',
      args: [q.id, req.user.id],
    });
    const chosenLang = lgRes.rows[0]?.lang;
    if (!chosenLang) {
      await tx.rollback();
      return res.status(400).json({ error: 'اختر لغة الاختبار أولاً' });
    }

    const qsRes = await tx.execute({
      sql: 'SELECT * FROM questions WHERE quiz_id=?',
      args: [q.id],
    });
    const qs = qsRes.rows;

    const given = req.body.answers || {};
    if (qs.some((x) => !Number.isInteger(given[x.id]))) {
      await tx.rollback();
      return res.status(400).json({ error: 'جاوب على كل الأسئلة' });
    }

    let score = 0;
    let max = 0;
    const graded = qs.map((x) => {
      const ok = given[x.id] === x.correct_index;
      max += x.points;
      if (ok) score += x.points;
      return { id: x.id, chosen: given[x.id], ok: ok ? 1 : 0, correct: x.correct_index };
    });

    const cntRes = await tx.execute({
      sql: 'SELECT COUNT(*) AS c FROM attempts WHERE quiz_id=?',
      args: [q.id],
    });
    const finish_rank = Number(cntRes.rows[0].c) + 1;
    const bonus = finish_rank <= 5 ? q.bonus_points : 0;

    const attIns = await tx.execute({
      sql: 'INSERT INTO attempts(user_id,quiz_id,score,bonus,finish_rank,lang) VALUES(?,?,?,?,?,?)',
      args: [req.user.id, q.id, score, bonus, finish_rank, chosenLang],
    });
    const attemptId = Number(attIns.lastInsertRowid);

    for (const g of graded) {
      await tx.execute({
        sql: 'INSERT INTO answers(attempt_id,question_id,chosen_index,is_correct) VALUES(?,?,?,?)',
        args: [attemptId, g.id, g.chosen, g.ok],
      });
    }

    await tx.execute({
      sql: 'UPDATE users SET points=points+? WHERE id=?',
      args: [score + bonus, req.user.id],
    });

    await tx.commit();
    res.json({ score, max, bonus, rank: finish_rank });
  } catch (e) {
    if (tx && !tx.closed) {
      try { await tx.rollback(); } catch (_) {}
    }
    if (e?.code === 'SQLITE_CONSTRAINT' || String(e?.message || '').includes('UNIQUE')) {
      return res.status(409).json({ error: 'لقد حللت هذا الاختبار من قبل' });
    }
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.get('/api/leaderboard', auth, async (req, res) => {
  try {
    const r = await db.execute(`
      SELECT u.id,u.name,u.points,(SELECT COUNT(*) FROM attempts WHERE user_id=u.id) AS quizzes_done
      FROM users u WHERE u.role='student' ORDER BY u.points DESC, u.name LIMIT 100
    `);
    res.json(r.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

// ---- admin side ----
app.post('/api/admin/quizzes', auth, adminOnly, async (req, res) => {
  const b = req.body || {};
  const T = (v) => String(v ?? '').trim();
  const qs = Array.isArray(b.questions) ? b.questions : [];
  if (!T(b.title) || !T(b.passage_text)) {
    return res.status(400).json({ error: 'اكتب عنوان الدرس ونص الآيات بالعربي' });
  }
  if (!T(b.title_en) || !T(b.passage_text_en)) {
    return res.status(400).json({ error: 'لازم تكتب النسخة الإنجليزية كمان: العنوان ونص الآيات (English version is required)' });
  }
  if (!qs.length) return res.status(400).json({ error: 'أضف سؤالاً واحداً على الأقل' });

  const clean = [];
  for (const [i, x] of qs.entries()) {
    const n = i + 1;
    if (!T(x.text) || !T(x.text_en)) {
      return res.status(400).json({ error: `السؤال ${n}: اكتب السؤال بالعربي والإنجليزي` });
    }
    const ar = Array.isArray(x.options) ? x.options : [];
    const en = Array.isArray(x.options_en) ? x.options_en : [];
    const opts = [], optsEn = [];
    let ci = -1;
    for (let j = 0; j < Math.min(6, Math.max(ar.length, en.length)); j++) {
      const a = T(ar[j]), e = T(en[j]);
      if (!a && !e) continue;
      if (!a || !e) return res.status(400).json({ error: `السؤال ${n}: الاختيار ${j + 1} لازم يتكتب بالعربي والإنجليزي` });
      if (j === x.correct) ci = opts.length;   // the model answer is shared by both languages
      opts.push(a); optsEn.push(e);
    }
    if (opts.length < 2 || ci < 0) {
      return res.status(400).json({ error: `السؤال ${n}: اكتب خيارين على الأقل (عربي + English) وحدد الإجابة الصحيحة` });
    }
    clean.push({ text: T(x.text), text_en: T(x.text_en), options: opts, options_en: optsEn, ci, points: Math.max(1, parseInt(x.points, 10) || 10) });
  }

  const queued = await db.execute('SELECT COUNT(*) AS c FROM quizzes WHERE scheduled_date IS NULL');
  if (Number(queued.rows[0].c) >= MAX_QUEUE) {
    return res.status(400).json({ error: `الطابور ممتلئ (${MAX_QUEUE} تحدي)` });
  }

  let tx;
  try {
    tx = await db.transaction('write');
    const r = await tx.execute({
      sql: `INSERT INTO quizzes(title,title_en,passage_ref,passage_ref_en,passage_text,passage_text_en,bonus_points,queue_pos)
            VALUES(?,?,?,?,?,?,?,(SELECT COALESCE(MAX(queue_pos),0)+1 FROM quizzes))`,
      args: [T(b.title), T(b.title_en), T(b.passage_ref), T(b.passage_ref_en), T(b.passage_text), T(b.passage_text_en),
             Math.max(0, parseInt(b.bonus_points, 10) || 0)],
    });
    const quizId = Number(r.lastInsertRowid);
    for (const [i, x] of clean.entries()) {
      await tx.execute({
        sql: 'INSERT INTO questions(quiz_id,text,text_en,options,options_en,correct_index,points,position) VALUES(?,?,?,?,?,?,?,?)',
        args: [quizId, x.text, x.text_en, JSON.stringify(x.options), JSON.stringify(x.options_en), x.ci, x.points, i],
      });
    }
    await tx.commit();
    res.json({ id: quizId });
  } catch (e) {
    if (tx && !tx.closed) { try { await tx.rollback(); } catch (_) {} }
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.patch('/api/admin/quizzes/:id', auth, adminOnly, async (req, res) => {
  try {
    await db.execute({
      sql: 'UPDATE quizzes SET active=? WHERE id=?',
      args: [req.body.active ? 1 : 0, req.params.id],
    });
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

// admin: make an EXPIRED quiz available again (or close it again) with one click
app.patch('/api/admin/quizzes/:id/reopen', auth, adminOnly, async (req, res) => {
  try {
    const want = req.body?.reopened ? 1 : 0;
    const r = await db.execute({ sql: 'SELECT scheduled_date FROM quizzes WHERE id=? LIMIT 1', args: [req.params.id] });
    const q = r.rows[0];
    if (!q) return res.status(404).json({ error: 'الدرس غير موجود' });
    if (want && !(q.scheduled_date && q.scheduled_date < todayStr())) {
      return res.status(400).json({ error: 'التحدي لسه ما انتهاش' });
    }
    await db.execute({ sql: 'UPDATE quizzes SET reopened=? WHERE id=?', args: [want, req.params.id] });
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.delete('/api/admin/quizzes/:id', auth, adminOnly, async (req, res) => {
  let tx;
  try {
    tx = await db.transaction('write');
    await tx.execute({
      sql: `UPDATE users SET points=points-(SELECT COALESCE(SUM(score+bonus),0) FROM attempts WHERE user_id=users.id AND quiz_id=?)
            WHERE id IN (SELECT user_id FROM attempts WHERE quiz_id=?)`,
      args: [req.params.id, req.params.id],
    });
    await tx.execute({
      sql: 'DELETE FROM quizzes WHERE id=?',
      args: [req.params.id],
    });
    await tx.commit();
    res.json({ ok: true });
  } catch (e) {
    if (tx && !tx.closed) {
      try { await tx.rollback(); } catch (_) {}
    }
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

app.get('/api/admin/quizzes/:id/results', auth, adminOnly, async (req, res) => {
  try {
    const r = await db.execute({
      sql: `SELECT u.name,a.score,a.bonus,a.finish_rank,a.lang,a.submitted_at FROM attempts a JOIN users u ON u.id=a.user_id
            WHERE a.quiz_id=? ORDER BY a.finish_rank`,
      args: [req.params.id],
    });
    res.json(r.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'خطأ في الخادم' });
  }
});

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`Sunday School app running on http://localhost:${PORT}`));
  })
  .catch((e) => {
    console.error('Failed to initialize database:', e);
    process.exit(1);
  });