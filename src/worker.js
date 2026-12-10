// Форум SSH: один Worker. /api/* обрабатывает код, всё остальное отдаёт статика из public/ (Static Assets).

const ONE_MIN = 60_000;
const ONE_HOUR = 60 * ONE_MIN;
const ONE_DAY = 24 * ONE_HOUR;
const SESSION_TTL = 30 * ONE_DAY;
const FOREVER = 253402300799000;          // 9999-12-31: «бессрочно»
const PBKDF2_ITER = 100_000;              // предел, который допускает WebCrypto в Workers
const MAX_BODY = 64 * 1024;
const BAD_LOGIN = 'Неверный логин или пароль.';
const SECTIONS = new Set(['b', 'tech', 'sec', 'crypto']);
const LOGIN_RE = /^[A-Za-z0-9_]{3,20}$/;
const NICK_RE = /^[\p{L}\p{N}_-]{3,20}$/u;
// Широкий шаблон намеренно: лучше лишний раз запретить, чем пропустить ссылку.
const LINK_RE = /(https?:\/\/|www\.|\b[a-z0-9-]+\.(?:com|net|org|ru|io|me|xyz|info|biz|top|site|link|onion)\b)/i;
const SORT = {
  new: 't.created DESC',
  old: 't.created ASC',
  replies: 'replies DESC, t.created DESC',
  activity: 'lastact DESC',
};
const LIMITS = {
  minutePosts: 10,
  minutePostsNew: 4,
  captchaAfterPerMinute: 3,
  threadsPerHour: 3,
  threadsPerHourNew: 1,
  newAccountMs: ONE_DAY,
  repeatWindowMs: 10 * ONE_MIN,
  loginCaptchaAfter: 5,
  loginMax: 20,
  registrationsPerHour: 10,
  reportsPerHour: 10,
};
const SEC = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

class HttpError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const fail = (status, message, code) => { throw new HttpError(status, message, code); };
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC, ...headers },
  });

/* ---------- криптография и утилиты ---------- */
const enc = new TextEncoder();
const now = () => Date.now();
const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const randHex = n => toHex(crypto.getRandomValues(new Uint8Array(n)));
const sha256Hex = async s => toHex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const normalizeText = s => s.toLowerCase().replace(/\s+/g, ' ').trim();
const isUnique = e => /UNIQUE/i.test(String(e?.message ?? e));

async function pbkdf2(pw, saltHex, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode(saltHex), iterations: iter, hash: 'SHA-256' }, key, 256);
  return toHex(bits);
}

// Сравнение за постоянное время. Для ключей сначала сравниваем хеши, чтобы длина не текла.
function safeEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function str(v, max, field) {
  if (typeof v !== 'string' || !v.trim()) fail(400, `Поле «${field}» обязательно.`);
  const s = v.trim();
  if (s.length > max) fail(400, `Поле «${field}»: максимум ${max} символов.`);
  return s;
}

function checkPassword(v) {
  if (typeof v !== 'string' || v.length < 8 || v.length > 200) fail(400, 'Пароль: от 8 до 200 символов.');
  return v;
}

async function readJson(request) {
  if (!(request.headers.get('content-type') || '').startsWith('application/json')) {
    fail(415, 'Ожидается JSON.');   // заодно защита от CSRF: кросс-сайтовая форма JSON не отправит
  }
  const text = await request.text();
  if (text.length > MAX_BODY) fail(413, 'Слишком большой запрос.');
  if (!text) return {};
  try {
    const v = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
  } catch {
    fail(400, 'Некорректный JSON.');
  }
}

const clientIp = request => request.headers.get('CF-Connecting-IP') || 'unknown';

/* ---------- rate limit в D1: счётчик на окно времени ---------- */
// IP используется только как ключ лимита. Блокировок по одному IP нет.
async function hitRate(env, key, windowMs) {
  const bucket = Math.floor(now() / windowMs);
  const k = `${key}:${windowMs}:${bucket}`;
  if (Math.random() < 0.02) {
    await env.DB.prepare('DELETE FROM rate_counters WHERE expires < ?').bind(now()).run();
  }
  const row = await env.DB.prepare(
    'INSERT INTO rate_counters (k, n, expires) VALUES (?, 1, ?) ON CONFLICT(k) DO UPDATE SET n = n + 1 RETURNING n'
  ).bind(k, now() + windowMs).first();
  return row.n;
}

/* ---------- Turnstile (капча) ---------- */
async function verifyTurnstile(env, token, ip) {
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token, remoteip: ip }),
    });
    const j = await r.json();
    return j.success === true;
  } catch {
    return false;
  }
}

// Если TURNSTILE_SECRET не задан, капча выключена и работают только лимиты.
async function requireCaptcha(c, token) {
  if (!c.env.TURNSTILE_SECRET) return;
  const ok = typeof token === 'string' && token !== '' &&
             await verifyTurnstile(c.env, token, clientIp(c.request));
  if (!ok) fail(403, 'Подтвердите, что вы не бот.', 'captcha');
}

/* ---------- владелец и сессии ---------- */
let ownerChecked = false;
async function bootstrapOwner(env) {
  if (ownerChecked) return;
  const row = await env.DB.prepare("SELECT id FROM users WHERE role = 'owner' LIMIT 1").first();
  if (!row && env.OWNER_LOGIN && env.OWNER_PASSWORD) {
    if (!LOGIN_RE.test(env.OWNER_LOGIN)) throw new Error('OWNER_LOGIN: недопустимый логин');
    const salt = randHex(16);
    const hash = await pbkdf2(env.OWNER_PASSWORD, salt, PBKDF2_ITER);
    try {
      await env.DB.prepare(
        "INSERT INTO users (login, pw_hash, pw_salt, pw_iter, role, created) VALUES (?, ?, ?, ?, 'owner', ?)"
      ).bind(env.OWNER_LOGIN, hash, salt, PBKDF2_ITER, now()).run();
    } catch (e) {
      if (!isUnique(e)) throw e;   // параллельный запрос уже создал владельца
    }
  }
  ownerChecked = true;
}

function getCookie(request, name) {
  const m = (request.headers.get('cookie') || '').match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? m[1] : null;
}

async function currentSession(request, env) {
  const tok = getCookie(request, 'ssh_sid');
  if (!tok) return null;
  const tokenHash = await sha256Hex(tok);
  const row = await env.DB.prepare(
    'SELECT s.expires, u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?'
  ).bind(tokenHash).first();
  if (!row || row.expires < now()) return null;
  return { tokenHash, user: row };
}

async function createSession(c, userId) {
  const tok = randHex(32);
  await c.env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(now()).run();
  await c.env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires) VALUES (?, ?, ?)')
    .bind(await sha256Hex(tok), userId, now() + SESSION_TTL).run();
  c.setCookie = `ssh_sid=${tok}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL / 1000}`;
}

const isMod = u => !!u && (u.role === 'mod' || u.role === 'owner');
const requireUser = c => {
  if (!c.session) fail(401, 'Войдите в аккаунт.', 'auth');
  return c.session.user;
};
const requireWritable = u => {
  if (u.ban_until > now()) fail(403, 'Аккаунт заблокирован.', 'banned');
};
const requireCanPost = u => {
  requireWritable(u);
  if (u.mute_until > now()) fail(403, 'Вам временно запрещено писать.', 'muted');
};
const nickOrFail = u => {
  if (!u.nick) fail(403, 'Ник не занят. Займите его в профиле или пишите анонимно.', 'no_nick');
  return u.nick;
};
// Владелец неприкосновенен. Модератор не трогает другого модератора.
function canActOn(actor, target) {
  if (!target) return false;
  if (target.role === 'owner') return actor.role === 'owner' && actor.id === target.id;
  if (actor.role === 'mod' && target.role === 'mod') return false;
  return true;
}

async function requireMod(c) {
  const key = c.request.headers.get('x-admin-key') || '';
  const expected = c.env.ADMIN_KEY || '';
  if (!expected || !safeEq(await sha256Hex(key), await sha256Hex(expected))) {
    fail(403, 'Неверный ключ панели.', 'admin_key');
  }
  const u = requireUser(c);
  if (!isMod(u)) fail(403, 'Нужны права модератора.', 'forbidden');
  return u;
}

async function audit(env, actorId, action, target, details = {}) {
  await env.DB.prepare('INSERT INTO audit (actor_id, action, target, details, created) VALUES (?, ?, ?, ?, ?)')
    .bind(actorId, action, String(target), JSON.stringify(details), now()).run();
}

/* ---------- выборки ---------- */
const userByLogin = (env, login) => env.DB.prepare('SELECT * FROM users WHERE login = ?').bind(login).first();
const userById = (env, id) => env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();

function loadPost(env, kind, id) {
  const table = kind === 'thread' ? 'threads' : 'replies';
  return env.DB.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(id).first();
}

async function deletePost(env, kind, id) {
  if (kind === 'thread') {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM replies WHERE thread_id = ?').bind(id),
      env.DB.prepare('DELETE FROM threads WHERE id = ?').bind(id),
    ]);
  } else {
    await env.DB.prepare('DELETE FROM replies WHERE id = ?').bind(id).run();
  }
}

const canSee = (c, row) =>
  row.status === 'ok' || (!!c.session && (row.author_id === c.session.user.id || isMod(c.session.user)));

function postView(c, row, kind) {
  const me = c.session?.user;
  const out = {
    id: row.id,
    kind,
    body: row.body,
    author: row.author_name || 'Аноним',
    created: row.created,
    edited: row.edited,
    status: row.status,
    mine: !!me && row.author_id === me.id,
  };
  if (kind === 'thread') {
    out.title = row.title;
    out.section = row.section;
  }
  return out;
}

function checkLinks(u, text) {
  if (LINK_RE.test(text) && !u.links_allowed && !isMod(u)) {
    fail(403, 'Публикация ссылок запрещена. Подайте заявку в Whitelist в профиле.', 'links');
  }
}

/*
 * Проверка перед публикацией. Порядок важен:
 * 1) ссылки и повторы — без счётчиков, это дешёвые проверки;
 * 2) минутный лимит — считает каждую попытку;
 * 3) капча — при частых постах или для новых аккаунтов с темами;
 * 4) часовой лимит тем — считается только после успешной капчи,
 *    чтобы неудачная капча не съедала лимит.
 * Статус: новые аккаунты публикуют темы в очередь, остальное сразу видно.
 */
async function guardPost(c, user, kind, text, captcha) {
  const { env } = c;
  checkLinks(user, text);

  const hash = await sha256Hex(normalizeText(text));
  const dup = await env.DB.prepare(
    `SELECT 1 AS x FROM threads WHERE author_id = ? AND body_hash = ? AND created > ?
     UNION ALL
     SELECT 1 FROM replies WHERE author_id = ? AND body_hash = ? AND created > ?
     LIMIT 1`
  ).bind(user.id, hash, now() - LIMITS.repeatWindowMs, user.id, hash, now() - LIMITS.repeatWindowMs).first();
  if (dup) fail(409, 'Такое сообщение уже отправляли недавно.', 'repeat');

  const isNew = user.created > now() - LIMITS.newAccountMs;
  const minute = await hitRate(env, `post:${user.id}`, ONE_MIN);
  if (minute > (isNew ? LIMITS.minutePostsNew : LIMITS.minutePosts)) {
    fail(429, 'Слишком часто. Подождите минуту.', 'rate');
  }
  if (minute > LIMITS.captchaAfterPerMinute || (kind === 'thread' && isNew)) {
    await requireCaptcha(c, captcha);
  }
  if (kind === 'thread') {
    const hour = await hitRate(env, `thread:${user.id}`, ONE_HOUR);
    if (hour > (isNew ? LIMITS.threadsPerHourNew : LIMITS.threadsPerHour)) {
      fail(429, 'Лимит новых тем за час исчерпан.', 'rate');
    }
  }
  const status = kind === 'thread' && isNew ? 'queued' : 'ok';
  return { status, hash };
}

/* ---------- маршруты ---------- */
const ROUTES = [];
const route = (method, pattern, handler) =>
  ROUTES.push({ method, re: new RegExp(`^${pattern}$`), handler });

const publicUser = u => ({
  login: u.login,
  nick: u.nick,
  role: u.role,
  links_allowed: !!u.links_allowed,
  muted: u.mute_until > now(),
  banned: u.ban_until > now(),
  mute_until: u.mute_until,
  ban_until: u.ban_until,
});

route('GET', '/config', c => ({ turnstileSiteKey: c.env.TURNSTILE_SITE_KEY || null }));

route('GET', '/me', c => (c.session ? publicUser(c.session.user) : { login: null }));

/* --- аккаунт --- */
route('POST', '/auth/register', async c => {
  const b = await readJson(c.request);
  if (b.website) return { ok: true };                    // honeypot: бот получает «успех», ничего не создаётся
  if (await hitRate(c.env, `reg:${clientIp(c.request)}`, ONE_HOUR) > LIMITS.registrationsPerHour) {
    fail(429, 'Слишком много регистраций. Попробуйте позже.', 'rate');
  }
  await requireCaptcha(c, b.captcha);
  const login = str(b.login, 20, 'Логин');
  if (!LOGIN_RE.test(login)) fail(400, 'Логин: 3–20 латинских букв, цифр или _.');
  if (login.toLowerCase() === (c.env.OWNER_LOGIN || '').toLowerCase()) fail(409, 'Такой логин уже занят.');
  const password = checkPassword(b.password);
  const salt = randHex(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITER);
  let row;
  try {
    row = await c.env.DB.prepare(
      'INSERT INTO users (login, pw_hash, pw_salt, pw_iter, created) VALUES (?, ?, ?, ?, ?) RETURNING id, login, role'
    ).bind(login, hash, salt, PBKDF2_ITER, now()).first();
  } catch (e) {
    if (isUnique(e)) fail(409, 'Такой логин уже занят.');
    throw e;
  }
  await createSession(c, row.id);
  c.status = 201;
  return { login: row.login, nick: null, role: row.role, links_allowed: false, muted: false, banned: false };
});

route('POST', '/auth/login', async c => {
  const b = await readJson(c.request);
  if (b.website) fail(401, BAD_LOGIN, 'bad_login');
  const login = str(b.login, 20, 'Логин');
  const pw = typeof b.password === 'string' ? b.password : '';
  const attempts = await hitRate(c.env, `login:${login.toLowerCase()}`, 15 * ONE_MIN);
  if (attempts > LIMITS.loginMax) fail(429, 'Слишком много попыток. Подождите 15 минут.', 'rate');
  if (attempts > LIMITS.loginCaptchaAfter) await requireCaptcha(c, b.captcha);

  const user = await userByLogin(c.env, login);
  let ok = false;
  if (user) ok = safeEq(await pbkdf2(pw, user.pw_salt, user.pw_iter), user.pw_hash);
  else await pbkdf2(pw, '0'.repeat(32), PBKDF2_ITER);   // одинаковое время для существующего и несуществующего логина
  if (!ok) fail(401, BAD_LOGIN, 'bad_login');

  await createSession(c, user.id);
  return publicUser(user);
});

route('POST', '/auth/logout', async c => {
  if (c.session) await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(c.session.tokenHash).run();
  c.setCookie = 'ssh_sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
  return { ok: true };
});

route('POST', '/me/nick', async c => {
  const u = requireUser(c);
  requireWritable(u);
  const b = await readJson(c.request);
  const nick = str(b.nick, 20, 'Ник');
  if (!NICK_RE.test(nick)) fail(400, 'Ник: 3–20 символов, буквы, цифры, _ и -.');
  const taken = await c.env.DB.prepare('SELECT id FROM users WHERE nick = ? AND id != ?').bind(nick, u.id).first();
  if (taken) fail(409, 'Этот ник уже занят.');
  await c.env.DB.prepare('UPDATE users SET nick = ? WHERE id = ?').bind(nick, u.id).run();
  return { ...publicUser(u), nick };
});

route('DELETE', '/me/nick', async c => {
  const u = requireUser(c);
  requireWritable(u);
  await c.env.DB.prepare('UPDATE users SET nick = NULL WHERE id = ?').bind(u.id).run();
  return { ok: true };
});

// Всё, что касается самого пользователя: посты со статусами, санкции, обжалования.
route('GET', '/me/activity', async c => {
  const u = requireUser(c);
  const db = c.env.DB;
  const [threads, replies, sanctions, appeals] = await Promise.all([
    db.prepare('SELECT id, title, status, created FROM threads WHERE author_id = ? ORDER BY created DESC LIMIT 100').bind(u.id).all(),
    db.prepare('SELECT id, thread_id, body, status, created FROM replies WHERE author_id = ? ORDER BY created DESC LIMIT 100').bind(u.id).all(),
    db.prepare('SELECT id, kind, reason, until, created FROM sanctions WHERE user_id = ? ORDER BY created DESC LIMIT 50').bind(u.id).all(),
    db.prepare('SELECT id, ref, text, status, created FROM appeals WHERE user_id = ? ORDER BY created DESC LIMIT 50').bind(u.id).all(),
  ]);
  return { threads: threads.results, replies: replies.results, sanctions: sanctions.results, appeals: appeals.results };
});

/* --- whitelist ссылок --- */
route('GET', '/whitelist/me', async c => {
  const u = requireUser(c);
  const req = await c.env.DB.prepare(
    'SELECT id, reason, status, created FROM whitelist_requests WHERE user_id = ? ORDER BY created DESC LIMIT 1'
  ).bind(u.id).first();
  return { links_allowed: !!u.links_allowed, request: req ?? null };
});

route('POST', '/whitelist', async c => {
  const u = requireUser(c);
  requireWritable(u);
  const b = await readJson(c.request);
  if (u.links_allowed) fail(409, 'Ссылки уже разрешены.');
  const reason = str(b.reason, 500, 'Причина');
  const pending = await c.env.DB.prepare("SELECT id FROM whitelist_requests WHERE user_id = ? AND status = 'pending'")
    .bind(u.id).first();
  if (pending) fail(409, 'Заявка уже на рассмотрении.');
  await c.env.DB.prepare('INSERT INTO whitelist_requests (user_id, reason, created) VALUES (?, ?, ?)')
    .bind(u.id, reason, now()).run();
  c.status = 201;
  return { ok: true };
});

/* --- темы и ответы --- */
route('GET', '/threads', async c => {
  const sp = c.url.searchParams;
  const order = SORT[sp.get('sort')] || SORT.new;
  const where = ["t.status = 'ok'"];
  const args = [];
  const section = sp.get('section');
  if (section) {
    if (!SECTIONS.has(section)) fail(400, 'Неизвестный раздел.');
    where.push('t.section = ?');
    args.push(section);
  }
  const q = (sp.get('q') || '').trim();
  if (q) {
    const like = `%${q.replace(/[\\%_]/g, m => '\\' + m)}%`;
    where.push(`(t.title LIKE ? ESCAPE '\\' OR t.body LIKE ? ESCAPE '\\'
      OR EXISTS (SELECT 1 FROM replies r WHERE r.thread_id = t.id AND r.status = 'ok' AND r.body LIKE ? ESCAPE '\\'))`);
    args.push(like, like, like);
  }
  const rows = await c.env.DB.prepare(`
    SELECT t.id, t.section, t.title, t.author_name, t.created, t.edited,
      (SELECT COUNT(*) FROM replies r WHERE r.thread_id = t.id AND r.status = 'ok') AS replies,
      MAX(t.created, COALESCE((SELECT MAX(r2.created) FROM replies r2
        WHERE r2.thread_id = t.id AND r2.status = 'ok'), t.created)) AS lastact
    FROM threads t
    WHERE ${where.join(' AND ')}
    ORDER BY ${order}
    LIMIT 200`).bind(...args).all();
  return rows.results.map(r => ({
    id: r.id,
    section: r.section,
    title: r.title,
    author: r.author_name || 'Аноним',
    created: r.created,
    edited: r.edited,
    replies: r.replies,
  }));
});

route('GET', '/threads/([\\w-]+)', async c => {
  const t = await loadPost(c.env, 'thread', c.p[0]);
  if (!t || !canSee(c, t)) fail(404, 'Тред не найден.');
  const rs = await c.env.DB.prepare('SELECT * FROM replies WHERE thread_id = ? ORDER BY created ASC LIMIT 500')
    .bind(t.id).all();
  return {
    thread: postView(c, t, 'thread'),
    replies: rs.results.filter(r => canSee(c, r)).map(r => postView(c, r, 'reply')),
  };
});

route('POST', '/threads', async c => {
  const u = requireUser(c);
  const b = await readJson(c.request);
  if (b.website) return { id: null, status: 'queued' };
  requireCanPost(u);
  if (!SECTIONS.has(b.section)) fail(400, 'Неизвестный раздел.');
  const title = str(b.title, 120, 'Заголовок');
  const body = str(b.body, 10000, 'Текст');
  const authorName = b.as_nick === true ? nickOrFail(u) : null;
  const { status, hash } = await guardPost(c, u, 'thread', `${title}\n${body}`, b.captcha);
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO threads (id, section, title, body, author_id, author_name, body_hash, status, created)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, b.section, title, body, u.id, authorName, hash, status, now()).run();
  c.status = 201;
  return { id, status };
});

route('PATCH', '/threads/([\\w-]+)', async c => {
  const u = requireUser(c);
  requireWritable(u);
  const t = await loadPost(c.env, 'thread', c.p[0]);
  if (!t) fail(404, 'Тред не найден.');
  if (t.author_id !== u.id) fail(403, 'Можно редактировать только свои сообщения.', 'forbidden');
  const b = await readJson(c.request);
  const title = b.title !== undefined ? str(b.title, 120, 'Заголовок') : t.title;
  const body = b.body !== undefined ? str(b.body, 10000, 'Текст') : t.body;
  checkLinks(u, `${title}\n${body}`);
  const hash = await sha256Hex(normalizeText(`${title}\n${body}`));
  await c.env.DB.prepare('UPDATE threads SET title = ?, body = ?, body_hash = ?, edited = ? WHERE id = ?')
    .bind(title, body, hash, now(), t.id).run();
  return { ok: true };
});

route('DELETE', '/threads/([\\w-]+)', async c => {
  const u = requireUser(c);
  requireWritable(u);
  const t = await loadPost(c.env, 'thread', c.p[0]);
  if (!t) fail(404, 'Тред не найден.');
  if (t.author_id !== u.id) fail(403, 'Можно удалять только свои сообщения.', 'forbidden');
  await deletePost(c.env, 'thread', t.id);
  return { ok: true };
});

route('POST', '/threads/([\\w-]+)/replies', async c => {
  const u = requireUser(c);
  const b = await readJson(c.request);
  if (b.website) return { id: null, status: 'queued' };
  requireCanPost(u);
  const t = await loadPost(c.env, 'thread', c.p[0]);
  if (!t || (t.status !== 'ok' && t.author_id !== u.id && !isMod(u))) fail(404, 'Тред не найден.');
  const body = str(b.body, 5000, 'Ответ');
  const authorName = b.as_nick === true ? nickOrFail(u) : null;
  const { status, hash } = await guardPost(c, u, 'reply', body, b.captcha);
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO replies (id, thread_id, author_id, author_name, body, body_hash, status, created)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, t.id, u.id, authorName, body, hash, status, now()).run();
  c.status = 201;
  return { id, status };
});

route('PATCH', '/replies/([\\w-]+)', async c => {
  const u = requireUser(c);
  requireWritable(u);
  const r = await loadPost(c.env, 'reply', c.p[0]);
  if (!r) fail(404, 'Ответ не найден.');
  if (r.author_id !== u.id) fail(403, 'Можно редактировать только свои сообщения.', 'forbidden');
  const b = await readJson(c.request);
  const body = str(b.body, 5000, 'Ответ');
  checkLinks(u, body);
  const hash = await sha256Hex(normalizeText(body));
  await c.env.DB.prepare('UPDATE replies SET body = ?, body_hash = ?, edited = ? WHERE id = ?')
    .bind(body, hash, now(), r.id).run();
  return { ok: true };
});

route('DELETE', '/replies/([\\w-]+)', async c => {
  const u = requireUser(c);
  requireWritable(u);
  const r = await loadPost(c.env, 'reply', c.p[0]);
  if (!r) fail(404, 'Ответ не найден.');
  if (r.author_id !== u.id) fail(403, 'Можно удалять только свои сообщения.', 'forbidden');
  await deletePost(c.env, 'reply', r.id);
  return { ok: true };
});

/* --- жалобы и обжалования пользователя --- */
route('POST', '/reports', async c => {
  const u = requireUser(c);
  const b = await readJson(c.request);
  if (b.kind !== 'thread' && b.kind !== 'reply') fail(400, 'Неизвестный тип сообщения.');
  if (typeof b.id !== 'string') fail(400, 'Не указано сообщение.');
  const reason = str(b.reason, 500, 'Причина');
  if (await hitRate(c.env, `report:${u.id}`, ONE_HOUR) > LIMITS.reportsPerHour) {
    fail(429, 'Слишком много жалоб. Попробуйте позже.', 'rate');
  }
  const post = await loadPost(c.env, b.kind, b.id);
  if (!post || post.status !== 'ok') fail(404, 'Сообщение не найдено.');
  if (post.author_id === u.id) fail(400, 'Нельзя жаловаться на своё сообщение.');
  try {
    await c.env.DB.prepare('INSERT INTO reports (kind, target_id, reporter_id, reason, created) VALUES (?, ?, ?, ?, ?)')
      .bind(b.kind, b.id, u.id, reason, now()).run();
  } catch (e) {
    if (isUnique(e)) fail(409, 'Вы уже жаловались на это сообщение.');
    throw e;
  }
  c.status = 201;
  return { ok: true };
});

route('POST', '/appeals', async c => {
  const u = requireUser(c);
  const b = await readJson(c.request);
  const text = str(b.text, 1000, 'Текст обжалования');
  const ref = typeof b.ref === 'string' ? b.ref : '';
  let valid = false;
  let m = ref.match(/^sanction:(\d+)$/);
  if (m) {
    valid = !!(await c.env.DB.prepare('SELECT id FROM sanctions WHERE id = ? AND user_id = ?').bind(+m[1], u.id).first());
  } else if ((m = ref.match(/^post:(thread|reply):([\w-]+)$/))) {
    const p = await loadPost(c.env, m[1], m[2]);
    valid = !!p && p.author_id === u.id && p.status !== 'ok';
  }
  if (!valid) fail(400, 'Неверная ссылка на решение.');
  const dup = await c.env.DB.prepare("SELECT id FROM appeals WHERE user_id = ? AND ref = ? AND status = 'open'")
    .bind(u.id, ref).first();
  if (dup) fail(409, 'Обжалование уже отправлено и ждёт решения.');
  await c.env.DB.prepare('INSERT INTO appeals (user_id, ref, text, created) VALUES (?, ?, ?, ?)')
    .bind(u.id, ref, text, now()).run();
  c.status = 201;
  return { ok: true };
});

/* --- панель модерации: нужен ключ панели и роль mod/owner --- */
route('GET', '/mod/queue', async c => {
  await requireMod(c);
  const db = c.env.DB;
  const [th, rp] = await Promise.all([
    db.prepare(`SELECT t.*, u.login AS author_login FROM threads t JOIN users u ON u.id = t.author_id
                WHERE t.status = 'queued' ORDER BY t.created ASC LIMIT 200`).all(),
    db.prepare(`SELECT r.*, u.login AS author_login FROM replies r JOIN users u ON u.id = r.author_id
                WHERE r.status = 'queued' ORDER BY r.created ASC LIMIT 200`).all(),
  ]);
  return {
    threads: th.results.map(r => ({ ...r, kind: 'thread' })),
    replies: rp.results.map(r => ({ ...r, kind: 'reply' })),
  };
});

route('POST', '/mod/posts/(thread|reply)/([\\w-]+)', async c => {
  const actor = await requireMod(c);
  const b = await readJson(c.request);
  const [kind, id] = c.p;
  const post = await loadPost(c.env, kind, id);
  if (!post) fail(404, 'Сообщение не найдено.');
  const author = await userById(c.env, post.author_id);
  if (!canActOn(actor, author)) fail(403, 'Нельзя действовать над этим пользователем.', 'forbidden');
  const table = kind === 'thread' ? 'threads' : 'replies';
  switch (b.action) {
    case 'approve':
      await c.env.DB.prepare(`UPDATE ${table} SET status = 'ok' WHERE id = ?`).bind(id).run();
      break;
    case 'hide':
      await c.env.DB.prepare(`UPDATE ${table} SET status = 'hidden' WHERE id = ?`).bind(id).run();
      await c.env.DB.prepare("UPDATE reports SET status = 'actioned' WHERE kind = ? AND target_id = ? AND status = 'open'")
        .bind(kind, id).run();
      break;
    case 'delete':
      await deletePost(c.env, kind, id);
      await c.env.DB.prepare("UPDATE reports SET status = 'actioned' WHERE kind = ? AND target_id = ? AND status = 'open'")
        .bind(kind, id).run();
      break;
    default:
      fail(400, 'Неизвестное действие.');
  }
  await audit(c.env, actor.id, `post.${b.action}`, `${kind}:${id}`, { author: author?.login ?? null });
  return { ok: true };
});

route('GET', '/mod/reports', async c => {
  await requireMod(c);
  const rs = await c.env.DB.prepare(`
    SELECT r.id, r.kind, r.target_id, r.reason, r.created, u.login AS reporter
    FROM reports r JOIN users u ON u.id = r.reporter_id
    WHERE r.status = 'open' ORDER BY r.created DESC LIMIT 200`).all();
  const out = [];
  for (const r of rs.results) {
    const post = await loadPost(c.env, r.kind, r.target_id);
    const au = post ? await userById(c.env, post.author_id) : null;
    out.push({
      ...r,
      target: post ? { title: post.title ?? null, body: post.body, status: post.status, author: au?.login ?? null } : null,
    });
  }
  return out;
});

route('POST', '/mod/reports/(\\d+)', async c => {
  const actor = await requireMod(c);
  const b = await readJson(c.request);
  if (b.decision !== 'dismiss') fail(400, 'Неизвестное решение.');
  await c.env.DB.prepare("UPDATE reports SET status = 'dismissed' WHERE id = ? AND status = 'open'").bind(+c.p[0]).run();
  await audit(c.env, actor.id, 'report.dismiss', `report:${c.p[0]}`);
  return { ok: true };
});

route('GET', '/mod/whitelist', async c => {
  await requireMod(c);
  const rs = await c.env.DB.prepare(`
    SELECT w.id, w.reason, w.created, u.login FROM whitelist_requests w JOIN users u ON u.id = w.user_id
    WHERE w.status = 'pending' ORDER BY w.created ASC LIMIT 200`).all();
  return rs.results;
});

route('POST', '/mod/whitelist/(\\d+)', async c => {
  const actor = await requireMod(c);
  const b = await readJson(c.request);
  const req = await c.env.DB.prepare('SELECT * FROM whitelist_requests WHERE id = ?').bind(+c.p[0]).first();
  if (!req) fail(404, 'Заявка не найдена.');
  if (req.status !== 'pending') fail(409, 'Заявка уже рассмотрена.');
  if (b.decision === 'approve') {
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE whitelist_requests SET status = 'approved', decided_by = ? WHERE id = ?").bind(actor.id, req.id),
      c.env.DB.prepare('UPDATE users SET links_allowed = 1 WHERE id = ?').bind(req.user_id),
    ]);
  } else if (b.decision === 'reject') {
    await c.env.DB.prepare("UPDATE whitelist_requests SET status = 'rejected', decided_by = ? WHERE id = ?")
      .bind(actor.id, req.id).run();
  } else {
    fail(400, 'Неизвестное решение.');
  }
  await audit(c.env, actor.id, `whitelist.${b.decision}`, `user:${req.user_id}`, { request: req.id });
  return { ok: true };
});

route('POST', '/mod/users/([^/]+)/links', async c => {
  const actor = await requireMod(c);
  const b = await readJson(c.request);
  const target = await userByLogin(c.env, decodeURIComponent(c.p[0]));
  if (!target) fail(404, 'Пользователь не найден.');
  if (!canActOn(actor, target)) fail(403, 'Нельзя действовать над этим пользователем.', 'forbidden');
  const allowed = b.allowed === true ? 1 : 0;
  await c.env.DB.prepare('UPDATE users SET links_allowed = ? WHERE id = ?').bind(allowed, target.id).run();
  await audit(c.env, actor.id, allowed ? 'links.grant' : 'links.revoke', `user:${target.login}`);
  return { ok: true };
});

route('POST', '/mod/users/([^/]+)/sanction', async c => {
  const actor = await requireMod(c);
  const b = await readJson(c.request);
  const target = await userByLogin(c.env, decodeURIComponent(c.p[0]));
  if (!target) fail(404, 'Пользователь не найден.');
  if (!canActOn(actor, target)) fail(403, 'Нельзя действовать над этим пользователем.', 'forbidden');
  const db = c.env.DB;

  if (b.kind === 'mute' || b.kind === 'ban') {
    const reason = str(b.reason, 300, 'Причина');
    const hours = Number(b.hours) || 0;
    if (hours < 0 || hours > 24 * 3650) fail(400, 'Срок: от 0 до 3650 дней.');
    const until = hours > 0 ? now() + hours * ONE_HOUR : FOREVER;
    const col = b.kind === 'mute' ? 'mute_until' : 'ban_until';
    await db.prepare(`UPDATE users SET ${col} = ? WHERE id = ?`).bind(until, target.id).run();
    if (b.kind === 'ban') await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(target.id).run();
    await db.prepare('INSERT INTO sanctions (user_id, kind, reason, until, actor_id, created) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(target.id, b.kind, reason, until, actor.id, now()).run();
    await audit(c.env, actor.id, `user.${b.kind}`, `user:${target.login}`, { hours, reason, until });
  } else if (b.kind === 'unmute' || b.kind === 'unban') {
    const col = b.kind === 'unmute' ? 'mute_until' : 'ban_until';
    await db.prepare(`UPDATE users SET ${col} = 0 WHERE id = ?`).bind(target.id).run();
    await audit(c.env, actor.id, `user.${b.kind}`, `user:${target.login}`);
  } else {
    fail(400, 'Неизвестное действие.');
  }
  return { ok: true };
});

route('POST', '/mod/users/([^/]+)/role', async c => {
  const actor = await requireMod(c);
  if (actor.role !== 'owner') fail(403, 'Назначать модераторов может только владелец.', 'forbidden');
  const b = await readJson(c.request);
  if (b.role !== 'user' && b.role !== 'mod') fail(400, 'Роль: user или mod.');
  const target = await userByLogin(c.env, decodeURIComponent(c.p[0]));
  if (!target) fail(404, 'Пользователь не найден.');
  if (target.role === 'owner') fail(403, 'Роль владельца не меняется.');
  await c.env.DB.prepare('UPDATE users SET role = ? WHERE id = ?').bind(b.role, target.id).run();
  await audit(c.env, actor.id, 'role.set', `user:${target.login}`, { role: b.role });
  return { ok: true };
});

route('GET', '/mod/users/([^/]+)', async c => {
  await requireMod(c);
  const target = await userByLogin(c.env, decodeURIComponent(c.p[0]));
  if (!target) fail(404, 'Пользователь не найден.');
  const sanctions = await c.env.DB.prepare(
    'SELECT kind, reason, until, created FROM sanctions WHERE user_id = ? ORDER BY created DESC LIMIT 50'
  ).bind(target.id).all();
  return {
    login: target.login,
    role: target.role,
    links_allowed: !!target.links_allowed,
    mute_until: target.mute_until,
    ban_until: target.ban_until,
    created: target.created,
    sanctions: sanctions.results,
  };
});

route('GET', '/mod/appeals', async c => {
  await requireMod(c);
  const rs = await c.env.DB.prepare(`
    SELECT a.id, a.ref, a.text, a.created, u.login FROM appeals a JOIN users u ON u.id = a.user_id
    WHERE a.status = 'open' ORDER BY a.created ASC LIMIT 200`).all();
  return rs.results;
});

route('POST', '/mod/appeals/(\\d+)', async c => {
  const actor = await requireMod(c);
  const b = await readJson(c.request);
  const ap = await c.env.DB.prepare('SELECT * FROM appeals WHERE id = ?').bind(+c.p[0]).first();
  if (!ap) fail(404, 'Обжалование не найдено.');
  if (ap.status !== 'open') fail(409, 'Обжалование уже рассмотрено.');
  if (b.decision !== 'accept' && b.decision !== 'reject') fail(400, 'Неизвестное решение.');

  if (b.decision === 'accept') {
    const sm = ap.ref.match(/^sanction:(\d+)$/);
    const pm = ap.ref.match(/^post:(thread|reply):([\w-]+)$/);
    if (sm) {
      const s = await c.env.DB.prepare('SELECT * FROM sanctions WHERE id = ?').bind(+sm[1]).first();
      if (s) {
        // Снимаем только ту санкцию, которая обжалована: если позже выдали новую, она останется.
        const col = s.kind === 'mute' ? 'mute_until' : 'ban_until';
        await c.env.DB.prepare(`UPDATE users SET ${col} = 0 WHERE id = ? AND ${col} = ?`).bind(s.user_id, s.until).run();
      }
    } else if (pm) {
      const table = pm[1] === 'thread' ? 'threads' : 'replies';
      await c.env.DB.prepare(`UPDATE ${table} SET status = 'ok' WHERE id = ?`).bind(pm[2]).run();
    }
  }
  await c.env.DB.prepare("UPDATE appeals SET status = ?, decided_by = ? WHERE id = ?")
    .bind(b.decision === 'accept' ? 'accepted' : 'rejected', actor.id, ap.id).run();
  await audit(c.env, actor.id, `appeal.${b.decision}`, `appeal:${ap.id}`, { ref: ap.ref });
  return { ok: true };
});

route('GET', '/mod/audit', async c => {
  await requireMod(c);
  const rs = await c.env.DB.prepare(`
    SELECT a.id, a.action, a.target, a.details, a.created, u.login AS actor
    FROM audit a LEFT JOIN users u ON u.id = a.actor_id
    ORDER BY a.id DESC LIMIT 200`).all();
  return rs.results;
});

/* ---------- вход ---------- */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    try {
      if (!['GET', 'POST', 'PATCH', 'DELETE'].includes(request.method)) fail(405, 'Метод не разрешён.');
      // CSRF-защита общим правилом: запись только с JSON. Кросс-сайтовая HTML-форма так не отправится.
      if ((request.method === 'POST' || request.method === 'PATCH') &&
          !(request.headers.get('content-type') || '').startsWith('application/json')) {
        fail(415, 'Ожидается JSON.');
      }
      await bootstrapOwner(env);
      const path = url.pathname.slice(4);
      const c = {
        request,
        env,
        url,
        session: await currentSession(request, env),
        p: [],
        status: 200,
        setCookie: null,
      };
      let pathMatched = false;
      for (const r of ROUTES) {
        const m = path.match(r.re);
        if (!m) continue;
        pathMatched = true;
        if (r.method !== request.method) continue;
        c.p = m.slice(1).map(s => { try { return decodeURIComponent(s); } catch { return s; } });
        const data = await r.handler(c);
        const headers = c.setCookie ? { 'Set-Cookie': c.setCookie } : {};
        return json(data ?? { ok: true }, c.status, headers);
      }
      fail(pathMatched ? 405 : 404, pathMatched ? 'Метод не разрешён.' : 'Не найдено.');
    } catch (err) {
      if (err instanceof HttpError) return json({ error: err.message, code: err.code }, err.status);
      console.error(err);
      return json({ error: 'Внутренняя ошибка сервера.' }, 500);
    }
  },
};
