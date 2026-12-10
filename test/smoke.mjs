// Смоук-тест API на SQLite, который имитирует D1. Настоящий D1 и Workers runtime здесь не запускаются.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from '../src/worker.js';

const raw = new DatabaseSync(':memory:');
raw.exec(fs.readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));

const DB = {
  prepare(sql) {
    const st = raw.prepare(sql);
    let args = [];
    const o = {
      bind(...a) { args = a; return o; },
      async first() { return st.get(...args) ?? null; },
      async all() { return { results: st.all(...args) }; },
      async run() { st.run(...args); return {}; },
    };
    return o;
  },
  async batch(list) {
    raw.exec('BEGIN');
    try { for (const s of list) await s.run(); raw.exec('COMMIT'); }
    catch (e) { raw.exec('ROLLBACK'); throw e; }
    return [];
  },
};

const env = {
  DB,
  OWNER_LOGIN: 'owner',
  OWNER_PASSWORD: 'ownerpass123',
  ADMIN_KEY: 'panel-key-0123456789',
};

let jar = {};
async function call(method, path, body, { user, admin, headers = {}, raw: rawBody } = {}) {
  const h = { ...headers };
  if (body !== undefined || rawBody !== undefined) h['Content-Type'] = 'application/json';
  if (user) h.cookie = `ssh_sid=${jar[user]}`;
  if (admin) h['X-Admin-Key'] = admin;
  const req = new Request(`https://forum.test${path}`, {
    method, headers: h,
    body: rawBody ?? (body !== undefined ? JSON.stringify(body) : undefined),
  });
  const res = await worker.fetch(req, env);
  const sc = res.headers.get('set-cookie');
  if (sc && user !== undefined) {
    const m = sc.match(/ssh_sid=([^;]*)/);
    if (m && m[1]) jar[user] = m[1];
  }
  const data = await res.json().catch(() => null);
  return { status: res.status, data, setCookie: sc };
}

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; console.log('  ok   ', name); }
  else { fail++; console.log('  FAIL ', name, extra !== undefined ? JSON.stringify(extra) : ''); }
}

// Для тестов сдвигаем «возраст» аккаунтов, чтобы не упираться в правила новичков, где это не нужно.
const age = login => raw.prepare("UPDATE users SET created = created - 3 * 86400000 WHERE login = ?").run(login);

console.log('Аккаунты и владелец');
let r = await call('GET', '/api/config');
check('config: капча выключена без ключа', r.data.turnstileSiteKey === null, r.data);

r = await call('GET', '/api/me');
check('гость: login null', r.data.login === null);

r = await call('POST', '/api/auth/login', { login: 'owner', password: 'ownerpass123' }, { user: 'owner' });
check('владелец создан при старте и входит', r.status === 200 && r.data.role === 'owner', r.data);

r = await call('POST', '/api/auth/register', { login: 'owner', password: 'whatever12' });
check('нельзя зарегистрировать логин владельца', r.status === 409, r.data);

r = await call('POST', '/api/auth/register', { login: 'alice', password: 'secret1234' }, { user: 'alice' });
check('регистрация alice', r.status === 201, r.data);
r = await call('POST', '/api/auth/register', { login: 'bob', password: 'secret1234' }, { user: 'bob' });
check('регистрация bob', r.status === 201);
r = await call('POST', '/api/auth/register', { login: 'eve', password: 'secret1234' }, { user: 'eve' });
check('регистрация eve', r.status === 201);
r = await call('POST', '/api/auth/register', { login: 'Alice', password: 'secret1234' });
check('дубль логина без учёта регистра отклонён', r.status === 409, r.data);
r = await call('POST', '/api/auth/register', { login: 'short', password: '123' });
check('короткий пароль отклонён', r.status === 400);
r = await call('POST', '/api/auth/register', { login: 'bot', password: 'secret1234', website: 'http://spam' });
check('honeypot при регистрации: ответ есть, аккаунта нет', r.status === 200 && r.data.ok === true);
const botExists = raw.prepare("SELECT 1 FROM users WHERE login = 'bot'").get();
check('honeypot: аккаунт бота не создан', !botExists);

r = await call('POST', '/api/auth/login', { login: 'alice', password: 'wrong-pass' });
check('неверный пароль: 401', r.status === 401 && r.data.code === 'bad_login');

console.log('\nНики и темы');
r = await call('POST', '/api/me/nick', { nick: 'cipher_01' }, { user: 'alice' });
check('alice занимает ник', r.status === 200 && r.data.nick === 'cipher_01', r.data);
r = await call('POST', '/api/me/nick', { nick: 'CIPHER_01' }, { user: 'bob' });
check('ник без учёта регистра занят', r.status === 409);
r = await call('POST', '/api/threads', { section: 'b', title: 'x', body: 'y', as_nick: true }, { user: 'bob' });
check('от ника без ника: 403', r.status === 403 && r.data.code === 'no_nick', r.data);

// alice новая, её первая тема уйдёт в очередь
r = await call('POST', '/api/threads', { section: 'tech', title: 'Первая тема', body: 'Текст темы', as_nick: true }, { user: 'alice' });
check('тема новичка создаётся со статусом queued', r.status === 201 && r.data.status === 'queued', r.data);
const queuedId = r.data.id;

r = await call('GET', '/api/threads');
check('очередь не видна в публичном списке', r.data.length === 0, r.data);

age('alice'); // теперь alice не новичок
r = await call('POST', '/api/threads', { section: 'sec', title: 'Вторая', body: 'Просто текст', as_nick: false }, { user: 'alice' });
check('тема у ветерана публикуется сразу', r.status === 201 && r.data.status === 'ok', r.data);
const okThread = r.data.id;

r = await call('GET', '/api/threads?section=sec');
check('публичный список раздела показывает ok-тему', r.data.length === 1 && r.data[0].author === 'Аноним', r.data);

r = await call('POST', '/api/threads', { section: 'nope', title: 'x', body: 'y' }, { user: 'alice' });
check('неизвестный раздел: 400', r.status === 400);

console.log('\nОтветы, анонимность, правка и удаление');
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'Ответ от ника', as_nick: true }, { user: 'alice' });
check('ответ от ника ветерана', r.status === 201 && r.data.status === 'ok', r.data);
const replyId = r.data.id;
r = await call('GET', `/api/threads/${okThread}`);
check('в треде виден ник в ответе', r.data.replies[0].author === 'cipher_01', r.data.replies);

r = await call('PATCH', `/api/replies/${replyId}`, { body: 'Исправленный ответ' }, { user: 'bob' });
check('чужой ответ нельзя править', r.status === 403);
r = await call('DELETE', `/api/replies/${replyId}`, undefined, { user: 'bob' });
check('чужой ответ нельзя удалить', r.status === 403);
r = await call('PATCH', `/api/replies/${replyId}`, { body: 'Исправленный ответ' }, { user: 'alice' });
check('свой ответ правится', r.status === 200);
r = await call('GET', `/api/threads/${okThread}`);
check('правка помечена как edited', !!r.data.replies[0].edited);
r = await call('PATCH', `/api/threads/${okThread}`, { title: 'Чужая правка' }, { user: 'bob' });
check('чужую тему нельзя править', r.status === 403);

console.log('\nАнтиспам: повторы, ссылки, лимиты');
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'Одинаковый текст' }, { user: 'alice' });
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'одинаковый   текст' }, { user: 'alice' });
check('повтор того же текста: 409', r.status === 409 && r.data.code === 'repeat', r.data);

r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'смотри https://evil.example' }, { user: 'eve' });
check('ссылка без whitelist запрещена', r.status === 403 && r.data.code === 'links', r.data);
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'сайт example.com' }, { user: 'eve' });
check('голый домен тоже считается ссылкой', r.status === 403 && r.data.code === 'links');

r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'honeypot-spam', website: 'x' }, { user: 'eve' });
check('honeypot в ответе: успех без записи', r.status === 201 || r.status === 200);
const hpCount = raw.prepare("SELECT COUNT(*) AS n FROM replies WHERE body = 'honeypot-spam'").get().n;
check('honeypot: текст не записан', hpCount === 0);

// eve новый и ей нельзя больше одной темы в час
r = await call('POST', '/api/threads', { section: 'crypto', title: 'Спам 1', body: 'раз' }, { user: 'eve' });
check('новичок: первая тема проходит (в очередь)', r.status === 201 && r.data.status === 'queued', r.data);
r = await call('POST', '/api/threads', { section: 'crypto', title: 'Спам 2', body: 'два' }, { user: 'eve' });
check('новичок: вторая тема за час отклонена', r.status === 429 && r.data.code === 'rate', r.data);

// флуд ответами: bob (ветеран) делает 10 ответов в минуту, 11-й блокируется
age('bob');
let blocked = false;
for (let i = 0; i < 12; i++) {
  const x = await call('POST', `/api/threads/${okThread}/replies`, { body: `флуд номер ${i} уникальный` }, { user: 'bob' });
  if (x.status === 429) { blocked = true; break; }
}
check('флуд ответами: лимит в минуту срабатывает', blocked);

console.log('\nWhitelist ссылок');
r = await call('POST', '/api/whitelist', { reason: 'Делюсь статьями' }, { user: 'eve' });
check('заявка на whitelist создана', r.status === 201);
r = await call('POST', '/api/whitelist', { reason: 'Ещё одна' }, { user: 'eve' });
check('вторая заявка пока первая на рассмотрении: 409', r.status === 409);

r = await call('GET', '/api/mod/queue', undefined, { user: 'owner' });
check('панель без ключа закрыта', r.status === 403 && r.data.code === 'admin_key', r.data);
r = await call('GET', '/api/mod/queue', undefined, { user: 'owner', admin: 'wrong-key' });
check('панель с неверным ключом закрыта', r.status === 403 && r.data.code === 'admin_key');
r = await call('GET', '/api/mod/queue', undefined, { user: 'alice', admin: 'panel-key-0123456789' });
check('ключ есть, но не модератор: 403', r.status === 403 && r.data.code === 'forbidden', r.data);

r = await call('GET', '/api/mod/whitelist', undefined, { user: 'owner', admin: 'panel-key-0123456789' });
const wlId = r.data[0].id;
check('модератор видит заявку', r.status === 200 && r.data.length === 1);
r = await call('POST', `/api/mod/whitelist/${wlId}`, { decision: 'approve' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('владелец одобряет заявку', r.status === 200);
r = await call('POST', '/api/threads/' + okThread + '/replies', { body: 'вот ссылка https://good.example' }, { user: 'eve' });
check('после одобрения ссылка разрешена', r.status === 201, r.data);

r = await call('POST', `/api/mod/users/eve/links`, { allowed: false }, { user: 'owner', admin: 'panel-key-0123456789' });
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'снова https://again.example' }, { user: 'eve' });
check('после отзыва ссылки снова запрещены', r.status === 403 && r.data.code === 'links');

console.log('\nМодерация: очередь, скрытие, удаление, журнал');
r = await call('GET', '/api/mod/queue', undefined, { user: 'owner', admin: 'panel-key-0123456789' });
check('очередь содержит тему новичка', r.data.threads.some(t => t.id === queuedId), r.data);
r = await call('POST', `/api/mod/posts/thread/${queuedId}`, { action: 'approve' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('одобрение: тема появилась в списке', r.status === 200);
r = await call('GET', '/api/threads?section=tech');
check('одобренная тема видна публично', r.data.some(t => t.id === queuedId));

// жалоба боба на тему алисы
r = await call('POST', '/api/reports', { kind: 'thread', id: okThread, reason: 'грубо' }, { user: 'bob' });
check('жалоба принята', r.status === 201);
r = await call('POST', '/api/reports', { kind: 'thread', id: okThread, reason: 'ещё раз' }, { user: 'bob' });
check('повторная жалоба на то же: 409', r.status === 409);
r = await call('POST', '/api/reports', { kind: 'thread', id: okThread, reason: 'своё' }, { user: 'alice' });
check('на своё сообщение жаловаться нельзя', r.status === 400);

r = await call('GET', '/api/mod/reports', undefined, { user: 'owner', admin: 'panel-key-0123456789' });
check('жалоба видна модератору', r.data.length === 1 && r.data[0].target.author === 'alice', r.data);
r = await call('POST', `/api/mod/posts/thread/${okThread}`, { action: 'hide' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('скрытие темы', r.status === 200);
r = await call('GET', `/api/threads/${okThread}`, undefined, { user: 'bob' });
check('скрытая тема не видна обычному пользователю', r.status === 404);
r = await call('GET', '/api/mod/reports', undefined, { user: 'owner', admin: 'panel-key-0123456789' });
check('жалоба закрыта после действия', r.data.length === 0);

// обжалование скрытой темы автором
r = await call('POST', '/api/appeals', { ref: `post:thread:${okThread}`, text: 'Тема нормальная' }, { user: 'alice' });
check('автор подаёт обжалование скрытой темы', r.status === 201, r.data);
r = await call('GET', '/api/mod/appeals', undefined, { user: 'owner', admin: 'panel-key-0123456789' });
const apId = r.data[0].id;
r = await call('POST', `/api/mod/appeals/${apId}`, { decision: 'accept' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('обжалование удовлетворено: тема снова видна', r.status === 200);
r = await call('GET', `/api/threads/${okThread}`, undefined, { user: 'bob' });
check('после решения тема видна', r.status === 200);

// муты и баны
r = await call('POST', '/api/mod/users/bob/sanction', { kind: 'mute', hours: 1, reason: 'флуд' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('мут выдан', r.status === 200);
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'пишу во время мута' }, { user: 'bob' });
check('в муте писать нельзя', r.status === 403 && r.data.code === 'muted', r.data);
r = await call('POST', '/api/mod/users/bob/sanction', { kind: 'unmute', hours: 0, reason: '' }, { user: 'owner', admin: 'panel-key-0123456789' });
r = await call('POST', '/api/mod/users/eve/sanction', { kind: 'ban', hours: 0, reason: 'спам' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('бан выдан', r.status === 200);
r = await call('GET', '/api/me', undefined, { user: 'eve' });
check('сессия забаненного аннулирована', r.data.login === null, r.data);
r = await call('POST', '/api/auth/login', { login: 'eve', password: 'secret1234' }, { user: 'eve' });
r = await call('POST', `/api/threads/${okThread}/replies`, { body: 'после бана' }, { user: 'eve' });
check('после входа забаненный не пишет', r.status === 403 && r.data.code === 'banned', r.data);

// модератор не банит модератора и владельца
r = await call('POST', '/api/mod/users/owner/role', { role: 'mod' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('владелец не понижает сам себя', r.status === 403);
r = await call('POST', '/api/mod/users/bob/role', { role: 'mod' }, { user: 'owner', admin: 'panel-key-0123456789' });
check('владелец назначает bob модератором', r.status === 200);
r = await call('POST', '/api/mod/users/alice/sanction', { kind: 'ban', hours: 1, reason: 'x' }, { user: 'bob', admin: 'panel-key-0123456789' });
check('модератор банит обычного пользователя', r.status === 200);
r = await call('POST', '/api/mod/users/owner/sanction', { kind: 'ban', hours: 1, reason: 'x' }, { user: 'bob', admin: 'panel-key-0123456789' });
check('модератор не может банить владельца', r.status === 403);
r = await call('POST', '/api/mod/users/bob/role', { role: 'user' }, { user: 'bob', admin: 'panel-key-0123456789' });
check('модератор не назначает модераторов', r.status === 403);

r = await call('GET', '/api/mod/audit', undefined, { user: 'owner', admin: 'panel-key-0123456789' });
check('журнал пишет действия', r.data.length >= 8 && r.data.some(a => a.action === 'user.ban'), r.data.length);

console.log('\nРедактирование и удаление собственной темы');
await call('POST', '/api/mod/users/alice/sanction', { kind: 'unban', hours: 0, reason: '' }, { user: 'owner', admin: 'panel-key-0123456789' });
await call('POST', '/api/mod/users/alice/sanction', { kind: 'unmute', hours: 0, reason: '' }, { user: 'owner', admin: 'panel-key-0123456789' });
await call('POST', '/api/auth/login', { login: 'alice', password: 'secret1234' }, { user: 'alice' });
r = await call('PATCH', `/api/threads/${okThread}`, { title: 'Новый заголовок' }, { user: 'alice' });
check('автор меняет заголовок', r.status === 200);
r = await call('DELETE', `/api/threads/${okThread}`, undefined, { user: 'alice' });
check('автор удаляет тему', r.status === 200);
r = await call('GET', `/api/threads/${okThread}`);
check('после удаления темы нет', r.status === 404);

console.log('\nСессия, cookie, куки');
r = await call('POST', '/api/auth/logout', {}, { user: 'alice' });
check('выход сбрасывает cookie', r.setCookie && /Max-Age=0/.test(r.setCookie));
r = await call('GET', '/api/me', undefined, { user: 'alice' });
check('после выхода сессии нет', r.data.login === null);
r = await call('POST', '/api/auth/login', { login: 'alice', password: 'secret1234' }, { user: 'alice' });
check('cookie HttpOnly и Secure', /HttpOnly/.test(r.setCookie) && /Secure/.test(r.setCookie) && /SameSite=Lax/.test(r.setCookie));

console.log('\nCSRF и формат');
const csrf = await worker.fetch(new Request('https://forum.test/api/threads', {
  method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{"section":"b","title":"x","body":"y"}',
}), env);
check('POST без JSON-заголовка отклонён (415)', csrf.status === 415);
const getNoBody = await worker.fetch(new Request('https://forum.test/api/threads/nope', { method: 'GET' }), env);
check('несуществующая тема: 404', getNoBody.status === 404);
const put = await worker.fetch(new Request('https://forum.test/api/threads', { method: 'PUT' }), env);
check('PUT отклонён: 405', put.status === 405);

console.log(`\n${pass} ok, ${fail} failed`);
process.exit(fail ? 1 : 0);
