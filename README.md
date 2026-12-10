# SSH — анонимный форум (бесплатный хостинг)

Всё работает на Cloudflare Pages: фронтенд из `public/`, API в `functions/api/`.
Адрес будет вида `ssh-forum-xxx.pages.dev`. Свой домен не нужен.

## Развёртывание

1. Создайте публичный репозиторий на GitHub и загрузите туда всё содержимое этой папки
   (кроме `node_modules`, `.dev.vars` и `.wrangler`; `.gitignore` их уже исключает).
2. Создайте базу D1 и примените схему:
   ```bash
   npx wrangler login
   npx wrangler d1 create ssh-forum
   ```
   Вставьте выданный `database_id` в `wrangler.toml`, затем выполните `npm run db:init`.
   Коммитьте `wrangler.toml` с реальным `database_id`: это не секрет.
3. Cloudflare → Workers & Pages → Create → Pages → Connect to Git → выберите репозиторий.
   - Build command: оставьте пустым
   - Build output directory: `public`
4. Settings → Functions → D1 database bindings → Add: переменная `DB`, база `ssh-forum`.
5. Settings → Environment variables (Production), добавьте:
   - `OWNER_LOGIN` = `owner` (можно не менять)
   - `OWNER_PASSWORD` — тип **Secret**
   - `ADMIN_KEY` — тип **Secret**, длинная случайная строка
   - `TURNSTILE_SITE_KEY` и `TURNSTILE_SECRET` — необязательно
6. Retry deployment (или сделайте новый коммит), чтобы переменные применились.

После деплоя откройте выданный адрес `*.pages.dev`.

## Локальная проверка

Создайте `.dev.vars` в корне (он не попадает в GitHub):
```
OWNER_PASSWORD=локальный-пароль-123
ADMIN_KEY=локальный-ключ-123
```
Затем `npm run db:init:local` и `npm run dev`. Фронтенд и API откроются на `http://localhost:8788`.

## Капча

Без Turnstile работают лимиты: посты в минуту, новые темы в час, неудачные входы. Капча включается ключами Turnstile (Cloudflare → Turnstile, бесплатно). Публичный ключ — в `TURNSTILE_SITE_KEY`, секретный — в `TURNSTILE_SECRET`.

## Ограничения бесплатного плана

- D1: 5 ГБ, 5 млн чтений и 100 тыс. записей в сутки. Каждый запрос к API и каждый лимит пишут в базу, поэтому при большой нагрузке запись может упереться в 100 тыс.
- Pages: 500 сборок в месяц и без ограничения по трафику для статики.

## Тесты

`npm test` — 77 проверок серверной логики на SQLite-заглушке D1. Проверяет API, но не настоящий D1 и не Pages.
