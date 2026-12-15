# Antidetect Inspector

Комплексний інспектор мережевого, рушійного та поведінкового фінгерпринтингу для перевірки **Google Chrome** і **Mozilla Firefox** на **Next.js 15 (App Router) + TypeScript + Tailwind CSS + Go reverse-proxy**, підготовлений до деплою через **Coolify**, із env-авторизацією та AI-аналізом через **sub2api** (`astra 6.3`).

> Покриває 4 шари діагностики: `2A` (TLS JA3/JA4/PQ/cert-comp, HTTP/2 Akamai, JA4H, TCP SYN JA4T/TTL/WScale/DF, IP/DNS/WebRTC+iframe), `2B` (Main/Iframe/Behemoth/Worker/SharedWorker/ServiceWorker, перевірка прототипів, `navigator` identity, DST/Cross-Intl, фічі ядра), `2C` (Canvas cross-API/toBlob/TextMetrics, WebGL1/2 `readPixels` + WebGPU Worker, AudioContext HW sampleRate/latency, шрифти Canvas vs DOM, ClientRects, SVG `shift-svg`, Scrollbar, `MediaCapabilities`) та `2D` (WebDriver, CDP `Runtime.enable`, Patchright/IPC flooding, Firefox Marionette/Juggler/BiDi, біометрія миші/клавіатури).

## Стек

- **Framework**: Next.js 15 (`output: "standalone"`), React 19, TypeScript
- **UI**: Tailwind CSS v4, `lucide-react`
- **Auth**: env-авторизація (`AUTH_EMAIL` / `AUTH_PASSWORD`) + підписана `HttpOnly` cookie (`HMAC-SHA256` через Web Crypto API, сумісна з Edge middleware)
- **AI Client**: OpenAI-сумісний клієнт до `sub2api` (`POST /v1/chat/completions`, модель за замовчуванням `astra 6.3`)
- **Deploy**: Multi-stage `Dockerfile` (Node 22 Alpine, порт `3000`, healthcheck `/api/health`)

## Змінні оточення

Скопіюйте `.env.example` у `.env.local` для локальної розробки або додайте змінні у налаштуваннях сервісу в Coolify:

| Змінна | Обов'язкова | За замовчуванням | Опис |
| --- | --- | --- | --- |
| `AUTH_EMAIL` | Так | — | Email для входу в систему |
| `AUTH_PASSWORD` | Так | — | Пароль для входу |
| `AUTH_SECRET` | Так | — | Секретний ключ (від 32 символів) для підпису сесії |
| `AUTH_SESSION_TTL_HOURS` | Ні | `168` | Тривалість сесії в годинах |
| `AUTH_COOKIE_SECURE` | Ні | `auto` | `true` / `false` / `auto` (визначає HTTPS через `x-forwarded-proto`) |
| `SUB2API_BASE_URL` | Так (для AI) | — | Базовий URL `sub2api` (напр. `https://api.example.com/v1`) |
| `SUB2API_API_KEY` | Так (для AI) | — | Bearer-токен для `sub2api` |
| `SUB2API_MODEL` | Ні | `astra 6.3` | Назва моделі в `sub2api` |
| `SUB2API_TIMEOUT_MS` | Ні | `60000` | Таймаут AI-запитів у мілісекундах |
| `SUB2API_REASONING_EFFORT` | Ні | `high` | `reasoning_effort` у запиті (`none`/`minimal`/`low`/`medium`/`high`/`xhigh`; `default` — не передавати). `temperature` і ліміт токенів не передаються |
| `NETWORK_PROBE_URL` | Ні | — | Зовнішня TLS-проба, яку браузер викликає напряму. Підходить лише сервіс з `Access-Control-Allow-Origin` (напр. `https://check.ja3.zone/` — тільки JA3). `tls.peet.ws` CORS не віддає, тому з браузера не працює. Без проби й без Go-проксі шар TLS/HTTP2/TCP буде «бракує даних» |
| `DNS_PROBE_DOMAIN` | Ні | — | Опціональний власний wildcard-домен для DNS Leak тесту (fallback — `bash.ws`) |
| `DNS_PROBE_RESULT_URL` | Ні | — | URL API результатів власного DNS-сервера з плейсхолдером `{sessionId}` |
| `IPAPI_IS_KEY` | Ні | — | Опціональний ключ для `api.ipapi.is` |
| `IPINFO_TOKEN` | Ні | — | Опціональний токен для `ipinfo.io` |
| `IPQS_API_KEY` | Ні | — | Опціональний ключ для IPQualityScore (`fraud_score`, proxy/VPN/Tor) |
| `IP_API_COM_ENABLED` | Ні | `false` | Вмикає `ip-api.com` (безкоштовний тариф лише по HTTP — IP користувача йде відкритим каналом) |
| `PROXY_SHARED_SECRET` | Так (з Go-проксі) | — | Спільний секрет (`X-Proxy-Secret`) між Go reverse-proxy та Next.js. Без нього заголовки `X-TLS-*`/`X-TCP-*`/`X-Real-IP` ігноруються — інакше будь-хто міг би їх підробити |
| `PROXY_PUBLIC_PORT` | Ні | `8443` (у compose) | Публічний порт Go-проксі. Запит, що прийшов повз проксі (через Traefik), перенаправляється на `https://домен:PORT` |
| `TLS_ACME_DOMAIN` | Ні | — | Домен, сертифікат якого Go-проксі бере з `acme.json` Traefik; порожньо — за SNI будь-який з файлу |
| `BUILD_VERSION` | Ні | версія пакета | Позначка збірки у звіті та експорті |
| `MAXMIND_CITY_DB_PATH` | Ні | — | Шлях до локальної бази `GeoLite2-City.mmdb` |
| `MAXMIND_ASN_DB_PATH` | Ні | — | Шлях до локальної бази `GeoLite2-ASN.mmdb` |
| `TCP_TTL_HOP_ADJUST` | Ні (Go-проксі) | `0` (`1` у compose) | Скільки хопів додати до TTL захопленого SYN. У docker-bridge ядро хоста зменшує TTL на 1 — у `docker-compose.inspector.yml` стоїть `1`; для `network_mode: host` — `0` |
| `PROXY_LOG_FINGERPRINTS` | Ні (Go-проксі) | `false` | Логувати JA4 / Akamai H2 / TCP кожного запиту `/` і JA4 невдалих рукостискань |
| `DIAG_TOKEN` | Ні | — | Діагностичний режим для живих прогонів (≥ 32 символи). `GET /api/diag/login?token=…&label=…` відкриває сесію на 1 год і запускає перевірку автоматично (`?diag=1`), звіт пишеться у `DIAG_SINK_DIR`. У production вимкнено, якщо не задано `DIAG_ALLOW_PRODUCTION=true` — не вмикайте на публічному сервері |
| `DIAG_SINK_DIR` | Ні | — | Каталог для JSON-звітів діагностичного режиму |

## Локальний запуск

```bash
cp .env.example .env.local
npm install
npm run dev

# перевірки
npm run typecheck
npm run lint
npm test             # TS unit-тести (node:test)
npm run test:proxy   # Go vet + тести проксі в Docker
```

Додаток буде доступний на `http://localhost:3000`.

Перевірка типів і production-збірка:

```bash
npm run typecheck
npm run build
```

## Деплой у Coolify

Розгортається як **Docker Compose** (`docker-compose.inspector.yml`): Go-проксі сам приймає TLS на порту `8443`, інакше відбиток TLS/HTTP2/TCP був би відбитком Traefik, а не браузера. Сертифікат окремо отримувати не треба — проксі бере той, що Traefik отримав для домену.

1. **DNS**: A-запис домену на IP сервера. У Cloudflare — лише «DNS only» (сіра хмарка), інакше TLS прийме Cloudflare.
2. **Фаєрвол**: відкрийте вхідний TCP `8443` (порти 80/443 уже використовує Coolify).
3. **Ресурс**: New Resource → Application → цей Git-репозиторій → Build Pack **Docker Compose**, файл `/docker-compose.inspector.yml`.
4. **Домен**: вкажіть домен лише для сервісу **app** (`https://inspector.example.com:3000` — порт контейнера після двокрапки). Для `proxy` домен не вказуйте. Traefik отримає й поновлюватиме сертифікат Let's Encrypt сам.
5. **Змінні**: `AUTH_EMAIL`, `AUTH_PASSWORD`, `AUTH_SECRET` і `PROXY_SHARED_SECRET` (`openssl rand -hex 32`, різні значення); за потреби `SUB2API_*`, `TLS_ACME_DOMAIN=inspector.example.com` (рекомендовано, якщо на сервері кілька сайтів).
6. **Deploy.** Відкривайте `https://inspector.example.com:8443`. Запит на `https://inspector.example.com` (через Traefik) автоматично перенаправляється на `:8443`.

Як це працює: проксі монтує `/data/coolify/proxy` (каталог Traefik у Coolify) лише для читання, копіює `acme.json` у файл, доступний непривілейованому користувачу, і перечитує його щохвилини. Поки Traefik ще не видав сертифікат (перші хвилини після деплою), проксі віддає самопідписаний. У логах сервісу `proxy` має з'явитися `acme: loaded N certificate(s)` і `TCP SYN / JA4T passive capture active`.

Потрібен проксі **Traefik** у Coolify (типовий); з Caddy файлу `acme.json` немає — тоді задайте `TLS_CERT_FILE`/`TLS_KEY_FILE` (файли в `./certs`) або працюйте із самопідписаним сертифікатом. Поза Coolify (локально на macOS) задайте `COOLIFY_PROXY_DIR=./certs`, інакше Docker не змонтує `/data/coolify/proxy`.

## Підтримувані браузери

Перевірка розрахована лише на **Chrome** і **Firefox** (десктоп і Android). Для інших User-Agent (Safari, Edge, Opera, Brave, Яндекс, Samsung, iOS-браузери тощо) звіт містить одну перевірку `browser_unsupported` зі станом «бракує даних», а мережеві запити до IP-сервісів і блоки JS-аналізу пропускаються.

Еталони, з якими звіряються дані (виміряно на Chrome 157 / Firefox 162, `src/modules/network/references.ts`):

- **TLS-стек** — ALPS (`0x44cd`/`0x4469`), GREASE, `compress_certificate=2` і постквантовий обмін (`X25519MLKEM768`) для Chrome; `record_size_limit` + `delegated_credentials` без ALPS і GREASE для Firefox; браузерний набір шифрів JA4_b (`8daaf6152771`, у старіших Firefox також `5b57614c22b0`). Повний JA4 не порівнюється: кількість розширень у Chrome коливається між з'єднаннями.
- **HTTP/2** — SETTINGS і WINDOW_UPDATE першого з'єднання та порядок псевдозаголовків.
- **TCP SYN** — порядок опцій Windows / Linux (Android) / macOS проти ОС з User-Agent, `WScale`, `DF` (потрібне захоплення SYN на Linux-сервері з `NET_RAW`).
- **Версія ядра** — фічі JS/CSS/Intl (до Chrome 141+ і Firefox 142+) у `src/modules/lieDetection/versionFeatures.ts`, запас 2 версії.
- **RTT** — RTT TCP-рукостискання з Go-проксі проти мінімального HTTP RTT з браузера (Resource Timing); великий розрив означає проміжний HTTP/SOCKS-проксі.

## Network Inspector (Етап 2: Go TLS/H2/TCP Proxy + p0f + MaxMind + Strict JSON Schema)

Для максимальної точності на Linux VPS без сторонніх зовнішніх TLS-проб використовуйте стек [`docker-compose.inspector.yml`](docker-compose.inspector.yml):

1. **Go reverse-proxy (`proxy/`)**: приймає TLS напряму (до Traefik/Cloudflare або за TCP passthrough), знімає реальні **JA3**, **JA4**, **HTTP/2 Akamai FP** (включно з порядком псевдозаголовків) і TCP `MSS`/`MTU` через `TCP_INFO`, очищає клієнтські заголовки й додає `X-TLS-JA4`, `X-TLS-JA3`, `X-H2-FP`, `X-TCP-*` із підписом `X-Proxy-Secret`.
2. **p0f v3 sidecar (`profiles: ["p0f"]`)**: запускається на Linux VPS з `NET_RAW` і віддає TCP OS fingerprinting (`TTL`, `OS`, `link_type`) через Unix-сокет у Go-проксі (`X-TCP-P0F`, `X-TCP-TTL`, `X-TCP-OS`):
   ```bash
   docker compose -f docker-compose.inspector.yml --profile p0f up -d --build
   ```
3. **Локальна MaxMind GeoLite2 + IPQS**: покладіть `GeoLite2-City.mmdb` і `GeoLite2-ASN.mmdb` у `./data/` та задайте `MAXMIND_CITY_DB_PATH`, `MAXMIND_ASN_DB_PATH` і (за потреби) `IPQS_API_KEY`.
4. **Де завершується TLS.** Відбиток знімається лише там, де TLS завершується. Go-проксі має приймати TLS напряму (або через TCP passthrough). Якщо перед ним стоїть Cloudflare, Traefik чи інший проксі з TLS-термінацією, JA3/JA4/H2 будуть відбитком цього проксі, а не браузера. Порт Next.js (3000) назовні не публікується.
5. **Що означають результати.** Кожна перевірка має один із чотирьох станів: «проблема», «неточність», «збіг», «бракує даних / не застосовується». Останній не впливає на бал, але зменшує покриття. Бал — попередній, не калібрований на реальних профілях індекс; споріднені знахідки (одна причина) штрафуються разом. Звіт можна експортувати знеособленим (IP замінено мітками) і порівняти з попереднім запуском за ID правил.
6. **AI (`sub2api` / `astra 6.3`)** запускається лише вручну, з попередженням про передачу даних. IP маскуються, бал і лічильники сервер рахує сам. Кожен ризик має посилатися на ID перевірок; невалідна відповідь моделі дає помилку, а не вигаданий вердикт. `/api/network/ai-review` використовує `response_format: { type: "json_schema", strict: true }` (з автоматичним fallback на `json_object` / `prompt_json`, якщо модель у `sub2api` не підтримує `json_schema`).

## Структура проєкту

```text
├── Dockerfile
├── .env.example
├── next.config.ts
├── src/
│   ├── middleware.ts                 # Захист сторінок та /api/* (крім /login і /api/health)
│   ├── lib/
│   │   ├── env.ts                    # Читання env-конфігурації у runtime
│   │   ├── auth.ts                   # Web Crypto HMAC-сесії та перевірка логіну
│   │   ├── session.ts                # Server-side отримання сесії з cookies()
│   │   └── ai/sub2api.ts             # Клієнт до sub2api (astra 6.3)
│   ├── components/
│   │   ├── LoginForm.tsx             # Форма входу
│   │   └── DashboardClient.tsx       # Вихід і перевірка підключення sub2api
│   └── app/
│       ├── layout.tsx
│       ├── page.tsx                  # Головний статус-дашборд
│       ├── login/page.tsx            # Сторінка авторизації
│       └── api/
│           ├── health/route.ts       # Публічний healthcheck для Coolify/Docker
│           ├── auth/login/route.ts   # POST вхід
│           ├── auth/logout/route.ts  # POST вихід
│           ├── auth/me/route.ts      # GET поточна сесія
│           └── ai/ping/route.ts      # POST тестовий запит до sub2api
```

## Ліцензія

[MIT](LICENSE)
