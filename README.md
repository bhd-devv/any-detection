# Antidetect Inspector — Base

Базова платформа на **Next.js 15 (App Router) + TypeScript + Tailwind CSS**, підготовлена до деплою через **Coolify**, із простою авторизацією через змінні оточення (`.env`) та інтеграцією AI через **sub2api** (`astra 6.3`).

> Функціонал збору фінгерпринтів / перевірки антидетектів ще не додавався — у репозиторії лише чиста основа.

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
| `NETWORK_PROBE_URL` | Ні | `https://tls.peet.ws/api/all` | Endpoint для збору TLS JA3/JA4, HTTP/2 Akamai FP та TCP/IP TTL/MSS |
| `DNS_PROBE_DOMAIN` | Ні | — | Опціональний власний wildcard-домен для DNS Leak тесту (fallback — `bash.ws`) |
| `DNS_PROBE_RESULT_URL` | Ні | — | URL API результатів власного DNS-сервера з плейсхолдером `{sessionId}` |
| `IPAPI_IS_KEY` | Ні | — | Опціональний ключ для `api.ipapi.is` |
| `IPINFO_TOKEN` | Ні | — | Опціональний токен для `ipinfo.io` |
| `IPQS_API_KEY` | Ні | — | Опціональний ключ для IPQualityScore (`fraud_score`, proxy/VPN/Tor) |
| `IP_API_COM_ENABLED` | Ні | `false` | Вмикає `ip-api.com` (безкоштовний тариф лише по HTTP — IP користувача йде відкритим каналом) |
| `PROXY_SHARED_SECRET` | Так (з Go-проксі) | — | Спільний секрет (`X-Proxy-Secret`) між Go reverse-proxy та Next.js. Без нього заголовки `X-TLS-*`/`X-TCP-*`/`X-Real-IP` ігноруються — інакше будь-хто міг би їх підробити |
| `BUILD_VERSION` | Ні | версія пакета | Позначка збірки у звіті та експорті |
| `MAXMIND_CITY_DB_PATH` | Ні | — | Шлях до локальної бази `GeoLite2-City.mmdb` |
| `MAXMIND_ASN_DB_PATH` | Ні | — | Шлях до локальної бази `GeoLite2-ASN.mmdb` |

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

1. Створіть новий ресурс **Application** з цього Git-репозиторію.
2. **Build Pack**: оберіть **Dockerfile** (використовується кореневий `Dockerfile`).
3. **Ports Exposes**: `3000`.
4. **Domain**: додайте ваш домен у налаштуваннях Coolify (HTTPS термінується через Traefik/Caddy, `AUTH_COOKIE_SECURE=auto` автоматично розпізнає `x-forwarded-proto: https`).
5. **Healthcheck**:
   - Path: `/api/health`
   - Port: `3000`
   - Expected HTTP Status: `200`
6. **Environment Variables**: задайте `AUTH_EMAIL`, `AUTH_PASSWORD`, `AUTH_SECRET`, `SUB2API_BASE_URL`, `SUB2API_API_KEY`, `SUB2API_MODEL=astra 6.3` (позначте як runtime variables).
7. Запустіть деплой та після старту відкрийте дашборд і натисніть **«Перевірити AI (sub2api)»**.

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
