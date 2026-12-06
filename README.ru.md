# ZeroLatch

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![SLSA Provenance](https://img.shields.io/badge/Build-Reproducible%20%2B%20SLSA%20v4-0ea5e9)](.github/workflows/release.yml)

[English](README.md) · [Privacy Policy](PRIVACY.md) · [Threat Model](THREAT_MODEL.md)

**ZeroLatch** — open-source (MIT), Zero-Knowledge и Zero-Backend 2FA-аутентификатор для браузеров на базе Chromium (Manifest V3, построен на WXT + React 19 + TypeScript).

## Ключевые возможности

1. **Мультисервисный импорт и синхронизация Mac ↔ ПК**
   - Пакетный офлайн-импорт из **Google Authenticator** (`otpauth-migration://`) со склейкой серий QR-кодов по `batch_id` и умной дедупликацией.
   - Прямой клиентский импорт **Aegis** (обычный и шифрованный `scrypt + AES-256-GCM`), **2FAS** (`.2fas` обычный и шифрованный `PBKDF2 + AES-256-GCM`), **Ente Auth** (обычный и шифрованный `Argon2id + XChaCha20-Poly1305`), **Proton Authenticator**, **Bitwarden** и списков `otpauth://`.
   - Мультиаккаунтная E2EE-синхронизация между устройствами через скрытую папку `appDataFolder` на личных Google Дисках пользователя с детерминированным поэлементным слиянием (`updatedAt` + `deletedAt` tombstones).
2. **Захват новых 2FA-ключей со страницы («Save & Verify in 1 Click»)**
   - Распознавание QR-кодов настройки 2FA прямо на странице (`a[href^="otpauth://"]`, `<canvas>`, `<svg>`, `<img>`, обход CORS через `captureVisibleTab` + `OffscreenCanvas` строго в ОЗУ, а также текстовый фоллбэк Base32).
   - Автоматическое заполнение `Issuer`, `Account` и `eTLD+1` домена, сохранение в нужный профиль (`AccountSpace`) и мгновенная вставка первого проверочного кода.
   - Локальный SVG QR-код (`uqr`) в попапе с размытием по умолчанию и автоскрытием через 30 секунд для быстрого переноса ключа в телефон.
3. **Умная автоподстановка под конкретный аккаунт**
   - Корреляция логина первого шага через эфемерный `HMAC-SHA256` в `chrome.storage.session` и анализ контекста формы входа.
   - Детектор 2FA-полей (`autocomplete="one-time-code"`, сегментированные сетки из 4–8 ячеек, открытые `ShadowRoot`, защита от ложных срабатываний на `postcode`/`coupon`/`recovery`).
   - Программное заполнение React 18/19, `input-otp` и многоячеечных форм + **Smart Next-Window Guard** при остатке `< 2с`.

## Архитектура Zero-Backend

```mermaid
flowchart LR
  WebPage["Веб-страница (Host DOM)"] <-->|Только метаданные и 6-8 цифр| ShadowUI["Закрытый ShadowRoot (mode: closed)"]
  ShadowUI <-->|chrome.runtime.sendMessage (проверка origin и eTLD+1)| SW["Background Service Worker"]
  SW <-->|DEK только в RAM| Session["chrome.storage.session (TRUSTED_CONTEXTS)"]
  SW <-->|AES-256-GCM Envelope v2| Local["chrome.storage.local (TRUSTED_CONTEXTS)"]
  SW <-.->|Опционально: E2EE blob| Drive["Google Drive appDataFolder"]
```

- **0 серверов разработчика, 0 телеметрии, 0 внешних шрифтов и фавиконок.**
- Локальный WASM-декодер QR (`public/wasm/zxing_reader.wasm`) упакован внутри расширения с `use_dynamic_url: true` — без обращений к CDN.
- Минимальные права при установке (`storage`, `alarms`, `idle`, `activeTab`, `scripting`) — без `<all_urls>` и без `host_permissions`.

## Настройка синхронизации через личный Google Cloud OAuth Client ID

Чтобы использовать E2EE-синхронизацию через скрытую папку `appDataFolder` вашего Google Диска:

1. Откройте [Google Cloud Console](https://console.cloud.google.com/) и создайте новый проект.
2. Включите **Google Drive API**.
3. В разделе **OAuth consent screen** (или **Google Auth Platform → Audience / Data Access**):
   - добавьте скоупы `https://www.googleapis.com/auth/drive.appdata` и `https://www.googleapis.com/auth/userinfo.email`;
   - если приложение находится в статусе **Testing**, обязательно добавьте свои Google-аккаунты в список **Test users** (иначе Google вернёт ошибку `Access blocked` при входе).
4. В разделе **Clients / Credentials** создайте **OAuth 2.0 Client ID** строго типа **Web application** (не *Chrome Extension* и не API key) и добавьте ваш Redirect URI `https://<EXTENSION_ID>.chromiumapp.org/oauth2` (показан в настройках ZeroLatch) в **Authorized redirect URIs**.
5. Вставьте Client ID (или загрузите JSON клиента) в разделе **Настройки → Профили и синк** и подключите нужные Google-аккаунты к профилям (`Личный`, `Рабочий` и т.д.).

## Локальная разработка и воспроизводимая сборка

Требования: Node.js `24.13.1` (`.nvmrc`) и `pnpm@12.6.0`.

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
SOURCE_DATE_EPOCH=1735689600 pnpm build
node scripts/verify-invariants.mjs
SOURCE_DATE_EPOCH=1735689600 pnpm zip:reproducible
```

Проверка подписи и provenance релиза GitHub Actions (SLSA):

```bash
gh attestation verify dist-release/zerolatch-chrome-mv3.zip --owner perlyer
sha256sum -c dist-release/SHA256SUMS
```

## Лицензия

[MIT](LICENSE) · См. [NOTICE](NOTICE) для атрибуции открытых зависимостей и доменного индекса `2fa.directory`.
