<p align="center">
  <a href="https://github.com/perlyer/zerolatch">
    <img src="./public/icon/128.png" width="76" height="76" alt="Логотип ZeroLatch" />
  </a>
</p>

<h1 align="center">ZeroLatch</h1>

<p align="center">Zero-Knowledge и Zero-Backend 2FA-аутентификатор с умной автоподстановкой для Chrome, Brave, Edge и Arc (Manifest V3).</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe"><strong>Chrome Web Store</strong></a> ·
  <a href="https://github.com/perlyer/zerolatch/releases/latest">Релизы</a> ·
  <a href="https://perlyer.github.io/zerolatch/">Сайт</a> ·
  <a href="#частые-вопросы">FAQ</a> ·
  <a href="./PRIVACY.md">Privacy Policy</a> ·
  <a href="./THREAT_MODEL.md">Threat Model</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="./README.md">English</a>
</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe"><img alt="Chrome Web Store" src="https://img.shields.io/badge/Chrome%20Web%20Store-Available-2563eb?style=flat-square&logo=googlechrome&logoColor=white"></a>
  <a href="https://github.com/perlyer/zerolatch/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/perlyer/zerolatch/ci.yml?branch=main&style=flat-square&label=CI&color=2ea44f"></a>
  <a href="https://github.com/perlyer/zerolatch/releases"><img alt="Release" src="https://img.shields.io/github/v/release/perlyer/zerolatch?style=flat-square&label=Release&color=3b82f6"></a>
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/github/license/perlyer/zerolatch?style=flat-square&label=License&color=64748b"></a>
  <img alt="Manifest V3" src="https://img.shields.io/badge/Chrome-Manifest%20V3-0ea5e9?style=flat-square">
  <a href="https://github.com/perlyer/zerolatch/actions/workflows/release.yml"><img alt="SLSA Provenance" src="https://img.shields.io/badge/Build-Reproducible%20%2B%20SLSA-10b981?style=flat-square"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./.github/readme/hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./.github/readme/hero-light.png" />
    <img src="./.github/readme/hero-dark.png" width="100%" alt="Popup-сейф ZeroLatch, виджет автозаполнения и захват QR-кода в закрытом ShadowRoot" />
  </picture>
</p>

**ZeroLatch** хранит все ваши TOTP-, HOTP- и 5-символьные Steam-секреты в локально зашифрованном сейфе (**Argon2id + AES-256-GCM**). У расширения нет своего бэкенда, регистрации, телеметрии и постоянных прав доступа к сайтам при установке.

---

## Профиль безопасности

| Слой | Реализация | Гарантия |
|---|---|---|
| **Шифрование сейфа** | Argon2id (`@noble/hashes`) + 256-бит DEK (`AES-256-GCM`) | Уникальный nonce при каждом сохранении; данные только в `TRUSTED_CONTEXTS` |
| **Сессия и разблокировка** | Мастер-пароль или Passkey (`WebAuthn PRF` + `HKDF-SHA256`) | По умолчанию только в ОЗУ (`chrome.storage.session`), пресеты автоблокировки включая «До закрытия браузера», и опциональный opt-in режим «Оставаться разблокированным после перезапуска браузера» (отмечается в аудите безопасности) |
| **Права при установке** | `storage`, `alarms`, `idle`, `activeTab`, `scripting` | Без `<all_urls>` и без `host_permissions` при установке |
| **Изоляция от сайтов** | Закрытый `ShadowRoot`, проверка `e.isTrusted`, `frameId === 0` | Скрипты сайта не могут вызвать вставку кода или прочитать Shadow DOM |
| **Сборка и QR** | Локальный `zxing_reader.wasm` (`use_dynamic_url: true`), 0 CDN | Воспроизводимый ZIP + GitHub Attestations SLSA provenance |

## Ключевые возможности

- **Безопасная автоподстановка и Smart Next-Window Guard** — Находит одиночные поля и 4–8-ячеечные сетки OTP (React 18/19, `input-otp`, открытый `ShadowRoot`), отсеивая CVV, почтовые индексы и резервные ссылки. Поддерживает `+ Автодетект` в 1 клик в шапке попапа, массовое одобрение всех сайтов из сейфа, опциональный автодетект на всех HTTPS-сайтах и кликабельный бейдж совпадения домена (`Сайт ↵`). Ждёт следующее окно TOTP при остатке `< 2с` и строго проверяет `eTLD+1` через `tldts`.
- **Корреляция активного логина** — Запоминает хэш логина первого шага через эфемерный `HMAC-SHA256` в `chrome.storage.session`, чтобы при нескольких аккаунтах на одном домене подсветить нужный.
- **Захват QR в 1 клик и перенос ключей** — Декодирует `otpauth://` и `otpauth-migration://` локально в WebAssembly, сохраняет в выбранный профиль и генерирует размытый SVG QR в попапе с автоскрытием через 30 секунд.
- **Мультиформатный импорт и бэкапы `.enc.json`** — Пакетный импорт серий QR-кодов (`batch_id`), шифрованных и обычных экспортов (Aegis `scrypt`, 2FAS `PBKDF2`, Ente `Argon2id + XChaCha20-Poly1305`, Proton, Bitwarden), а также экспорт/восстановление собственного зашифрованного бэкапа ZeroLatch `.enc.json`.
- **Профили и опциональный E2EE-синк** — Разделяйте ключи по пространствам (`Личный`, `Рабочий` и т.д.) и при желании подключайте разные Google-аккаунты к разным профилям через скрытый `appDataFolder` с CRDT-слиянием (`updatedAt` / `deletedAt`).

<table>
  <tr>
    <td width="50%">
      <img src="./.github/readme/options-sync.png" width="100%" alt="Раздел Профили и синк в ZeroLatch с настройкой Google Drive" />
      <p align="center"><sub><strong>Профили и E2EE-синк</strong> — независимые пространства и бэкап в Google Drive</sub></p>
    </td>
    <td width="50%">
      <img src="./.github/readme/security-audit.png" width="100%" alt="Вкладка Аудит безопасности ZeroLatch с проверкой целостности AES-256-GCM" />
      <p align="center"><sub><strong>Аудит безопасности</strong> — статус RAM-сессии, проверка AES-GCM и живые права</sub></p>
    </td>
  </tr>
</table>

## Архитектура Zero-Backend

```mermaid
flowchart LR
  WebPage["Веб-страница Host DOM"] <-->|"Метаданные и 5-8 символов кода"| ShadowUI["Закрытый ShadowRoot UI"]
  ShadowUI <-->|"IPC с проверкой origin и eTLD+1"| SW["Background Service Worker"]
  SW <-->|"DEK только в RAM"| Session["chrome.storage.session (TRUSTED_CONTEXTS)"]
  SW <-->|"AES-256-GCM Envelope v2"| Local["chrome.storage.local (TRUSTED_CONTEXTS)"]
  SW -.->|"Опциональный E2EE-бэкап"| Drive["Google Drive appDataFolder"]
```

- **0 серверов разработчика, 0 телеметрии, 0 внешних шрифтов и CDN.**
- WASM-декодер и шрифты (`@fontsource-variable/montserrat`) полностью вшиты в пакет (`2.88 MB`).

---

## Установка

### Вариант A — Через Chrome Web Store (рекомендуется)
Установите напрямую со страницы **[ZeroLatch в Chrome Web Store](https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe)** для Chrome, Brave, Edge и Arc.

### Вариант B — Через GitHub Releases (воспроизводимая сборка)
1. Скачайте `zerolatch-chrome-mv3.zip` со страницы [Releases](https://github.com/perlyer/zerolatch/releases) и распакуйте архив.
2. Откройте `chrome://extensions` в Chrome, Brave, Edge или Arc.
3. Включите **Режим разработчика**, нажмите **Загрузить распакованное расширение** и выберите распакованную папку.

<details>
<summary><strong>Опционально: настройка синка через личный Google Cloud OAuth Client ID</strong></summary>

1. Откройте [Google Cloud Console](https://console.cloud.google.com/) и создайте проект.
2. Включите **Google Drive API**.
3. В **OAuth consent screen** (**Google Auth Platform → Audience / Data Access**):
   - добавьте скоупы `https://www.googleapis.com/auth/drive.appdata` и `https://www.googleapis.com/auth/userinfo.email`;
   - пока статус **Testing**, обязательно добавьте свой Gmail в **Test users**, иначе Google вернёт `Access blocked`.
4. В **Clients / Credentials** создайте **OAuth 2.0 Client ID** строго типа **Web application** (не *Chrome Extension* и не API key) и добавьте Redirect URI вида `https://<EXTENSION_ID>.chromiumapp.org/oauth2` (показан в настройках ZeroLatch) в **Authorized redirect URIs**.
5. Вставьте Client ID (или JSON клиента) в **Настройки → Профили и синк** и нажмите **Connect Drive**.

</details>

## Частые вопросы

- **Из каких 2FA-приложений можно перенести ключи?**  
  ZeroLatch поддерживает пакетный импорт QR-кодов из Google Authenticator (`otpauth-migration://`), а также обычные и зашифрованные JSON-экспорты из Aegis (`scrypt`), 2FAS (`PBKDF2`), Ente Auth (`Argon2id + XChaCha20-Poly1305`), Proton и Bitwarden.
- **Поддерживаются ли 5-символьные коды Steam Guard и HOTP?**  
  Да — работают 6–8-значные TOTP, счётчиковые HOTP и 5-символьные токены Steam.
- **Где можно установить ZeroLatch?**  
  Прямо из [Chrome Web Store](https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe), скачать воспроизводимый ZIP-архив из [GitHub Releases](https://github.com/perlyer/zerolatch/releases/latest) или собрать локально из исходников.
- **Почему при установке не запрашиваются права на все сайты (`host_permissions`)?**  
  Используются `activeTab` и явные разрешения, поэтому по умолчанию расширение не читает веб-страницы в фоне. Автодетект можно включить в 1 клик для сайта (`+ Автодетект` в шапке попапа), массово одобрить все домены из сейфа в настройках или включить опциональный автодетект на всех HTTPS-сайтах.

## Сборка из исходников и проверка SLSA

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

[MIT](LICENSE) · См. [NOTICE](NOTICE) для атрибуции зависимостей и доменного индекса.
