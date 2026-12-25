# WP16.2 — проверяемый пакет выпуска (формат v2)

Статус: 🟡 PARTIAL. Проверка пакета реализована и протестирована на
синтетических фикстурах с опубликованными TEST ONLY ключами. Реальный ключ
выпуска, его хранение/провижининг и аудит криптографии — решения владельца,
в репозитории боевого ключа нет и быть не должно.

## Формат (little-endian, детерминированный, без JSON)

```
container: "QAHREL02" | manifest_len u32 | manifest | signature 64 | payload
manifest:  "QAHMF002" | key_id u32 | platform u32 (1 = x86_64 UEFI)
           | sequence u64 (монотонная, anti-downgrade)
           | version major/minor/patch/reserved u16 x4 (reserved = 0)
           | source_revision 20 (git SHA-1 исходников)
           | abi_digest 32 | base_digest 32 (допустимая база)
           | dep_count u8 | component_count u8 (= 3)
           | deps (id u32, min_sequence u64), id строго возрастают, ≤ 8
           | components (role u8 = 1,2,3; size u32; sha256 32)
signature: Ed25519("QAH-RELEASE-MANIFEST-V2\0" || manifest)
payload:   компоненты подряд в порядке манифеста
policy:    "QAHRT002" | platform u32 | installed_sequence u64
           | abi_digest 32 | base_digest 32 | dep_count u8 | key_count u8
           | deps (id u32, available_sequence u64)
           | keys (id u32, status u8: 1 active / 2 revoked, public_key 32)
```

Роли компонентов фиксированы: 1 = UEFI loader, 2 = kernel, 3 = root image;
путей в пакете нет. Пределы размеров: 4/32/96 МиБ, манифест ≤ 512 байт,
политика ≤ 1024 байт, ключей ≤ 8.

## Проверка (`abi::release::verify_package`)

Порядок: фрейминг → строгий разбор манифеста → поиск ключа (неизвестный и
отозванный отклоняются до проверки подписи) → подпись Ed25519 → платформа,
ABI, база, зависимости, anti-downgrade (`sequence` строго больше
установленной; равная отклоняется) → потоковые SHA-256 компонентов → точный
EOF. Проверка read-only: отклонённый пакет не мог изменить диск назначения.

Ротация ключей = несколько active-записей в политике; отзыв = status
revoked, после чего пакеты этого ключа отклоняются при валидной подписи.
Дублирующиеся id ключей и пустой список ключей отклоняются при построении
политики (fail closed).

TOCTOU: `verify_package` доказывает подлинность прочитанных байтов, но не
«запечатывает» их. Писатель WP16.3 (`stage-ab`) обязан при копировании
снова хэшировать компоненты и сверять с `VerifiedRelease::components` либо
перепроверять пакет из staged-копии до фиксации пробной загрузки.

## API для WP16.3

```rust
abi::release::{verify_package, read_policy, Policy, TrustedKey, KeyStatus,
               VerifiedRelease, ComponentInfo, Reject, Input}
```

`Input` — потоковый читатель (`read` возвращает 0 только на EOF); для
`&[u8]` impl есть, для файлового дескриптора userland нужен локальный
newtype-wrapper (orphan rule), как в `release-verify`.

## Криптография

Ed25519 verify и SHA-512 написаны с нуля (только core, без внешних
крейтов): `abi/src/release/ed25519.rs`, `sha512.rs`; SHA-256 общий с
preflight (`abi/src/release/sha256.rs`). Проверка cofactorless
`[S]B = R + [H(R||A||M)]A` со строгими проверками сверх RFC 8032:
канонический `S < L`, канонические кодировки `y < p`, отказ от
small-order A и R. Скалярное умножение не constant-time — все входы
публичны (только verify, секретов нет); для подписи/ключевого обмена
переиспользовать нельзя. Векторы: RFC 8032 §7.1 (TEST 1/2/3, SHA(abc)) и
FIPS 180-4 SHA-512 в `abi/tests/release_package.rs`. Аудит до реального
выпуска не проводился.

## Подписант (хост)

`tools/release_sign.py` — чистая реализация Ed25519 на Python (только
hashlib; на хосте нет nacl/cryptography), не constant-time, только для
тестовых фикстур: `--selftest` воспроизводит RFC 8032 TEST 1,
`--write/--check disk/relcheck` генерирует/сверяет фикстуры
`signed-*.qrp/.rtp`. Сиды TEST ONLY опубликованы в скрипте намеренно.
Отдельный подписант вне сборщика и помощника для реального выпуска —
остаток карточки.

## Команды

- `release-verify <package.qrp> <policy.rtp>` — проверка, ничего не ставит;
  успех: `release: accepted sequence N version X.Y.Z key K; not installed`.
- `release-verify --selftest` — встроенные TEST ONLY фикстуры в памяти;
  успех: `release: invalid packages rejected`.
- `release-preflight` — прежний pin-эксперимент без подписи, не авторитет.

## Остаток до приёмки

Реальный ключ выпуска и его провижининг (решение Максима), хранение
политики/доверенных ключей в установленной системе, отдельный подписант,
аудит криптографии, интеграция со `stage-ab` WP16.3 (перехэш при записи),
подтверждение на KVM/железе. DONE не ставится.
