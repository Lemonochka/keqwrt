# keqwrt

Клиент прокси и VPN для роутеров на OpenWrt. Работает на урезанном Xray-core и управляется из веб-панели роутера в разделе Services → keqwrt.

[![Релиз](https://img.shields.io/github/v/release/Lemonochka/keqwrt?label=release)](https://github.com/Lemonochka/keqwrt/releases)
[![Сборка](https://img.shields.io/github/actions/workflow/status/Lemonochka/keqwrt/ci.yml?branch=master&label=build)](https://github.com/Lemonochka/keqwrt/actions/workflows/ci.yml)
[![Лицензия](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-chat-26A5E4?logo=telegram&logoColor=white)](https://t.me/keqdroid)

[English](README.md) | Русский

keqwrt не предоставляет серверы. Для работы нужна подписка или конфигурация сервера от выбранного вами провайдера. Ответственность за соблюдение законов вашей страны лежит на вас.

## Скачать

Сборки публикуются на странице [Releases](https://github.com/Lemonochka/keqwrt/releases) для `arm64`, `armv7`, `mipsle`, `mips` и `amd64`.

| OpenWrt | Пакет |
|---------|-------|
| 25.12 и новее (`apk`) | `keqwrt-<версия>-<arch>.apk` |
| 22.03 - 24.10 (`opkg`) | `luci-app-keqwrt_<версия>_all.ipk` и `keqwrt-core_<версия>_<arch>.ipk` |
| Универсальный архив | `keqwrt-<версия>-<arch>.tar.gz` и `install.sh` |

В каждом релизе есть `SHA256SUMS` с хешами всех файлов. Релизы собираются в [GitHub Actions](.github/workflows/release.yml); команда `gh attestation verify <файл> --repo Lemonochka/keqwrt` подтверждает, что файл получен этой сборкой.

## Возможности

- Подписки по ссылке, серверы из ссылок и файлов `.conf`, проверка задержки и автовыбор сервера внутри подписки
- Маршруты в туннель, напрямую или в блок по доменам, IP-адресам, подсетям и встроенным спискам
- Отдельный режим для выбранных устройств локальной сети: по правилам, всегда в туннель или мимо него
- Список активных соединений с устройством и сработавшим правилом
- Перехват DNS локальной сети и блокировка трафика мимо туннеля при обрыве
- Полное отключение IPv6 на роутере в разделе «Настройки → Туннель» с восстановлением прежних параметров

## Поддерживаемые форматы

| Протокол или формат | Импорт |
|---------------------|--------|
| VLESS (raw, Vision, XHTTP, gRPC, WS, HTTPUpgrade, mKCP; Reality и TLS) | `vless://` |
| Hysteria 2 (`salamander`, смена портов) | `hysteria2://`, `hy2://` |
| WireGuard, AmneziaWG | конфиг `.conf` или base64 |
| Подписки | `https://`, `http://` |

## Установка

Скопируйте `install.sh` и архив своей архитектуры в `/tmp` на роутере и запустите скрипт:

```sh
scp -O install.sh keqwrt-<версия>-arm64.tar.gz root@192.168.1.1:/tmp/
ssh root@192.168.1.1 "sh /tmp/install.sh /tmp"
```

Скрипт поставит нужные пакеты (`ca-bundle`, `kmod-loop`, `kmod-nft-tproxy`, `kmod-nft-socket`) и добавит раздел Services → keqwrt в LuCI. Если свободной флеш-памяти меньше 6 МБ, ядро размещается в `/tmp`, и после перезагрузки роутера скрипт нужно запустить снова. При обновлении прошивки настройки из `/etc/keqwrt` сохраняются.

Чтобы вшить модуль сразу в образ прошивки через OpenWrt ImageBuilder, распакуйте `keqwrt-<версия>-<arch>.tar.gz` в `files/` и укажите `PACKAGES="luci ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket" FILES="files/"`.

## Приватность

У keqwrt нет собственных серверов, статистика не собирается. Роутер обращается:

- к подпискам и серверам, которые вы добавили;
- к `raw.githubusercontent.com` при загрузке включённых списков правил;
- к `connectivitycheck.gstatic.com` при проверке серверов;
- к выбранным в настройках серверам DNS (`1.1.1.1` и DNS провайдера по умолчанию);
- к `time.cloudflare.com` и `pool.ntp.org` (или `1.1.1.1` и `ya.ru` по HTTP, если NTP недоступен), если при запуске на роутере сбиты часы.

Ошибки пишутся только в системный журнал роутера.

## Безопасность

Об уязвимостях сообщайте способом из [SECURITY.md](SECURITY.md).

## Сборка

На Linux или в WSL (нужны Go 1.27+, `git` и `squashfs-tools`):

```bash
bash openwrt/build-packages.sh
```

Готовые пакеты появятся в `dist/`. Тесты контроллера:

```bash
bash tool/prepare-core.sh
cd xray-src && go test -tags "lite,nolua,noquic,notun,noech,nobrowserdialer,noroots" ./lite/keqwrt
```

## Сообщество

Вопросы и обсуждение: [чат в Telegram](https://t.me/keqdroid).

## Лицензия

keqwrt распространяется по лицензии [AGPL-3.0](LICENSE). Xray-core распространяется под MPL-2.0, amneziawg-go под MIT.
