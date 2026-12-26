# Пакет keqwrt для OpenWrt

Родной клиентский модуль `Services -> keqwrt` для OpenWrt (22.03, 23.05, 24.10 и свежих сборок на `apk`, требуется не менее 128 МБ ОЗУ) с урезанным ядром `xray-lite` в образе `squashfs`.

## Сборка всех архитектур

На Linux или в WSL (если Go установлен в Windows, сначала соберите `./bin/lite-*`, затем вызовите упаковку с `SKIP_BUILD=1`):

```bash
bash openwrt/build-packages.sh
```

Готовые артефакты складываются в `dist/`:
- `keqwrt-0.2.4-<arch>.apk`: единый пакет для OpenWrt 25.12+ (`apk add --allow-untrusted` или загрузка через `System -> Software -> Upload Package`);
- `luci-app-keqwrt_0.2.4_all.ipk` и `keqwrt-core_0.2.4_<arch>.ipk`: пакеты для OpenWrt 22.03, 23.05 и 24.10 (`opkg`);
- `keqwrt-0.2.4-<arch>.tar.gz` и `install.sh`: универсальный комплект под оба пакетных менеджера (`arm64`, `armv7`, `mipsle`, `mips`, `amd64`).

## Установка на живой роутер

Скопируйте `install.sh` и архив своей архитектуры (или положите папку `dist/` на локальный HTTP-сервер) на роутер в `/tmp`:

```sh
scp -O dist/install.sh dist/keqwrt-0.2.4-arm64.tar.gz root@192.168.1.1:/tmp/
ssh root@192.168.1.1 "sh /tmp/install.sh /tmp"
```

Проверяются `MemTotal` от 98 304 КиБ (96 МиБ видимой Linux памяти на устройствах от 128 МБ ОЗУ), архитектура и свободное место под SquashFS плюс 1 МиБ. Роутеры с 64 МБ ОЗУ не поддерживаются. Режим `KEQWRT_VOLATILE=1` при нехватке места допускает временное ядро в ОЗУ до перезагрузки, только если нет постоянного образа. [Ограничения установки и отката](../README.ru.md).

## Удаление с роутера

Скопируйте [`uninstall.sh`](uninstall.sh) на роутер и запустите от `root`.

```sh
scp -O openwrt/uninstall.sh root@192.168.1.1:/tmp/
ssh root@192.168.1.1 'sh /tmp/uninstall.sh'
```

Скрипт работает после установки через `install.sh`, `apk` или `opkg`. Подписки и настройки остаются в `/etc/keqwrt`. Если keqwrt отключал IPv6 на роутере, скрипт восстанавливает прежние параметры и перезапускает сеть.

## Вшивание сразу в готовую прошивку (OpenWrt ImageBuilder)

Распакуйте `keqwrt-0.2.4-<arch>.tar.gz` в каталог `files/` официального OpenWrt ImageBuilder и соберите образ с нужными системными пакетами:

```bash
mkdir -p files
tar -xzf dist/keqwrt-0.2.4-arm64.tar.gz -C files
make image PROFILE="<модель_роутера>" \
  PACKAGES="luci ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket" \
  FILES="files/"
```

После прошивки раздел `Services -> keqwrt` доступен сразу из коробки, а настройки в `/etc/keqwrt` автоматически переносятся при последующих обновлениях прошивки (`sysupgrade`).
