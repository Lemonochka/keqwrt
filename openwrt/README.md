# Пакет keqwrt для OpenWrt

Родной клиентский модуль `Services -> keqwrt` для OpenWrt (22.03, 23.05, 24.10 и свежих сборок на `apk`) с урезанным ядром `xray-lite` в образе `squashfs`.

## Сборка всех архитектур

На Linux или в WSL (если Go установлен в Windows, сначала соберите `./bin/lite-*`, затем вызовите упаковку с `SKIP_BUILD=1`):

```bash
bash openwrt/build-packages.sh
```

Готовые артефакты складываются в `dist/`:
- `keqwrt-0.1.3-<arch>.apk`: единый пакет для OpenWrt 25.12+ (`apk add --allow-untrusted` или загрузка через `System -> Software -> Upload Package`);
- `luci-app-keqwrt_0.1.3_all.ipk` и `keqwrt-core_0.1.3_<arch>.ipk`: пакеты для OpenWrt 22.03, 23.05 и 24.10 (`opkg`);
- `keqwrt-0.1.3-<arch>.tar.gz` и `install.sh`: универсальный комплект под оба пакетных менеджера (`arm64`, `armv7`, `mipsle`, `mips`, `amd64`).

## Установка на живой роутер

Скопируйте `install.sh` и архив своей архитектуры (или положите папку `dist/` на локальный HTTP-сервер) на роутер в `/tmp`:

```sh
scp -O dist/install.sh dist/keqwrt-0.1.3-arm64.tar.gz root@192.168.1.1:/tmp/
ssh root@192.168.1.1 "sh /tmp/install.sh /tmp"
```

Скрипт сам проверит архитектуру процессора и свободное место на флешке, доустановит `ca-bundle`, `kmod-loop` и `kmod-nft-tproxy`, перезагрузит `rpcd` и добавит раздел **`Services -> keqwrt`** в веб-панель роутера.

## Удаление с роутера

Скопируйте [`uninstall.sh`](uninstall.sh) на роутер и запустите от `root`.

```sh
scp -O openwrt/uninstall.sh root@192.168.1.1:/tmp/
ssh root@192.168.1.1 'sh /tmp/uninstall.sh'
```

Скрипт работает после установки через `install.sh`, `apk` или `opkg`. Подписки и настройки остаются в `/etc/keqwrt`. Если keqwrt отключал IPv6 на роутере, скрипт восстанавливает прежние параметры и перезапускает сеть.

## Вшивание сразу в готовую прошивку (OpenWrt ImageBuilder)

Распакуйте `keqwrt-0.1.3-<arch>.tar.gz` в каталог `files/` официального OpenWrt ImageBuilder и соберите образ с нужными системными пакетами:

```bash
mkdir -p files
tar -xzf dist/keqwrt-0.1.3-arm64.tar.gz -C files
make image PROFILE="<модель_роутера>" \
  PACKAGES="luci ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket" \
  FILES="files/"
```

После прошивки раздел `Services -> keqwrt` доступен сразу из коробки, а настройки в `/etc/keqwrt` автоматически переносятся при последующих обновлениях прошивки (`sysupgrade`).
