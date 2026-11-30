'use strict';
'require baseclass';

var russian = Object.assign(Object.create(null), {
	'Servers': 'Серверы',
	'Routes': 'Маршруты',
	'Devices': 'Устройства',
	'Connections': 'Соединения',
	'Settings': 'Настройки',
	'Add': 'Добавить',
	'No servers': 'Нет серверов',
	'Stop': 'Остановить',
	'Start': 'Запустить',
	'Auto': 'Авто',
	'Check latency': 'Проверить пинг',
	'Refresh subscription': 'Обновить подписку',
	'Delete subscription': 'Удалить подписку',
	'Delete': 'Удалить',
	'Proxy': 'Прокси',
	'Direct': 'Напрямую',
	'Block': 'Блок',
	'Ads and trackers': 'Реклама и трекеры',
	'Russian websites': 'Российские сайты',
	'Blocked in Russia (Re-filter)': 'Заблокировано в РФ (Re-filter)',
	'Drag to change priority': 'Перетащить для смены приоритета',
	'Move up': 'Выше по приоритету',
	'Move down': 'Ниже по приоритету',
	'Change destination': 'Сменить направление',
	'Blocking': 'Блокировка',
	'Update lists': 'Обновить списки',
	'Everything else': 'Всё остальное',
	'Add route': 'Добавить маршрут',
	'Already covered by': 'Уже покрыто маршрутом',
	'Follow rules': 'По правилам',
	'Bypass': 'Мимо',
	'Exceptions': 'Исключения',
	'Following general rules': 'По общим правилам',
	'Local network devices': 'Устройства локальной сети',
	'No active DHCP leases': 'Активных арендованных адресов пока нет',
	'PROXY': 'ПРОКСИ',
	'DIRECT': 'НАПРЯМУЮ',
	'BLOCK': 'БЛОК',
	'No active connections': 'Нет активных соединений',
	'Filter by domain, device or rule': 'Фильтр по домену, устройству, правилу',
	'From ISP': 'От провайдера',
	'Proxy DNS': 'DNS прокси',
	'Direct DNS': 'Прямой DNS',
	'Intercept LAN DNS': 'Перехватывать DNS локальной сети',
	'Tunnel': 'Туннель',
	'Block traffic if the tunnel drops (Kill switch)': 'Блокировать трафик при обрыве (Kill switch)',
	'Route IPv6': 'Маршрутизировать IPv6',
	'Disable IPv6 on the router': 'Отключить IPv6 на роутере',
	'Use IPv4 to access LuCI before disabling IPv6.': 'Перед отключением IPv6 откройте LuCI по IPv4.',
	'The network reconnects when IPv6 is restored.': 'При восстановлении IPv6 сеть переподключится.',
	'Invalid IPv6 setting': 'Недопустимое значение настройки IPv6',
	'Could not change the router IPv6 setting': 'Не удалось изменить настройку IPv6 на роутере',
	'System log': 'Системный журнал',
	'Refresh': 'Обновить',
	'Copy log': 'Скопировать журнал',
	'Enter one link per line, a subscription, or a full config': 'По одной ссылке на строку, подписка либо конфиг целиком',
	'Cancel': 'Отмена',
	'Blocked': 'Заблокировано',
	'Device': 'Устройство',
	'Outbound': 'Выход',
	'Route': 'Маршрут',
	'Destination IP': 'IP назначения',
	'Lists': 'Списки',
	'Not in lists': 'нет в базе',
	'Traffic': 'Трафик',
	'77.88.8.8 (Yandex)': '77.88.8.8 (Яндекс)',
	'Copied': 'Скопировано',
	'Loading…': 'Загрузка…',
	'ms': 'мс',
	'GiB': 'ГиБ',
	'B': 'Б',
	'KB': 'КБ',
	'MB': 'МБ',
	'GB': 'ГБ',
	'/s': '/с',
	'Language': 'Язык',
	'Same as OpenWrt': 'Как в OpenWrt',
	'Manual': 'Вручную',
	'Router': 'Роутер',
	'Proxy server': 'Сервер прокси',
	'Device → Proxy': 'Устройство → Прокси',
	'Local network': 'Локальная сеть',
	'Russian IP addresses': 'Российские IP',
	'Log is empty': 'Журнал пуст',
	'Could not save the language setting': 'Не удалось сохранить язык',
	'Unsupported language': 'Неподдерживаемый язык',
	'Add a subscription or server first': 'сначала добавьте подписку или сервер',
	'Server not found': 'сервер не найден',
	'Subscription is empty': 'подписка пуста',
	'Could not load the subscription': 'не удалось загрузить подписку',
	'Enter a rule': 'пустое правило',
	'Unknown category': 'неизвестная категория',
	'No device specified': 'не указано устройство',
	'No input provided': 'пустой ввод',
	'No supported links found (VLESS, Hysteria2, AmneziaWG)': 'не найдено поддерживаемых ссылок (VLESS, Hysteria2, AmneziaWG)',
	'Invalid link': 'некорректная ссылка',
	'Unsupported protocol': 'неподдерживаемый протокол',
	'VLESS: missing UUID': 'VLESS: отсутствует UUID',
	'VLESS Reality: missing pbk (public key)': 'VLESS Reality: отсутствует pbk (public key)',
	'Hysteria2: invalid link': 'Hysteria2: некорректная ссылка',
	'Hysteria v1 is unsupported (use a hy2:// or hysteria2:// link)': 'Hysteria v1 не поддерживается (используйте ссылку hy2:// или hysteria2://)',
	'Hysteria2: missing password (auth)': 'Hysteria2: отсутствует пароль (auth)',
	'AmneziaWG/WireGuard: PrivateKey, PublicKey and Endpoint are required': 'AmneziaWG/WireGuard: нужны PrivateKey, PublicKey и Endpoint',
	'Invalid port': 'некорректный порт',
	'Missing server address': 'пустой адрес сервера',
	'No servers configured. Add a subscription or link.': 'нет ни одного сервера: добавьте подписку или ссылку',
	'Unknown server protocol': 'неизвестный протокол сервера',
	'VLESS: unknown transport': 'VLESS: неизвестный транспорт',
	'VLESS Reality: invalid pbk (expected 32 bytes)': 'VLESS Reality: некорректный pbk (ожидается 32 байта)',
	'TLS: invalid SHA256 certificate fingerprint': 'TLS: некорректный SHA256 отпечаток сертификата',
	'mKCP: unknown headerType': 'mKCP: неизвестный headerType',
	'Reality shortId exceeds 16 hex digits': 'Reality shortId длиннее 16 hex-символов',
	'Reality shortId must use hex digits': 'Reality shortId должен быть в hex',
	'The key must be 32 bytes (base64 or hex)': 'ключ должен быть 32 байта (base64 или hex)',
	'The xray.sqfs core image is missing. If it was stored in RAM, run install.sh after reboot.': 'образ ядра xray.sqfs не найден (при малой памяти роутера после перезагрузки запустите install.sh снова)',
	'Could not mount xray.sqfs. Check the kmod-loop package.': 'не удалось смонтировать xray.sqfs (проверьте пакет kmod-loop)',
});

var english = Object.create(null);
Object.keys(russian).forEach(function(key) { english[russian[key]] = key; });

var englishErrors = [
	[/^VLESS: транспорт (.+) не поддерживается$/, 'VLESS: transport $1 is unsupported'],
	[/^VLESS: защита (.+) не поддерживается$/, 'VLESS: security $1 is unsupported'],
	[/^VLESS Reality поддерживает транспорты tcp, xhttp и grpc \(указан (.+)\)$/, 'VLESS Reality supports tcp, xhttp and grpc (got $1)']
];

return baseclass.extend({
	language: function(preference, system) {
		if (preference === 'en' || preference === 'ru') return preference;
		return /^ru(?:[-_]|$)/i.test(system || '') ? 'ru' : 'en';
	},
	text: function(language, message) {
		return language === 'ru' ? (russian[message] || message) : (english[message] || message);
	},
	error: function(language, message) {
		var translated = this.text(language, message);
		if (translated !== message || language === 'ru') return translated;
		for (var i = 0; i < englishErrors.length; i++) {
			var pattern = englishErrors[i];
			if (pattern[0].test(message)) return message.replace(pattern[0], pattern[1]);
		}
		var prefix = Object.keys(english).find(function(key) {
			return key.length > 10 && (message.indexOf(key + ': ') === 0 || message.indexOf(key + ' ') === 0);
		});
		return prefix ? english[prefix] + message.slice(prefix.length) : message;
	}
});
