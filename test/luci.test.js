'use strict';
// No router or npm modules: exercise the shipped LuCI handlers with a small DOM/ubus fixture.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const files = join(__dirname, '../openwrt/files');
const resources = join(files, 'www/luci-static/resources');
const load = (name, env) => vm.runInNewContext('(function(){\n' +
	readFileSync(join(resources, name), 'utf8') + '\n})()', env);
const baseclass = { extend: obj => obj };
const i18n = load('keqwrt/i18n.js', { baseclass });
const tick = () => new Promise(resolve => setImmediate(resolve));

function panel(replies = {}, initial, lang = 'ru') {
	const pass = { value: '', focus() {} };
	const calls = [], notices = [], downloads = [], declarations = [];
	const error = { textContent: '' };
	const rpc = { declare(spec) {
		declarations.push(spec);
		return async (...args) => {
			calls.push([spec.method, ...args]);
			const reply = replies[spec.method];
			// LuCI rpc.js returns a numeric ubus status unless reject is requested.
			if (typeof reply === 'number' && reply !== 0 && spec.reject)
				throw new Error('ubus status ' + reply);
			return reply;
		};
	} };
	function E(tag, attrs, body) {
		return {
			children: [], listeners: {}, textContent: body || attrs,
			appendChild(child) { this.children.push(child); }, removeChild() {}, contains() { return true; },
			classList: { add() {}, remove() {} },
			addEventListener(type, cb) { this.listeners[type] = cb; },
			querySelector(sel) { return sel === '#keq-router-password' ? pass : sel === '#keq-modal-error' ? error : null; },
			click() { downloads.push(this.download); }
		};
	}
	let pollTick;
	const page = load('view/keqwrt.js', {
		window: { crypto: require('node:crypto').webcrypto, isSecureContext: true }, TextEncoder, TextDecoder,
		view: baseclass, rpc, i18n, E, poll: { add(fn) { pollTick = fn; } },
		ui: { addNotification(_, content, level) { notices.push([level, content.textContent]); } },
		document: { documentElement: { lang, getAttribute: () => 'false' }, body: E(), createElement: E },
		MutationObserver: class { observe() {} },
		FileReader: class { readAsArrayBuffer(file) { this.result = file.bytes; this.onload(); } },
		Blob, btoa, URL: { createObjectURL: () => 'blob:test' }, setTimeout() {}
	});
	const root = page.render([initial || {
		state: { routes: [{ id: 'r', target: 'example.org', devices: ['192.0.2.7'] }] },
		devices: [{ id: '192.0.2.7', name: 'TV' }]
	}]).children[1];
	const [, , modal, file] = root.children;
	async function tab(name) {
		root.listeners.click({ target: { closest: () => ({ getAttribute: () => name }) } });
		await tick();
	}
	async function click(action, attrs = {}) {
		const target = {
			closest: selector => selector === '[data-act]' ? target : null,
			getAttribute: key => key === 'data-act' ? action : attrs[key]
		};
		root.listeners.click({ target });
		await tick();
	}
	async function upload(size = 15) {
		file.files = [typeof size === 'number' ? { name: 'backup.json', bytes: new ArrayBuffer(size) } : size];
		file.listeners.change();
		await tick();
	}
	return { calls, notices, downloads, declarations, error, modal, click, upload, tab, pollTick, settings: () => tab('settings'), pass, body: root.children[1] };
}

test('router file stays in browser until authenticated, wrong password can be retried', async () => {
	const { pbkdf2Sync, createCipheriv, randomBytes } = require('node:crypto');
	const password = 'Пароль для теста 42';
	const salt = randomBytes(16), iv = randomBytes(12);
	const header = Buffer.concat([Buffer.from('KQR1'), salt]);
	const cipher = createCipheriv('aes-256-gcm', pbkdf2Sync(password, salt, 600000, 32, 'sha256'), iv);
	cipher.setAAD(header);
	const plain = Buffer.from('{"format":"keqdis_backup","version":1,"data":{"routes":[]}}');
	const file = Buffer.concat([header, iv, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
	const p = panel({ inspect_backup: { format: 'keqdroid' } });
	await p.upload({ name: 'settings.keqwrt', bytes: new Uint8Array(file).buffer });
	assert.equal(p.calls.length, 0);
	assert.match(p.modal.innerHTML, /type="password"/);
	const waitFor = async fn => {
		for (let i = 0; i < 500 && !fn(); i++) await new Promise(resolve => setTimeout(resolve, 10));
		assert.ok(fn());
	};
	p.pass.value = 'wrong';
	await p.click('unlock-router');
	await waitFor(() => p.error.textContent);
	assert.equal(p.calls.length, 0);
	p.pass.value = password;
	await p.click('unlock-router');
	await waitFor(() => p.calls.length);
	assert.deepEqual(p.calls, [['inspect_backup', plain.toString('base64'), false]]);
});

test('every LuCI method and parameter is declared by rpcd and covered by the ACL', () => {
	assert.equal(
		i18n.error('ru', 'эта копия зашифрована релизным ключом keqdroid, которого нет в данной сборке роутера'),
		'откройте эту копию в keqdroid и экспортируйте заново через «Для роутера»'
	);
	assert.equal(
		i18n.error('en', 'эта копия зашифрована релизным ключом keqdroid, которого нет в данной сборке роутера'),
		'Open this backup in keqdroid and export it again using For router'
	);
	const methods = JSON.parse(execFileSync('sh', [join(files, 'usr/libexec/rpcd/luci.keqwrt'), 'list']));
	const acl = JSON.parse(readFileSync(join(files, 'usr/share/rpcd/acl.d/luci-app-keqwrt.json')))['luci-app-keqwrt'];
	const allowed = [...acl.read.ubus['luci.keqwrt'], ...acl.write.ubus['luci.keqwrt']];
	for (const { object, method, params } of panel().declarations) {
		assert.equal(object, 'luci.keqwrt');
		assert.ok(allowed.includes(method) && methods[method], method);
		for (const key of params || []) assert.ok(Object.hasOwn(methods[method], key), method + '.' + key);
	}
});

test('Tor toggles its IP and domain lists together without replacing other targets', async () => {
	const tokens = 'geoip:tor, geosite:tor, geosite:torproject';
	const chip = { 'data-tok': tokens, 'data-label': 'Tor' };
	const p = panel();
	await p.click('open-route-modal');
	assert.ok(p.modal.innerHTML.includes('data-tok="' + tokens + '" data-label="Tor"'));
	await p.click('rt-chip', chip);
	assert.match(p.modal.innerHTML, /class="keq-chip on">Tor<\/button>/);
	assert.equal(p.calls.length, 0);
	await p.click('save-route');
	assert.equal(p.calls[0][4], 'Tor');
	assert.equal(p.calls[0][7], tokens);
	assert.equal(p.calls[0][10], 'proxy');

	const edit = panel({}, { state: { routes: [{ id: 'r', name: 'Custom', target: 'example.org, GeoIP:Tor', out: 'direct' }] } });
	await edit.click('edit-route', { 'data-id': 'r' });
	await edit.click('rt-chip', chip);
	assert.match(edit.modal.innerHTML, />example.org, GeoIP:Tor, geosite:tor, geosite:torproject<\/textarea>/);
	await edit.click('rt-chip', chip);
	await edit.click('save-route');
	assert.equal(edit.calls[0][4], 'Custom');
	assert.equal(edit.calls[0][7], 'example.org');
	assert.equal(edit.calls[0][10], 'direct');
});

test('missing pins warn in both tabs and retain their selection until recovery', async () => {
	for (const lang of ['ru', 'en']) {
		const pin = { serverId: 'target' };
		const view = {
			state: {
				subs: [{ id: 'one', name: 'Test', updatedAt: 1, servers: [{ id: 'main', name: 'WARP' }],
					missingServers: { target: { name: '<AI>' } } }],
				routes: [{ ...pin, id: 'r', name: 'AI', target: 'ai.example', out: 'server', on: true }]
			},
			devices: [{ ...pin, id: 'tv', name: 'TV', mode: 'server' }]
		};
		const restored = structuredClone(view);
		restored.state.subs[0].servers.push({ id: 'target', name: 'EXPERIMENTAL' });
		delete restored.state.subs[0].missingServers;
		restored.state.subs[0].updatedAt = 2;
		const p = panel({ save_route: view, poll_status: { subsUpdatedAt: 2 }, get_overview: restored }, view, lang);
		const warning = lang === 'ru' ? /&lt;AI&gt; — Сервер не найден. Используется основной прокси/ :
			/&lt;AI&gt; — Server not found. Using the main proxy/;
		await p.tab('routing');
		assert.match(p.body.innerHTML, warning);
		await p.click('edit-route', { 'data-id': 'r' });
		assert.match(p.modal.innerHTML, warning);
		await p.click('save-route');
		assert.deepEqual(p.calls.at(-1).slice(-3), ['server', 'target', true]);
		await p.tab('devices');
		assert.match(p.body.innerHTML, warning);
		await p.click('pick-dev-srv', { 'data-id': 'tv' });
		assert.match(p.modal.innerHTML, warning);
		await p.click('close-modal');
		for (let i = 0; i < 5; i++) await p.pollTick();
		assert.deepEqual(p.calls.slice(-2), [['poll_status'], ['get_overview']]);
		for (const tab of ['devices', 'routing']) {
			await p.tab(tab);
			assert.doesNotMatch(p.body.innerHTML, warning);
			assert.match(p.body.innerHTML, /EXPERIMENTAL/);
		}
	}
});

test('removing the last selected device cannot accidentally make a rule global', async () => {
	const p = panel({ save_route: { state: { routes: [{ id: 'r', target: 'example.org', devices: ['192.0.2.7'] }] } } });
	await p.click('edit-route', { 'data-id': 'r' });
	await p.click('rt-dev', { 'data-id': '192.0.2.7' });
	await p.click('save-route');
	assert.equal(p.calls.length, 0);
	assert.match(p.error.textContent, /устройств/i);
	await p.click('rt-dev', { 'data-id': '192.0.2.7' });
	await p.click('save-route');
	assert.equal(p.calls[0][0], 'save_route');
	assert.equal(p.calls[0][5], '192.0.2.7');
	await p.click('edit-route', { 'data-id': 'r' });
	await p.click('rt-who', { 'data-val': 'all' });
	await p.click('save-route');
	assert.equal(p.calls[1][5], '');
});

test('failed or incomplete export never downloads an empty backup', async () => {
	for (const reply of [6, {}, {content: ''}, {ok: false, error: 'failed'}]) {
		const p = panel({ export_backup: reply });
		await p.click('export-backup');
		assert.equal(p.downloads.length, 0);
		assert.equal(p.notices.length, 1);
	}
	const p = panel({ export_backup: { content: '{"format":"keqwrt_backup"}', filename: 'ok.json' } });
	await p.click('export-backup');
	assert.deepEqual(p.downloads, ['ok.json']);
});

test('a failed chunk stops upload before inspection; bad summaries never open the import dialog', async () => {
	for (const reply of [6, {}]) {
		const p = panel({ stage_backup: reply });
		await p.upload(24000);
		assert.deepEqual(p.calls.map(c => c[0]), ['stage_backup']);
		assert.equal(p.notices.length, 1);
		const q = panel({ inspect_backup: reply });
		await q.upload();
		assert.ok(!q.modal.innerHTML);
		assert.equal(q.notices.length, 1);
	}
});

test('failed import is not reported as successful', async () => {
	for (const reply of [6, {}, { ok: false, error: 'failed' }]) {
		const p = panel({ inspect_backup: { format: 'keqwrt' }, import_backup: reply });
		await p.upload();
		await p.click('confirm-import-backup');
		assert.ok(p.error.textContent);
		assert.ok(p.modal.innerHTML);
		assert.equal(p.notices.length, 0);
	}
});

test('cancelling the preview clears the staged file and shows skipped entries', async () => {
	const p = panel({
		stage_backup: { ok: true }, inspect_backup: { format: 'keqdroid', skippedCount: 1 }
	});
	await p.upload(24000);
	assert.match(p.modal.innerHTML, /Пропущено.*<strong>1<\/strong>/);
	await p.click('close-modal');
	assert.deepEqual(p.calls.at(-1), ['stage_backup', '', true]);
});

test('successful staged backup uses two chunks, one preview and one import', async () => {
	const p = panel({
		stage_backup: { ok: true }, inspect_backup: { format: 'keqdroid' },
		import_backup: { view: { state: { subs: [] } } }
	});
	await p.upload(24000);
	await p.click('confirm-import-backup');
	assert.deepEqual(p.calls.map(c => c[0]), ['stage_backup', 'stage_backup', 'inspect_backup', 'import_backup']);
	assert.deepEqual(p.calls.slice(0, 2).map(c => [c[1].length, c[2]]), [[24576, true], [7424, false]]);
	assert.deepEqual(p.calls[3], ['import_backup', '', true, 'merge']);
	assert.deepEqual(p.notices, [['info', 'Резервная копия импортирована']]);
});

test('IPv6 toggle reflects persisted state even when a restart fails', async () => {
	const p = panel({
		update_status: { state: 'current', checkedAt: Date.now() / 1000 },
		set_router_ipv6: { ok: false, disabled: true, error: 'network restart failed' }
	});
	await p.settings();
	await p.click('router-ipv6');
	assert.ok(p.body.innerHTML.includes('aria-checked="true" data-act="router-ipv6"'));
	assert.deepEqual(p.notices, [['warning', 'network restart failed']]);
});
