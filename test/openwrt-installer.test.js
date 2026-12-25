'use strict';
// Run only the selection, wait and packaging snippets in a synthetic tree, never the installer.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');

const root = join(__dirname, '..');
const source = path => fs.readFileSync(join(root, 'openwrt', path), 'utf8');
const installer = source('install.sh');
const updater = source('files/usr/libexec/keqwrt/update.sh');

function shell(script, args = [], opts = {}) {
	if (script.length > 7000) {
		const tmp = join(tmpdir(), `keqwrt-sh-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.sh`);
		fs.writeFileSync(tmp, script);
		try {
			const result = spawnSync('sh', [tmp, ...args], { encoding: 'utf8', ...opts });
			assert.ifError(result.error);
			return result;
		} finally {
			fs.rmSync(tmp, { force: true });
		}
	}
	const result = spawnSync('sh', ['-c', script, 'test', ...args], { encoding: 'utf8', ...opts });
	assert.ifError(result.error);
	return result;
}

function temporary(t) {
	const dir = fs.mkdtempSync(join(tmpdir(), 'keqwrt-test-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	return dir;
}

function arch(script, fn, cpu, endian) {
	const body = script.match(new RegExp(fn + '\\(\\) \\{[\\s\\S]*?\\n\\}'))[0];
	return shell('uname() { echo "$CPU"; }\ndd() { printf "$ENDIAN"; }\n' +
		'CPU=$1; ENDIAN=$2\n' + body + '\n' + fn, [cpu, endian || '']).stdout.trim();
}

test('installer and updater choose the same release CPU; GOARM=7 is not for v5/v6', () => {
	for (const [cpu, expected, endian] of [
		['armv7l', 'armv7'], ['armv8l', 'armv7'], ['aarch64', 'arm64'], ['x86_64', 'amd64'],
		['mips', 'mipsle', '\\001'], ['mips', 'mips', '\\002'], ['mipsel', 'mipsle'],
		['armv5tel', ''], ['armv6l', ''], ['armv7b', ''], ['riscv64', '']
	]) {
		const choice = arch(installer, 'detect_arch', cpu, endian);
		assert.equal(choice, expected || 'unsupported:' + cpu, 'install: ' + cpu);
		assert.equal(arch(updater, 'architecture', cpu, endian), expected, 'update: ' + cpu);
	}
});

test('unrelated xray must not block installation; a busy keqwrt core still blocks it', t => {
	const dir = temporary(t);
	fs.mkdirSync(join(dir, 'proc/123'), { recursive: true });
	fs.writeFileSync(join(dir, 'core'), 'keqwrt');
	const exe = join(dir, 'proc/123/exe');
	fs.writeFileSync(exe, 'another xray');
	const section = installer.match(/# procd stops[\s\S]*?(?=while umount )/)[0]
		.replaceAll('/var/run/keqwrt/core/xray', './core').replaceAll('/proc/', './proc/');
	const check = () => shell('set -e\npidof() { echo 123; }\nsleep() { :; }\n' + section, [], { cwd: dir });
	assert.equal(check().status, 0);
	fs.unlinkSync(exe);
	fs.symlinkSync(join(dir, 'core'), exe);
	assert.equal(check().status, 1);
});

test('generated install.sh uses the actual build version unless explicitly overridden', t => {
	const dist = temporary(t);
	const block = source('build-packages.sh').match(/for script in install\.sh uninstall\.sh; do[\s\S]*?\ndone/)[0];
	const copy = shell('set -e\nROOT=$1; DIST=$2; VERSION=0.2.9\n' + block, [root, dist]);
	assert.equal(copy.status, 0, copy.stderr);
	const version = fs.readFileSync(join(dist, 'install.sh'), 'utf8').match(/^VER=.*$/m)[0];
	const resolve = value => shell('KEQWRT_VERSION=$1\n' + version + '\necho "$VER"', [value]).stdout.trim();
	assert.equal(resolve(''), '0.2.9');
	assert.equal(resolve('0.2.8'), '0.2.8');
});

test('status discards an old release offer after a manual upgrade, but not a live job', t => {
	const dir = temporary(t);
	fs.writeFileSync(join(dir, 'version'), '0.2.9\n');
	const block = updater.slice(updater.indexOf('version() {'), updater.indexOf('\tcheck|install)'));
	assert.ok(block.includes('\tstatus)') && block.endsWith(';;\n'));
	const status = (old, phase, busy) => {
		fs.writeFileSync(join(dir, 'status.json'), JSON.stringify({ state: phase, current: old }));
		const result = shell('SHARE=.; WORK=.; STATE=./status.json\n' +
			'flock() { return "$LOCKED"; }\n' +
			'jsonfilter() { case "$5" in @.state) echo "$PHASE";; @.current) echo "$OLD";; esac; }\n' +
			'OLD=$1; PHASE=$2; LOCKED=$3; set -- status\n' + block + 'esac\n',
			[old, phase, busy ? '1' : '0'], { cwd: dir });
		assert.equal(result.status, 0, result.stderr);
		return JSON.parse(result.stdout);
	};
	assert.equal(status('0.2.9', 'available', false).state, 'available');
	assert.equal(status('0.2.8', 'installing', true).state, 'installing');
	assert.equal(status('0.2.8', 'installing', false).error, 'interrupted');
	const stale = status('0.2.8', 'available', false);
	assert.equal(stale.state, 'idle');
	assert.equal(stale.current, '0.2.9');
});

test('rpcd does not change router IPv6 while an update is installing', t => {
	const dir = temporary(t);
	fs.mkdirSync(join(dir, 'update'));
	fs.writeFileSync(join(dir, 'update/status.json'), '{"state":"installing"}');
	fs.writeFileSync(join(dir, 'update/lock'), '');
	fs.writeFileSync(join(dir, 'ipv6.sh'), '#!/bin/sh\necho "$1" > action\n', {mode: 0o700});
	const rpc = source('files/usr/libexec/rpcd/luci.keqwrt')
		.replaceAll('/var/run/keqwrt-update', './update').replaceAll('/var/run/keqwrt', './run')
		.replaceAll('/etc/keqwrt', './conf').replaceAll('/etc/init.d/keqwrt', './init')
		.replaceAll('/usr/libexec/keqwrt/', './');
	const request = (busy, disable = true) => {
		const result = shell('flock() { return "$LOCKED"; }\n' +
			'ubus() { return 1; }; logger() { :; }\n' +
			'jsonfilter() { case "$5" in @.state) echo installing;; @.disabled) echo "$DISABLE";; esac; }\n' +
			'LOCKED=$1; DISABLE=$2; set -- call set_router_ipv6\n' + rpc, [busy ? '1' : '0', String(disable)],
			{ cwd: dir, input: JSON.stringify({ disabled: disable }) });
		assert.equal(result.status, 0, result.stderr);
		return JSON.parse(result.stdout);
	};
	assert.equal(request(true).ok, false);
	assert.ok(!fs.existsSync(join(dir, 'action')));
	assert.equal(request(false).ok, true);
	assert.equal(fs.readFileSync(join(dir, 'action'), 'utf8').trim(), 'disable');
	fs.writeFileSync(join(dir, 'ipv6.sh'), '#!/bin/sh\necho changed\n');
	const restored = request(false, false);
	assert.equal(restored.disabled, false);
	assert.equal(restored.ok, false);
	assert.ok(restored.error);
	fs.mkdirSync(join(dir, 'run'));
	fs.writeFileSync(join(dir, 'run/start.seq'), 'starting');
	fs.writeFileSync(join(dir, 'init'), '#!/bin/sh\nexit 1\n', {mode: 0o700});
	const stopped = request(false);
	assert.equal(stopped.disabled, true);
	assert.equal(stopped.ok, false);
	assert.ok(stopped.error);
});

test('updater fetch prefers active VPN tunnel and falls back to uclient-fetch when tunnel fails', t => {
	const dir = temporary(t);
	const fn = updater.match(/fetch\(\) \([\s\S]*?\n\)/)[0];
	fs.mkdirSync(join(dir, 'core'));
	fs.writeFileSync(join(dir, 'core/xray'),
		'#!/bin/sh\n' +
		'if [ "$MODE" = "ok" ]; then printf "from-tunnel" > "$8"; exit 0; fi\n' +
		'printf "partial" > "$8.part"\n' +
		'exit 1\n',
		{ mode: 0o755 });
	fs.writeFileSync(join(dir, 'uclient-fetch'),
		'#!/bin/sh\n' +
		'printf "from-direct" > "$7"\n',
		{ mode: 0o755 });

	const snippet = fn
		.replace('[ -S "$CTL_SOCK" ]', '[ -e "$CTL_SOCK" ]')
		.replace('ulimit -f', ': ulimit -f');
	const runFetch = (hasSock, mode) => {
		if (hasSock) fs.writeFileSync(join(dir, 'ctl.sock'), '');
		else fs.rmSync(join(dir, 'ctl.sock'), { force: true });
		fs.rmSync(join(dir, 'out.bin'), { force: true });
		const res = shell(
			'set -e\n' +
			'PATH=".:$PATH"; CORE_MOUNT=./core; CTL_SOCK=./ctl.sock; export MODE="$1"\n' +
			snippet + '\n' +
			'fetch "https://github.com/test" ./out.bin 4096 15\n',
			[mode],
			{ cwd: dir }
		);
		assert.equal(res.status, 0, res.stderr);
		assert.ok(!fs.existsSync(join(dir, 'out.bin.part')), 'stale .part must be cleaned up');
		return fs.readFileSync(join(dir, 'out.bin'), 'utf8');
	};

	assert.equal(runFetch(true, 'ok'), 'from-tunnel');
	assert.equal(runFetch(true, 'fail'), 'from-direct');
	assert.equal(runFetch(false, 'ok'), 'from-direct');
});

test('installer rejects 64 MB RAM devices (< 98304 kB MemTotal) and accepts 128 MB RAM devices', t => {
	const dir = temporary(t);
	const fn = installer.match(/check_ram\(\) \{[\s\S]*?\n\}/)[0];
	const memFile = join(dir, 'meminfo');
	const check = kb => {
		fs.writeFileSync(memFile, `MemTotal:       ${kb} kB\nMemFree:        24000 kB\n`);
		return shell(`KEQWRT_MEMINFO=$1\n${fn}\ncheck_ram\n`, [memFile]);
	};
	const low = check(61440);
	assert.equal(low.status, 1);
	assert.match(low.stderr, /requires at least 128 MB RAM/);
	assert.equal(check(122880).status, 0);
});

test('updater rolls back to previous core, version, and live daemon when post-cutover readiness fails', t => {
	const dir = temporary(t);
	const share = join(dir, 'usr/share/keqwrt');
	const work = join(dir, 'work');
	const data = join(work, 'data');
	const run = join(dir, 'run');
	const coreMount = join(run, 'core');
	const etcInit = join(dir, 'etc/init.d');
	fs.mkdirSync(share, { recursive: true });
	fs.mkdirSync(data, { recursive: true });
	fs.mkdirSync(coreMount, { recursive: true });
	fs.mkdirSync(etcInit, { recursive: true });

	// Working 0.2.0 installation (use relative POSIX paths under cwd=dir so GNU tar on Windows never sees D: as host:path)
	fs.writeFileSync(join(share, 'xray.sqfs'), 'GOOD_0_2_0_SQFS');
	fs.writeFileSync(join(share, 'version'), '0.2.0\n');
	fs.writeFileSync(join(dir, 'meminfo'), 'MemTotal: 262144 kB\nMemAvailable: 131072 kB\n');
	const initScript = join(etcInit, 'keqwrt');
	fs.writeFileSync(initScript,
		'#!/bin/sh\n' +
		'case "$1" in\n' +
		'  enabled) exit 0 ;;\n' +
		'  stop) rm -f ./run/ctl.sock ./run/busy ./run/routes_up; exit 0 ;;\n' +
		'  enable|disable) exit 0 ;;\n' +
		'  start)\n' +
		'    if grep -q "GOOD_0_2_0_SQFS" ./usr/share/keqwrt/xray.sqfs; then\n' +
		'      printf "ok" > ./run/ctl.sock\n' +
		'      printf "1" > ./run/busy\n' +
		'      printf "nft_routes_0_2_0" > ./run/routes_up\n' +
		'      exit 0\n' +
		'    fi\n' +
		'    # Broken 0.2.1 passes preflight archive staging, swaps in, starts, but fails readiness (no ctl.sock)!\n' +
		'    exit 0 ;;\n' +
		'esac\n',
		{ mode: 0o755 });

	const pkgStage = join(dir, 'pkg');
	fs.mkdirSync(join(pkgStage, 'usr/share/keqwrt'), { recursive: true });
	fs.mkdirSync(join(pkgStage, 'etc/init.d'), { recursive: true });
	fs.mkdirSync(join(pkgStage, 'www'), { recursive: true });
	fs.writeFileSync(join(pkgStage, 'usr/share/keqwrt/xray.sqfs'), 'BAD_POST_CUTOVER_0_2_1_SQFS');
	fs.writeFileSync(join(pkgStage, 'usr/share/keqwrt/version'), '0.2.1\n');
	fs.copyFileSync(initScript, join(pkgStage, 'etc/init.d/keqwrt'));
	const tarRes = shell('chmod +x ./etc/init.d/keqwrt ./pkg/etc/init.d/keqwrt && tar -czf ./work/data/keqwrt-0.2.1-arm64.tar.gz -C ./pkg etc usr www', [], { cwd: dir });
	assert.equal(tarRes.status, 0, tarRes.stderr);

	const body = updater.slice(updater.indexOf('version() {'), updater.indexOf('run_job() {'))
		.replaceAll('$stage$SHARE', '$stage/usr/share/keqwrt')
		.replaceAll('$stage$INIT', '$stage/etc/init.d/keqwrt')
		.replaceAll('-S "$CTL_SOCK"', '-e "$CTL_SOCK"')
		.replaceAll('/var/run/keqwrt/stopped', './run/stopped')
		.replaceAll('/var/run/keqwrt', './run')
		.replaceAll('/usr/libexec', './usr/libexec')
		.replaceAll('/tmp/keqwrt', './tmp/keqwrt')
		.replaceAll('/tmp/luci-', './tmp/luci-')
		.replaceAll('/usr/share/luci/', './usr/share/luci/')
		.replaceAll('/usr/share/rpcd/', './usr/share/rpcd/')
		.replaceAll('/etc/hotplug.d/', './etc/hotplug.d/')
		.replaceAll('/www/luci-static', './www/luci-static')
		.replaceAll('/etc/uci-defaults', './etc/uci-defaults')
		.replaceAll('/proc/meminfo', './meminfo');

	const res = shell(
		'ROOT_PREFIX="./"\n' +
		'SHARE="./usr/share/keqwrt"\n' +
		'WORK="./work"\n' +
		'DATA="./work/data"\n' +
		'STATE="./work/status.json"\n' +
		'CORE_MOUNT="./run/core"\n' +
		'CTL_SOCK="./run/ctl.sock"\n' +
		'INIT="./etc/init.d/keqwrt"\n' +
		'KIND=archive; TARGET=0.2.1; CURRENT=0.2.0; FILES=keqwrt-0.2.1-arm64.tar.gz\n' +
		'ubus() { :; }; jsonfilter() { :; }; umount() { :; }; sleep() { :; }\n' +
		body + '\n' +
		'core_busy() { [ -f ./run/busy ]; }\n' +
		'apply_update\n',
		[],
		{ cwd: dir }
	);

	assert.equal(res.status, 1, 'failed post-cutover update must exit non-zero');
	const st = JSON.parse(fs.readFileSync(join(work, 'status.json'), 'utf8'));
	assert.equal(st.state, 'error');
	assert.equal(st.error, 'start_tunnel');
	assert.equal(st.current, '0.2.0', 'status must report rolled-back working version');
	assert.equal(fs.readFileSync(join(share, 'xray.sqfs'), 'utf8'), 'GOOD_0_2_0_SQFS', 'previous SquashFS image must be restored');
	assert.equal(fs.readFileSync(join(share, 'version'), 'utf8').trim(), '0.2.0', 'previous version file must be restored');
	assert.ok(fs.existsSync(join(run, 'ctl.sock')), 'previous daemon ctl.sock must be back online');
	assert.equal(fs.readFileSync(join(run, 'routes_up'), 'utf8'), 'nft_routes_0_2_0', 'previous firewall routes must be restored');
});


test('installer rejects absent, unreadable or malformed MemTotal before touching the tunnel', t => {
	const dir = temporary(t);
	const fn = installer.match(/check_ram\(\) \{[\s\S]*?\n\}/)[0];
	const src = join(dir, 'meminfo');
	for (const [data, ok] of [[null, false], ['', false], ['MemTotal: bad kB', false],
		['MemTotal: 0 kB', false], ['MemTotal: 98303 kB', false], ['MemTotal: 98304 kB', true]]) {
		if (data !== null) fs.writeFileSync(src, data + '\n');
		assert.equal(shell('KEQWRT_MEMINFO=$1\n' + fn + '\ncheck_ram', [src]).status === 0, ok, String(data));
	}
});

test('a concurrent manual installer must stop before changing the status or stopped flag', t => {
	const dir = temporary(t);
	const section = installer.slice(installer.indexOf('mkdir -p /var/run/keqwrt '),
		installer.indexOf('install_deps 9>&-')).replaceAll('/var/run/', './');
	const result = shell('set -e\nflock() { return 1; }\n' + section + '\ntouch proceeded\n', [], {cwd: dir});
	assert.notEqual(result.status, 0);
	assert.ok(!fs.existsSync(join(dir, 'proceeded')));
	assert.ok(!fs.existsSync(join(dir, 'keqwrt/stopped')));
});

test('boot-enabled but VPN-off update does not require a live daemon; unknown state is not off', t => {
	const dir = temporary(t);
	fs.mkdirSync(join(dir,'core'));
	fs.writeFileSync(join(dir, 'core/xray'), '#!/bin/sh\necho "VPN_ON=$FLAG"\n', {mode:0o700});
	const body = updater.slice(updater.indexOf('wait_for_tunnel() {'), updater.indexOf('backup_install() {'));
	const run = (flag, pid) => shell('enabled=1; pid=$2; CORE_MOUNT=./core; CTL_SOCK=./sock; export FLAG=$1\n' +
		'sleep() { :; }\n' + body + '\nwait_for_tunnel', [flag, pid], {cwd:dir});
	assert.equal(run('0','').status, 0);
	assert.notEqual(run('1','').status,0);
	assert.notEqual(run('','').status,0);
	assert.notEqual(run('0','234').status,0);
});

test('failed rollback keeps the rescue files and cannot report success or restart a mixed installation', t => {
	for (const scenario of ['stop', 'copy', 'start']) {
		const dir = temporary(t);
		fs.mkdirSync(join(dir, 'work/rb'), {recursive:true});
		fs.writeFileSync(join(dir, 'work/rb/rescue'), 'old');
		const functions = updater.slice(updater.indexOf('version() {'), updater.indexOf('run_job() {'));
		const result = shell('WORK=./work; ROOT_PREFIX=./; CTL_SOCK=./sock; KIND=archive; STATE=./state; CURRENT=0.2.1; OLD_VERSION=0.2.0\n' +
			functions + '\n' +
			'ubus() { :; }; jsonfilter() { :; }; stop_now() { [ "$FAIL" != stop ]; }\n' +
			'cp() { touch copied; [ "$FAIL" != copy ]; }; installed() { CURRENT=0.2.0; }\n' +
			'restore_tunnel() { touch restarted; [ "$FAIL" != start ]; }; wait_for_tunnel() { :; }\n' +
			'FAIL=$1; trap cleanup EXIT; rollback_install', [scenario], {cwd:dir});
		assert.notEqual(result.status, 0, scenario);
		assert.equal(fs.existsSync(join(dir, 'restarted')), scenario === 'start');
		assert.equal(fs.existsSync(join(dir, 'copied')), scenario !== 'stop');
		assert.equal(fs.readFileSync(join(dir, 'work/rb/rescue'),'utf8'), 'old');
	}
});

test('only a successful archive rollback retires the rescue snapshot', t => {
	const functions = updater.slice(updater.indexOf('version() {'), updater.indexOf('run_job() {'));
	for (const [kind, failed, error, retain] of [
		['archive', '0', 'start_tunnel', false],
		['archive', '1', 'rollback_failed', true],
		['apk', '0', 'package_repair_required', true],
		['opkg', '0', 'package_repair_required', true],
		['opkg', '1', 'rollback_failed', true]
	]) {
		const dir = temporary(t);
		fs.mkdirSync(join(dir, 'work/rb'), {recursive:true});
		const result = shell('WORK=./work; STATE=./status; CURRENT=0.2.1; discard_rb=; DATA=; stage=\n' +
			functions + '\nrollback_install() { return "$RC"; }\n' +
			'KIND=$1; RC=$2; trap cleanup EXIT; rollback_or_fail start_tunnel', [kind,failed], {cwd:dir});
		assert.equal(result.status, 1, result.stderr);
		assert.equal(JSON.parse(fs.readFileSync(join(dir,'status'),'utf8')).error, error);
		assert.equal(fs.existsSync(join(dir, 'work/rb')), retain);
	}
});

test('manual installation requires space for the actual image; RAM fallback is explicit and bounded', t => {
	const dir = temporary(t);
	const block = installer.slice(installer.indexOf('NEED_KB='), installer.indexOf('WAS_ENABLED='))
		.replaceAll('/usr/share/keqwrt/xray.sqfs','./old')
		.replaceAll('/tmp/keqwrt','./keqwrt')
		.replaceAll('/proc/meminfo','./meminfo');
	assert.ok(block.includes('check_storage'));
	const check = (space, optIn, mem, tmp) => {
		fs.writeFileSync(join(dir,'meminfo'), 'MemAvailable: ' + mem + ' kB\n');
		return shell('set -e; CORE_BYTES=14209024; FLASH=$1; KEQWRT_VOLATILE=$2; TMP=$4\n' +
			'df() { n=$FLASH; [ "$2" != /tmp ] || n=$TMP; echo "fs 1 1 $n 0% /"; }\n' +
			'tar() { touch extracted; }\n' + block, [space,optIn,mem,tmp].map(String), {cwd:dir});
	};
	assert.equal(check(14900,0,0,0).status, 0);
	assert.notEqual(check(14899,0,50000,50000).status, 0);
	assert.notEqual(check(8192,1,20000,50000).status, 0);
	assert.notEqual(check(8192,1,50000,10000).status, 0);
	assert.ok(!fs.existsSync(join(dir,'extracted')));
	assert.equal(check(8192,1,50000,50000).status,0);
	assert.ok(fs.existsSync(join(dir,'extracted')));
	fs.writeFileSync(join(dir,'old'),'old');
	assert.notEqual(check(8192,1,50000,50000).status,0);
});

test('rollback of a volatile-only installation does not leave a failed image to boot from flash', t => {
	const dir = temporary(t);
	fs.mkdirSync(join(dir,'work/rb/tmp/keqwrt'), {recursive:true});
	fs.mkdirSync(join(dir,'share'));
	fs.writeFileSync(join(dir,'share/xray.sqfs'),'bad');
	fs.writeFileSync(join(dir,'work/rb/tmp/keqwrt/xray.sqfs'),'old');
	const functions = updater.slice(updater.indexOf('rollback_install() {'),updater.indexOf('rollback_or_fail() {'));
	const result = shell('SHARE=./share; WORK=./work; ROOT_PREFIX=./; CTL_SOCK=./sock; volatile_only=1; OLD_VERSION=0.2.0\n' +
		functions + '\n' +
		'ubus() { :; }; jsonfilter() { :; }; stop_now() { :; }; installed() { CURRENT=0.2.0; }\n' +
		'restore_tunnel() { :; }; wait_for_tunnel() { :; }; rollback_install', [], {cwd:dir});
	assert.equal(result.status, 0, result.stderr);
	assert.equal(fs.readFileSync(join(dir,'tmp/keqwrt/xray.sqfs'),'utf8'), 'old');
	assert.ok(!fs.existsSync(join(dir,'share/xray.sqfs')));
});

// Package scripts are assembled from shared fragments, so build them the way build-packages.sh does.
function packageScripts(t) {
	const src = source('build-packages.sh');
	const from = src.indexOf('cat > "$WORK/update-active.sh"');
	const pick = (a, b) => src.slice(src.indexOf(a), src.indexOf(b));
	assert.ok(from > 0);
	const dir = temporary(t);
	fs.mkdirSync(join(dir, 'ui/CONTROL'), { recursive: true });
	fs.mkdirSync(join(dir, 'core/CONTROL'), { recursive: true });
	const res = shell('WORK=.; UI_PKG=ui; CORE_PKG=core\n' +
		src.slice(from, src.indexOf('chmod 0755 "$UI_PKG/CONTROL/postinst"')) +
		pick('cat "$WORK/update-active.sh" - "$WORK/remount-core.sh"', 'cat > "$WORK/apk-prerm.sh"') +
		pick('\tcat "$WORK/update-active.sh" "$WORK/remount-core.sh"', '\tmake_ipk "$CORE_PKG"'), [], { cwd: dir });
	assert.equal(res.status, 0, res.stderr);
	const read = p => fs.readFileSync(join(dir, p), 'utf8');
	return { apk: read('apk-postinst.sh'), core: read('core/CONTROL/postinst'),
		ui: read('ui/CONTROL/postinst'), prerm: read('ui/CONTROL/prerm') };
}

test('a manual package upgrade remounts the core and restores the VPN; the panel updater is left alone', t => {
	const scripts = packageScripts(t);
	const upgrades = {
		apk: [scripts.apk],
		opkg: [scripts.prerm, scripts.core, scripts.ui],
		'opkg, UI first': [scripts.prerm, scripts.ui, scripts.core],
		'opkg core only': [scripts.core]
	};
	for (const [label, steps] of Object.entries(upgrades)) {
		for (const scenario of ['on', 'on, update check holds the lock', 'off', 'panel']) {
			const name = label + ' / ' + scenario;
			const dir = temporary(t);
			for (const d of ['run/core', 'update', 'tmp/keqwrt', 'etc/init.d', 'etc/uci-defaults', 'etc/keqwrt', 'libexec'])
				fs.mkdirSync(join(dir, d), { recursive: true });
			const off = scenario === 'off';
			fs.writeFileSync(join(dir, 'etc/keqwrt/state.json'), off ? '0' : '1');
			fs.writeFileSync(join(dir, 'tmp/keqwrt/xray.sqfs'), 'volatile');
			fs.writeFileSync(join(dir, 'mounts'), 'old');
			fs.writeFileSync(join(dir, 'update/lock'), '');
			fs.writeFileSync(join(dir, 'update/status.json'),
				scenario === 'panel' ? '{"state":"installing"}' : '{"state":"checking"}');
			if (!off) fs.writeFileSync(join(dir, 'run/start.seq'), '1');
			fs.writeFileSync(join(dir, 'etc/init.d/keqwrt'), [
				'#!/bin/sh', 'echo "$1" >> actions.log',
				'case "$1" in',
				'stop) rm -f run/start.seq; : > run/stopped ;;',
				'start) rm -f run/stopped; [ -s mounts ] || echo new > mounts',
				'	[ "$(cat etc/keqwrt/state.json)" = 0 ] || : > run/start.seq ;;',
				'esac', ''].join('\n'), { mode: 0o755 });
			for (const script of steps) {
				const res = shell(
					'flock() { [ "$LOCKED" = 0 ]; }\n' +
					'umount() { [ "$1" = -l ] && [ -s mounts ] || return 1; : > mounts; }\n' +
					'chmod() { :; }\nLOCKED=$1\n' +
					script.replaceAll('/var/run/keqwrt-update', './update').replaceAll('/var/run/keqwrt', './run')
						.replaceAll('/tmp/', './tmp/').replaceAll('/usr/libexec/', './libexec/')
						.replaceAll('/etc/', './etc/'),
					[scenario === 'on' || off ? '0' : '1'], { cwd: dir });
				assert.equal(res.status, 0, name + ': ' + res.stderr);
			}
			const actions = fs.existsSync(join(dir, 'actions.log')) ? fs.readFileSync(join(dir, 'actions.log'), 'utf8') : '';
			const mounted = fs.readFileSync(join(dir, 'mounts'), 'utf8').trim();
			if (scenario === 'panel') {
				assert.ok(!actions.includes('start'), name + ': must not start during update.sh');
				assert.equal(mounted, 'old', name + ': must not touch the mount during update.sh');
				continue;
			}
			assert.notEqual(mounted, 'old', name + ': the old core is still mounted');
			assert.ok(!fs.existsSync(join(dir, 'tmp/keqwrt/xray.sqfs')), name + ': stale volatile image');
			assert.equal(fs.existsSync(join(dir, 'run/start.seq')), !off, name + ': VPN state changed by the upgrade');
			if (!off) assert.equal(mounted, 'new', name);
		}
	}
});

test('a stale core image is replaced unless the tunnel works on it; ctl processes do not block that', t => {
	const initSrc = source('files/etc/init.d/keqwrt');
	const rpcSrc = source('files/usr/libexec/rpcd/luci.keqwrt');
	const initFns = initSrc.slice(initSrc.indexOf('find_sqfs() {'), initSrc.indexOf('sync_clock_once() {'));
	const rpcFns = rpcSrc.slice(rpcSrc.indexOf('core_busy() {'), rpcSrc.indexOf('case "$1" in\n\tlist)'));
	const flash = '/usr/share/keqwrt/xray.sqfs';

	for (const [label, fns, call] of [['init.d', initFns, 'mount_core'], ['rpcd', rpcFns, 'ensure_bin']]) {
		for (const [backing, process, up, remount] of [
			[flash, false, false, false],
			['/overlay/upper' + flash, false, false, false],
			[flash + ' (deleted)', false, false, true],
			['/overlay/upper' + flash + ' (deleted)', false, false, true],
			['/tmp/keqwrt/xray.sqfs (deleted)', false, false, true],
			[flash + ' (deleted)', true, true, false],
			// "ctl rpc toggle_vpn" runs from the old image itself while it restarts the service
			[flash + ' (deleted)', true, false, true]
		]) {
			const name = label + ' (' + [backing, process, up] + ')';
			const dir = temporary(t);
			for (const d of ['run/core', 'usr/share/keqwrt', 'sys/block/loop0/loop', 'proc/42'])
				fs.mkdirSync(join(dir, d), { recursive: true });
			fs.writeFileSync(join(dir, 'run/core/xray'), '#!/bin/sh\n', { mode: 0o755 });
			if (process) fs.linkSync(join(dir, 'run/core/xray'), join(dir, 'proc/42/exe'));
			if (up) fs.writeFileSync(join(dir, 'run/start.seq'), '1');
			fs.writeFileSync(join(dir, 'usr/share/keqwrt/xray.sqfs'), 'new');
			fs.writeFileSync(join(dir, 'mounts'), '/dev/loop0 /var/run/keqwrt/core squashfs ro 0 0\n');
			fs.writeFileSync(join(dir, 'sys/block/loop0/loop/backing_file'), backing + '\n');
			const res = shell(
				'SQFS_FLASH=/usr/share/keqwrt/xray.sqfs; SQFS_TMP=/tmp/keqwrt/xray.sqfs\n' +
				'RUN_DIR=run; MNT_DIR=run/core; XRAY_BIN=run/core/xray\n' +
				'logger() { :; }; modprobe() { :; }; flock() { :; }; sleep() { echo sleep >> ops.log; }\n' +
				'umount() { command test -s mounts && command test "$1" = -l || return 1; echo umount >> ops.log; : > mounts; rm -f run/core/xray; }\n' +
				'mount() { echo "mount:$*" >> ops.log; echo "#!/bin/sh" > run/core/xray; chmod 755 run/core/xray; }\n' +
				fns.replaceAll('/proc/', './proc/').replaceAll('./proc/mounts', './mounts').replaceAll('/sys/block/', './sys/block/')
					.replaceAll('[ -f "$img" ]', '[ -f ".$img" ]').replaceAll('[ -f "$SQFS_', '[ -f ".$SQFS_') +
				'\n' + call + '\n', [], { cwd: dir });
			assert.equal(res.status, 0, name + ': ' + res.stderr);
			const ops = fs.existsSync(join(dir, 'ops.log')) ? fs.readFileSync(join(dir, 'ops.log'), 'utf8') : '';
			assert.equal(ops.includes('umount'), remount, name + ': ' + ops);
			assert.equal(ops.includes('mount:'), remount, name + ': ' + ops);
			assert.ok(!ops.includes('sleep'), name + ': LuCI must not wait');
		}
	}
});

test('rpcd falls back to the flash image when the one in /tmp does not mount', t => {
	const src = source('files/usr/libexec/rpcd/luci.keqwrt');
	const fns = src.slice(src.indexOf('core_busy() {'), src.indexOf('case "$1" in\n\tlist)'));
	const dir = temporary(t);
	fs.mkdirSync(join(dir, 'tmp/keqwrt'), { recursive: true });
	fs.mkdirSync(join(dir, 'usr/share/keqwrt'), { recursive: true });
	fs.writeFileSync(join(dir, 'tmp/keqwrt/xray.sqfs'), 'broken');
	fs.writeFileSync(join(dir, 'usr/share/keqwrt/xray.sqfs'), 'good');
	const res = shell('RUN_DIR=run; MNT_DIR=run/core; XRAY_BIN=run/core/xray\n' +
		'modprobe() { :; }; flock() { :; }\n' +
		'mount() { grep -q good "$5" && echo "#!/bin/sh" > run/core/xray && chmod 755 run/core/xray; }\n' +
		fns.replaceAll('/tmp/keqwrt/', './tmp/keqwrt/').replaceAll('/usr/share/', './usr/share/') +
		'\nensure_bin\n', [], { cwd: dir });
	assert.equal(res.status, 0, res.stderr);
});
