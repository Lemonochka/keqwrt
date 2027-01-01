'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require keqwrt.i18n as i18n';

var callGetOverview   = rpc.declare({ object: 'luci.keqwrt', method: 'get_overview' });
var callGetLanguage   = rpc.declare({ object: 'luci.keqwrt', method: 'get_language' });
var callSetLanguage   = rpc.declare({ object: 'luci.keqwrt', method: 'set_language', params: ['language'] });
var callUpdateStatus  = rpc.declare({ object: 'luci.keqwrt', method: 'update_status', reject: true });
var callCheckUpdate   = rpc.declare({ object: 'luci.keqwrt', method: 'check_update', reject: true });
var callInstallUpdate = rpc.declare({ object: 'luci.keqwrt', method: 'install_update', params: ['version'], reject: true });
var callGetRouterIPv6 = rpc.declare({ object: 'luci.keqwrt', method: 'get_router_ipv6' });
var callSetRouterIPv6 = rpc.declare({ object: 'luci.keqwrt', method: 'set_router_ipv6', params: ['disabled'], reject: true });
var callPollStatus    = rpc.declare({ object: 'luci.keqwrt', method: 'poll_status' });
var callProbeExitIp   = rpc.declare({ object: 'luci.keqwrt', method: 'probe_exit_ip', params: ['force'] });
var callToggleVpn     = rpc.declare({ object: 'luci.keqwrt', method: 'toggle_vpn', params: ['on'] });
var callPickServer    = rpc.declare({ object: 'luci.keqwrt', method: 'pick_server', params: ['id'] });
var callSetAuto       = rpc.declare({ object: 'luci.keqwrt', method: 'set_auto', params: ['subId', 'auto'] });
var callAddInput      = rpc.declare({ object: 'luci.keqwrt', method: 'add_input', params: ['text', 'hwidMode', 'hwidValue', 'deviceModel'], reject: true });
var callRefreshSub    = rpc.declare({ object: 'luci.keqwrt', method: 'refresh_sub', params: ['id'] });
var callSaveSub       = rpc.declare({ object: 'luci.keqwrt', method: 'save_sub', params: ['id', 'name', 'autoUpdate', 'hwidMode', 'hwidValue', 'deviceModel'], reject: true });
var callDelSub        = rpc.declare({ object: 'luci.keqwrt', method: 'del_sub', params: ['id'] });
var callDelServer     = rpc.declare({ object: 'luci.keqwrt', method: 'del_server', params: ['id'] });
var callPingServers   = rpc.declare({ object: 'luci.keqwrt', method: 'ping_servers', params: ['subId', 'async'] });
var callSetRouting    = rpc.declare({ object: 'luci.keqwrt', method: 'set_routing', params: ['finalOut', 'presetId', 'on', 'dpiReflex'] });
var callToggleRoute   = rpc.declare({ object: 'luci.keqwrt', method: 'toggle_route', params: ['id', 'on'] });
var callMoveRoute     = rpc.declare({ object: 'luci.keqwrt', method: 'move_route', params: ['id', 'dir', 'beforeId'] });
var callAddRule       = rpc.declare({ object: 'luci.keqwrt', method: 'add_rule', params: ['target', 'out'] });
var callSaveRoute     = rpc.declare({ object: 'luci.keqwrt', method: 'save_route', params: ['id', 'kind', 'presetId', 'name', 'devices', 'allTraffic', 'target', 'network', 'ports', 'out', 'serverId', 'on'], reject: true });
var callDelRule       = rpc.declare({ object: 'luci.keqwrt', method: 'del_rule', params: ['id'] });
var callCheckDomain   = rpc.declare({ object: 'luci.keqwrt', method: 'check_domain', params: ['query'] });
var callSetDevice     = rpc.declare({ object: 'luci.keqwrt', method: 'set_device', params: ['id', 'mode', 'serverId'] });
var callSaveDevice    = rpc.declare({ object: 'luci.keqwrt', method: 'save_device', params: ['id', 'name', 'ip', 'mac', 'icon', 'manual'], reject: true });
var callDelDevice     = rpc.declare({ object: 'luci.keqwrt', method: 'del_device', params: ['id'] });
var callConnections   = rpc.declare({ object: 'luci.keqwrt', method: 'connections' });
var callConnDetail    = rpc.declare({ object: 'luci.keqwrt', method: 'conn_detail', params: ['id'] });
var callSetSettings   = rpc.declare({ object: 'luci.keqwrt', method: 'set_settings', params: ['dnsProxy', 'dnsDirect', 'hijackDns', 'killswitch', 'ipv6'] });
var callExportBackup  = rpc.declare({ object: 'luci.keqwrt', method: 'export_backup', reject: true });
var callStageBackup   = rpc.declare({ object: 'luci.keqwrt', method: 'stage_backup', reject: true, params: ['chunk', 'reset'] });
var callInspectBackup = rpc.declare({ object: 'luci.keqwrt', method: 'inspect_backup', reject: true, params: ['data', 'staged'] });
var callImportBackup  = rpc.declare({ object: 'luci.keqwrt', method: 'import_backup', reject: true, params: ['data', 'staged', 'mode'] });
var callLogs          = rpc.declare({ object: 'luci.keqwrt', method: 'logs' });

var CSS = `
.keq-root {
	font-variant-numeric: tabular-nums;
	font-size: 13.5px;
	line-height: 1.42;
	max-width: 920px;
	margin: 0 auto;
	padding-top: 4px;
}
.keq-dark {
	--panel: var(--background-color-high, #222222);
	--panel-head: var(--background-color-medium, #282828);
	--row: var(--background-color-medium, #262626);
	--row-hover: var(--background-color-low, #2d2d2d);
	--ctrl: var(--background-color-high, #1e1e1e);
	--btn: var(--background-color-low, #2c2c2c);
	--btn-bg: linear-gradient(var(--background-color-high, #222), var(--background-color-high, #222) 25%, var(--background-color-low, #2c2c2c));
	--btn-hover: var(--background-color-low, #2e2e2e);
	--border: var(--border-color-low, #333333);
	--border-med: var(--border-color-medium, #3d3d3d);
	--border-strong: var(--border-color-high, #555555);
	--txt: var(--text-color-high, #e5e5e5);
	--muted: var(--text-color-medium, #8f8f8f);
	--pri: var(--primary-color-high, #4da1c0);
	--pri-med: var(--primary-color-medium, #448da6);
	--sel-bg: rgba(77, 161, 192, 0.14);
	--green: var(--success-color-high, #00a66c);
	--green-bg: rgba(0, 166, 108, 0.14);
	--amber: var(--warn-color-high, #a69461);
	--red: var(--error-color-high, #d15653);
	--red-bg: rgba(209, 86, 83, 0.12);
	color: var(--txt);
}
.keq-light {
	--panel: var(--background-color-high, #ffffff);
	--panel-head: var(--background-color-medium, #f8f9fb);
	--row: var(--background-color-medium, #f6f7f9);
	--row-hover: var(--background-color-low, #eef0f4);
	--ctrl: var(--background-color-high, #ffffff);
	--btn: var(--background-color-low, #f0f0f0);
	--btn-bg: linear-gradient(var(--background-color-high, #fff), var(--background-color-high, #fff) 25%, var(--background-color-low, #f0f0f0));
	--btn-hover: var(--background-color-low, #ebebeb);
	--border: var(--border-color-low, #e2e2e2);
	--border-med: var(--border-color-medium, #dcdcdc);
	--border-strong: var(--border-color-high, #cccccc);
	--txt: var(--text-color-high, #22252a);
	--muted: var(--text-color-medium, #666d77);
	--pri: var(--primary-color-high, #1976d2);
	--pri-med: var(--primary-color-medium, #1564c0);
	--sel-bg: rgba(25, 118, 210, 0.09);
	--green: var(--success-color-high, #00ac59);
	--green-bg: rgba(0, 172, 89, 0.11);
	--amber: var(--warn-color-high, #b58900);
	--red: var(--error-color-high, #e8210d);
	--red-bg: rgba(232, 33, 13, 0.10);
	color: var(--txt);
}
.keq-root button,
.keq-root button:hover,
.keq-root button:focus,
.keq-root button:active {
	word-break: normal;
	box-shadow: none;
}
.keq-stack > * + * { margin-top: 12px; }
.keq-box {
	background: var(--panel);
	border: 1px solid var(--border-med);
	border-radius: 4px;
	overflow: hidden;
}
.keq-head {
	padding: 8px 14px;
	background: var(--panel-head);
	border-bottom: 1px solid var(--border);
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	font-size: 12.5px;
	font-weight: 600;
	color: var(--muted);
}
.keq-tabs {
	display: flex;
	flex-wrap: wrap;
	align-items: flex-end;
	gap: 3px;
	border-bottom: 1px solid var(--border-med);
	margin-bottom: 14px;
}
.keq-tab {
	padding: 6px 12px;
	font-size: 13px;
	font-weight: 400;
	line-height: 18px;
	color: var(--muted);
	background: linear-gradient(var(--row-hover) 90%, var(--border-med) 100%);
	border: 1px solid var(--border-med);
	border-bottom: none;
	border-radius: 4px 4px 0 0;
	margin-bottom: -1px;
	cursor: pointer;
	text-decoration: none !important;
}
.keq-tab:hover {
	color: var(--txt);
	background: var(--panel);
	border-color: var(--border-med) !important;
}
.keq-tab.active,
.keq-tab.active:hover {
	background: var(--panel);
	color: var(--pri);
	font-weight: 600;
	border-color: var(--border-med) !important;
	padding-bottom: 7px;
}
.keq-btn {
	height: 28px;
	padding: 0 12px;
	border-radius: 4px;
	border: 1px solid var(--border-strong);
	background: var(--btn-bg);
	color: var(--txt);
	font-size: 13px;
	font-weight: 400;
	line-height: 1;
	display: inline-flex;
	align-items: center;
	justify-content: center;
	gap: 6px;
	cursor: pointer;
	white-space: nowrap;
}
.keq-btn:hover {
	background: var(--btn-hover);
	border-color: var(--txt) !important;
}
.keq-btn:disabled { opacity: 0.45; cursor: default; pointer-events: none; }
.keq-btn-pri {
	color: var(--pri);
	border-color: var(--pri);
}
.keq-btn-pri:hover {
	background: var(--sel-bg);
	border-color: var(--pri) !important;
}
.keq-btn-stop {
	color: var(--red);
	border-color: var(--red);
}
.keq-btn-stop:hover {
	background: var(--red-bg);
	border-color: var(--red) !important;
}
.keq-ibtn {
	width: 28px;
	height: 28px;
	border-radius: 4px;
	border: 1px solid var(--border-med);
	background: var(--btn-bg);
	color: var(--muted);
	display: inline-flex;
	align-items: center;
	justify-content: center;
	cursor: pointer;
}
.keq-ibtn:hover {
	background: var(--btn-hover);
	border-color: var(--border-strong) !important;
	color: var(--txt);
}
.keq-ibtn.keq-active,
.keq-ibtn.keq-pinging {
	color: var(--pri);
	border-color: var(--pri);
}
.keq-input {
	height: 30px;
	padding: 0 10px;
	border-radius: 3px;
	border: 1px solid var(--border-strong);
	background: var(--ctrl);
	color: var(--txt);
	font-size: 13px;
	outline: none;
	box-sizing: border-box;
	box-shadow: none !important;
}
.keq-input:focus {
	border-color: var(--pri) !important;
}
.keq-seg {
	display: inline-flex;
	border: 1px solid var(--border-strong);
	border-radius: 4px;
	overflow: hidden;
	background: var(--ctrl);
}
.keq-seg > button {
	height: 26px;
	padding: 0 10px;
	font-size: 12.5px;
	font-weight: 400;
	color: var(--muted);
	background: transparent;
	border: 0 !important;
	border-right: 1px solid var(--border-med) !important;
	cursor: pointer;
	white-space: nowrap;
	display: inline-flex;
	align-items: center;
	gap: 5px;
}
.keq-seg > button:last-child { border-right: 0 !important; }
.keq-seg > button:hover:not(.on) { color: var(--txt); background: var(--row-hover); }
.keq-seg > button.on {
	background: var(--sel-bg);
	color: var(--pri);
	font-weight: 600;
}
.keq-seg-full {
	display: flex;
	width: 100%;
}
.keq-seg-full > button {
	flex: 1 1 0;
	justify-content: center;
}
@media (max-width: 460px) {
	.keq-seg-full { flex-wrap: wrap; }
	.keq-seg-full > button { flex: 1 1 auto; }
}
.keq-chip {
	display: inline-flex;
	align-items: center;
	gap: 5px;
	height: 25px;
	padding: 0 9px;
	border-radius: 13px;
	border: 1px solid var(--border-strong);
	background: var(--ctrl);
	color: var(--muted);
	font-size: 12px;
	cursor: pointer;
	white-space: nowrap;
}
.keq-chip:hover { color: var(--txt); border-color: var(--txt) !important; }
.keq-chip.on {
	background: var(--sel-bg);
	color: var(--pri);
	border-color: var(--pri) !important;
	font-weight: 600;
}
.keq-switch {
	position: relative;
	width: 34px;
	height: 18px;
	border-radius: 9px;
	background: var(--row-hover);
	border: 1px solid var(--border-strong) !important;
	cursor: pointer;
	flex-shrink: 0;
	padding: 0;
}
.keq-switch::after {
	content: "";
	position: absolute;
	top: 2px;
	left: 2px;
	width: 12px;
	height: 12px;
	border-radius: 50%;
	background: var(--muted);
	transition: transform 140ms ease, background-color 140ms ease;
}
.keq-switch.on {
	background: var(--sel-bg);
	border-color: var(--pri) !important;
}
.keq-switch.on::after {
	transform: translateX(16px);
	background: var(--pri);
}
.keq-filter-bar {
	padding: 7px 10px;
	border-bottom: 1px solid var(--border);
	background: var(--panel-head);
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: 8px;
}
.keq-srv-grid {
	display: grid;
	grid-template-columns: 1fr 1fr;
	gap: 6px;
	padding: 10px;
}
@media (max-width: 680px) {
	.keq-srv-grid { grid-template-columns: 1fr; }
	.keq-hide-sm { display: none !important; }
	.keq-stack-sm { flex-direction: column !important; align-items: stretch !important; }
}
.keq-srv-card {
	position: relative;
	display: flex;
	align-items: center;
	gap: 10px;
	padding: 8px 12px;
	border-radius: 4px;
	border: 0;
	background: var(--row);
	color: var(--txt);
	text-align: left;
	cursor: pointer;
	width: 100%;
	box-sizing: border-box;
	overflow: hidden;
}
.keq-srv-card:hover { background: var(--row-hover); }
.keq-srv-card.sel { background: var(--sel-bg); }
.keq-srv-card.sel::before {
	content: "";
	position: absolute;
	left: 0; top: 0; bottom: 0;
	width: 3px;
	background: var(--pri);
}
.keq-srv-card.dead { opacity: 0.48; }
.keq-tag {
	display: inline-flex;
	align-items: center;
	gap: 4px;
	padding: 1px 5px;
	border-radius: 3px;
	font-size: 10.5px;
	line-height: 14px;
	font-weight: 700;
	font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
	background: rgba(128, 128, 128, 0.14);
}
.keq-rows > .keq-row {
	padding: 9px 14px;
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	justify-content: space-between;
	gap: 10px;
	border-bottom: 1px solid var(--border);
}
.keq-rows > .keq-row:last-child { border-bottom: 0; }
.keq-rrow { transition: background-color 120ms ease, opacity 120ms ease; }
.keq-rrow.off .keq-rtitle { opacity: 0.48; }
.keq-rrow.dragging { opacity: 0.4; }
.keq-rrow.drop-above { box-shadow: inset 0 2px 0 var(--pri); }
.keq-rrow.drop-below { box-shadow: inset 0 -2px 0 var(--pri); }
.keq-rclick {
	display: flex;
	align-items: center;
	gap: 6px;
	min-width: 0;
	flex: 1;
	background: none;
	border: 0;
	padding: 0;
	color: inherit;
	text-align: left;
	cursor: pointer;
}
.keq-rclick:hover .keq-rtitle { color: var(--pri); }
.keq-grip {
	color: var(--muted);
	cursor: grab;
	display: inline-flex;
	align-items: center;
	padding: 2px 4px 2px 0;
	opacity: 0.65;
	user-select: none;
}
.keq-grip:hover { opacity: 1; color: var(--txt); }
.keq-step-btn {
	width: 22px;
	height: 22px;
	padding: 0;
	border-radius: 3px;
	border: 1px solid transparent;
	background: transparent;
	color: var(--muted);
	display: inline-flex;
	align-items: center;
	justify-content: center;
	cursor: pointer;
}
.keq-step-btn:hover:not(:disabled) {
	background: var(--btn-hover);
	border-color: var(--border-med) !important;
	color: var(--txt);
}
.keq-step-btn:disabled { opacity: 0.22; cursor: default; pointer-events: none; }
.keq-conn {
	position: relative;
	display: block;
	width: 100%;
	box-sizing: border-box;
	text-align: left;
	padding: 8px 12px 8px 14px;
	background: var(--panel);
	border: 1px solid var(--border);
	border-radius: 4px;
	color: inherit;
	cursor: pointer;
	overflow: hidden;
}
.keq-conn:hover { background: var(--row-hover); border-color: var(--border-strong) !important; }
.keq-conn::before {
	content: "";
	position: absolute;
	left: 0; top: 0; bottom: 0;
	width: 3px;
	background: var(--edge);
}
.keq-modal-bg {
	position: fixed;
	inset: 0;
	z-index: 1100;
	background: rgba(0, 0, 0, 0.58);
	display: flex;
	align-items: center;
	justify-content: center;
	padding: 16px;
}
.keq-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.keq-root.keq-busy [data-act] { pointer-events: none; }
.keq-root.keq-busy [data-act="toggle-vpn"] { opacity: 0.55; }
.keq-hwid-modal {
	width: 100%;
	max-width: 540px;
	max-height: calc(100dvh - 32px);
	overflow-y: auto;
}
.keq-hwid-modal .keq-modal-body { padding: 16px 18px; }
.keq-hwid-form { display: flex; flex-direction: column; gap: 14px; }
.keq-field-lbl { font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 5px; display: block; }
.keq-hwid-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; align-items: center; }
#keq-hwid-fields { margin: 0; padding: 0; min-width: 0; border: 0; }
#keq-hwid-fields legend { margin: 0 0 6px; padding: 0; font-size: 12px; font-weight: 600; color: var(--muted); }
.keq-hwid-options {
	border: 1px solid var(--border);
	border-radius: 4px;
	padding: 0 12px;
}
.keq-hwid-option { padding: 10px 0; }
.keq-hwid-option + .keq-hwid-option { border-top: 1px solid var(--border); }
.keq-hwid-option label { display: flex; align-items: center; gap: 10px; cursor: pointer; }
.keq-hwid-option input[type="radio"] { margin: 0; }
.keq-hwid-option small, #keq-hwid-custom { margin: 6px 0 0 24px; }
#keq-hwid-model-group { margin-top: 12px; }
#keq-hwid-model-group label { display: block; margin-bottom: 5px; font-size: 12px; font-weight: 600; color: var(--muted); }
#keq-hwid-fields [hidden], #keq-hwid-fields[hidden] { display: none; }
#keq-sub-error:empty, #keq-modal-error:empty { display: none; }
.keq-flag-btn {
	background: none;
	border: 0;
	padding: 2px;
	margin: -2px;
	border-radius: 3px;
	display: inline-flex;
	align-items: center;
	cursor: pointer;
}
.keq-flag-btn:hover { background: var(--row-hover); }
`;

var ICONS = {
	power: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.8 0"/></svg>',
	plus: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
	refresh: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
	bolt: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h8l-1 8 10-12h-8l1-8z"/></svg>',
	search: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.8-3.8"/></svg>',
	edit: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>',
	download: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
	upload: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
	chev: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></svg>',
	up: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M18 15l-6-6-6 6"/></svg>',
	down: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></svg>',
	grip: '<svg width="12" height="14" viewBox="0 0 12 16" fill="currentColor"><circle cx="3.5" cy="3" r="1.3"/><circle cx="8.5" cy="3" r="1.3"/><circle cx="3.5" cy="8" r="1.3"/><circle cx="8.5" cy="8" r="1.3"/><circle cx="3.5" cy="13" r="1.3"/><circle cx="8.5" cy="13" r="1.3"/></svg>',
	close: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M18 6L6 18M6 6l12 12"/></svg>',
	check: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg>',
	tv: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></svg>',
	laptop: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/></svg>',
	phone: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2"/><path d="M12 18h.01"/></svg>',
	game: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="7" width="20" height="10" rx="4"/><path d="M6 12h4M8 10v4M15 11h.01M18 13h.01"/></svg>',
	nas: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01"/></svg>',
	lan: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M5 16v-4h14v4M12 8v4"/></svg>'
};

var FLAG_SVGS = {
	FI: '<svg viewBox="0 0 20 14"><rect width="20" height="14" fill="#fff"/><rect y="5" width="20" height="4" fill="#003580"/><rect x="5.5" width="4" height="14" fill="#003580"/></svg>',
	DE: '<svg viewBox="0 0 20 14"><rect width="20" height="4.7" fill="#111"/><rect y="4.7" width="20" height="4.6" fill="#dd0000"/><rect y="9.3" width="20" height="4.7" fill="#ffce00"/></svg>',
	SE: '<svg viewBox="0 0 20 14"><rect width="20" height="14" fill="#006aa7"/><rect y="5.2" width="20" height="3.6" fill="#fecc02"/><rect x="5.5" width="3.6" height="14" fill="#fecc02"/></svg>',
	PL: '<svg viewBox="0 0 20 14"><rect width="20" height="7" fill="#fff"/><rect y="7" width="20" height="7" fill="#dc143c"/></svg>',
	NL: '<svg viewBox="0 0 20 14"><rect width="20" height="4.7" fill="#ae1c28"/><rect y="4.7" width="20" height="4.6" fill="#fff"/><rect y="9.3" width="20" height="4.7" fill="#21468b"/></svg>',
	FR: '<svg viewBox="0 0 20 14"><rect width="6.7" height="14" fill="#002395"/><rect x="6.7" width="6.6" height="14" fill="#fff"/><rect x="13.3" width="6.7" height="14" fill="#ed2939"/></svg>',
	RU: '<svg viewBox="0 0 20 14"><rect width="20" height="4.7" fill="#fff"/><rect y="4.7" width="20" height="4.6" fill="#0039a6"/><rect y="9.3" width="20" height="4.7" fill="#d52b1e"/></svg>',
	EE: '<svg viewBox="0 0 20 14"><rect width="20" height="4.7" fill="#0072ce"/><rect y="4.7" width="20" height="4.6" fill="#000"/><rect y="9.3" width="20" height="4.7" fill="#fff"/></svg>',
	LV: '<svg viewBox="0 0 20 14"><rect width="20" height="14" fill="#9e3039"/><rect y="5.4" width="20" height="3.2" fill="#fff"/></svg>',
	LT: '<svg viewBox="0 0 20 14"><rect width="20" height="4.7" fill="#fdb913"/><rect y="4.7" width="20" height="4.6" fill="#006a44"/><rect y="9.3" width="20" height="4.7" fill="#c1272d"/></svg>',
	AT: '<svg viewBox="0 0 20 14"><rect width="20" height="4.7" fill="#ed2939"/><rect y="4.7" width="20" height="4.6" fill="#fff"/><rect y="9.3" width="20" height="4.7" fill="#ed2939"/></svg>',
	US: '<svg viewBox="0 0 20 14"><rect width="20" height="14" fill="#b22234"/><rect y="2" width="20" height="2" fill="#fff"/><rect y="6" width="20" height="2" fill="#fff"/><rect y="10" width="20" height="2" fill="#fff"/><rect width="9" height="8" fill="#3c3b6e"/></svg>',
	GB: '<svg viewBox="0 0 20 14"><rect width="20" height="14" fill="#012169"/><path d="M0 0L20 14M20 0L0 14" stroke="#fff" stroke-width="2.4"/><rect y="5" width="20" height="4" fill="#fff"/><rect x="8" width="4" height="14" fill="#fff"/><rect y="5.8" width="20" height="2.4" fill="#c8102e"/><rect x="8.8" width="2.4" height="14" fill="#c8102e"/></svg>'
};

var ROUTE_CHIPS = [
	['cat:ai', 'AI services'],
	['cat:streaming', 'Video and music'],
	['cat:messengers', 'Messengers'],
	['geoip:tor, geosite:tor, geosite:torproject', 'Tor'],
	['cat:social', 'Social networks'],
	['cat:gaming', 'Games'],
	['cat:ru-banks', 'Banks'],
	['cat:ru-gov', 'Gov services'],
	['cat:torrent', 'Torrents'],
	['cat:dev', 'Development'],
	['site:ru', 'Russian websites'],
	['censored:ru', 'Blocked in RU'],
	['geosite:ru-whitelist', 'RU whitelists'],
	['geosite:ru-geoblock', 'RU geoblock'],
	['geosite:ir', 'Iran'],
	['cat:ads', 'Ads']
];

function esc(s) {
	return String(s == null ? '' : s).replace(/[&<>"']/g, function(m) {
		return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
	});
}

function flagHtml(code, compact) {
	var c = (code || '').toUpperCase();
	var w = compact ? 15 : 20, h = compact ? 11 : 14;
	if (FLAG_SVGS[c]) {
		return '<span style="display:inline-block;width:' + w + 'px;height:' + h + 'px;border-radius:2px;overflow:hidden;flex-shrink:0;box-shadow:0 0 0 1px rgba(128,128,128,0.28)">' + FLAG_SVGS[c] + '</span>';
	}
	if (c.length === 2) {
		return '<span class="keq-mono" style="display:inline-flex;align-items:center;justify-content:center;width:' + w + 'px;height:' + h + 'px;border-radius:2px;background:var(--btn);color:var(--muted);font-size:' + (compact ? '8.5' : '9.5') + 'px;font-weight:700;flex-shrink:0">' + esc(c) + '</span>';
	}
	return '<span style="display:inline-flex;align-items:center;justify-content:center;width:' + w + 'px;height:' + h + 'px;border-radius:2px;background:var(--btn);color:var(--muted);flex-shrink:0">' + ICONS.lan + '</span>';
}

function fmtUptime(sec) {
	var s = Math.max(0, Math.floor(Number(sec || 0)));
	var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
	return String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':' + String(x).padStart(2, '0');
}

function fmtDateShort(unixSec, lang) {
	var d = new Date(Number(unixSec) * 1000);
	if (isNaN(d.getTime())) return '';
	var dd = String(d.getDate()).padStart(2, '0');
	var mm = String(d.getMonth() + 1).padStart(2, '0');
	var yy = d.getFullYear();
	return lang === 'ru' ? (dd + '.' + mm + '.' + yy) : (yy + '-' + mm + '-' + dd);
}

function pingColor(ms) {
	if (ms == null) return 'var(--muted)';
	return ms < 65 ? 'var(--green)' : ms < 95 ? 'var(--amber)' : 'var(--red)';
}

function arrayBufferToBase64(buf) {
	var bytes = new Uint8Array(buf);
	var parts = [];
	var chunk = 0x8000;
	for (var i = 0; i < bytes.length; i += chunk) {
		parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
	}
	return btoa(parts.join(''));
}

function detectDarkTheme() {
	var dm = document.documentElement.getAttribute('data-darkmode');
	if (dm === 'true') return true;
	if (dm === 'false') return false;
	var bg = window.getComputedStyle(document.body).backgroundColor || '';
	var m = bg.match(/(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/);
	if (m) {
		var lum = (0.299 * Number(m[1]) + 0.587 * Number(m[2]) + 0.114 * Number(m[3])) / 255;
		return lum < 0.5;
	}
	return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		return Promise.all([callGetOverview(), L.resolveDefault(callGetLanguage(), {}), L.resolveDefault(callGetRouterIPv6(), {})]);
	},

	render: function(data) {
		var initial = data[0];
		var languageChoice = (data[1] || {}).language || 'auto';
		var systemLanguage = document.documentElement.lang;
		var language = i18n.language(languageChoice, systemLanguage);

		function tr(message) { return i18n.text(language, message); }
		function serverLabel(value) {
			return language === 'en' ? tr(value) : value;
		}
		function connDevice(c) { return c.srcIp ? c.dev : serverLabel(c.dev); }
		function decimal(value, places) {
			var formatted = value.toFixed(places);
			return language === 'ru' ? formatted.replace('.', ',') : formatted;
		}
		function fmtGiB(bytes) {
			return decimal(Number(bytes || 0) / 1073741824, 1);
		}
		function fmtBytes(n, rate) {
			var v = Number(n || 0);
			var suffix = rate ? tr('/s') : '';
			if (v < 1024) return v + ' ' + tr('B') + suffix;
			if (v < 1048576) return decimal(v / 1024, v < 10240 ? 1 : 0) + ' ' + tr('KB') + suffix;
			if (v < 1073741824) return decimal(v / 1048576, 1) + ' ' + tr('MB') + suffix;
			return decimal(v / 1073741824, 1) + ' ' + tr('GB') + suffix;
		}

		if (initial && initial.ok === false && initial.error) {
			ui.addNotification(null, E('p', i18n.error(language, initial.error)), 'danger');
		}

		var styleEl = E('style', {}, CSS);
		var root = E('div', { 'lang': language, 'class': 'keq-root ' + (detectDarkTheme() ? 'keq-dark' : 'keq-light') });
		var tabsEl = E('div', { 'class': 'keq-tabs' });
		var bodyEl = E('div', { 'class': 'keq-stack' });
		var modalHost = E('div');
		var fileInput = E('input', {
			'type': 'file',
			'id': 'keq-backup-file',
			'accept': '.keqwrt,.keqdroid,.json,.keqdis,application/json,application/octet-stream',
			'style': 'display:none'
		});
		root.appendChild(tabsEl);
		root.appendChild(bodyEl);
		root.appendChild(modalHost);
		root.appendChild(fileInput);

		var vm = {
			tab: 'servers',
			busy: false,
			pinging: !!(initial && initial.pinging),
			pingRev: (initial && initial.pingRev) || 0,
			idleTick: 0,
			data: initial && initial.state ? initial : {
				state: { vpnOn: false, auto: true, finalOut: 'direct', dnsProxy: 'https://1.1.1.1/dns-query', dnsDirect: 'dhcp', hijackDns: true, killswitch: true, ipv6: false, routes: [], subs: [] },
				live: { running: false, uptime: 0, rxBps: 0, txBps: 0, rxTotal: 0, txTotal: 0 },
				devices: [],
				coreVersion: ''
			},
			folded: {},
			filterOpen: {},
			subSearch: {},
			subSort: {},
			showExitIp: false,
			exitIpTimer: null,
			ruleQuery: '',
			ruleOut: 'proxy',
			ruleHint: null,
			routeDraft: null,
			subDraft: null,
			devDraft: null,
			backupDraft: null,
			routerIPv6Off: !!(data[2] && data[2].disabled),
			connFilter: '',
			conns: [],
			logsText: null,
			update: { state: 'idle' },
			updateLoaded: false,
			checkTimer: null
		};

		var obs = new MutationObserver(function() {
			var cls = 'keq-root ' + (detectDarkTheme() ? 'keq-dark' : 'keq-light');
			if (vm.busy) cls += ' keq-busy';
			root.className = cls;
		});
		obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-darkmode', 'class'] });

		function copyTextFallback(text) {
			if (navigator.clipboard && window.isSecureContext) {
				return navigator.clipboard.writeText(text).catch(function() {
					return legacyCopy(text);
				});
			}
			return Promise.resolve(legacyCopy(text));
		}

		function legacyCopy(text) {
			var ta = document.createElement('textarea');
			ta.value = text;
			ta.setAttribute('readonly', '');
			ta.style.position = 'fixed';
			ta.style.left = '-9999px';
			ta.style.top = '0';
			document.body.appendChild(ta);
			ta.focus();
			ta.select();
			try { document.execCommand('copy'); } catch (_) {}
			document.body.removeChild(ta);
		}

		function allServers() {
			var out = [];
			(vm.data.state.subs || []).forEach(function(sub) {
				(sub.servers || []).forEach(function(s) { out.push(s); });
			});
			return out;
		}

		function findServer(id) {
			if (!id) return null;
			var list = allServers();
			for (var i = 0; i < list.length; i++) {
				if (list[i].id === id) return list[i];
			}
			return null;
		}

		function missingServerWarning(id, disabled) {
			var subs = vm.data.state.subs || [];
			var name = '';
			for (var i = 0; i < subs.length; i++) {
				var pin = subs[i].missingServers && subs[i].missingServers[id];
				if (pin) { name = pin.name; break; }
			}
			return '<div style="flex-basis:100%;font-size:12px;color:var(--amber);overflow-wrap:anywhere">' +
				'⚠ ' + (name ? esc(name) + ' — ' : '') +
				(disabled ? tr('Server not found') : tr('Server not found. Using the main proxy.')) + '</div>';
		}

		function curServer() {
			return findServer(vm.data.state.serverId) || allServers()[0] || null;
		}

		function findDeviceName(key) {
			var k = String(key || '').toLowerCase();
			var devs = vm.data.devices || [];
			for (var i = 0; i < devs.length; i++) {
				if (String(devs[i].id || '').toLowerCase() === k ||
					String(devs[i].mac || '').toLowerCase() === k ||
					devs[i].ip === key) {
					return devs[i].name;
				}
			}
			return key;
		}

		function hideExitIpReveal() {
			clearTimeout(vm.exitIpTimer);
			vm.exitIpTimer = null;
			if (vm.showExitIp) {
				vm.showExitIp = false;
				renderAll();
			}
		}

		function startExitIpReveal() {
			clearTimeout(vm.exitIpTimer);
			vm.showExitIp = true;
			renderAll();
			vm.exitIpTimer = setTimeout(function() {
				vm.showExitIp = false;
				vm.exitIpTimer = null;
				renderAll();
			}, 5000);
		}

		function runRpc(promise, inlineError) {
			vm.busy = true;
			root.classList.add('keq-busy');
			return promise.then(function(res) {
				vm.busy = false;
				root.classList.remove('keq-busy');
				if (res && res.ok === false && res.error) {
					var message = i18n.error(language, res.error);
					if (inlineError) inlineError.textContent = message;
					else ui.addNotification(null, E('p', message), 'warning');
				} else if (res && res.state) {
					vm.data = res;
					vm.pinging = !!res.pinging;
					if (res.pingRev != null) vm.pingRev = res.pingRev;
				}
				renderAll();
				return res;
			}).catch(function(err) {
				vm.busy = false;
				root.classList.remove('keq-busy');
				var rawMsg = (err && err.message) ? err.message : String(err);
				var msg = i18n.error(language, rawMsg);
				if (inlineError) inlineError.textContent = msg;
				else ui.addNotification(null, E('p', msg), 'danger');
				renderAll();
			});
		}

		function renderTabs() {
			var items = [
				['servers', tr('Servers')],
				['routing', tr('Routes')],
				['devices', tr('Devices')],
				['conns', tr('Connections')],
				['settings', tr('Settings')]
			];
			var addBtn = vm.tab === 'servers'
				? '<button type="button" data-act="open-add" class="keq-btn keq-btn-pri" style="height:28px;padding:0 10px;font-size:12px;margin-left:auto;margin-bottom:4px">' + ICONS.plus + '<span>' + tr('Add') + '</span></button>'
				: '';
			tabsEl.innerHTML = items.map(function(it) {
				return '<button type="button" data-tab="' + it[0] + '" class="keq-tab ' + (vm.tab === it[0] ? 'active' : '') + '">' + it[1] + '</button>';
			}).join('') + addBtn;
		}

		function filterAndSortServers(sub) {
			var list = (sub.servers || []).slice();
			var q = String(vm.subSearch[sub.id] || '').trim().toLowerCase();
			if (q) {
				list = list.filter(function(s) {
					return (s.name || '').toLowerCase().indexOf(q) >= 0 ||
						(s.flag || '').toLowerCase().indexOf(q) >= 0 ||
						(s.proto || '').toLowerCase().indexOf(q) >= 0;
				});
			}
			var sortBy = vm.subSort[sub.id] || 'order';
			if (sortBy === 'ping') {
				list.sort(function(a, b) {
					var da = a.dead ? 2 : (a.ping == null ? 1 : 0);
					var db = b.dead ? 2 : (b.ping == null ? 1 : 0);
					if (da !== db) return da - db;
					if (da === 0 && a.ping !== b.ping) return a.ping - b.ping;
					return 0;
				});
			} else if (sortBy === 'name') {
				list.sort(function(a, b) {
					return String(a.name || '').localeCompare(String(b.name || ''), language);
				});
			}
			return list;
		}

		function renderServers() {
			var st = vm.data.state;
			var live = vm.data.live || {};
			var srv = curServer();
			var running = st.vpnOn && live.running;
			var activeFlag = (running && live.exitCountry) ? live.exitCountry : (srv ? srv.flag : '');
			var showingIp = running && vm.showExitIp && live.exitIp;

			var statusHtml =
				'<section class="keq-box"><div style="padding:13px 14px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px" class="keq-stack-sm">' +
					'<div style="display:flex;flex-wrap:wrap;align-items:center;gap:12px;min-width:0">' +
						(srv ? (
							'<div style="display:flex;align-items:center;gap:8px;min-width:0">' +
								(running
									? '<button type="button" data-act="toggle-exit-ip" class="keq-flag-btn" title="' + esc(tr('Show external IP')) + '">' + flagHtml(activeFlag) + '</button>'
									: flagHtml(srv.flag)) +
								(showingIp
									? '<button type="button" data-act="copy-exit-ip" class="keq-mono" title="' + esc(tr('Click to copy IP')) + '" style="background:none;border:0;padding:0;font-weight:600;font-size:13.5px;color:var(--pri);cursor:pointer">' + esc(live.exitIp) + '</button>'
									: '<span style="font-weight:600;font-size:14px">' + esc(srv.name) + '</span>') +
								'<span class="keq-tag" style="color:var(--muted)">' + esc(srv.proto) + '</span>' +
								'<span class="keq-mono" style="font-size:12px;font-weight:600;color:' + pingColor(srv.ping) + '">' + (srv.ping != null ? srv.ping + ' ' + tr('ms') : 'N/A') + '</span>' +
							'</div>'
						) : '<span style="color:var(--muted);font-size:13px">' + tr('No servers') + '</span>') +
						(running ? '<span id="keq-uptime" class="keq-mono" style="font-size:12px;color:var(--muted)">' + fmtUptime(live.uptime) + '</span>' : '') +
					'</div>' +
					'<div style="display:flex;align-items:center;justify-content:space-between;gap:14px">' +
						(running ? (
							'<div id="keq-rates" class="keq-mono" style="display:flex;align-items:center;gap:12px;font-size:12px;color:var(--muted)">' +
								'<span>RX <strong style="color:var(--txt)">' + fmtBytes(live.rxBps, true) + '</strong></span>' +
								'<span>TX <strong style="color:var(--txt)">' + fmtBytes(live.txBps, true) + '</strong></span>' +
								'<span class="keq-hide-sm">Σ ' + fmtBytes((live.rxTotal || 0) + (live.txTotal || 0), false) + '</span>' +
							'</div>'
						) : '') +
						'<button type="button" data-act="toggle-vpn" ' + (vm.busy ? 'disabled' : '') + ' class="keq-btn ' + (st.vpnOn ? 'keq-btn-stop' : 'keq-btn-pri') + '">' +
							ICONS.power + '<span>' + (st.vpnOn ? tr('Stop') : tr('Start')) + '</span>' +
						'</button>' +
					'</div>' +
				'</div></section>';

			var nowSec = Math.floor(Date.now() / 1000);
			var subsHtml = (st.subs || []).filter(function(sub) {
				return sub.url || (sub.servers && sub.servers.length > 0);
			}).map(function(sub) {
				var folded = !!vm.folded[sub.id];
				var totalSrvs = (sub.servers || []).length;
				var filterOpen = !folded && !!vm.filterOpen[sub.id];
				var sortMode = vm.subSort[sub.id] || 'order';
				var searchVal = vm.subSearch[sub.id] || '';
				var filterActive = filterOpen || !!searchVal.trim() || sortMode !== 'order';
				var pct = sub.totalBytes > 0 ? Math.min(100, Math.round((sub.usedBytes || 0) * 100 / sub.totalBytes)) : 0;
				var expHtml = '';
				if (sub.expire > 0) {
					var isExp = sub.expire < nowSec;
					var expTxt = isExp ? tr('expired') : tr('until %s').replace('%s', fmtDateShort(sub.expire, language));
					expHtml = '<span style="font-size:12px;font-weight:400;color:' + (isExp ? 'var(--red)' : 'var(--muted)') + '">· ' + esc(expTxt) + '</span>';
				}
				var visibleSrvs = filterAndSortServers(sub);

				return '<section class="keq-box">' +
					'<div class="keq-head" style="' + (folded ? 'border-bottom:0' : '') + '">' +
						'<button type="button" data-act="fold" data-id="' + esc(sub.id) + '" style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;background:none;border:0;padding:0;color:var(--txt);cursor:pointer;min-width:0;text-align:left">' +
							'<span style="display:inline-flex;transform:' + (folded ? 'rotate(-90deg)' : 'none') + ';color:var(--muted)">' + ICONS.chev + '</span>' +
							'<span style="font-weight:600;font-size:13.5px">' + esc(sub.id === 'manual' && !sub.customName ? tr('Manual') : sub.name) + '</span>' +
							(sub.totalBytes > 0 ? (
								'<span class="keq-mono" style="font-size:12px;font-weight:400;color:var(--muted)">' + fmtGiB(sub.usedBytes) + ' / ' + fmtGiB(sub.totalBytes) + ' ' + tr('GiB') + '</span>' +
								'<span class="keq-hide-sm" style="width:54px;height:5px;border-radius:2px;overflow:hidden;background:var(--border-strong);display:inline-block">' +
									'<span style="display:block;height:100%;width:' + pct + '%;background:var(--pri)"></span>' +
								'</span>'
							) : '') +
							expHtml +
						'</button>' +
						'<div style="display:flex;align-items:center;gap:5px;flex-shrink:0">' +
							((sub.url || totalSrvs > 1) ? (
								'<button type="button" data-act="toggle-auto" data-id="' + esc(sub.id) + '" class="keq-btn ' + (st.autoSubId === sub.id ? 'keq-btn-pri' : '') + '" style="height:26px;padding:0 9px;font-size:12px">' + tr('Auto') + '</button>'
							) : '') +
							(totalSrvs > 1 ? (
								'<button type="button" data-act="toggle-filter" data-id="' + esc(sub.id) + '" class="keq-ibtn' + (filterActive ? ' keq-active' : '') + '" title="' + esc(tr('Search and sort')) + '">' + ICONS.search + '</button>'
							) : '') +
							'<button type="button" data-act="ping-sub" data-id="' + esc(sub.id) + '" class="keq-ibtn' + (vm.pinging ? ' keq-pinging' : '') + '" title="' + esc(tr('Check latency')) + '">' + ICONS.bolt + '</button>' +
							(sub.url ? (
								'<button type="button" data-act="edit-sub" data-id="' + esc(sub.id) + '" class="keq-ibtn" title="' + esc(tr('Subscription settings')) + '">' + ICONS.edit + '</button>' +
								'<button type="button" data-act="refresh-sub" data-id="' + esc(sub.id) + '" class="keq-ibtn" title="' + esc(tr('Refresh subscription')) + '">' + ICONS.refresh + '</button>' +
								'<button type="button" data-act="del-sub" data-id="' + esc(sub.id) + '" class="keq-ibtn" title="' + esc(tr('Delete subscription')) + '">' + ICONS.close + '</button>'
							) : '') +
						'</div>' +
					'</div>' +
					(filterOpen ? (
						'<div class="keq-filter-bar">' +
							'<input id="keq-ssearch-' + esc(sub.id) + '" data-sub-search="' + esc(sub.id) + '" type="text" value="' + esc(searchVal) + '" placeholder="' + esc(tr('Search server…')) + '" class="keq-input" style="height:26px;flex:1;min-width:150px;font-size:12.5px" />' +
							'<div class="keq-seg">' +
								[['order', tr('Default order')], ['ping', tr('By latency')], ['name', tr('A–Z')]].map(function(opt) {
									return '<button type="button" data-act="sort-sub" data-id="' + esc(sub.id) + '" data-sort="' + opt[0] + '" class="' + (sortMode === opt[0] ? 'on' : '') + '">' + opt[1] + '</button>';
								}).join('') +
							'</div>' +
						'</div>'
					) : '') +
					(!folded ? (
						visibleSrvs.length ? (
							'<div class="keq-srv-grid">' +
								visibleSrvs.map(function(s) {
									var sel = s.id === st.serverId;
									var dispFlag = (sel && running && live.exitCountry) ? live.exitCountry : s.flag;
									return '<button type="button" data-act="pick-srv" data-id="' + esc(s.id) + '" class="keq-srv-card ' + (sel ? 'sel ' : '') + (s.dead ? 'dead' : '') + '">' +
										flagHtml(dispFlag) +
										'<span style="flex:1;min-width:0;display:flex;align-items:center;justify-content:space-between;gap:8px">' +
											'<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:' + (sel ? '600' : '400') + '">' + esc(s.name) + '</span>' +
											'<span style="display:flex;align-items:center;gap:7px;flex-shrink:0">' +
												'<span class="keq-tag" style="color:var(--muted)">' + esc(s.proto) + '</span>' +
												'<span class="keq-mono" style="font-size:12px;width:46px;text-align:right;color:' + pingColor(s.ping) + '">' + (s.ping != null ? s.ping + ' ' + tr('ms') : 'N/A') + '</span>' +
												(!sub.url ? '<span data-act="del-srv" data-id="' + esc(s.id) + '" title="' + esc(tr('Delete')) + '" style="color:var(--muted);padding:0 2px">✕</span>' : '') +
											'</span>' +
										'</span>' +
									'</button>';
								}).join('') +
							'</div>'
						) : '<div style="padding:14px;text-align:center;font-size:12.5px;color:var(--muted)">' + tr('No matching servers') + '</div>'
					) : '') +
				'</section>';
			}).join('');

			return statusHtml + subsHtml;
		}

		function formatRouteScopeNote(r) {
			var parts = [];
			if (r.devices && r.devices.length) {
				if (r.devices.length <= 2) {
					parts.push(r.devices.map(findDeviceName).join(', '));
				} else {
					parts.push(findDeviceName(r.devices[0]) + ' +' + (r.devices.length - 1));
				}
			}
			var netPort = [];
			if (r.network && r.network !== 'any') netPort.push(r.network.toUpperCase());
			if (r.ports) netPort.push(r.ports);
			if (netPort.length) parts.push(netPort.join(' '));
			return parts.join(' · ');
		}

		function renderVerdictHint(verdict) {
			if (String(verdict || '').indexOf('server:') === 0) {
				return [verdict.slice(7), 'var(--pri)'];
			}
			var OUT = {
				proxy: [tr('Proxy'), 'var(--pri)'],
				direct: [tr('Direct'), 'var(--green)'],
				block: [tr('Block'), 'var(--red)']
			};
			return OUT[verdict] || [verdict, 'var(--txt)'];
		}

		function renderRouting() {
			var st = vm.data.state;
			var OUT = {
				proxy: [tr('Proxy'), 'var(--pri)'],
				direct: [tr('Direct'), 'var(--green)'],
				block: [tr('Block'), 'var(--red)']
			};
			var PRESET_NAMES = {
				ads: tr('Ads and trackers'),
				ru: tr('Russian websites'),
				refilter: tr('Blocked in Russia (Re-filter)'),
				ir: tr('Iranian websites'),
				whitelist: tr('Russian whitelists'),
				geoblock: tr('RU geoblock')
			};

			var routes = (st.routes && st.routes.length) ? st.routes : [];
			var blockRoutes = routes.filter(function(r) { return r.out === 'block'; });
			var mainRoutes = routes.filter(function(r) { return r.out !== 'block'; });
			var reflexOn = st.dpiReflex !== false;

			function routeTitleAndFont(r) {
				if (r.name) return [serverLabel(r.name), false];
				if (r.kind === 'preset') return [PRESET_NAMES[r.presetId] || r.presetId, false];
				if (r.allTraffic) return [tr('All traffic'), false];
				return [r.target || '', true];
			}

			function renderRouteOutBadge(r, targetSrv) {
				if (targetSrv) {
					return '<button type="button" data-act="edit-route" data-id="' + esc(r.id) + '" class="keq-btn" style="height:24px;padding:0 8px;font-size:12px;font-weight:600;color:' + (r.on ? 'var(--pri)' : 'var(--muted)') + '">' +
						flagHtml(targetSrv.flag, true) +
						'<span style="max-width:130px;overflow:hidden;text-overflow:ellipsis">' + esc(targetSrv.name) + '</span>' +
					'</button>';
				}
				var info = OUT[r.out] || OUT.proxy;
				return '<button type="button" data-act="edit-route" data-id="' + esc(r.id) + '" class="keq-btn" style="height:24px;padding:0 8px;font-size:12px;font-weight:600;color:' + (r.on ? info[1] : 'var(--muted)') + '" title="' + esc(tr('Edit route')) + '">' + info[0] + '</button>';
			}

			function renderRouteRow(r, idx, total, section) {
				var isPreset = r.kind === 'preset';
				var tf = routeTitleAndFont(r);
				var scopeNote = formatRouteScopeNote(r);
				var targetSrv = r.out === 'server' ? findServer(r.serverId) : null;
				var canMove = total > 1;
				return '<div class="keq-row keq-rrow ' + (r.on ? '' : 'off') + '" ' +
					(canMove ? 'draggable="true" ' : '') +
					'data-route-id="' + esc(r.id) + '" data-route-sec="' + section + '">' +
					'<div style="display:flex;align-items:center;gap:6px;min-width:0;flex:1">' +
						(canMove ? '<span class="keq-grip" title="' + esc(tr('Drag to change priority')) + '">' + ICONS.grip + '</span>' : '') +
						'<button type="button" data-act="edit-route" data-id="' + esc(r.id) + '" class="keq-rclick">' +
							'<span class="keq-rtitle ' + (tf[1] ? 'keq-mono' : '') + '" style="font-size:' + (tf[1] ? '13px' : '13.5px') + ';overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(tf[0]) + '</span>' +
							(scopeNote ? '<span style="font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">· ' + esc(scopeNote) + '</span>' : '') +
						'</button>' +
					'</div>' +
					'<div style="display:flex;align-items:center;gap:6px;flex-shrink:0">' +
						(canMove ? (
							'<span style="display:inline-flex;align-items:center;gap:1px;margin-right:2px">' +
								'<button type="button" data-act="move-route" data-id="' + esc(r.id) + '" data-dir="up" ' + (idx === 0 ? 'disabled' : '') + ' class="keq-step-btn" title="' + esc(tr('Move up')) + '">' + ICONS.up + '</button>' +
								'<button type="button" data-act="move-route" data-id="' + esc(r.id) + '" data-dir="down" ' + (idx === total - 1 ? 'disabled' : '') + ' class="keq-step-btn" title="' + esc(tr('Move down')) + '">' + ICONS.down + '</button>' +
							'</span>'
						) : '') +
						renderRouteOutBadge(r, targetSrv) +
						'<button type="button" data-act="toggle-route" data-id="' + esc(r.id) + '" data-on="' + (!r.on) + '" class="keq-switch ' + (r.on ? 'on' : '') + '"></button>' +
						(!isPreset ? '<button type="button" data-act="del-rule" data-id="' + esc(r.id) + '" class="keq-ibtn" style="width:24px;height:24px" title="' + esc(tr('Delete')) + '">' + ICONS.close + '</button>' : '') +
					'</div>' +
					(r.out === 'server' && !targetSrv ? missingServerWarning(r.serverId, !r.on) : '') +
				'</div>';
			}

			var hi = vm.ruleHint ? renderVerdictHint(vm.ruleHint.verdict) : null;

			return (blockRoutes.length ? (
				'<section class="keq-box">' +
					'<div class="keq-head"><span>' + tr('Blocking') + '</span></div>' +
					'<div class="keq-rows" data-drop-sec="block">' +
						blockRoutes.map(function(r, i) {
							return renderRouteRow(r, i, blockRoutes.length, 'block');
						}).join('') +
					'</div>' +
				'</section>'
			) : '') +
			'<section class="keq-box">' +
				'<div class="keq-head">' +
					'<span>' + tr('Routes') + '</span>' +
					'<button type="button" data-act="open-route-modal" class="keq-btn keq-btn-pri" style="height:26px;padding:0 10px;font-size:12px">' + ICONS.plus + '<span>' + tr('Add route') + '</span></button>' +
				'</div>' +
				'<div class="keq-rows" data-drop-sec="main">' +
					mainRoutes.map(function(r, i) {
						return renderRouteRow(r, i, mainRoutes.length, 'main');
					}).join('') +
					'<div class="keq-row">' +
						'<span style="font-weight:500">' + tr('Everything else') + '</span>' +
						'<div class="keq-seg">' +
							['proxy', 'direct', 'block'].map(function(k) {
								return '<button type="button" data-act="final-out" data-val="' + k + '" class="' + (st.finalOut === k ? 'on' : '') + '">' + OUT[k][0] + '</button>';
							}).join('') +
						'</div>' +
					'</div>' +
					'<div class="keq-row">' +
						'<span>' + tr('Bypass sudden blocks on direct websites') + '</span>' +
						'<button type="button" data-act="toggle-reflex" data-on="' + (!reflexOn) + '" class="keq-switch ' + (reflexOn ? 'on' : '') + '"></button>' +
					'</div>' +
					'<div class="keq-row" style="justify-content:flex-start;background:var(--panel-head)">' +
						'<input id="keq-rule-in" type="text" value="' + esc(vm.ruleQuery) + '" placeholder="' + esc(tr('Check domain or quickly add a rule…')) + '" class="keq-input" style="flex:1;min-width:170px" />' +
						'<div class="keq-seg">' +
							['proxy', 'direct', 'block'].map(function(k) {
								return '<button type="button" data-act="rule-out" data-val="' + k + '" class="' + (vm.ruleOut === k ? 'on' : '') + '">' + OUT[k][0] + '</button>';
							}).join('') +
						'</div>' +
						'<button type="button" data-act="add-rule" class="keq-btn keq-btn-pri" style="padding:0 10px" title="' + esc(tr('Add route')) + '">' + ICONS.plus + '</button>' +
						'<div id="keq-rule-hint" style="width:100%;font-size:12px;color:var(--muted);' + (vm.ruleHint ? '' : 'display:none') + '">' +
							(vm.ruleHint ? tr('Already covered by') + ' <span class="keq-mono">' + esc(serverLabel(vm.ruleHint.rule)) + '</span> → <strong style="color:' + hi[1] + '">' + esc(hi[0]) + '</strong>' : '') +
						'</div>' +
					'</div>' +
				'</div>' +
			'</section>';
		}

		function renderDevices() {
			var devs = vm.data.devices || [];
			var exc = devs.filter(function(d) { return d.mode !== 'rules'; });
			var reg = devs.filter(function(d) { return d.mode === 'rules'; });

			function row(d) {
				var pinnedSrv = d.mode === 'server' ? findServer(d.serverId) : null;
				var srvBtnHtml = pinnedSrv
					? flagHtml(pinnedSrv.flag, true) + '<span style="max-width:96px;overflow:hidden;text-overflow:ellipsis">' + esc(pinnedSrv.name) + '</span><span>▾</span>'
					: '<span>' + tr('Server') + ' ▾</span>';

				return '<div class="keq-row">' +
					'<div style="display:flex;align-items:center;gap:8px;min-width:0">' +
						'<span style="width:8px;height:8px;border-radius:50%;flex-shrink:0;background:' + (d.online ? 'var(--green)' : 'var(--muted)') + '"></span>' +
						'<span style="color:var(--muted);display:inline-flex">' + (ICONS[d.icon] || ICONS.phone) + '</span>' +
						'<span style="font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(d.name) + '</span>' +
						(d.ip ? '<span class="keq-mono" style="font-size:12px;color:var(--muted)">' + esc(d.ip) + '</span>' : '') +
						(d.static ? '<span style="font-size:11px;color:var(--muted)">· ' + tr('static') + '</span>' : '') +
						'<button type="button" data-act="edit-dev" data-id="' + esc(d.id) + '" class="keq-step-btn" title="' + esc(tr('Edit')) + '">' + ICONS.edit + '</button>' +
					'</div>' +
					'<div class="keq-seg">' +
						[['rules', tr('Follow rules')], ['proxy', tr('Proxy')], ['direct', tr('Bypass')]].map(function(m) {
							return '<button type="button" data-act="dev-mode" data-id="' + esc(d.id) + '" data-mode="' + m[0] + '" class="' + (d.mode === m[0] ? 'on' : '') + '">' + m[1] + '</button>';
						}).join('') +
						'<button type="button" data-act="pick-dev-srv" data-id="' + esc(d.id) + '" class="' + (d.mode === 'server' ? 'on' : '') + '">' + srvBtnHtml + '</button>' +
					'</div>' +
					(d.mode === 'server' && !pinnedSrv ? missingServerWarning(d.serverId) : '') +
				'</div>';
			}

			var addDevBtn = '<button type="button" data-act="open-dev-modal" class="keq-btn keq-btn-pri" style="height:26px;padding:0 10px;font-size:12px">' + ICONS.plus + '<span>' + tr('Add device') + '</span></button>';

			return (exc.length ? (
				'<section class="keq-box">' +
					'<div class="keq-head"><span>' + tr('Exceptions') + '</span>' + addDevBtn + '</div>' +
					'<div class="keq-rows">' + exc.map(row).join('') + '</div>' +
				'</section>'
			) : '') +
			'<section class="keq-box">' +
				'<div class="keq-head"><span>' + (exc.length ? tr('Following general rules') : tr('Local network devices')) + '</span>' + (exc.length ? '' : addDevBtn) + '</div>' +
				'<div class="keq-rows">' + (reg.length ? reg.map(row).join('') : '<div class="keq-row" style="color:var(--muted)">' + tr('No active DHCP leases') + '</div>') + '</div>' +
			'</section>';
		}

		function filteredConnRows() {
			var q = vm.connFilter.trim().toLowerCase();
			return (vm.conns || []).filter(function(c) {
				return !q ||
					c.target.toLowerCase().indexOf(q) >= 0 ||
					connDevice(c).toLowerCase().indexOf(q) >= 0 ||
					serverLabel(c.rule).toLowerCase().indexOf(q) >= 0 ||
					String(c.exitName || '').toLowerCase().indexOf(q) >= 0;
			});
		}

		function connVerdictMeta(c) {
			if (c.v === 'server') {
				var label = c.exitName ? ((c.exitFlag ? flagHtml(c.exitFlag, true) : '') + '<span>' + esc(c.exitName) + '</span>') : esc(tr('SERVER'));
				return [label, 'var(--pri)', true];
			}
			var V = {
				proxy: [esc(tr('PROXY')), 'var(--pri)', false],
				direct: [esc(tr('DIRECT')), 'var(--green)', false],
				block: [esc(tr('BLOCK')), 'var(--red)', false]
			};
			return V[c.v] || V.direct;
		}

		function connCardInner(c, vi) {
			return '<div style="display:flex;align-items:center;gap:6px">' +
					'<span class="keq-mono" style="font-size:13px;font-weight:500;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(c.target) + '</span>' +
					(c.cnt > 1 ? '<span class="keq-tag" style="color:var(--pri)">×' + c.cnt + '</span>' : '') +
					'<span class="keq-tag" style="color:var(--muted)">' + esc(c.net) + '</span>' +
					'<span class="keq-tag" style="color:' + vi[1] + (vi[2] ? ';font-family:inherit;font-weight:600' : '') + '">' + vi[0] + '</span>' +
				'</div>' +
				'<div style="display:flex;flex-wrap:wrap;gap:4px 12px;margin-top:4px;font-size:12px;color:var(--muted)">' +
					'<span>' + esc(connDevice(c)) + '</span>' +
					'<span>· ' + esc(serverLabel(c.rule)) + '</span>' +
					'<span class="keq-mono">· ↓ ' + fmtBytes(c.dl, false) + '  ↑ ' + fmtBytes(c.ul, false) + '</span>' +
					'<span class="keq-mono">· ' + esc(c.time) + '</span>' +
				'</div>';
		}

		function renderConnsCards() {
			var rows = filteredConnRows();
			if (!rows.length) {
				return '<div data-empty="1" style="padding:24px;text-align:center;font-size:12.5px;color:var(--muted)">' + tr('No active connections') + '</div>';
			}
			return rows.map(function(c) {
				var vi = connVerdictMeta(c);
				return '<button type="button" data-act="conn-detail" data-id="' + esc(c.id) + '" class="keq-conn" style="--edge:' + vi[1] + ';margin-bottom:6px">' +
					connCardInner(c, vi) +
				'</button>';
			}).join('');
		}

		function patchConnsList(listEl) {
			if (!listEl) return;
			var rows = filteredConnRows();
			if (!rows.length) {
				if (!listEl.querySelector('[data-empty="1"]')) {
					listEl.innerHTML = renderConnsCards();
				}
				return;
			}
			var emptyEl = listEl.querySelector('[data-empty="1"]');
			if (emptyEl) emptyEl.remove();

			var existing = {};
			Array.prototype.forEach.call(listEl.querySelectorAll('.keq-conn[data-id]'), function(el) {
				existing[el.getAttribute('data-id')] = el;
			});

			var cursor = listEl.firstElementChild;
			rows.forEach(function(c) {
				var vi = connVerdictMeta(c);
				var inner = connCardInner(c, vi);
				var el = existing[c.id];
				if (el) {
					delete existing[c.id];
					el.style.setProperty('--edge', vi[1]);
					if (el.innerHTML !== inner) el.innerHTML = inner;
				} else {
					el = document.createElement('button');
					el.type = 'button';
					el.setAttribute('data-act', 'conn-detail');
					el.setAttribute('data-id', c.id);
					el.className = 'keq-conn';
					el.style.cssText = '--edge:' + vi[1] + ';margin-bottom:6px';
					el.innerHTML = inner;
				}
				if (el !== cursor) {
					listEl.insertBefore(el, cursor);
				} else {
					cursor = cursor.nextElementSibling;
				}
			});
			Object.keys(existing).forEach(function(k) {
				existing[k].remove();
			});
		}

		function renderConns() {
			return '<input id="keq-conn-in" type="text" value="' + esc(vm.connFilter) + '" placeholder="' + esc(tr('Filter by domain, device or rule')) + '" class="keq-input" style="width:100%" />' +
				'<div id="keq-conns-list">' + renderConnsCards() + '</div>';
		}

		var updateErrors = {
			github: 'Could not check the latest release on GitHub.',
			missing_files: 'The release is missing files for this router.',
			download: 'The update could not be downloaded.',
			checksum: 'The update checksum did not match.',
			low_memory: 'There is not enough RAM to download the update.',
			low_flash: 'There is not enough free flash to prepare the update.',
			unsupported_arch: 'This router architecture is unsupported.',
			installed_version: 'Could not read the installed keqwrt version.',
			release_changed: 'The release changed. Check for updates again.',
			stop_tunnel: 'Could not stop the VPN for the update.',
			install: 'Could not install the update.',
			start_tunnel: 'The updated VPN did not start. Previous files restored.',
			rollback_failed: 'Rollback failed. Save /var/run/keqwrt-update/rb before reboot and repair manually.',
			package_repair_required: 'Files restored. Repair apk/opkg before retrying. Save /var/run/keqwrt-update/rb before reboot.',
			repair_required: 'Previous recovery pending. Save /var/run/keqwrt-update/rb and repair before retrying.',
			interrupted: 'The update operation was interrupted.'
		};

		function updatePending(state) {
			return ['checking', 'downloading', 'installing'].indexOf(state) !== -1;
		}

		function renderUpdate() {
			var update = vm.update;
			var labels = {
				checking: 'Checking GitHub…',
				current: 'Latest version is installed',
				downloading: 'Downloading and verifying the update…',
				installing: 'Installing the update. If VPN is on, it will reconnect.',
				waiting: 'Waiting for the router…',
				done: 'Update installed'
			};
			var current = update.current ? tr('Installed version %s').replace('%s', update.current) : '';
			var status = labels[update.state] ? tr(labels[update.state]) : '';
			if (update.state === 'error')
				status = tr(updateErrors[update.error] || 'Could not reach the update service.');
			if (update.state === 'available')
				status = tr('Version %s is available').replace('%s', update.latest);

			var buttons = '<button type="button" class="keq-btn" data-act="check-update"' +
				(updatePending(update.state) || update.state === 'waiting' ? ' disabled' : '') + '>' + tr('Check for updates') + '</button>';
			if (update.state === 'available') {
				buttons = '<a class="keq-btn" href="https://github.com/Lemonochka/keqwrt/releases/tag/v' +
					encodeURIComponent(update.latest) + '" target="_blank" rel="noopener noreferrer">' + tr('What’s new') + '</a>' +
					'<button type="button" class="keq-btn keq-btn-pri" data-act="install-update">' + tr('Update') + '</button>' + buttons;
			} else if (update.state === 'done' || update.error === 'start_tunnel') {
				buttons = '<button type="button" class="keq-btn" data-act="reload-update">' + tr('Reload keqwrt') + '</button>';
			}
			return '<div class="keq-head"><span>' + tr('keqwrt update') + '</span></div>' +
				'<div class="keq-rows"><div class="keq-row" style="flex-wrap:wrap">' +
					'<div aria-live="polite">' + (current ? '<div>' + esc(current) + '</div>' : '') +
						(status ? '<small style="color:var(--muted)">' + esc(status) + '</small>' : '') + '</div>' +
					'<div style="display:flex;flex-wrap:wrap;gap:6px">' + buttons + '</div>' +
				'</div></div>';
		}

		function setUpdate(update) {
			vm.update = update;
			var section = bodyEl.querySelector('#keq-update');
			if (section) section.innerHTML = renderUpdate();
		}

		function watchUpdate(request, auto, failures) {
			request.then(function(update) {
				if (!update || !update.state) throw new Error('Empty update status');
				if (auto && (update.state === 'idle' ||
					(['current', 'available', 'error', 'done'].indexOf(update.state) !== -1 &&
						Date.now() / 1000 - update.checkedAt >= 1800))) {
					checkUpdate(update.current);
					return;
				}
				setUpdate(update);
				if (updatePending(update.state))
					setTimeout(function() { watchUpdate(callUpdateStatus(), false, 0); }, 1500);
			}).catch(function() {
				if ((vm.update.state === 'downloading' || vm.update.state === 'installing' ||
					vm.update.state === 'waiting') && failures < 20) {
					setUpdate({ state: 'waiting', current: vm.update.current });
					setTimeout(function() { watchUpdate(callUpdateStatus(), false, failures + 1); }, 1500);
				} else {
					setUpdate({ state: 'error', current: vm.update.current });
				}
			});
		}

		function checkUpdate(current) {
			setUpdate({ state: 'checking', current: current || vm.update.current });
			watchUpdate(callCheckUpdate(), false, 0);
		}

		function renderSettings() {
			var st = vm.data.state;
			var directLabel = st.dnsDirect === 'dhcp' ? tr('From ISP') : st.dnsDirect;
			return '<section class="keq-box" id="keq-update">' + renderUpdate() + '</section>' +
			'<section class="keq-box keq-rows">' +
				'<div class="keq-row">' +
					'<label for="keq-language">' + tr('Language') + '</label>' +
					'<select id="keq-language" class="keq-input">' +
						[['auto', tr('Same as OpenWrt')], ['en', 'English'], ['ru', 'Русский']].map(function(option) {
							return '<option value="' + option[0] + '"' + (option[0] === languageChoice ? ' selected' : '') + '>' + option[1] + '</option>';
						}).join('') +
					'</select>' +
				'</div>' +
			'</section>' +
			'<section class="keq-box">' +
				'<div class="keq-head"><span>DNS</span></div>' +
				'<div class="keq-rows">' +
					'<div class="keq-row">' +
						'<span>' + tr('Proxy DNS') + '</span>' +
						'<input id="keq-dns-proxy" type="text" value="' + esc(st.dnsProxy) + '" class="keq-input" style="width:240px" />' +
					'</div>' +
					'<div class="keq-row">' +
						'<span>' + tr('Direct DNS') + '</span>' +
						'<button type="button" data-act="open-dns" class="keq-btn">' + esc(directLabel) + ' ▾</button>' +
					'</div>' +
					'<div class="keq-row">' +
						'<span>' + tr('Intercept LAN DNS') + '</span>' +
						'<button type="button" data-act="set-bool" data-key="hijackDns" data-val="' + (!st.hijackDns) + '" class="keq-switch ' + (st.hijackDns ? 'on' : '') + '"></button>' +
					'</div>' +
				'</div>' +
			'</section>' +
			'<section class="keq-box">' +
				'<div class="keq-head"><span>' + tr('Tunnel') + '</span></div>' +
				'<div class="keq-rows">' +
					'<div class="keq-row">' +
						'<span>' + tr('Block traffic if the tunnel drops (Kill switch)') + '</span>' +
						'<button type="button" data-act="set-bool" data-key="killswitch" data-val="' + (!st.killswitch) + '" class="keq-switch ' + (st.killswitch ? 'on' : '') + '"></button>' +
					'</div>' +
					'<div class="keq-row">' +
						'<span>' + tr('Route IPv6') + '</span>' +
						'<button type="button" data-act="set-bool" data-key="ipv6" data-val="' + (!st.ipv6) + '" class="keq-switch ' + (st.ipv6 && !vm.routerIPv6Off ? 'on' : '') + '"' + (vm.routerIPv6Off ? ' disabled' : '') + '></button>' +
					'</div>' +
					'<div class="keq-row">' +
						'<div><div>' + tr('Disable IPv6 on the router') + '</div>' +
							'<small style="color:var(--muted)">' + tr(vm.routerIPv6Off ? 'The network reconnects when IPv6 is restored.' : 'Use IPv4 to access LuCI before disabling IPv6.') + '</small></div>' +
						'<button type="button" role="switch" aria-label="' + esc(tr('Disable IPv6 on the router')) + '" aria-checked="' + vm.routerIPv6Off + '" data-act="router-ipv6" class="keq-switch ' + (vm.routerIPv6Off ? 'on' : '') + '"></button>' +
					'</div>' +
				'</div>' +
			'</section>' +
			'<section class="keq-box">' +
				'<div class="keq-head"><span>' + tr('Backup') + '</span></div>' +
				'<div class="keq-rows"><div class="keq-row" style="flex-wrap:wrap">' +
					'<small style="color:var(--muted)">' + esc(tr('For password-protected .keqwrt files, use For router in keqdroid and open LuCI over HTTPS. Router JSON backups are not encrypted.')) + '</small>' +
					'<div style="display:flex;flex-wrap:wrap;gap:6px">' +
						'<button type="button" data-act="export-backup" class="keq-btn">' + ICONS.download + '<span>' + tr('Download backup') + '</span></button>' +
						'<button type="button" data-act="pick-backup-file" class="keq-btn keq-btn-pri">' + ICONS.upload + '<span>' + tr('Import / from keqdroid') + '</span></button>' +
					'</div>' +
				'</div></div>' +
			'</section>' +
			'<section class="keq-box">' +
				'<div class="keq-head">' +
					'<span>' + tr('System log') + '</span>' +
					'<span class="keq-mono" style="font-weight:400;font-size:12px">xray-lite ' + esc(vm.data.coreVersion || '') + '</span>' +
				'</div>' +
				'<div style="padding:12px;display:flex;flex-direction:column;gap:10px">' +
					'<pre id="keq-log-pre" class="keq-mono" style="margin:0;padding:10px;border-radius:4px;background:var(--ctrl);border:1px solid var(--border);color:var(--muted);font-size:12px;overflow-x:auto;max-height:260px">' + esc(vm.logsText == null ? tr('Loading…') : serverLabel(vm.logsText)) + '</pre>' +
					'<div style="display:flex;justify-content:flex-end;gap:8px">' +
						'<button type="button" data-act="refresh-logs" class="keq-btn">' + ICONS.refresh + '<span>' + tr('Refresh') + '</span></button>' +
						'<button type="button" data-act="copy-logs" class="keq-btn">' + tr('Copy log') + '</button>' +
					'</div>' +
				'</div>' +
			'</section>';
		}

		function openModal(title, innerHtml, wide) {
			modalHost.innerHTML =
				'<div class="keq-modal-bg" data-act="modal-bg">' +
					'<div class="keq-box' + (wide ? ' keq-hwid-modal"' : '" style="width:100%;max-width:440px"') + '>' +
						'<div class="keq-head" style="color:var(--txt);font-size:13.5px">' +
							'<span>' + esc(title) + '</span>' +
							'<button type="button" data-act="close-modal" class="keq-ibtn">' + ICONS.close + '</button>' +
						'</div>' +
						'<div class="keq-modal-body"' + (wide ? '' : ' style="padding:14px"') + '>' + innerHtml + '</div>' +
					'</div>' +
				'</div>';
		}

		function closeModal() {
			vm.routerFile = null;
			vm.routeDraft = null;
			vm.subDraft = null;
			vm.devDraft = null;
			vm.backupDraft = null;
			modalHost.innerHTML = '';
		}

		function renderHwidFields(identity, hidden) {
			identity = identity || {};
			var mode = identity.mode || 'auto';
			var routerHwid = vm.data.state.routerHwid;
			return '<fieldset id="keq-hwid-fields" aria-label="HWID"' + (hidden ? ' hidden' : '') + '>' +
				'<legend>' + tr('Subscription HWID') + '</legend>' +
				'<div class="keq-hwid-options">' +
				[['auto', tr('Router HWID')], ['custom', tr('Custom HWID')], ['off', tr('Do not send')]].map(function(option) {
					return '<div class="keq-hwid-option"><label><input type="radio" name="keq-hwid-mode" value="' + option[0] + '"' +
						(mode === option[0] ? ' checked' : '') + '> ' + option[1] + '</label>' +
						(option[0] === 'auto' ? '<small class="keq-mono" style="display:block;color:var(--muted);overflow-wrap:anywhere">' +
							esc(routerHwid || tr('Created automatically')) + '</small>' : '') +
						(option[0] === 'custom' ? '<div id="keq-hwid-custom"' + (mode === 'custom' ? '' : ' hidden') + '>' +
							'<input type="text" id="keq-hwid-value" class="keq-input" style="width:100%" value="' + esc(identity.value || '') + '"' +
							' aria-label="' + esc(tr('Custom HWID')) + '" spellcheck="false" autocapitalize="off" autocomplete="off"></div>' : '') +
						'</div>';
				}).join('') +
				'</div>' +
				'<div id="keq-hwid-model-group"' + (mode === 'off' ? ' hidden' : '') + '>' +
					'<label for="keq-hwid-model">' + tr('Router model') + '</label>' +
					'<input type="text" id="keq-hwid-model" class="keq-input" style="width:100%" value="' + esc(identity.model || '') + '"' +
						' placeholder="' + esc(tr('Optional')) + '" autocomplete="off">' +
				'</div>' +
				'</fieldset>' +
				'<div id="keq-sub-error" role="alert" style="color:var(--red);font-size:12.5px;overflow-wrap:anywhere"></div>';
		}

		function readHwidFields() {
			return {
				mode: modalHost.querySelector('input[name="keq-hwid-mode"]:checked').value,
				value: modalHost.querySelector('#keq-hwid-value').value.trim(),
				model: modalHost.querySelector('#keq-hwid-model').value.trim()
			};
		}

		function isSubscriptionLink(text) {
			var lines = text.split('\n').map(function(line) { return line.trim(); }).filter(function(line) {
				return line && line.charAt(0) !== '#';
			});
			return lines.length === 1 && /^https?:\/\//.test(lines[0]);
		}

		function submitSubscription(request, button) {
			var errorEl = modalHost.querySelector('#keq-sub-error');
			var fields = modalHost.querySelector('#keq-hwid-fields');
			var area = modalHost.querySelector('#keq-add-area');
			var label = button.textContent;
			if (errorEl) errorEl.textContent = '';
			button.disabled = true;
			button.textContent = tr('Loading…');
			if (fields) fields.disabled = true;
			if (area) area.disabled = true;
			runRpc(request, errorEl).then(function(res) {
				if (res && res.state && modalHost.contains(button)) {
					closeModal();
					return;
				}
				if (fields) fields.disabled = false;
				if (area) area.disabled = false;
				button.disabled = false;
				button.textContent = label;
			});
		}

		function openSubModal(sub) {
			vm.subDraft = {
				id: sub.id,
				name: sub.name || '',
				autoUpdate: sub.autoUpdate || 'provider',
				hwid: sub.hwid || { mode: 'auto', value: '', model: '' }
			};
			renderSubModal();
		}

		function renderSubModal() {
			var d = vm.subDraft;
			if (!d) return;
			openModal(tr('Subscription'),
				'<div class="keq-hwid-form">' +
					'<div>' +
						'<label class="keq-field-lbl" for="keq-sub-name">' + tr('Name') + '</label>' +
						'<input id="keq-sub-name" type="text" class="keq-input" style="width:100%" value="' + esc(d.name) + '" placeholder="' + esc(tr('Leave empty to use provider title')) + '" />' +
					'</div>' +
					'<div>' +
						'<span class="keq-field-lbl">' + tr('Auto-update') + '</span>' +
						'<div class="keq-seg">' +
							[['provider', tr('From provider')], ['6h', tr('Every 6h')], ['24h', tr('Daily')], ['off', tr('Off')]].map(function(opt) {
								var cur = d.autoUpdate || 'provider';
								return '<button type="button" data-act="sub-autoupd" data-val="' + opt[0] + '" class="' + (cur === opt[0] ? 'on' : '') + '">' + opt[1] + '</button>';
							}).join('') +
						'</div>' +
					'</div>' +
					renderHwidFields(d.hwid, false) +
					'<div class="keq-hwid-actions">' +
						'<button type="button" data-act="close-modal" class="keq-btn">' + tr('Cancel') + '</button>' +
						'<button type="button" data-act="save-sub" class="keq-btn keq-btn-pri">' + tr('Save') + '</button>' +
					'</div>' +
				'</div>', true
			);
		}

		function parseTargetTokenSet(raw) {
			var out = [];
			String(raw || '').split(/[,\n;]/).forEach(function(p) {
				var t = p.trim();
				if (t) out.push(t);
			});
			return out;
		}

		function openRouteModal(route) {
			var srvs = allServers();
			var defSrvId = (route && route.serverId) || (srvs[0] ? srvs[0].id : '');
			vm.routeDraft = route ? {
				id: route.id,
				isNew: false,
				kind: route.kind || 'rule',
				presetId: route.presetId || '',
				name: route.name || '',
				whoMode: (route.devices && route.devices.length) ? 'selected' : 'all',
				devices: (route.devices || []).slice(),
				allTraffic: !!route.allTraffic,
				target: route.target || '',
				network: route.network || 'any',
				ports: route.ports || '',
				out: route.out || 'proxy',
				serverId: defSrvId,
				on: route.on !== false
			} : {
				id: '',
				isNew: true,
				kind: 'rule',
				presetId: '',
				name: '',
				whoMode: 'all',
				devices: [],
				allTraffic: false,
				target: '',
				network: 'any',
				ports: '',
				out: 'proxy',
				serverId: defSrvId,
				on: true
			};
			renderRouteModal();
		}

		function syncRouteDraftInputs() {
			if (!vm.routeDraft) return;
			var nameEl = modalHost.querySelector('#keq-rt-name');
			if (nameEl) vm.routeDraft.name = nameEl.value;
			var targetEl = modalHost.querySelector('#keq-rt-target');
			if (targetEl) vm.routeDraft.target = targetEl.value;
			var portsEl = modalHost.querySelector('#keq-rt-ports');
			if (portsEl) vm.routeDraft.ports = portsEl.value;
		}

		function renderRouteModal() {
			var d = vm.routeDraft;
			if (!d) return;
			var isPreset = d.kind === 'preset';
			var devs = vm.data.devices || [];
			var srvs = allServers();
			var tokensLower = parseTargetTokenSet(d.target).map(function(t) { return t.toLowerCase(); });

			var PRESET_NAMES = {
				ads: tr('Ads and trackers'),
				ru: tr('Russian websites'),
				refilter: tr('Blocked in Russia (Re-filter)'),
				ir: tr('Iranian websites'),
				whitelist: tr('Russian whitelists'),
				geoblock: tr('RU geoblock')
			};

			var whoHtml =
				'<div>' +
					'<span class="keq-field-lbl">' + tr('Who') + '</span>' +
					'<div class="keq-seg keq-seg-full">' +
						[['all', tr('All devices')], ['selected', tr('Selected devices')]].map(function(m) {
							return '<button type="button" data-act="rt-who" data-val="' + m[0] + '" class="' + (d.whoMode === m[0] ? 'on' : '') + '">' + m[1] + '</button>';
						}).join('') +
					'</div>' +
					(d.whoMode === 'selected' ? (
						'<div style="display:flex;flex-wrap:wrap;gap:6px;padding-top:8px">' +
							(devs.length ? devs.map(function(dev) {
								var key = String(dev.id || '').toLowerCase();
								var sel = d.devices.some(function(x) { return String(x).toLowerCase() === key; });
								return '<button type="button" data-act="rt-dev" data-id="' + esc(dev.id) + '" class="keq-chip ' + (sel ? 'on' : '') + '">' +
									(ICONS[dev.icon] || ICONS.phone) +
									'<span>' + esc(dev.name) + '</span>' +
								'</button>';
							}).join('') : '<small style="color:var(--muted)">' + tr('No active DHCP leases') + '</small>') +
						'</div>'
					) : '') +
				'</div>';

			var whatHtml = isPreset ? (
				'<div>' +
					'<span class="keq-field-lbl">' + tr('What') + '</span>' +
					'<div class="keq-row" style="padding:8px 10px;border:1px solid var(--border);border-radius:4px;background:var(--row)">' +
						'<span style="font-weight:500">' + esc(PRESET_NAMES[d.presetId] || d.name) + '</span>' +
						'<span style="font-size:12px;color:var(--muted);margin-left:8px">· ' + tr('Built-in preset') + '</span>' +
					'</div>' +
				'</div>'
			) : (
				'<div>' +
					'<span class="keq-field-lbl">' + tr('What') + '</span>' +
					'<div class="keq-seg keq-seg-full"' + (!d.allTraffic ? ' style="margin-bottom:8px"' : '') + '>' +
						[['sites', tr('Sites and categories')], ['all', tr('All traffic')]].map(function(m) {
							var on = (m[0] === 'all') === d.allTraffic;
							return '<button type="button" data-act="rt-what" data-val="' + m[0] + '" class="' + (on ? 'on' : '') + '">' + m[1] + '</button>';
						}).join('') +
					'</div>' +
					(!d.allTraffic ? (
						'<div style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:8px">' +
							ROUTE_CHIPS.map(function(ch) {
								var on = parseTargetTokenSet(ch[0]).every(function(t) { return tokensLower.indexOf(t) >= 0; });
								return '<button type="button" data-act="rt-chip" data-tok="' + esc(ch[0]) + '" data-label="' + esc(tr(ch[1])) + '" class="keq-chip ' + (on ? 'on' : '') + '">' + esc(tr(ch[1])) + '</button>';
							}).join('') +
						'</div>' +
						'<textarea id="keq-rt-target" rows="2" class="keq-input keq-mono" style="width:100%;height:auto;padding:7px 10px;font-size:12.5px" placeholder="youtube.com, cat:ai, 1.2.3.0/24">' + esc(d.target) + '</textarea>'
					) : '') +
				'</div>'
			);

			var protoPortsHtml =
				'<div>' +
					'<span class="keq-field-lbl">' + tr('Protocol and ports') + '</span>' +
					'<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">' +
						'<div class="keq-seg">' +
							[['any', tr('Any')], ['tcp', 'TCP'], ['udp', 'UDP']].map(function(n) {
								var cur = d.network || 'any';
								return '<button type="button" data-act="rt-net" data-val="' + n[0] + '" class="' + (cur === n[0] ? 'on' : '') + '">' + n[1] + '</button>';
							}).join('') +
						'</div>' +
						'<input id="keq-rt-ports" type="text" value="' + esc(d.ports) + '" placeholder="' + esc(tr('Ports (e.g. 443, 50000-65535)')) + '" class="keq-input keq-mono" style="flex:1;min-width:170px;height:28px;font-size:12.5px" />' +
					'</div>' +
				'</div>';

			var outOpts = [['proxy', tr('Proxy')]];
			if (srvs.length > 0 || d.serverId) outOpts.push(['server', tr('Another server')]);
			outOpts.push(['direct', tr('Direct')], ['block', tr('Block')]);

			var destHtml =
				'<div>' +
					'<span class="keq-field-lbl">' + tr('Destination') + '</span>' +
					'<div class="keq-seg keq-seg-full">' +
						outOpts.map(function(o) {
							return '<button type="button" data-act="rt-out" data-val="' + o[0] + '" class="' + (d.out === o[0] ? 'on' : '') + '">' + o[1] + '</button>';
						}).join('') +
					'</div>' +
					(d.out === 'server' && !findServer(d.serverId) ? missingServerWarning(d.serverId, !d.on) : '') +
					(d.out === 'server' && srvs.length ? (
						'<div class="keq-srv-grid" style="padding:8px 0 0;max-height:190px;overflow-y:auto">' +
							srvs.map(function(s) {
								var sel = s.id === d.serverId;
								return '<button type="button" data-act="rt-srv" data-id="' + esc(s.id) + '" class="keq-srv-card ' + (sel ? 'sel ' : '') + (s.dead ? 'dead' : '') + '" style="padding:6px 10px">' +
									flagHtml(s.flag, true) +
									'<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12.5px;font-weight:' + (sel ? '600' : '400') + '">' + esc(s.name) + '</span>' +
									'<span class="keq-mono" style="font-size:11.5px;color:' + pingColor(s.ping) + '">' + (s.ping != null ? s.ping + ' ' + tr('ms') : '') + '</span>' +
								'</button>';
							}).join('') +
						'</div>'
					) : '') +
				'</div>';

			openModal(d.isNew ? tr('New route') : tr('Edit route'),
				'<div class="keq-hwid-form">' +
					(!isPreset ? (
						'<div>' +
							'<label class="keq-field-lbl" for="keq-rt-name">' + tr('Name') + '</label>' +
							'<input id="keq-rt-name" type="text" class="keq-input" style="width:100%" value="' + esc(d.name) + '" placeholder="' + esc(tr('Optional')) + '" />' +
						'</div>'
					) : '') +
					whoHtml +
					whatHtml +
					protoPortsHtml +
					destHtml +
					'<div id="keq-modal-error" role="alert" style="color:var(--red);font-size:12.5px;overflow-wrap:anywhere"></div>' +
					'<div class="keq-hwid-actions">' +
						(!d.isNew && !isPreset ? '<button type="button" data-act="del-route-modal" class="keq-btn keq-btn-stop" style="margin-right:auto">' + tr('Delete') + '</button>' : '') +
						'<button type="button" data-act="close-modal" class="keq-btn">' + tr('Cancel') + '</button>' +
						'<button type="button" data-act="save-route" class="keq-btn keq-btn-pri">' + tr('Save') + '</button>' +
					'</div>' +
				'</div>', true
			);
		}

		function openDeviceModal(dev) {
			vm.devDraft = dev ? {
				id: dev.id,
				isNew: false,
				custom: !!(dev.custom || dev.static),
				manual: !!dev.static,
				name: dev.name || '',
				ip: dev.ip || '',
				mac: dev.mac || '',
				icon: dev.icon || 'phone'
			} : {
				id: '',
				isNew: true,
				custom: false,
				manual: true,
				name: '',
				ip: '',
				mac: '',
				icon: 'phone'
			};
			renderDeviceModal();
		}

		function syncDevDraftInputs() {
			if (!vm.devDraft) return;
			var n = modalHost.querySelector('#keq-dev-name');
			var ip = modalHost.querySelector('#keq-dev-ip');
			var mac = modalHost.querySelector('#keq-dev-mac');
			if (n) vm.devDraft.name = n.value;
			if (ip) vm.devDraft.ip = ip.value;
			if (mac) vm.devDraft.mac = mac.value;
		}

		function renderDeviceModal() {
			var d = vm.devDraft;
			if (!d) return;
			var icons = [
				['phone', tr('Phone')],
				['laptop', tr('Computer')],
				['tv', tr('TV')],
				['game', tr('Console')],
				['nas', tr('NAS')]
			];
			openModal(d.isNew ? tr('Add device') : tr('Edit device'),
				'<div class="keq-hwid-form">' +
					'<div>' +
						'<label class="keq-field-lbl" for="keq-dev-name">' + tr('Device name') + '</label>' +
						'<input id="keq-dev-name" type="text" class="keq-input" style="width:100%" value="' + esc(d.name) + '" placeholder="PS5, NAS, LG TV…" />' +
					'</div>' +
					'<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">' +
						'<div>' +
							'<label class="keq-field-lbl" for="keq-dev-ip">' + tr('IPv4 address') + '</label>' +
							'<input id="keq-dev-ip" type="text" class="keq-input keq-mono" style="width:100%" value="' + esc(d.ip) + '" placeholder="192.168.1.50" />' +
						'</div>' +
						'<div>' +
							'<label class="keq-field-lbl" for="keq-dev-mac">' + tr('MAC address (optional)') + '</label>' +
							'<input id="keq-dev-mac" type="text" class="keq-input keq-mono" style="width:100%" value="' + esc(d.mac) + '" placeholder="AA:BB:CC:11:22:33" />' +
						'</div>' +
					'</div>' +
					'<div>' +
						'<span class="keq-field-lbl">' + tr('Icon') + '</span>' +
						'<div style="display:flex;flex-wrap:wrap;gap:6px">' +
							icons.map(function(ic) {
								return '<button type="button" data-act="dev-icon" data-val="' + ic[0] + '" class="keq-chip ' + (d.icon === ic[0] ? 'on' : '') + '">' +
									ICONS[ic[0]] + '<span>' + ic[1] + '</span>' +
								'</button>';
							}).join('') +
						'</div>' +
					'</div>' +
					'<div id="keq-modal-error" role="alert" style="color:var(--red);font-size:12.5px;overflow-wrap:anywhere"></div>' +
					'<div class="keq-hwid-actions">' +
						(!d.isNew && d.custom ? '<button type="button" data-act="del-dev-modal" class="keq-btn keq-btn-stop" style="margin-right:auto">' + (d.manual ? tr('Delete') : tr('Reset')) + '</button>' : '') +
						'<button type="button" data-act="close-modal" class="keq-btn">' + tr('Cancel') + '</button>' +
						'<button type="button" data-act="save-dev" class="keq-btn keq-btn-pri">' + tr('Save') + '</button>' +
					'</div>' +
				'</div>', true
			);
		}

		function openDevServerPickerModal(dev) {
			var srvs = allServers();
			var missing = dev.mode === 'server' && !findServer(dev.serverId);
			if (!srvs.length && !missing) {
				ui.addNotification(null, E('p', tr('Add a subscription or server first')), 'warning');
				return;
			}
			openModal(dev.name + ' → ' + tr('Select server'),
				(missing ? missingServerWarning(dev.serverId) : '') +
				'<div class="keq-srv-grid" style="padding:2px 0;max-height:320px;overflow-y:auto">' +
					srvs.map(function(s) {
						var sel = dev.mode === 'server' && dev.serverId === s.id;
						return '<button type="button" data-act="set-dev-srv" data-dev="' + esc(dev.id) + '" data-srv="' + esc(s.id) + '" class="keq-srv-card ' + (sel ? 'sel ' : '') + (s.dead ? 'dead' : '') + '">' +
							flagHtml(s.flag) +
							'<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:' + (sel ? '600' : '400') + '">' + esc(s.name) + '</span>' +
							'<span class="keq-mono" style="font-size:12px;color:' + pingColor(s.ping) + '">' + (s.ping != null ? s.ping + ' ' + tr('ms') : 'N/A') + '</span>' +
						'</button>';
					}).join('') +
				'</div>', true
			);
		}

		function renderBackupModal() {
			var b = vm.backupDraft;
			if (!b) return;
			var s = b.summary;
			var srcTitle = s.format === 'keqdroid' ? tr('keqdroid backup') : tr('keqwrt backup');
			openModal(tr('Import backup'),
				'<div class="keq-hwid-form">' +
					'<div class="keq-box keq-rows" style="font-size:13px">' +
						'<div class="keq-row"><span style="color:var(--muted)">' + esc(b.filename) + '</span><span class="keq-tag" style="color:var(--pri);font-family:inherit">' + esc(srcTitle) + '</span></div>' +
						'<div class="keq-row"><span style="color:var(--muted)">' + tr('Subscriptions') + '</span><strong>' + Number(s.subsCount || 0) + '</strong></div>' +
						'<div class="keq-row"><span style="color:var(--muted)">' + tr('Servers') + '</span><strong>' + Number(s.serversCount || 0) + '</strong></div>' +
						'<div class="keq-row"><span style="color:var(--muted)">' + tr('Routes') + '</span><strong>' + Number(s.routesCount || 0) + '</strong></div>' +
						(s.skippedCount > 0 ? '<div class="keq-row"><span>' + tr('Skipped') + '</span><strong>' + Number(s.skippedCount) + '</strong></div>' : '') +
					'</div>' +
					'<div class="keq-hwid-options">' +
						[['merge', tr('Add to current (skip duplicates)')], ['replace', tr('Replace router subscriptions and routes')]].map(function(opt) {
							return '<div class="keq-hwid-option"><label><input type="radio" name="keq-bk-mode" value="' + opt[0] + '"' + (b.mode === opt[0] ? ' checked' : '') + '> ' + opt[1] + '</label></div>';
						}).join('') +
					'</div>' +
					'<div id="keq-modal-error" role="alert" style="color:var(--red);font-size:12.5px;overflow-wrap:anywhere"></div>' +
					'<div class="keq-hwid-actions">' +
						'<button type="button" data-act="close-modal" class="keq-btn">' + tr('Cancel') + '</button>' +
						'<button type="button" data-act="confirm-import-backup" class="keq-btn keq-btn-pri">' + tr('Import') + '</button>' +
					'</div>' +
				'</div>', true
			);
		}

		function checkBackupReply(reply, complete) {
			if (!reply || reply.ok === false || !complete)
				throw new Error((reply && reply.error) || tr('The router returned an incomplete backup response.'));
		}

		function uploadBackupBytes(b64) {
			var CHUNK = 24576; // multiple of 4 base64 chars (18 KiB binary per ubus frame)
			if (b64.length <= CHUNK) {
				return Promise.resolve({ data: b64, staged: false });
			}
			var idx = 0;
			function next(first) {
				var slice = b64.slice(idx, idx + CHUNK);
				idx += CHUNK;
				return callStageBackup(slice, first).then(function(res) {
					checkBackupReply(res, res && res.ok === true);
					if (idx < b64.length) return next(false);
					return { data: '', staged: true };
				});
			}
			return next(true);
		}

		function previewBackup(name, buffer) {
			var b64 = arrayBufferToBase64(buffer);
			vm.busy = true;
			root.classList.add('keq-busy');
			uploadBackupBytes(b64).then(function(transport) {
				return callInspectBackup(transport.data, transport.staged).then(function(summary) {
					vm.busy = false;
					root.classList.remove('keq-busy');
					checkBackupReply(summary, summary && (summary.format === 'keqwrt' || summary.format === 'keqdroid'));
					vm.backupDraft = {
						filename: name,
						data: transport.data,
						staged: transport.staged,
						summary: summary,
						mode: 'merge'
					};
					renderBackupModal();
				});
			}).catch(function(err) {
				vm.busy = false;
				root.classList.remove('keq-busy');
				var rawMsg = (err && err.message) ? err.message : String(err);
				ui.addNotification(null, E('p', i18n.error(language, rawMsg)), 'danger');
			});
		}

		function unlockRouterFile() {
			var file = vm.routerFile;
			if (!file || file.pending) return;
			var input = modalHost.querySelector('#keq-router-password');
			var error = modalHost.querySelector('#keq-modal-error');
			error.textContent = '';
			var password = new TextEncoder().encode(input.value);
			input.value = '';
			file.pending = true;
			input.disabled = true;
			var header = file.bytes.slice(0, 20);
			var subtle = window.crypto.subtle;
			subtle.importKey('raw', password, 'PBKDF2', false, ['deriveKey']).then(function(base) {
				return subtle.deriveKey({
					name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt: header.slice(4)
				}, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
			}).then(function(key) {
				return subtle.decrypt({
					name: 'AES-GCM', iv: file.bytes.slice(20, 32), additionalData: header
				}, key, file.bytes.subarray(32));
			}).then(function(plain) {
				if (vm.routerFile !== file) return;
				if (JSON.parse(new TextDecoder().decode(plain)).format !== 'keqdis_backup')
					throw new Error();
				closeModal();
				previewBackup(file.name, plain);
			}).catch(function() {
				if (vm.routerFile !== file) return;
				file.pending = false;
				input.disabled = false;
				error.textContent = tr('Wrong password or damaged router file.');
				input.focus();
			});
			password.fill(0);
		}

		fileInput.addEventListener('change', function() {
			var f = fileInput.files && fileInput.files[0];
			fileInput.value = '';
			if (!f || vm.busy) return;
			var reader = new FileReader();
			reader.onload = function() {
				var bytes = new Uint8Array(reader.result);
				var router = bytes[0] === 75 && bytes[1] === 81 && bytes[2] === 82 && bytes[3] === 49;
				if (!router && !/\.keqwrt$/i.test(f.name)) return previewBackup(f.name, reader.result);
				if (!router || bytes.length < 48 || bytes.length > (16 << 20) + 48) {
					ui.addNotification(null, E('p', tr('Invalid router file or file larger than 16 MiB.')), 'danger');
					return;
				}
				if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
					ui.addNotification(null, E('p', tr('Open LuCI over HTTPS to import a password-protected file.')), 'danger');
					return;
				}
				vm.routerFile = { name: f.name, bytes: bytes };
				openModal(tr('Import backup'),
					'<label>' + tr('File password') +
					'<input class="keq-input" type="password" id="keq-router-password" autocomplete="off"></label>' +
					'<p id="keq-modal-error" role="alert"></p>' +
					'<div class="keq-hwid-actions"><button type="button" class="keq-btn" data-act="close-modal">' +
					tr('Cancel') + '</button><button type="button" class="keq-btn keq-btn-pri" data-act="unlock-router">' +
					tr('Open file') + '</button></div>');
				var input = modalHost.querySelector('#keq-router-password');
				input.onkeydown = function(ev) {
					if (ev.key === 'Enter') { ev.preventDefault(); unlockRouterFile(); }
				};
				input.focus();
			};
			reader.readAsArrayBuffer(f);
		});

		function renderAll() {
			var focused = document.activeElement;
			var focusState = null;
			if (focused && focused.id && bodyEl.contains(focused) && focused.tagName === 'INPUT') {
				focusState = {
					id: focused.id,
					val: focused.value,
					s: focused.selectionStart,
					e: focused.selectionEnd
				};
			}

			renderTabs();
			if (vm.tab === 'servers') bodyEl.innerHTML = renderServers();
			else if (vm.tab === 'routing') bodyEl.innerHTML = renderRouting();
			else if (vm.tab === 'devices') bodyEl.innerHTML = renderDevices();
			else if (vm.tab === 'conns') bodyEl.innerHTML = renderConns();
			else bodyEl.innerHTML = renderSettings();

			if (focusState) {
				var restored = bodyEl.querySelector('[id="' + focusState.id.replace(/"/g, '') + '"]');
				if (restored) {
					restored.value = focusState.val;
					try {
						restored.focus();
						if (focusState.s != null) restored.setSelectionRange(focusState.s, focusState.e);
					} catch (_) {}
				}
			}

			var ruleIn = bodyEl.querySelector('#keq-rule-in');
			if (ruleIn) {
				ruleIn.addEventListener('input', function() {
					vm.ruleQuery = ruleIn.value;
					clearTimeout(vm.checkTimer);
					var q = vm.ruleQuery.trim();
					if (!q) {
						vm.ruleHint = null;
						var h = bodyEl.querySelector('#keq-rule-hint');
						if (h) h.style.display = 'none';
						return;
					}
					vm.checkTimer = setTimeout(function() {
						callCheckDomain(q).then(function(r) {
							vm.ruleHint = (r && r.rule) ? r : null;
							var h = bodyEl.querySelector('#keq-rule-hint');
							if (h) {
								if (vm.ruleHint) {
									var hi = renderVerdictHint(vm.ruleHint.verdict);
									h.style.display = '';
									h.innerHTML = tr('Already covered by') + ' <span class="keq-mono">' + esc(serverLabel(vm.ruleHint.rule)) + '</span> → <strong style="color:' + hi[1] + '">' + esc(hi[0]) + '</strong>';
								} else {
									h.style.display = 'none';
								}
							}
						});
					}, 180);
				});
				ruleIn.addEventListener('keydown', function(ev) {
					if (ev.key === 'Enter' && vm.ruleQuery.trim()) {
						var t = vm.ruleQuery.trim();
						vm.ruleQuery = '';
						vm.ruleHint = null;
						runRpc(callAddRule(t, vm.ruleOut));
					}
				});
			}

			var connIn = bodyEl.querySelector('#keq-conn-in');
			if (connIn) {
				connIn.addEventListener('input', function() {
					vm.connFilter = connIn.value;
					patchConnsList(bodyEl.querySelector('#keq-conns-list'));
				});
			}

			var dnsIn = bodyEl.querySelector('#keq-dns-proxy');
			if (dnsIn) {
				var commitDns = function() {
					var v = dnsIn.value.trim() || 'https://1.1.1.1/dns-query';
					dnsIn.value = v;
					if (v !== vm.data.state.dnsProxy) {
						var st = vm.data.state;
						runRpc(callSetSettings(v, st.dnsDirect, st.hijackDns, st.killswitch, st.ipv6));
					}
				};
				dnsIn.addEventListener('blur', commitDns);
				dnsIn.addEventListener('keydown', function(ev) {
					if (ev.key === 'Enter') dnsIn.blur();
				});
			}
		}

		root.addEventListener('change', function(ev) {
			if (ev.target.name === 'keq-hwid-mode') {
				var custom = modalHost.querySelector('#keq-hwid-custom');
				custom.hidden = ev.target.value !== 'custom';
				modalHost.querySelector('#keq-hwid-model-group').hidden = ev.target.value === 'off';
				if (!custom.hidden) modalHost.querySelector('#keq-hwid-value').focus();
				return;
			}
			if (ev.target.name === 'keq-bk-mode' && vm.backupDraft) {
				vm.backupDraft.mode = ev.target.value;
				return;
			}
			if (ev.target.id !== 'keq-language') return;
			runRpc(callSetLanguage(ev.target.value).then(function(res) {
				if (res && res.ok) {
					languageChoice = res.language;
					language = i18n.language(languageChoice, systemLanguage);
					root.setAttribute('lang', language);
				}
				return res;
			})).then(function() {
				var select = bodyEl.querySelector('#keq-language');
				if (select) select.focus();
			});
		});

		root.addEventListener('input', function(ev) {
			if (ev.target.id === 'keq-add-area') {
				modalHost.querySelector('#keq-hwid-fields').hidden = !isSubscriptionLink(ev.target.value);
				return;
			}
			var subSearchId = ev.target.getAttribute('data-sub-search');
			if (subSearchId) {
				vm.subSearch[subSearchId] = ev.target.value;
				renderAll();
			}
		});

		root.addEventListener('click', function(ev) {
			var tabBtn = ev.target.closest('[data-tab]');
			if (tabBtn) {
				var previousTab = vm.tab;
				vm.tab = tabBtn.getAttribute('data-tab');
				renderAll();
				if (vm.tab === 'conns') {
					callConnections().then(function(r) {
						if (r && r.connections) {
							vm.conns = r.connections;
							patchConnsList(bodyEl.querySelector('#keq-conns-list'));
						}
					});
				} else if (vm.tab === 'settings') {
					if (!vm.updateLoaded || (previousTab !== 'settings' && !updatePending(vm.update.state) &&
						vm.update.state !== 'waiting' && Date.now() / 1000 - (vm.update.checkedAt || 0) >= 1800)) {
						vm.updateLoaded = true;
						setUpdate({ state: 'checking', current: vm.update.current });
						watchUpdate(callUpdateStatus(), true, 0);
					}
					callLogs().then(function(r) {
						if (r && r.logs) {
							vm.logsText = r.logs;
							var pre = bodyEl.querySelector('#keq-log-pre');
							if (pre) pre.textContent = serverLabel(vm.logsText);
						}
					});
				}
				return;
			}

			var actEl = ev.target.closest('[data-act]');
			if (!actEl) return;
			var act = actEl.getAttribute('data-act');
			if (act === 'unlock-router') {
				unlockRouterFile();
				return;
			}
			if (act === 'check-update') {
				if (!updatePending(vm.update.state) && vm.update.state !== 'waiting') checkUpdate();
				return;
			}
			if (act === 'install-update' && vm.update.state === 'available') {
				var latest = vm.update.latest;
				setUpdate({ state: 'downloading', current: vm.update.current });
				watchUpdate(callInstallUpdate(latest), false, 0);
				return;
			}
			if (act === 'reload-update') {
				window.location.reload();
				return;
			}

			if (act === 'modal-bg' && ev.target !== actEl) return;
			if (act === 'close-modal' || act === 'modal-bg') {
				if (vm.backupDraft && vm.backupDraft.staged && !vm.busy) {
					callStageBackup('', true).catch(function(err) {
						ui.addNotification(null, E('p', i18n.error(language, String(err))), 'danger');
					});
				}
				closeModal();
				return;
			}

			if (act === 'toggle-exit-ip') {
				if (vm.showExitIp) {
					hideExitIpReveal();
					return;
				}
				var liveNow = vm.data.live || {};
				if (liveNow.exitIp) {
					startExitIpReveal();
					return;
				}
				callProbeExitIp(true).then(function(r) {
					if (r && r.exitIp) {
						if (!vm.data.live) vm.data.live = {};
						vm.data.live.exitIp = r.exitIp;
						if (r.exitCountry) vm.data.live.exitCountry = r.exitCountry;
						startExitIpReveal();
					}
				});
				return;
			}
			if (act === 'copy-exit-ip') {
				var ipToCopy = (vm.data.live && vm.data.live.exitIp) || '';
				if (ipToCopy) {
					copyTextFallback(ipToCopy).then(function() {
						hideExitIpReveal();
						ui.addNotification(null, E('p', tr('Copied') + ': ' + ipToCopy), 'info');
					});
				}
				return;
			}

			if (act === 'toggle-filter') {
				var fSubId = actEl.getAttribute('data-id');
				vm.folded[fSubId] = false;
				vm.filterOpen[fSubId] = !vm.filterOpen[fSubId];
				renderAll();
				if (vm.filterOpen[fSubId]) {
					var sIn = bodyEl.querySelector('[data-sub-search="' + fSubId.replace(/"/g, '') + '"]');
					if (sIn) sIn.focus();
				}
				return;
			}
			if (act === 'sort-sub') {
				var sSubId = actEl.getAttribute('data-id');
				vm.subSort[sSubId] = actEl.getAttribute('data-sort') || 'order';
				renderAll();
				return;
			}

			if (act === 'open-add') {
				openModal(tr('Add'),
					'<div class="keq-hwid-form">' +
						'<div style="font-size:12px;color:var(--muted)">' + tr('Enter one link per line, a subscription, or a full config') + '</div>' +
						'<textarea id="keq-add-area" rows="4" class="keq-input" style="width:100%;height:auto;padding:8px 10px" placeholder="https://…"></textarea>' +
						renderHwidFields(null, true) +
						'<div class="keq-hwid-actions">' +
							'<button type="button" data-act="close-modal" class="keq-btn">' + tr('Cancel') + '</button>' +
							'<button type="button" data-act="submit-add" class="keq-btn keq-btn-pri">' + tr('Add') + '</button>' +
						'</div>' +
					'</div>', true
				);
				return;
			}
			if (act === 'submit-add') {
				if (vm.busy) return;
				var area = modalHost.querySelector('#keq-add-area');
				var txt = area ? area.value.trim() : '';
				if (!txt) return;
				if (isSubscriptionLink(txt)) {
					var addHwid = readHwidFields();
					submitSubscription(callAddInput(txt, addHwid.mode, addHwid.value, addHwid.model), actEl);
				} else {
					closeModal();
					runRpc(callAddInput(txt, '', '', ''));
				}
				return;
			}

			if (act === 'edit-sub') {
				var subId = actEl.getAttribute('data-id');
				var sub = (vm.data.state.subs || []).find(function(item) { return item.id === subId; });
				if (!sub || !sub.url) return;
				openSubModal(sub);
				return;
			}
			if (act === 'sub-autoupd' && vm.subDraft) {
				var nameIn = modalHost.querySelector('#keq-sub-name');
				if (nameIn) vm.subDraft.name = nameIn.value;
				vm.subDraft.hwid = readHwidFields();
				vm.subDraft.autoUpdate = actEl.getAttribute('data-val');
				renderSubModal();
				return;
			}
			if (act === 'save-sub' && vm.subDraft) {
				if (vm.busy) return;
				var subNameEl = modalHost.querySelector('#keq-sub-name');
				var subName = subNameEl ? subNameEl.value.trim() : '';
				var editHwid = readHwidFields();
				submitSubscription(
					callSaveSub(vm.subDraft.id, subName, vm.subDraft.autoUpdate, editHwid.mode, editHwid.value, editHwid.model),
					actEl
				);
				return;
			}

			if (act === 'open-route-modal') {
				openRouteModal(null);
				return;
			}
			if (act === 'edit-route') {
				var rid = actEl.getAttribute('data-id');
				var foundRt = (vm.data.state.routes || []).find(function(r) { return r.id === rid; });
				if (foundRt) openRouteModal(foundRt);
				return;
			}
			if (act === 'rt-who' && vm.routeDraft) {
				syncRouteDraftInputs();
				vm.routeDraft.whoMode = actEl.getAttribute('data-val');
				if (vm.routeDraft.whoMode === 'all') vm.routeDraft.devices = [];
				renderRouteModal();
				return;
			}
			if (act === 'rt-dev' && vm.routeDraft) {
				syncRouteDraftInputs();
				var dKey = actEl.getAttribute('data-id');
				var idxDev = vm.routeDraft.devices.findIndex(function(x) { return String(x).toLowerCase() === String(dKey).toLowerCase(); });
				if (idxDev >= 0) vm.routeDraft.devices.splice(idxDev, 1);
				else vm.routeDraft.devices.push(dKey);
				renderRouteModal();
				return;
			}
			if (act === 'rt-what' && vm.routeDraft) {
				syncRouteDraftInputs();
				vm.routeDraft.allTraffic = actEl.getAttribute('data-val') === 'all';
				renderRouteModal();
				return;
			}
			if (act === 'rt-chip' && vm.routeDraft) {
				syncRouteDraftInputs();
				var chipTokens = parseTargetTokenSet(actEl.getAttribute('data-tok'));
				var chipLabel = actEl.getAttribute('data-label') || '';
				var curTokens = parseTargetTokenSet(vm.routeDraft.target);
				var lower = curTokens.map(function(t) { return t.toLowerCase(); });
				var missing = chipTokens.filter(function(t) { return lower.indexOf(t) < 0; });
				if (!missing.length) {
					curTokens = curTokens.filter(function(t) { return chipTokens.indexOf(t.toLowerCase()) < 0; });
					if (vm.routeDraft.name === chipLabel && curTokens.length === 0) vm.routeDraft.name = '';
				} else {
					if (!vm.routeDraft.name.trim() && !curTokens.length) vm.routeDraft.name = chipLabel;
					curTokens = curTokens.concat(missing);
				}
				vm.routeDraft.target = curTokens.join(', ');
				renderRouteModal();
				return;
			}
			if (act === 'rt-net' && vm.routeDraft) {
				syncRouteDraftInputs();
				vm.routeDraft.network = actEl.getAttribute('data-val');
				renderRouteModal();
				return;
			}
			if (act === 'rt-out' && vm.routeDraft) {
				syncRouteDraftInputs();
				vm.routeDraft.out = actEl.getAttribute('data-val');
				if (vm.routeDraft.out === 'server' && !vm.routeDraft.serverId) {
					var firstSrv = allServers()[0];
					if (firstSrv) vm.routeDraft.serverId = firstSrv.id;
				}
				renderRouteModal();
				return;
			}
			if (act === 'rt-srv' && vm.routeDraft) {
				syncRouteDraftInputs();
				vm.routeDraft.serverId = actEl.getAttribute('data-id');
				renderRouteModal();
				return;
			}
			if (act === 'save-route' && vm.routeDraft) {
				if (vm.busy) return;
				syncRouteDraftInputs();
				var rd = vm.routeDraft;
				var errBox = modalHost.querySelector('#keq-modal-error');
				if (errBox) errBox.textContent = '';
				// The RPC interprets an empty devices list as an unrestricted rule.
				if (rd.whoMode === 'selected' && !rd.devices.length) {
					if (errBox) errBox.textContent = tr('Select at least one device or choose "All devices".');
					return;
				}
				var devStr = rd.whoMode === 'selected' ? rd.devices.join(',') : '';
				var netVal = rd.network === 'any' ? '' : rd.network;
				actEl.disabled = true;
				runRpc(callSaveRoute(
					rd.id,
					rd.kind,
					rd.presetId,
					rd.name.trim(),
					devStr,
					rd.allTraffic,
					rd.target.trim(),
					netVal,
					rd.ports.trim(),
					rd.out,
					rd.out === 'server' ? rd.serverId : '',
					rd.on
				), errBox).then(function(res) {
					if (res && res.state) {
						closeModal();
					} else if (modalHost.contains(actEl)) {
						actEl.disabled = false;
					}
				});
				return;
			}
			if (act === 'del-route-modal' && vm.routeDraft && vm.routeDraft.id) {
				var delId = vm.routeDraft.id;
				closeModal();
				runRpc(callDelRule(delId));
				return;
			}

			if (act === 'open-dev-modal') {
				openDeviceModal(null);
				return;
			}
			if (act === 'edit-dev') {
				var edId = actEl.getAttribute('data-id');
				var foundDev = (vm.data.devices || []).find(function(d) { return d.id === edId; });
				if (foundDev) openDeviceModal(foundDev);
				return;
			}
			if (act === 'dev-icon' && vm.devDraft) {
				syncDevDraftInputs();
				vm.devDraft.icon = actEl.getAttribute('data-val');
				renderDeviceModal();
				return;
			}
			if (act === 'save-dev' && vm.devDraft) {
				if (vm.busy) return;
				syncDevDraftInputs();
				var dd = vm.devDraft;
				var devErr = modalHost.querySelector('#keq-modal-error');
				if (devErr) devErr.textContent = '';
				actEl.disabled = true;
				runRpc(callSaveDevice(dd.id, dd.name.trim(), dd.ip.trim(), dd.mac.trim(), dd.icon, dd.manual), devErr).then(function(res) {
					if (res && res.state) closeModal();
					else if (modalHost.contains(actEl)) actEl.disabled = false;
				});
				return;
			}
			if (act === 'del-dev-modal' && vm.devDraft && vm.devDraft.id) {
				var rmDevId = vm.devDraft.id;
				closeModal();
				runRpc(callDelDevice(rmDevId));
				return;
			}
			if (act === 'pick-dev-srv') {
				var pDevId = actEl.getAttribute('data-id');
				var pDev = (vm.data.devices || []).find(function(d) { return d.id === pDevId; });
				if (pDev) openDevServerPickerModal(pDev);
				return;
			}
			if (act === 'set-dev-srv') {
				var targetDevId = actEl.getAttribute('data-dev');
				var targetSrvId = actEl.getAttribute('data-srv');
				closeModal();
				runRpc(callSetDevice(targetDevId, 'server', targetSrvId));
				return;
			}

			if (act === 'export-backup') {
				callExportBackup().then(function(res) {
					checkBackupReply(res, res && typeof res.content === 'string' && res.content.trim());
					var blob = new Blob([res.content], { type: 'application/json;charset=utf-8' });
					var url = URL.createObjectURL(blob);
					var a = document.createElement('a');
					a.href = url;
					a.download = res.filename || 'keqwrt-backup.json';
					document.body.appendChild(a);
					a.click();
					document.body.removeChild(a);
					setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
				}).catch(function(err) {
					var rawMsg = (err && err.message) ? err.message : String(err);
					ui.addNotification(null, E('p', i18n.error(language, rawMsg)), 'danger');
				});
				return;
			}
			if (act === 'pick-backup-file') {
				fileInput.click();
				return;
			}
			if (act === 'confirm-import-backup' && vm.backupDraft) {
				if (vm.busy) return;
				var bk = vm.backupDraft;
				var bkErr = modalHost.querySelector('#keq-modal-error');
				if (bkErr) bkErr.textContent = '';
				actEl.disabled = true;
				actEl.textContent = tr('Loading…');
				vm.busy = true;
				root.classList.add('keq-busy');
				callImportBackup(bk.data, bk.staged, bk.mode).then(function(res) {
					vm.busy = false;
					root.classList.remove('keq-busy');
					checkBackupReply(res, res && res.view && res.view.state);
					vm.data = res.view;
					vm.pinging = !!res.view.pinging;
					if (res.view.pingRev != null) vm.pingRev = res.view.pingRev;
					closeModal();
					renderAll();
					ui.addNotification(null, E('p', tr('Backup imported')), 'info');
				}).catch(function(err) {
					vm.busy = false;
					root.classList.remove('keq-busy');
					var rawMsg = (err && err.message) ? err.message : String(err);
					if (bkErr) bkErr.textContent = i18n.error(language, rawMsg);
					actEl.disabled = false;
					actEl.textContent = tr('Import');
				});
				return;
			}

			if (act === 'toggle-vpn') {
				hideExitIpReveal();
				runRpc(callToggleVpn(!vm.data.state.vpnOn));
				return;
			}
			if (act === 'fold') {
				var fid = actEl.getAttribute('data-id');
				vm.folded[fid] = !vm.folded[fid];
				renderAll();
				return;
			}
			if (act === 'toggle-auto') {
				var asub = actEl.getAttribute('data-id');
				runRpc(callSetAuto(asub, vm.data.state.autoSubId !== asub));
				return;
			}
			if (act === 'ping-sub') {
				runRpc(callPingServers(actEl.getAttribute('data-id'), true));
				return;
			}
			if (act === 'refresh-sub') {
				runRpc(callRefreshSub(actEl.getAttribute('data-id')));
				return;
			}
			if (act === 'del-sub') {
				runRpc(callDelSub(actEl.getAttribute('data-id')));
				return;
			}
			if (act === 'del-srv') {
				ev.stopPropagation();
				runRpc(callDelServer(actEl.getAttribute('data-id')));
				return;
			}
			if (act === 'pick-srv') {
				hideExitIpReveal();
				runRpc(callPickServer(actEl.getAttribute('data-id')));
				return;
			}
			if (act === 'final-out') {
				var curReflex = vm.data.state.dpiReflex !== false;
				runRpc(callSetRouting(actEl.getAttribute('data-val'), '', false, curReflex));
				return;
			}
			if (act === 'toggle-reflex') {
				actEl.classList.toggle('on');
				var nextReflex = actEl.getAttribute('data-on') === 'true';
				runRpc(callSetRouting(vm.data.state.finalOut, '', false, nextReflex));
				return;
			}
			if (act === 'toggle-route' || act === 'toggle-preset') {
				actEl.classList.toggle('on');
				runRpc(callToggleRoute(actEl.getAttribute('data-id'), actEl.getAttribute('data-on') === 'true'));
				return;
			}
			if (act === 'move-route') {
				runRpc(callMoveRoute(actEl.getAttribute('data-id'), actEl.getAttribute('data-dir'), ''));
				return;
			}
			if (act === 'rule-out') {
				vm.ruleOut = actEl.getAttribute('data-val');
				renderAll();
				return;
			}
			if (act === 'add-rule') {
				var rq = vm.ruleQuery.trim();
				if (!rq) return;
				vm.ruleQuery = '';
				vm.ruleHint = null;
				runRpc(callAddRule(rq, vm.ruleOut));
				return;
			}
			if (act === 'del-rule') {
				runRpc(callDelRule(actEl.getAttribute('data-id')));
				return;
			}
			if (act === 'dev-mode') {
				runRpc(callSetDevice(actEl.getAttribute('data-id'), actEl.getAttribute('data-mode'), ''));
				return;
			}
			if (act === 'conn-detail') {
				callConnDetail(actEl.getAttribute('data-id')).then(function(c) {
					if (!c || !c.target) return;
					var srv = curServer();
					var exitHtml;
					if (c.v === 'server' || c.v === 'proxy') {
						var eName = c.exitName || (srv ? srv.name : tr('Proxy'));
						var eFlag = c.exitFlag || (srv ? srv.flag : '');
						exitHtml = '<span style="display:inline-flex;align-items:center;gap:6px;font-weight:500">' + (eFlag ? flagHtml(eFlag, true) : '') + '<span>' + esc(eName) + '</span></span>';
					} else if (c.v === 'direct') {
						exitHtml = '<span style="font-weight:500;color:var(--green)">' + esc(tr('Direct')) + '</span>';
					} else {
						exitHtml = '<span style="font-weight:500;color:var(--red)">' + esc(tr('Blocked')) + '</span>';
					}
					openModal(c.target,
						'<div class="keq-box keq-rows" style="font-size:13px">' +
							'<div class="keq-row"><span style="color:var(--muted)">' + tr('Device') + '</span><span style="font-weight:500">' + esc(connDevice(c)) + '</span></div>' +
							'<div class="keq-row"><span style="color:var(--muted)">' + tr('Outbound') + '</span>' + exitHtml + '</div>' +
							'<div class="keq-row"><span style="color:var(--muted)">' + tr('Route') + '</span><span>' + esc(serverLabel(c.rule)) + '</span></div>' +
							'<div class="keq-row"><span style="color:var(--muted)">' + tr('Destination IP') + '</span><span class="keq-mono">' + esc(c.ip || '—') + '</span></div>' +
							'<div class="keq-row"><span style="color:var(--muted)">' + tr('Category') + '</span><span class="keq-mono" style="font-size:12px">' + esc(c.lists ? serverLabel(c.lists) : tr('Not in database')) + '</span></div>' +
							'<div class="keq-row"><span style="color:var(--muted)">' + tr('Traffic') + '</span><span class="keq-mono">↓ ' + fmtBytes(c.dl, false) + '  ↑ ' + fmtBytes(c.ul, false) + (c.cnt > 1 ? ' (×' + c.cnt + ')' : '') + '</span></div>' +
						'</div>'
					);
				});
				return;
			}
			if (act === 'open-dns') {
				var opts = [
					['dhcp', tr('From ISP')],
					['77.88.8.8', tr('77.88.8.8 (Yandex)')],
					['1.1.1.1', '1.1.1.1 (Cloudflare)'],
					['9.9.9.9', '9.9.9.9 (Quad9)']
				];
				openModal(tr('Direct DNS'),
					'<div class="keq-box keq-rows">' +
						opts.map(function(o) {
							var sel = vm.data.state.dnsDirect === o[0];
							return '<button type="button" data-act="pick-dns" data-val="' + esc(o[0]) + '" class="keq-row" style="width:100%;border:0;text-align:left;cursor:pointer;background:' + (sel ? 'var(--sel-bg)' : 'transparent') + ';color:var(--txt);font-weight:' + (sel ? '600' : '400') + '">' +
								'<span>' + esc(o[1]) + '</span>' +
								(sel ? '<span style="color:var(--pri)">' + ICONS.check + '</span>' : '') +
							'</button>';
						}).join('') +
					'</div>'
				);
				return;
			}
			if (act === 'pick-dns') {
				var dv = actEl.getAttribute('data-val');
				closeModal();
				var st1 = vm.data.state;
				runRpc(callSetSettings(st1.dnsProxy, dv, st1.hijackDns, st1.killswitch, st1.ipv6));
				return;
			}
			if (act === 'set-bool') {
				actEl.classList.toggle('on');
				var k = actEl.getAttribute('data-key');
				var b = actEl.getAttribute('data-val') === 'true';
				var st2 = vm.data.state;
				runRpc(callSetSettings(
					st2.dnsProxy,
					st2.dnsDirect,
					k === 'hijackDns' ? b : st2.hijackDns,
					k === 'killswitch' ? b : st2.killswitch,
					k === 'ipv6' ? b : st2.ipv6
				));
				return;
			}
			if (act === 'router-ipv6') {
				runRpc(callSetRouterIPv6(!vm.routerIPv6Off).then(function(res) {
					if (res && typeof res.disabled === 'boolean') vm.routerIPv6Off = res.disabled;
					return res;
				}));
				return;
			}
			if (act === 'refresh-logs') {
				callLogs().then(function(r) {
					if (r && r.logs) {
						vm.logsText = r.logs;
						var pre = bodyEl.querySelector('#keq-log-pre');
						if (pre) pre.textContent = serverLabel(vm.logsText);
					}
				});
				return;
			}
			if (act === 'copy-logs') {
				copyTextFallback(serverLabel(vm.logsText || '')).then(function() {
					actEl.textContent = tr('Copied');
					setTimeout(function() { actEl.textContent = tr('Copy log'); }, 1400);
				});
			}
		});

		var dragState = { id: '', sec: '' };

		function clearDropHints() {
			root.querySelectorAll('.keq-rrow.drop-above, .keq-rrow.drop-below, .keq-rrow.dragging').forEach(function(el) {
				el.classList.remove('drop-above', 'drop-below', 'dragging');
			});
		}

		root.addEventListener('dragstart', function(ev) {
			var row = ev.target.closest('.keq-rrow[draggable="true"]');
			if (!row) return;
			if (ev.target.closest('button:not(.keq-rclick)')) {
				ev.preventDefault();
				return;
			}
			dragState.id = row.getAttribute('data-route-id') || '';
			dragState.sec = row.getAttribute('data-route-sec') || '';
			row.classList.add('dragging');
			if (ev.dataTransfer) {
				ev.dataTransfer.effectAllowed = 'move';
				try { ev.dataTransfer.setData('text/plain', dragState.id); } catch (_) {}
			}
		});

		root.addEventListener('dragover', function(ev) {
			if (!dragState.id) return;
			var row = ev.target.closest('.keq-rrow[data-route-sec="' + dragState.sec + '"]');
			if (!row) return;
			ev.preventDefault();
			var rid = row.getAttribute('data-route-id');
			root.querySelectorAll('.keq-rrow.drop-above, .keq-rrow.drop-below').forEach(function(el) {
				el.classList.remove('drop-above', 'drop-below');
			});
			if (rid === dragState.id) return;
			var rect = row.getBoundingClientRect();
			if (ev.clientY < rect.top + rect.height / 2) {
				row.classList.add('drop-above');
			} else {
				row.classList.add('drop-below');
			}
		});

		root.addEventListener('drop', function(ev) {
			if (!dragState.id) return;
			var row = ev.target.closest('.keq-rrow[data-route-sec="' + dragState.sec + '"]');
			var srcId = dragState.id;
			var sec = dragState.sec;
			dragState.id = '';
			dragState.sec = '';
			if (!row) {
				clearDropHints();
				return;
			}
			ev.preventDefault();
			var targetId = row.getAttribute('data-route-id');
			var rect = row.getBoundingClientRect();
			var below = ev.clientY >= rect.top + rect.height / 2;
			clearDropHints();
			if (!targetId || targetId === srcId) return;

			var beforeId = targetId;
			if (below) {
				var rows = Array.prototype.slice.call(root.querySelectorAll('.keq-rrow[data-route-sec="' + sec + '"]'));
				var idx = rows.indexOf(row);
				beforeId = (idx >= 0 && idx + 1 < rows.length) ? rows[idx + 1].getAttribute('data-route-id') : '__end__';
			}
			if (beforeId === srcId) return;
			runRpc(callMoveRoute(srcId, '', beforeId));
		});

		root.addEventListener('dragend', function() {
			dragState.id = '';
			dragState.sec = '';
			clearDropHints();
		});

		renderAll();

		function subscriptionsUpdatedAt() {
			return (vm.data.state.subs || []).reduce(function(latest, sub) {
				return Math.max(latest, sub.updatedAt || 0);
			}, 0);
		}

		var pinTick = 0;
		poll.add(function() {
			if (vm.busy || vm.update.state === 'installing' || vm.update.state === 'waiting') return Promise.resolve();
			if (vm.tab === 'conns') {
				return callConnections().then(function(r) {
					if (r && r.connections) {
						vm.conns = r.connections;
						if (r.live) vm.data.live = r.live;
						patchConnsList(bodyEl.querySelector('#keq-conns-list'));
					}
				});
			}
			if (vm.tab === 'routing' || vm.tab === 'devices') {
				var snapshot = vm.data;
				var pins = vm.tab === 'routing'
					? (snapshot.state.routes || []).some(function(r) { return r.out === 'server'; })
					: (snapshot.devices || []).some(function(d) { return d.mode === 'server'; });
				if (!pins || !subscriptionsUpdatedAt() || ++pinTick % 5 || modalHost.innerHTML || dragState.id) return Promise.resolve();
				return callPollStatus().then(function(r) {
					if (!r || r.subsUpdatedAt == null || r.subsUpdatedAt === subscriptionsUpdatedAt()) return;
					return callGetOverview().then(function(full) {
						if (full && full.state && vm.data === snapshot && !vm.busy && !modalHost.innerHTML && !dragState.id) {
							vm.data = full;
							vm.ruleHint = null;
							renderAll();
						}
					});
				});
			}
			if (vm.tab === 'servers') {
				var isIdle = !vm.data.state.vpnOn && !(vm.data.live && vm.data.live.running) && !vm.pinging;
				if (isIdle) {
					vm.idleTick = (vm.idleTick + 1) % 3;
					if (vm.idleTick !== 0) return Promise.resolve();
				} else {
					vm.idleTick = 0;
				}
				return callPollStatus().then(function(r) {
					if (!r || !r.live) return;
					var prevLive = vm.data.live || {};
					var wasRunning = !!prevLive.running;
					var prevExitCC = prevLive.exitCountry || '';
					var wasPinging = vm.pinging;
					vm.data.live = r.live;
					vm.pinging = !!r.pinging;
					var srvChanged = r.serverId && r.serverId !== vm.data.state.serverId;
					var autoChanged = (r.autoSubId || '') !== (vm.data.state.autoSubId || '');
					var pingUpdated = r.pingRev != null && r.pingRev !== vm.pingRev;
					if (srvChanged) hideExitIpReveal();
					if (srvChanged || autoChanged || pingUpdated || (r.subsUpdatedAt != null && r.subsUpdatedAt !== subscriptionsUpdatedAt())) {
						return callGetOverview().then(function(full) {
							if (full && full.state) {
								vm.data = full;
								vm.pinging = !!full.pinging;
								if (full.pingRev != null) vm.pingRev = full.pingRev;
								renderAll();
							}
						});
					}
					if (wasRunning !== !!r.live.running || vm.data.state.vpnOn !== r.vpnOn || wasPinging !== vm.pinging || prevExitCC !== (r.live.exitCountry || '')) {
						vm.data.state.vpnOn = r.vpnOn;
						renderAll();
						return;
					}
					var upEl = bodyEl.querySelector('#keq-uptime');
					if (upEl) upEl.textContent = fmtUptime(r.live.uptime);
					var ratesEl = bodyEl.querySelector('#keq-rates');
					if (ratesEl) {
						ratesEl.innerHTML =
							'<span>RX <strong style="color:var(--txt)">' + fmtBytes(r.live.rxBps, true) + '</strong></span>' +
							'<span>TX <strong style="color:var(--txt)">' + fmtBytes(r.live.txBps, true) + '</strong></span>' +
							'<span class="keq-hide-sm">Σ ' + fmtBytes((r.live.rxTotal || 0) + (r.live.txTotal || 0), false) + '</span>';
					}
				});
			}
			return Promise.resolve();
		}, 2);

		var wrap = E('div');
		wrap.appendChild(styleEl);
		wrap.appendChild(root);
		return wrap;
	}
});
