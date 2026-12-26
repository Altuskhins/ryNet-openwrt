'use strict';
'require view';
'require uci';
'require ui';
'require poll';
'require rynet.api as api';

var DNS_PRESETS = [
	{ id: '', label: 'Авто (системный)' },
	{ id: '1.1.1.1 1.0.0.1', label: 'Cloudflare' },
	{ id: 'https://cloudflare-dns.com/dns-query', label: 'Cloudflare DoH' },
	{ id: '8.8.8.8 8.8.4.4', label: 'Google' },
	{ id: 'https://dns.google/dns-query', label: 'Google DoH' },
	{ id: 'https://dns.quad9.net/dns-query', label: 'Quad9 DoH' },
	{ id: 'https://dns.adguard-dns.com/dns-query', label: 'AdGuard DoH' },
	{ id: '__custom__', label: 'Свой…' }
];

var FRAG_PRESETS = [
	{ id: 'light', title: 'Лёгкая', desc: '100-200 байт · 10-20 мс — почти без задержки', len: '100-200', iv: '10-20' },
	{ id: 'medium', title: 'Средняя', desc: '30-60 байт · 10-30 мс — если лёгкую режут', len: '30-60', iv: '10-30' },
	{ id: 'strong', title: 'Сильная', desc: '5-20 байт · 20-50 мс — мелкие куски', len: '5-20', iv: '20-50' },
	{ id: 'custom', title: 'Своя', desc: 'Задать длину и паузу вручную', len: '', iv: '' }
];

var TRANSPORT_CHOICES = ['REALITY', 'VLESS', 'XHTTP', 'Hysteria2', 'Trojan', 'VMess', 'Shadowsocks'];

function makeToggle(checked, onChange) {
	var chk = E('input', { 'type': 'checkbox', 'checked': checked ? '' : null });
	chk.addEventListener('change', function() { if (onChange) onChange(chk.checked); });
	return {
		chk: chk,
		el: E('label', { 'class': 'rynet-toggle' }, [chk, E('span', { 'class': 'rynet-toggle-track' })])
	};
}

function makeSettingRow(title, desc, control) {
	return E('div', { 'class': 'rynet-setting-row' }, [
		E('div', { 'class': 'rynet-setting-info' }, [
			E('div', { 'class': 'rynet-setting-title' }, title),
			desc ? E('div', { 'class': 'rynet-setting-desc' }, desc) : null
		].filter(Boolean)),
		control
	]);
}

function makeSegmented(items, initial, onPick) {
	var current = String(initial);
	var btns = {};
	var wrap = E('div', { 'class': 'rynet-seg' });
	function sync() {
		Object.keys(btns).forEach(function(k) {
			btns[k].className = 'rynet-seg-btn' + (k === current ? ' is-active' : '');
		});
	}
	items.forEach(function(it) {
		var val = String(it.value);
		var b = E('button', {
			'type': 'button',
			'class': 'rynet-seg-btn',
			'click': function() {
				current = val;
				sync();
				if (onPick) onPick(val);
			}
		}, it.label);
		btns[val] = b;
		wrap.appendChild(b);
	});
	sync();
	return {
		el: wrap,
		get: function() { return current; },
		set: function(v) { current = String(v); sync(); }
	};
}

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			uci.load('rynet'),
			api.listServers(''),
			api.listSubs(),
			api.getLogs('decisions', 100),
			api.getLogs('logs', 120)
		]);
	},

	render: function(data) {
		var servers = (data[1] && data[1].servers) || [];
		var subs = (data[2] && data[2].subs) || [];
		var decList = (data[3] && data[3].decisions) || [];
		var sysList = (data[4] && data[4].logs) || [];
		var g = function(k, d) { var v = uci.get('rynet', 'main', k); return (v === null || v === undefined || v === '') ? d : v; };

		// ── Shared state controls ──
		var curCustomDns = g('custom_dns', '');
		var matchedDnsPreset = DNS_PRESETS.some(function(p) { return p.id !== '__custom__' && p.id === curCustomDns; }) ? curCustomDns : '__custom__';
		var customDnsIn = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': curCustomDns,
			'placeholder': '1.1.1.1 8.8.8.8 или https://dns.google/dns-query или tls://1.1.1.1'
		});
		var customDnsWrap = E('div', { 'class': 'rynet-field', 'style': 'margin-top:8px;' + (matchedDnsPreset === '__custom__' ? '' : 'display:none') }, [
			E('label', {}, 'Свои адреса DNS (через пробел: IP, tls://, https://)'),
			customDnsIn
		]);
		var dnsSeg = makeSegmented(DNS_PRESETS.map(function(p) { return { value: p.id, label: p.label }; }), matchedDnsPreset, function(v) {
			if (v === '__custom__') {
				customDnsWrap.style.display = '';
				customDnsIn.focus();
			} else {
				customDnsWrap.style.display = 'none';
				customDnsIn.value = v;
			}
		});

		var rawSrvDns = g('server_dns', 'auto');
		var isPresetSrvDns = (rawSrvDns === 'auto' || rawSrvDns === 'cloudflare' || rawSrvDns === 'google' || rawSrvDns === 'system');
		var srvDnsCustomIn = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': isPresetSrvDns ? '' : rawSrvDns.replace(/^custom:/, ''),
			'placeholder': '9.9.9.9, https://dns.quad9.net/dns-query, tls://1.1.1.1'
		});
		var srvDnsCustomWrap = E('div', { 'class': 'rynet-field', 'style': 'margin-top:8px;' + (isPresetSrvDns ? 'display:none' : '') }, [
			E('label', {}, 'Свой Bootstrap DNS для резолва хостов VPN-серверов'),
			srvDnsCustomIn
		]);
		var srvDnsSeg = makeSegmented([
			{ value: 'auto', label: 'Авто' },
			{ value: 'cloudflare', label: 'Cloudflare DoH' },
			{ value: 'google', label: 'Google DoH' },
			{ value: 'system', label: 'Системный' },
			{ value: 'custom', label: 'Свой…' }
		], isPresetSrvDns ? rawSrvDns : 'custom', function(v) {
			srvDnsCustomWrap.style.display = (v === 'custom') ? '' : 'none';
		});

		// Chain (multi-hop)
		var curChainVal = g('chain_sub', '') ? (g('chain_sub', '') + '::' + g('chain_server', '')) : '';
		var chainSel = E('select', { 'class': 'cbi-input-select' },
			api.buildServerOptions(servers, curChainVal, '— Выберите входной сервер —')
		);
		var chainBody = E('div', { 'style': 'padding:0 16px 14px;' + (curChainVal ? '' : 'display:none') }, [
			E('div', { 'class': 'rynet-field' }, [
				E('label', {}, 'Входной сервер (трафик пойдёт: Роутер → Входной → Основной → Интернет)'),
				chainSel
			]),
			E('div', { 'class': 'rynet-note', 'style': 'margin-top:4px' }, 'Hysteria2 не может быть выходным сервером цепочки (UDP).')
		]);
		var chainTgl = makeToggle(!!curChainVal, function(on) {
			chainBody.style.display = on ? '' : 'none';
			if (!on) chainSel.value = '';
		});

		// Fragmentation with ryNet desktop presets
		var fragLenIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('fragment_length', '100-200') });
		var fragIntIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('fragment_interval', '10-20') });
		var curFragPreset = 'custom';
		FRAG_PRESETS.forEach(function(p) {
			if (p.id !== 'custom' && p.len === fragLenIn.value.trim() && p.iv === fragIntIn.value.trim()) {
				curFragPreset = p.id;
			}
		});
		var fragCards = {};
		var fragCustomWrap = E('div', { 'class': 'rynet-row', 'style': 'margin-top:10px;' + (curFragPreset === 'custom' ? '' : 'display:none') }, [
			E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Длина кусков (байт, от-до)'), fragLenIn]),
			E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Пауза (мс, от-до)'), fragIntIn])
		]);
		function syncFragCards() {
			Object.keys(fragCards).forEach(function(id) {
				fragCards[id].className = 'rynet-preset-card' + (id === curFragPreset ? ' is-active' : '');
			});
			fragCustomWrap.style.display = (curFragPreset === 'custom') ? '' : 'none';
		}
		var fragGrid = E('div', { 'class': 'rynet-preset-grid' }, FRAG_PRESETS.map(function(p) {
			var card = E('div', {
				'class': 'rynet-preset-card',
				'click': function() {
					curFragPreset = p.id;
					if (p.id !== 'custom') {
						fragLenIn.value = p.len;
						fragIntIn.value = p.iv;
					}
					syncFragCards();
				}
			}, [E('strong', {}, p.title), E('span', {}, p.desc)]);
			fragCards[p.id] = card;
			return card;
		}));
		syncFragCards();
		var fragEnabled = g('fragment', '0') === '1';
		var fragBody = E('div', { 'style': 'padding:0 16px 14px;' + (fragEnabled ? '' : 'display:none') }, [fragGrid, fragCustomWrap]);
		var fragTgl = makeToggle(fragEnabled, function(on) { fragBody.style.display = on ? '' : 'none'; });

		var keepaliveTgl = makeToggle(g('keepalive', '0') === '1');
		var ipv4Tgl = makeToggle(g('ipv4_only', '0') === '1');
		var zapretTgl = makeToggle(g('bypass_zapret', '1') !== '0');

		// SOCKS5 / HTTP mixed proxy
		var socksOn = g('socks_enabled', '0') === '1';
		var socksListenIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('socks_listen', '127.0.0.1') });
		var socksPortIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('socks_port', '10808') });
		var socksBody = E('div', { 'style': 'padding:0 16px 14px;' + (socksOn ? '' : 'display:none') }, [
			E('div', { 'class': 'rynet-row' }, [
				E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Адрес прослушивания'), socksListenIn]),
				E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Порт'), socksPortIn])
			]),
			E('div', { 'class': 'rynet-presets', 'style': 'margin-top:4px' }, [
				E('button', { 'type': 'button', 'class': 'rynet-chip', 'click': function() { socksListenIn.value = '127.0.0.1'; } }, 'Только роутер (127.0.0.1)'),
				E('button', { 'type': 'button', 'class': 'rynet-chip', 'click': function() { socksListenIn.value = '0.0.0.0'; } }, 'Для всей LAN (0.0.0.0)')
			])
		]);
		var socksTgl = makeToggle(socksOn, function(on) { socksBody.style.display = on ? '' : 'none'; });

		// Advanced TPROXY fields
		var lanIfacesIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('lan_ifaces', 'br-lan') });
		var tpProxyIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('tproxy_proxy_port', '12345') });
		var tpRulesIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('tproxy_rules_port', '12346') });
		var routeTblIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('route_table', '105') });
		var fwOutIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('fwmark_outbound', '0x2d0') });

		// ── Category 2: Auto-Select & Ping ──
		var autoIntSeg = makeSegmented([
			{ value: '60', label: '1 мин' },
			{ value: '180', label: '3 мин' },
			{ value: '300', label: '5 мин' },
			{ value: '900', label: '15 мин' },
			{ value: '1800', label: '30 мин' },
			{ value: '0', label: 'Только при сбое' }
		], g('auto_interval_secs', '300'));

		var autoMarginSeg = makeSegmented([
			{ value: '25', label: '25 мс' },
			{ value: '50', label: '50 мс' },
			{ value: '100', label: '100 мс' }
		], g('auto_margin_ms', '30') === '30' ? '25' : g('auto_margin_ms', '25'));

		var selectedTransports = g('auto_transports', '').split(/[\s,]+/).filter(Boolean);
		var transportChips = E('div', { 'class': 'rynet-seg' });
		function renderTransportChips() {
			transportChips.innerHTML = '';
			TRANSPORT_CHOICES.forEach(function(tr) {
				var on = selectedTransports.indexOf(tr) !== -1;
				transportChips.appendChild(E('button', {
					'type': 'button',
					'class': 'rynet-seg-btn' + (on ? ' is-active' : ''),
					'click': function() {
						var idx = selectedTransports.indexOf(tr);
						if (idx !== -1) selectedTransports.splice(idx, 1);
						else selectedTransports.push(tr);
						renderTransportChips();
					}
				}, tr));
			});
		}
		renderTransportChips();

		var skippedSubs = g('auto_skip_subs', '').split(/[\s,]+/).filter(Boolean);
		var autoSubsChips = E('div', { 'class': 'rynet-seg' });
		function renderAutoSubChips() {
			autoSubsChips.innerHTML = '';
			if (subs.length === 0) {
				autoSubsChips.appendChild(E('span', { 'class': 'rynet-note' }, 'Подписки не добавлены'));
				return;
			}
			subs.forEach(function(s) {
				var included = skippedSubs.indexOf(s.id) === -1;
				autoSubsChips.appendChild(E('button', {
					'type': 'button',
					'class': 'rynet-seg-btn' + (included ? ' is-active' : ''),
					'click': function() {
						var idx = skippedSubs.indexOf(s.id);
						if (idx !== -1) skippedSubs.splice(idx, 1);
						else skippedSubs.push(s.id);
						renderAutoSubChips();
					}
				}, (included ? '✓ ' : '') + (s.name || s.id)));
			});
		}
		renderAutoSubChips();

		var rawSkipSrv = uci.get('rynet', 'main', 'auto_skip_servers');
		var autoSkipSrvTa = E('textarea', {
			'class': 'rynet-textarea',
			'style': 'min-height:90px',
			'placeholder': 'RU-1\nRussia\n[LTE]\n🇷🇺\nsub_id::Точное имя сервера'
		}, api.arrayToLines(Array.isArray(rawSkipSrv) ? rawSkipSrv : (rawSkipSrv ? [rawSkipSrv] : [])));
		function appendAutoSkipPattern(val) {
			var lines = api.linesToArray(autoSkipSrvTa.value);
			if (lines.indexOf(val) === -1) {
				lines.push(val);
				autoSkipSrvTa.value = lines.join('\n');
			}
		}
		var autoSkipPresets = E('div', { 'class': 'rynet-presets' }, [
			['+ RU-1', 'RU-1'],
			['+ Russia', 'Russia'],
			['+ 🇷🇺', '🇷🇺'],
			['+ [LTE]', '[LTE]'],
			['+ Best server', 'Best server']
		].map(function(p) {
			return E('button', {
				'type': 'button',
				'class': 'rynet-chip',
				'click': function() { appendAutoSkipPattern(p[1]); }
			}, p[0]);
		}));

		var pingModeSeg = makeSegmented([
			{ value: 'proxy', label: 'Прокси (HTTP 204)' },
			{ value: 'tcp', label: 'TCP-рукопожатие' },
			{ value: 'icmp', label: 'ICMP' }
		], g('ping_mode', 'proxy'));

		var pingUrlIn = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': g('ping_url', ''),
			'placeholder': 'http://www.gstatic.com/generate_204 (по умолчанию)'
		});

		var pingParSeg = makeSegmented([
			{ value: '4', label: '4' },
			{ value: '6', label: '6' },
			{ value: '8', label: '8' },
			{ value: '12', label: '12' },
			{ value: '16', label: '16' }
		], g('ping_parallel', '8'));

		var pingToSeg = makeSegmented([
			{ value: '2000', label: '2 с' },
			{ value: '3500', label: '3.5 с' },
			{ value: '5000', label: '5 с' },
			{ value: '8000', label: '8 с' }
		], g('ping_timeout_ms', '3500'));

		// ── Category 3: Subscriptions & Disguise ──
		var curSubClient = g('sub_client', 'rynet');
		var subHeadersTa = E('textarea', {
			'class': 'rynet-textarea',
			'style': 'min-height:85px',
			'placeholder': 'User-Agent: Happ/4.3.0\nX-Client: ryNet'
		}, g('sub_headers', ''));
		var subHeadersWrap = E('div', { 'class': 'rynet-field', 'style': 'margin-top:8px;' + (curSubClient === 'custom' ? '' : 'display:none') }, [
			E('label', {}, 'Свои HTTP-заголовки (по одному в строке: Ключ: Значение)'),
			subHeadersTa
		]);
		var subClientSeg = makeSegmented([
			{ value: 'rynet', label: 'ryNet (автоповтор Happ)' },
			{ value: 'happ', label: 'Happ' },
			{ value: 'custom', label: 'Своё…' }
		], curSubClient, function(v) {
			subHeadersWrap.style.display = (v === 'custom') ? '' : 'none';
		});
		var sendHwidTgl = makeToggle(g('send_hwid', '1') !== '0');
		var hwidIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('hwid', ''), 'placeholder': 'Автогенерация (уникальный ID роутера)' });

		// ── Category 4: Backup & Diagnostics ──
		var logLvlSeg = makeSegmented([
			{ value: 'info', label: 'info (обычный)' },
			{ value: 'debug', label: 'debug (подробный)' },
			{ value: 'warn', label: 'warn (только ошибки)' }
		], g('log_level', 'info'));

		var btnExport = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-action',
			'click': function() {
				api.exportConfig().then(function(r) {
					if (!r || !r.bundle) {
						ui.addNotification(null, E('p', (r && r.error) || 'Ошибка экспорта'), 'danger');
						return;
					}
					var blob = new Blob([JSON.stringify(r.bundle, null, 2)], { type: 'application/json' });
					var url = URL.createObjectURL(blob);
					var a = document.createElement('a');
					a.href = url;
					a.download = 'rynet-openwrt-backup.json';
					document.body.appendChild(a);
					a.click();
					document.body.removeChild(a);
					URL.revokeObjectURL(url);
					ui.addNotification(null, E('p', 'Резервная копия настроек сохранена'), 'info');
				});
			}
		}, 'Экспорт настроек (JSON)');

		var importFileIn = E('input', { 'type': 'file', 'accept': '.json', 'style': 'display:none' });
		importFileIn.addEventListener('change', function() {
			var f = importFileIn.files && importFileIn.files[0];
			if (!f) return;
			var rd = new FileReader();
			rd.onload = function() {
				try {
					var parsed = JSON.parse(rd.result);
					if (!confirm('Восстановить настройки, правила маршрутизации и политики устройств из файла?')) return;
					api.importConfig(parsed).then(function(r) {
						if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
						else {
							ui.addNotification(null, E('p', 'Настройки восстановлены. Обновляем страницу…'), 'info');
							window.setTimeout(function() { window.location.reload(); }, 800);
						}
					});
				} catch (e) {
					ui.addNotification(null, E('p', 'Некорректный JSON-файл: ' + e), 'danger');
				}
			};
			rd.readAsText(f);
		});
		var btnImport = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-neutral',
			'click': function() { importFileIn.click(); }
		}, 'Импорт из JSON');

		var btnInspect = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-neutral',
			'click': function() {
				api.inspectRouting().then(function(r) {
					ui.showModal('Эффективная конфигурация движка ryNet', [
						E('pre', { 'class': 'rynet-log-box' }, JSON.stringify(r, null, 2)),
						E('div', { 'class': 'rynet-savebar', 'style': 'margin-top:10px' }, [
							E('button', { 'class': 'btn cbi-button-neutral', 'click': ui.hideModal }, 'Закрыть')
						])
					]);
				});
			}
		}, 'Инспекция движка (Inspect)');

		// ── Category 5: Live Log viewer ──
		var logTab = 'decisions';
		var logPaused = false;
		var logFilter = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Фильтр (IP, домен, сервер, PROXY…)', 'style': 'max-width:260px' });
		var logBox = E('pre', { 'class': 'rynet-log-box', 'style': 'max-height:460px' }, '');

		function renderLogBox() {
			var q = (logFilter.value || '').trim().toLowerCase();
			var lines;
			if (logTab === 'decisions') {
				lines = decList.map(function(d) {
					return api.fmtTime(d.ts) + '  ' + (d.src || 'router').padEnd(15) + '  ' + (d.action || '').toUpperCase().padEnd(6) + '  ' + (d.protocol || d.network || '').toUpperCase().padEnd(5) + '  ' + (d.domain ? (d.domain + ' -> ' + d.dst) : d.dst) + (d.via ? ('  [' + d.via + ']') : '');
				});
			} else {
				lines = sysList.slice();
			}
			if (q) lines = lines.filter(function(l) { return l.toLowerCase().indexOf(q) !== -1; });
			logBox.textContent = lines.length ? lines.join('\n') : 'Журнал пуст.';
		}

		var btnTabDec = E('button', { 'type': 'button', 'class': 'btn cbi-button-action', 'click': function() { logTab = 'decisions'; btnTabDec.className = 'btn cbi-button-action'; btnTabSys.className = 'btn cbi-button-neutral'; renderLogBox(); } }, 'Решения маршрутизации');
		var btnTabSys = E('button', { 'type': 'button', 'class': 'btn cbi-button-neutral', 'click': function() { logTab = 'logs'; btnTabSys.className = 'btn cbi-button-action'; btnTabDec.className = 'btn cbi-button-neutral'; renderLogBox(); } }, 'Системный журнал');
		var btnPauseLog = E('button', { 'type': 'button', 'class': 'btn cbi-button-neutral', 'click': function() { logPaused = !logPaused; btnPauseLog.textContent = logPaused ? 'Продолжить' : 'Пауза'; } }, 'Пауза');
		var btnClearLog = E('button', { 'type': 'button', 'class': 'btn cbi-button-negative', 'click': function() { api.clearLogs().then(function() { decList = []; sysList = []; renderLogBox(); }); } }, 'Очистить');
		logFilter.addEventListener('input', renderLogBox);
		renderLogBox();

		poll.add(function() {
			if (logPaused) return;
			return Promise.all([api.getLogs('decisions', 100), api.getLogs('logs', 120)]).then(function(r) {
				decList = (r[0] && r[0].decisions) || [];
				sysList = (r[1] && r[1].logs) || [];
				renderLogBox();
			});
		}, 4);

		// ── Save handler ──
		var btnSave = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-apply',
			'click': function() {
				var chSub = '', chSrv = '';
				if (chainTgl.chk.checked && chainSel.value && chainSel.value.indexOf('::') !== -1) {
					var i = chainSel.value.indexOf('::');
					chSub = chainSel.value.slice(0, i);
					chSrv = chainSel.value.slice(i + 2);
				}
				var srvDnsVal = srvDnsSeg.get();
				if (srvDnsVal === 'custom') {
					var rawCustom = srvDnsCustomIn.value.trim();
					if (!rawCustom) {
						ui.addNotification(null, E('p', 'Укажите хотя бы один Bootstrap DNS (IP, tls:// или https://)'), 'danger');
						return;
					}
					srvDnsVal = 'custom:' + rawCustom;
				}
				btnSave.disabled = true;
				btnSave.textContent = 'Сохранение…';
				api.saveSettings({
					ipv4_only: ipv4Tgl.chk.checked ? '1' : '0',
					keepalive: keepaliveTgl.chk.checked ? '1' : '0',
					bypass_zapret: zapretTgl.chk.checked ? '1' : '0',
					fragment: fragTgl.chk.checked ? '1' : '0',
					fragment_length: fragLenIn.value.trim() || '100-200',
					fragment_interval: fragIntIn.value.trim() || '10-20',
					server_dns: srvDnsVal,
					custom_dns: customDnsIn.value.trim(),
					auto_interval_secs: autoIntSeg.get(),
					auto_margin_ms: autoMarginSeg.get(),
					auto_transports: selectedTransports.join(' '),
					auto_skip_subs: skippedSubs.join(' '),
					auto_skip_servers: api.linesToArray(autoSkipSrvTa.value),
					ping_mode: pingModeSeg.get(),
					ping_url: pingUrlIn.value.trim(),
					ping_timeout_ms: pingToSeg.get(),
					ping_parallel: pingParSeg.get(),
					socks_enabled: socksTgl.chk.checked ? '1' : '0',
					socks_listen: socksListenIn.value.trim() || '127.0.0.1',
					socks_port: socksPortIn.value || '10808',
					lan_ifaces: lanIfacesIn.value.trim() || 'br-lan',
					tproxy_proxy_port: tpProxyIn.value || '12345',
					tproxy_rules_port: tpRulesIn.value || '12346',
					route_table: routeTblIn.value || '105',
					fwmark_outbound: fwOutIn.value.trim() || '0x2d0',
					send_hwid: sendHwidTgl.chk.checked ? '1' : '0',
					hwid: hwidIn.value.trim(),
					sub_client: subClientSeg.get(),
					sub_headers: subHeadersTa.value,
					log_level: logLvlSeg.get(),
					chain_sub: chSub,
					chain_server: chSrv
				}).then(function(r) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else ui.addNotification(null, E('p', 'Настройки ryNet сохранены и применены'), 'info');
				}).catch(function(e) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Сохранить и применить');

		// ── Assemble categorized panes (matching ryNet desktop SettingsPage) ──
		var paneNetwork = E('div', { 'class': 'rynet-settings-pane' }, [
			E('div', { 'class': 'rynet-section-title' }, 'DNS'),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-field' }, [
					E('label', {}, 'DNS для трафика / движка (IP, DoH https://, DoT tls://)'),
					dnsSeg.el,
					customDnsWrap
				]),
				E('div', { 'class': 'rynet-field', 'style': 'margin-top:12px' }, [
					E('label', {}, 'DNS серверов (Bootstrap — резолв доменов самих VPN-серверов)'),
					srvDnsSeg.el,
					srvDnsCustomWrap
				])
			]),
			E('div', { 'class': 'rynet-section-title' }, 'Обход блокировок'),
			E('div', { 'class': 'rynet-group' }, [
				makeSettingRow('Цепочка серверов (Multi-hop)', 'Трафик идёт через два сервера: входной и выходной', chainTgl.el),
				chainBody,
				makeSettingRow('Фрагментация TLS ClientHello', 'Разбивает начальный TLS-пакет — помогает обойти DPI у части провайдеров (не применяется к REALITY)', fragTgl.el),
				fragBody,
				makeSettingRow('Hysteria2 Keepalive (15 с)', 'Поддерживает UDP/QUIC-соединение Hysteria2 активным за жёстким NAT', keepaliveTgl.el)
			]),
			E('div', { 'class': 'rynet-section-title' }, 'Сеть и прокси'),
			E('div', { 'class': 'rynet-group' }, [
				makeSettingRow('Обходить zapret2 для туннеля', 'Маркирует исходящие пакеты ядра SO_MARK 0x400002d0, чтобы zapret2 не трогал VPN', zapretTgl.el),
				makeSettingRow('Только IPv4', 'Отключает IPv6 для TPROXY и исходящих соединений', ipv4Tgl.el),
				makeSettingRow('Локальный SOCKS5 / HTTP прокси', 'Поднимает смешанный прокси-сервер прямо на роутере', socksTgl.el),
				socksBody
			]),
			E('details', { 'class': 'rynet-card' }, [
				E('summary', { 'class': 'rynet-card-title', 'style': 'cursor:pointer;margin-bottom:0' }, 'Дополнительно: порты TPROXY, интерфейсы и fwmark'),
				E('div', { 'class': 'rynet-row', 'style': 'margin-top:12px' }, [
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'LAN-интерфейсы'), lanIfacesIn]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Таблица маршрутов'), routeTblIn])
				]),
				E('div', { 'class': 'rynet-row' }, [
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'TPROXY Proxy порт'), tpProxyIn]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'TPROXY Rules порт'), tpRulesIn]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'SO_MARK база'), fwOutIn])
				])
			])
		]);

		var paneAuto = E('div', { 'class': 'rynet-settings-pane' }, [
			E('div', { 'class': 'rynet-section-title' }, 'Умный автовыбор сервера'),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-field' }, [
					E('label', {}, 'Интервал фоновой перепроверки лучшего сервера'),
					autoIntSeg.el
				]),
				E('div', { 'class': 'rynet-field', 'style': 'margin-top:12px' }, [
					E('label', {}, 'Переключать сервер, только если новый быстрее минимум на (защита от прыжков)'),
					autoMarginSeg.el
				]),
				E('div', { 'class': 'rynet-field', 'style': 'margin-top:12px' }, [
					E('label', {}, 'Предпочитать протокол / транспорт (если пусто — любой)'),
					transportChips
				]),
				E('div', { 'class': 'rynet-field', 'style': 'margin-top:12px' }, [
					E('label', {}, 'Какие подписки участвуют в режиме «Авто (все подписки)»'),
					autoSubsChips
				]),
				E('div', { 'class': 'rynet-field', 'style': 'margin-top:12px' }, [
					E('label', {}, 'Исключить серверы из автовыбора (по одному в строке: подстрока имени или sub_id::имя)'),
					autoSkipPresets,
					autoSkipSrvTa,
					E('div', { 'class': 'rynet-note', 'style': 'margin-top:4px' }, 'Серверы также можно исключать в 1 клик кнопкой «⊘ Авто» на вкладке «Подписки и серверы». Строки с # игнорируются.')
				])
			]),
			E('div', { 'class': 'rynet-section-title' }, 'Замер задержки (Пинг)'),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-field' }, [
					E('label', {}, 'Способ замера'),
					pingModeSeg.el
				]),
				E('div', { 'class': 'rynet-field', 'style': 'margin-top:12px' }, [
					E('label', {}, 'Адрес проверки (Test URL)'),
					pingUrlIn
				]),
				E('div', { 'class': 'rynet-row', 'style': 'margin-top:12px' }, [
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Одновременно (потоков)'), pingParSeg.el]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Таймаут одного сервера'), pingToSeg.el])
				])
			])
		]);

		var paneSub = E('div', { 'class': 'rynet-settings-pane' }, [
			E('div', { 'class': 'rynet-section-title' }, 'Маскировка клиента подписок'),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-field' }, [
					E('label', {}, 'Представляться провайдеру подписки как'),
					subClientSeg.el,
					subHeadersWrap
				])
			]),
			E('div', { 'class': 'rynet-section-title' }, 'Идентификатор устройства (HWID)'),
			E('div', { 'class': 'rynet-group' }, [
				makeSettingRow('Отправлять HWID провайдеру подписки', 'Провайдер увидит роутер как одно устройство в лимите подписки', sendHwidTgl.el),
				E('div', { 'style': 'padding:10px 16px 14px' }, [
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Свой HWID (оставьте пустым для автогенерации)'), hwidIn])
				])
			])
		]);

		var paneBackup = E('div', { 'class': 'rynet-settings-pane' }, [
			E('div', { 'class': 'rynet-section-title' }, 'Резервная копия'),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-note', 'style': 'margin-bottom:10px' }, 'Сохраняет все настройки ядра, правила маршрутизации, раздельные правила по серверам, политики устройств и свои Mihomo-правила (без приватных ссылок подписок).'),
				E('div', { 'class': 'rynet-actions' }, [btnExport, btnImport, importFileIn])
			]),
			E('div', { 'class': 'rynet-section-title' }, 'Диагностика и отладка'),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-field' }, [
					E('label', {}, 'Уровень детализации системного журнала'),
					logLvlSeg.el
				]),
				E('div', { 'class': 'rynet-actions', 'style': 'margin-top:12px' }, [
					btnInspect,
					E('a', { 'class': 'btn cbi-button-neutral', 'href': L.url('admin/services/rynet/plugins') }, 'Открыть менеджер плагинов (.rnp)')
				])
			])
		]);

		var paneLogs = E('div', { 'class': 'rynet-settings-pane' }, [
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, [
					E('div', { 'class': 'rynet-actions' }, [btnTabDec, btnTabSys]),
					E('div', { 'class': 'rynet-actions' }, [logFilter, btnPauseLog, btnClearLog])
				]),
				logBox
			])
		]);

		var sections = [
			{ key: 'network', icon: '🌐', title: 'Сеть и обход', desc: 'DNS, цепочка, фрагментация', pane: paneNetwork, saveable: true },
			{ key: 'auto', icon: '⚡', title: 'Автовыбор и пинг', desc: 'Балансер, порог, транспорт', pane: paneAuto, saveable: true },
			{ key: 'sub', icon: '🔗', title: 'Подписки', desc: 'Маскировка, User-Agent, HWID', pane: paneSub, saveable: true },
			{ key: 'backup', icon: '💾', title: 'Бэкап и диагностика', desc: 'Экспорт JSON, логи, Inspect', pane: paneBackup, saveable: true },
			{ key: 'logs', icon: '📋', title: 'Журнал live', desc: 'Решения SNI и системный лог', pane: paneLogs, saveable: false }
		];

		var activeCat = 'network';
		var navBtns = {};
		var saveBar = E('div', { 'class': 'rynet-savebar' }, [btnSave]);
		var contentHost = E('div', { 'style': 'display:flex;flex-direction:column;gap:14px;min-width:0' });

		function switchCat(key) {
			activeCat = key;
			sections.forEach(function(s) {
				var on = s.key === activeCat;
				navBtns[s.key].className = 'rynet-nav-item' + (on ? ' is-active' : '');
				s.pane.style.display = on ? '' : 'none';
			});
			var cur = sections.find(function(s) { return s.key === activeCat; });
			saveBar.style.display = (cur && cur.saveable) ? '' : 'none';
		}

		var navEl = E('div', { 'class': 'rynet-settings-nav' }, sections.map(function(s) {
			var b = E('button', {
				'type': 'button',
				'class': 'rynet-nav-item',
				'click': function() { switchCat(s.key); }
			}, [
				E('span', { 'class': 'rynet-nav-icon' }, s.icon),
				E('span', { 'class': 'rynet-nav-text' }, [
					E('strong', {}, s.title),
					E('span', {}, s.desc)
				])
			]);
			navBtns[s.key] = b;
			contentHost.appendChild(s.pane);
			return b;
		}));
		contentHost.appendChild(saveBar);
		switchCat('network');

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-settings-layout' }, [navEl, contentHost])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
