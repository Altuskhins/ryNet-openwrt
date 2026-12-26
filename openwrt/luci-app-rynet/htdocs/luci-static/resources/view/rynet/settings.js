'use strict';
'require view';
'require uci';
'require ui';
'require poll';
'require rynet.api as api';

var DNS_PRESETS = [
	{ id: '', label: 'Авто (системный)' },
	{ id: '1.1.1.1 1.0.0.1', label: 'Cloudflare (1.1.1.1)' },
	{ id: 'https://cloudflare-dns.com/dns-query', label: 'Cloudflare DoH' },
	{ id: '8.8.8.8 8.8.4.4', label: 'Google (8.8.8.8)' },
	{ id: 'https://dns.google/dns-query', label: 'Google DoH' },
	{ id: 'https://dns.quad9.net/dns-query', label: 'Quad9 DoH' },
	{ id: 'https://dns.adguard-dns.com/dns-query', label: 'AdGuard DoH' },
	{ id: '__custom__', label: 'Свои адреса DNS…' }
];

var FRAG_PRESETS = [
	{ id: 'light', title: 'Лёгкая', desc: '100-200 байт, пауза 10-20 мс (почти без задержки)', len: '100-200', iv: '10-20' },
	{ id: 'medium', title: 'Средняя', desc: '30-60 байт, пауза 10-30 мс (если лёгкую режут)', len: '30-60', iv: '10-30' },
	{ id: 'strong', title: 'Сильная', desc: '5-20 байт, пауза 20-50 мс (мелкие куски)', len: '5-20', iv: '20-50' },
	{ id: 'custom', title: 'Своя', desc: 'Задать длину фрагментов и паузу вручную', len: '', iv: '' }
];

var TRANSPORT_CHOICES = ['REALITY', 'VLESS', 'XHTTP', 'Hysteria2', 'Trojan', 'VMess', 'Shadowsocks'];

var ICONS = {
	network: '<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a13.5 13.5 0 0 1 0 18 13.5 13.5 0 0 1 0-18Z"/>',
	auto: '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z"/>',
	sub: '<path d="M10 13a5 5 0 0 0 7.07 0l2.12-2.12a5 5 0 0 0-7.07-7.07L10.7 5.2"/><path d="M14 11a5 5 0 0 0-7.07 0L4.8 13.12a5 5 0 0 0 7.07 7.07l1.4-1.4"/>',
	backup: '<path d="M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><rect x="1" y="3" width="22" height="5" rx="1"/><path d="M10 12h4"/>',
	logs: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
	chevron: '<polyline points="9 6 15 12 9 18"/>'
};

function makeIcon(key, cls) {
	var el = E('span', { 'class': cls || 'rn-st-nav-icon', 'aria-hidden': 'true' });
	el.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' + (ICONS[key] || '') + '</svg>';
	return el;
}

function makeSwitch(checked, onChange) {
	var chk = E('input', { 'type': 'checkbox', 'checked': checked ? '' : null });
	chk.addEventListener('change', function() {
		if (onChange) onChange(chk.checked);
	});
	return {
		chk: chk,
		el: E('label', { 'class': 'rn-st-switch' }, [chk, E('span', { 'class': 'rn-st-switch-track' })])
	};
}

function makeSegmented(items, initial, onPick) {
	var current = String(initial);
	var btns = {};
	var wrap = E('div', { 'class': 'rn-st-seg', 'role': 'radiogroup' });
	function sync() {
		Object.keys(btns).forEach(function(k) {
			var on = k === current;
			btns[k].className = 'rn-st-seg-opt' + (on ? ' is-active' : '');
			btns[k].setAttribute('aria-checked', on ? 'true' : 'false');
		});
	}
	items.forEach(function(it) {
		var val = String(it.value);
		var b = E('button', {
			'type': 'button',
			'role': 'radio',
			'class': 'rn-st-seg-opt',
			'click': function() {
				if (current === val) return;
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

function makeRow(label, desc, control, stacked) {
	var children = [
		E('div', { 'class': 'rn-st-row-info' }, [
			E('div', { 'class': 'rn-st-row-label' }, label),
			desc ? E('div', { 'class': 'rn-st-row-desc' }, desc) : null
		].filter(Boolean))
	];
	if (control) {
		children.push(stacked ? control : E('div', { 'class': 'rn-st-row-ctrl' }, [control]));
	}
	return E('div', { 'class': 'rn-st-row' + (stacked ? ' rn-st-row-stack' : '') }, children);
}

function makeSection(title, subtitle, bodyChildren) {
	var head = E('div', { 'class': 'rn-st-section-head' }, [
		E('h2', { 'class': 'rn-st-section-title' }, title),
		subtitle ? E('p', { 'class': 'rn-st-section-sub' }, subtitle) : null
	].filter(Boolean));
	return E('section', { 'class': 'rn-st-section' }, [head].concat(bodyChildren));
}

function makeField(label, control) {
	return E('div', { 'class': 'rn-st-field' }, [
		E('label', { 'class': 'rn-st-field-label' }, label),
		control
	]);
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
		var g = function(k, d) {
			var v = uci.get('rynet', 'main', k);
			return (v === null || v === undefined || v === '') ? d : v;
		};

		var dirtyEl = E('span', { 'class': 'rn-st-dirty' }, 'Есть несохранённые изменения');
		function markDirty() {
			dirtyEl.className = 'rn-st-dirty is-visible';
		}
		function clearDirty() {
			dirtyEl.className = 'rn-st-dirty';
		}
		function watchInput(el) {
			el.addEventListener('input', markDirty);
			el.addEventListener('change', markDirty);
			return el;
		}

		// ── 1. Network & Bypass ──
		var curCustomDns = g('custom_dns', '');
		var matchedDnsPreset = DNS_PRESETS.some(function(p) {
			return p.id !== '__custom__' && p.id === curCustomDns;
		}) ? curCustomDns : '__custom__';

		var customDnsIn = watchInput(E('input', {
			'type': 'text',
			'class': 'rn-st-input rn-st-input-mono',
			'value': curCustomDns,
			'placeholder': '1.1.1.1 8.8.8.8, tls://1.1.1.1 или https://dns.google/dns-query'
		}));
		var customDnsPanel = E('div', {
			'class': 'rn-st-subpanel',
			'style': matchedDnsPreset === '__custom__' ? '' : 'display:none'
		}, [
			makeField('Свои адреса DNS (через пробел: IP, tls:// или https://)', customDnsIn)
		]);

		var dnsSelect = E('select', { 'class': 'rn-st-select' }, DNS_PRESETS.map(function(p) {
			var opt = E('option', { 'value': p.id }, p.label);
			if (p.id === matchedDnsPreset) opt.selected = true;
			return opt;
		}));
		dnsSelect.addEventListener('change', function() {
			markDirty();
			if (dnsSelect.value === '__custom__') {
				customDnsPanel.style.display = '';
				customDnsIn.focus();
			} else {
				customDnsPanel.style.display = 'none';
				customDnsIn.value = dnsSelect.value;
			}
		});

		var rawSrvDns = g('server_dns', 'auto');
		var isPresetSrvDns = (rawSrvDns === 'auto' || rawSrvDns === 'cloudflare' || rawSrvDns === 'google' || rawSrvDns === 'system');
		var srvDnsCustomIn = watchInput(E('input', {
			'type': 'text',
			'class': 'rn-st-input rn-st-input-mono',
			'value': isPresetSrvDns ? '' : rawSrvDns.replace(/^custom:/, ''),
			'placeholder': '9.9.9.9, tls://1.1.1.1 или https://dns.quad9.net/dns-query'
		}));
		var srvDnsCustomPanel = E('div', {
			'class': 'rn-st-subpanel',
			'style': isPresetSrvDns ? 'display:none' : ''
		}, [
			makeField('Адрес Bootstrap DNS (IP, tls:// или https://)', srvDnsCustomIn)
		]);
		var srvDnsSeg = makeSegmented([
			{ value: 'auto', label: 'Авто' },
			{ value: 'cloudflare', label: 'Cloudflare DoH' },
			{ value: 'google', label: 'Google DoH' },
			{ value: 'system', label: 'Системный' },
			{ value: 'custom', label: 'Свой' }
		], isPresetSrvDns ? rawSrvDns : 'custom', function(v) {
			markDirty();
			srvDnsCustomPanel.style.display = (v === 'custom') ? '' : 'none';
			if (v === 'custom') srvDnsCustomIn.focus();
		});

		// Multi-hop chain
		var curChainVal = g('chain_sub', '') ? (g('chain_sub', '') + '::' + g('chain_server', '')) : '';
		var chainSel = watchInput(E('select', { 'class': 'rn-st-select' },
			api.buildServerOptions(servers, curChainVal, 'Выберите входной сервер')
		));
		var chainPanel = E('div', {
			'class': 'rn-st-subpanel',
			'style': curChainVal ? '' : 'display:none'
		}, [
			makeField('Входной сервер цепочки (Роутер -> Входной -> Основной -> Интернет)', chainSel),
			E('div', { 'class': 'rn-st-row-desc' }, 'Hysteria2 не может выступать выходным сервером цепочки из-за UDP-транспорта.')
		]);
		var chainSw = makeSwitch(!!curChainVal, function(on) {
			markDirty();
			chainPanel.style.display = on ? '' : 'none';
			if (!on) chainSel.value = '';
		});

		// TLS fragmentation
		var fragLenIn = watchInput(E('input', { 'type': 'text', 'class': 'rn-st-input rn-st-input-mono', 'value': g('fragment_length', '100-200') }));
		var fragIntIn = watchInput(E('input', { 'type': 'text', 'class': 'rn-st-input rn-st-input-mono', 'value': g('fragment_interval', '10-20') }));
		var curFragPreset = 'custom';
		FRAG_PRESETS.forEach(function(p) {
			if (p.id !== 'custom' && p.len === fragLenIn.value.trim() && p.iv === fragIntIn.value.trim()) {
				curFragPreset = p.id;
			}
		});
		var fragDescEl = E('div', { 'class': 'rn-st-row-desc' }, '');
		var fragCustomGrid = E('div', { 'class': 'rn-st-subpanel-grid' }, [
			makeField('Длина кусков (байт, от-до)', fragLenIn),
			makeField('Пауза между кусками (мс, от-до)', fragIntIn)
		]);
		function syncFragPreset(id) {
			var found = FRAG_PRESETS.find(function(p) { return p.id === id; }) || FRAG_PRESETS[3];
			fragDescEl.textContent = found.desc;
			fragCustomGrid.style.display = (id === 'custom') ? '' : 'none';
		}
		var fragSeg = makeSegmented(FRAG_PRESETS.map(function(p) {
			return { value: p.id, label: p.title };
		}), curFragPreset, function(id) {
			markDirty();
			var found = FRAG_PRESETS.find(function(p) { return p.id === id; });
			if (found && found.id !== 'custom') {
				fragLenIn.value = found.len;
				fragIntIn.value = found.iv;
			}
			syncFragPreset(id);
		});
		syncFragPreset(curFragPreset);

		var fragEnabled = g('fragment', '0') === '1';
		var fragPanel = E('div', {
			'class': 'rn-st-subpanel',
			'style': fragEnabled ? '' : 'display:none'
		}, [
			makeField('Профиль фрагментации', fragSeg.el),
			fragDescEl,
			fragCustomGrid
		]);
		var fragSw = makeSwitch(fragEnabled, function(on) {
			markDirty();
			fragPanel.style.display = on ? '' : 'none';
		});

		var keepaliveSw = makeSwitch(g('keepalive', '0') === '1', markDirty);
		var ipv4Sw = makeSwitch(g('ipv4_only', '0') === '1', markDirty);
		var zapretSw = makeSwitch(g('bypass_zapret', '1') !== '0', markDirty);

		// Local SOCKS5 / HTTP proxy
		var socksOn = g('socks_enabled', '0') === '1';
		var socksListenIn = watchInput(E('input', { 'type': 'text', 'class': 'rn-st-input rn-st-input-mono', 'value': g('socks_listen', '127.0.0.1') }));
		var socksPortIn = watchInput(E('input', { 'type': 'number', 'class': 'rn-st-input rn-st-input-mono', 'value': g('socks_port', '10808') }));
		var socksPanel = E('div', {
			'class': 'rn-st-subpanel',
			'style': socksOn ? '' : 'display:none'
		}, [
			E('div', { 'class': 'rn-st-subpanel-grid' }, [
				makeField('Адрес прослушивания', socksListenIn),
				makeField('Порт', socksPortIn)
			]),
			E('div', { 'class': 'rn-st-quickbar' }, [
				E('span', {}, 'Быстрый выбор адреса:'),
				E('button', {
					'type': 'button',
					'class': 'rn-st-quick-link',
					'click': function() { socksListenIn.value = '127.0.0.1'; markDirty(); }
				}, 'Только роутер (127.0.0.1)'),
				E('button', {
					'type': 'button',
					'class': 'rn-st-quick-link',
					'click': function() { socksListenIn.value = '0.0.0.0'; markDirty(); }
				}, 'Вся локальная сеть (0.0.0.0)')
			])
		]);
		var socksSw = makeSwitch(socksOn, function(on) {
			markDirty();
			socksPanel.style.display = on ? '' : 'none';
		});

		// Advanced TPROXY fields
		var lanIfacesIn = watchInput(E('input', { 'type': 'text', 'class': 'rn-st-input rn-st-input-mono', 'value': g('lan_ifaces', 'br-lan') }));
		var tpProxyIn = watchInput(E('input', { 'type': 'number', 'class': 'rn-st-input rn-st-input-mono', 'value': g('tproxy_proxy_port', '12345') }));
		var tpRulesIn = watchInput(E('input', { 'type': 'number', 'class': 'rn-st-input rn-st-input-mono', 'value': g('tproxy_rules_port', '12346') }));
		var routeTblIn = watchInput(E('input', { 'type': 'number', 'class': 'rn-st-input rn-st-input-mono', 'value': g('route_table', '105') }));
		var fwOutIn = watchInput(E('input', { 'type': 'text', 'class': 'rn-st-input rn-st-input-mono', 'value': g('fwmark_outbound', '0x2d0') }));

		// ── 2. Auto-Select & Ping ──
		var autoIntSeg = makeSegmented([
			{ value: '60', label: '1 мин' },
			{ value: '180', label: '3 мин' },
			{ value: '300', label: '5 мин' },
			{ value: '900', label: '15 мин' },
			{ value: '1800', label: '30 мин' },
			{ value: '0', label: 'Только при сбое' }
		], g('auto_interval_secs', '300'), markDirty);

		var rawMargin = g('auto_margin_ms', '30');
		var autoMarginSeg = makeSegmented([
			{ value: '25', label: '25 мс' },
			{ value: '50', label: '50 мс' },
			{ value: '100', label: '100 мс' }
		], rawMargin === '30' ? '25' : rawMargin, markDirty);

		var selectedTransports = g('auto_transports', '').split(/[\s,]+/).filter(Boolean);
		var transportChecks = E('div', { 'class': 'rn-st-checks' }, TRANSPORT_CHOICES.map(function(tr) {
			var chk = E('input', { 'type': 'checkbox', 'checked': selectedTransports.indexOf(tr) !== -1 ? '' : null });
			chk.addEventListener('change', function() {
				var idx = selectedTransports.indexOf(tr);
				if (chk.checked && idx === -1) selectedTransports.push(tr);
				if (!chk.checked && idx !== -1) selectedTransports.splice(idx, 1);
				markDirty();
			});
			return E('label', { 'class': 'rn-st-check' }, [chk, E('span', {}, tr)]);
		}));

		var skippedSubs = g('auto_skip_subs', '').split(/[\s,]+/).filter(Boolean);
		var autoSubsChecks = E('div', { 'class': 'rn-st-checks' }, subs.length === 0
			? [E('span', { 'class': 'rn-st-row-desc' }, 'Подписки пока не добавлены.')]
			: subs.map(function(s) {
				var included = skippedSubs.indexOf(s.id) === -1;
				var chk = E('input', { 'type': 'checkbox', 'checked': included ? '' : null });
				chk.addEventListener('change', function() {
					var idx = skippedSubs.indexOf(s.id);
					if (chk.checked && idx !== -1) skippedSubs.splice(idx, 1);
					if (!chk.checked && idx === -1) skippedSubs.push(s.id);
					markDirty();
				});
				return E('label', { 'class': 'rn-st-check' }, [chk, E('span', {}, s.name || s.id)]);
			})
		);

		var rawSkipSrv = uci.get('rynet', 'main', 'auto_skip_servers');
		var autoSkipSrvTa = watchInput(E('textarea', {
			'class': 'rn-st-textarea',
			'placeholder': 'RU-1\nRussia\n[LTE]\n🇷🇺\nsub_id::Точное имя сервера'
		}, api.arrayToLines(Array.isArray(rawSkipSrv) ? rawSkipSrv : (rawSkipSrv ? [rawSkipSrv] : []))));

		function appendAutoSkipPattern(val) {
			var lines = api.linesToArray(autoSkipSrvTa.value);
			if (lines.indexOf(val) === -1) {
				lines.push(val);
				autoSkipSrvTa.value = lines.join('\n');
				markDirty();
			}
		}

		var autoSkipQuick = E('div', { 'class': 'rn-st-quickbar' }, [E('span', {}, 'Быстро добавить:')].concat([
			['RU-1', 'RU-1'],
			['Russia', 'Russia'],
			['🇷🇺 (флаг)', '🇷🇺'],
			['[LTE]', '[LTE]'],
			['Best server', 'Best server']
		].map(function(p) {
			return E('button', {
				'type': 'button',
				'class': 'rn-st-quick-link',
				'click': function() { appendAutoSkipPattern(p[1]); }
			}, '+ ' + p[0]);
		})));

		var pingModeSeg = makeSegmented([
			{ value: 'proxy', label: 'Прокси (HTTP 204)' },
			{ value: 'tcp', label: 'TCP-рукопожатие' },
			{ value: 'icmp', label: 'ICMP' }
		], g('ping_mode', 'proxy'), markDirty);

		var pingUrlIn = watchInput(E('input', {
			'type': 'text',
			'class': 'rn-st-input rn-st-input-mono',
			'value': g('ping_url', ''),
			'placeholder': 'http://www.gstatic.com/generate_204 (по умолчанию)'
		}));

		var pingParSeg = makeSegmented([
			{ value: '4', label: '4' },
			{ value: '6', label: '6' },
			{ value: '8', label: '8' },
			{ value: '12', label: '12' },
			{ value: '16', label: '16' }
		], g('ping_parallel', '8'), markDirty);

		var pingToSeg = makeSegmented([
			{ value: '2000', label: '2 с' },
			{ value: '3500', label: '3.5 с' },
			{ value: '5000', label: '5 с' },
			{ value: '8000', label: '8 с' }
		], g('ping_timeout_ms', '3500'), markDirty);

		// ── 3. Subscriptions & Disguise ──
		var curSubClient = g('sub_client', 'rynet');
		var subHeadersTa = watchInput(E('textarea', {
			'class': 'rn-st-textarea',
			'placeholder': 'User-Agent: Happ/4.3.0\nX-Client: ryNet'
		}, g('sub_headers', '')));
		var subHeadersPanel = E('div', {
			'class': 'rn-st-subpanel',
			'style': curSubClient === 'custom' ? '' : 'display:none'
		}, [
			makeField('Свои HTTP-заголовки (по одному в строке: Ключ: Значение)', subHeadersTa)
		]);
		var subClientSeg = makeSegmented([
			{ value: 'rynet', label: 'ryNet (автоповтор Happ)' },
			{ value: 'happ', label: 'Happ' },
			{ value: 'custom', label: 'Свои заголовки' }
		], curSubClient, function(v) {
			markDirty();
			subHeadersPanel.style.display = (v === 'custom') ? '' : 'none';
		});

		var sendHwidSw = makeSwitch(g('send_hwid', '1') !== '0', markDirty);
		var hwidIn = watchInput(E('input', {
			'type': 'text',
			'class': 'rn-st-input rn-st-input-mono',
			'value': g('hwid', ''),
			'placeholder': 'Автогенерация (уникальный ID роутера)'
		}));

		// ── 4. Backup & Diagnostics ──
		var logLvlSeg = makeSegmented([
			{ value: 'info', label: 'Обычный (info)' },
			{ value: 'debug', label: 'Подробный (debug)' },
			{ value: 'warn', label: 'Только ошибки (warn)' }
		], g('log_level', 'info'), markDirty);

		var btnExport = E('button', {
			'type': 'button',
			'class': 'rn-st-btn',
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
		}, 'Скачать копию (JSON)');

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
			'class': 'rn-st-btn',
			'click': function() { importFileIn.click(); }
		}, 'Восстановить из JSON');

		var btnInspect = E('button', {
			'type': 'button',
			'class': 'rn-st-btn',
			'click': function() {
				api.inspectRouting().then(function(r) {
					ui.showModal('Эффективная конфигурация движка ryNet', [
						E('pre', { 'class': 'rn-st-console' }, JSON.stringify(r, null, 2)),
						E('div', { 'class': 'rynet-savebar', 'style': 'margin-top:12px' }, [
							E('button', { 'type': 'button', 'class': 'rn-st-btn', 'click': ui.hideModal }, 'Закрыть')
						])
					]);
				});
			}
		}, 'Проверить движок (Inspect)');

		// ── 5. Journal viewer ──
		var logTab = 'decisions';
		var logPaused = false;
		var logFilter = E('input', {
			'type': 'text',
			'class': 'rn-st-input',
			'placeholder': 'Фильтр: IP, домен, сервер…'
		});
		var logBox = E('pre', { 'class': 'rn-st-console' }, '');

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

		var logKindSeg = makeSegmented([
			{ value: 'decisions', label: 'Решения маршрутизации' },
			{ value: 'logs', label: 'Системный журнал' }
		], 'decisions', function(v) {
			logTab = v;
			renderLogBox();
		});
		var btnPauseLog = E('button', {
			'type': 'button',
			'class': 'rn-st-btn rn-st-btn-sm',
			'click': function() {
				logPaused = !logPaused;
				btnPauseLog.textContent = logPaused ? 'Продолжить' : 'Пауза';
			}
		}, 'Пауза');
		var btnClearLog = E('button', {
			'type': 'button',
			'class': 'rn-st-btn rn-st-btn-sm rn-st-btn-danger',
			'click': function() {
				api.clearLogs().then(function() {
					decList = [];
					sysList = [];
					renderLogBox();
				});
			}
		}, 'Очистить');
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

		// ── Single primary Save CTA in sticky topbar ──
		var btnSave = E('button', {
			'type': 'button',
			'class': 'rn-st-btn rn-st-btn-primary',
			'click': function() {
				var chSub = '', chSrv = '';
				if (chainSw.chk.checked && chainSel.value && chainSel.value.indexOf('::') !== -1) {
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
					ipv4_only: ipv4Sw.chk.checked ? '1' : '0',
					keepalive: keepaliveSw.chk.checked ? '1' : '0',
					bypass_zapret: zapretSw.chk.checked ? '1' : '0',
					fragment: fragSw.chk.checked ? '1' : '0',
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
					socks_enabled: socksSw.chk.checked ? '1' : '0',
					socks_listen: socksListenIn.value.trim() || '127.0.0.1',
					socks_port: socksPortIn.value || '10808',
					lan_ifaces: lanIfacesIn.value.trim() || 'br-lan',
					tproxy_proxy_port: tpProxyIn.value || '12345',
					tproxy_rules_port: tpRulesIn.value || '12346',
					route_table: routeTblIn.value || '105',
					fwmark_outbound: fwOutIn.value.trim() || '0x2d0',
					send_hwid: sendHwidSw.chk.checked ? '1' : '0',
					hwid: hwidIn.value.trim(),
					sub_client: subClientSeg.get(),
					sub_headers: subHeadersTa.value,
					log_level: logLvlSeg.get(),
					chain_sub: chSub,
					chain_server: chSrv
				}).then(function(r) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					if (r && r.error) {
						ui.addNotification(null, E('p', r.error), 'danger');
					} else {
						clearDirty();
						ui.addNotification(null, E('p', 'Настройки ryNet сохранены и применены'), 'info');
					}
				}).catch(function(e) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Сохранить и применить');

		// ── Assemble flat hairline-separated panes ──
		var paneNetwork = E('div', { 'class': 'rn-st-pane' }, [
			makeSection('Резолвинг и DNS', 'Отвечает за разрешение доменов трафика и адресов самих VPN-серверов.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('DNS для трафика и движка', 'Сервер имён, через который движок резолвит домены (IP, DoH или DoT)', dnsSelect),
					customDnsPanel,
					makeRow('Bootstrap DNS для серверов', 'Используется для резолва доменов самих VPN-узлов до запуска туннеля', srvDnsSeg.el, true),
					srvDnsCustomPanel
				])
			]),
			makeSection('Обход блокировок', 'Дополнительные меры против DPI и нестабильных сетей.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Цепочка серверов (Multi-hop)', 'Направляет трафик через два сервера подряд: входной и выходной', chainSw.el),
					chainPanel,
					makeRow('Фрагментация TLS ClientHello', 'Дробит начальный TLS-пакет для обхода DPI (не применяется к REALITY)', fragSw.el),
					fragPanel,
					makeRow('Поддержка соединения Hysteria2', 'Поддерживает UDP/QUIC активным каждые 15 с за жёстким NAT', keepaliveSw.el)
				])
			]),
			makeSection('Сеть и локальный прокси', 'Взаимодействие с подсистемой роутера и доступ по SOCKS5/HTTP.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Обход zapret2 для туннеля', 'Маркирует исходящие пакеты ядра SO_MARK 0x400002d0, чтобы zapret2 не трогал VPN', zapretSw.el),
					makeRow('Только IPv4', 'Отключает IPv6 для TPROXY и исходящих соединений', ipv4Sw.el),
					makeRow('Локальный SOCKS5 / HTTP прокси', 'Поднимает смешанный прокси-сервер прямо на роутере', socksSw.el),
					socksPanel
				]),
				E('details', { 'class': 'rn-st-disclosure' }, [
					E('summary', {}, [
						makeIcon('chevron', 'rn-st-chevron'),
						E('span', {}, 'Параметры TPROXY, интерфейсов и fwmark')
					]),
					E('div', { 'class': 'rn-st-disclosure-body' }, [
						makeField('LAN-интерфейсы', lanIfacesIn),
						makeField('Таблица маршрутов', routeTblIn),
						makeField('Порт TPROXY Proxy', tpProxyIn),
						makeField('Порт TPROXY Rules', tpRulesIn),
						makeField('Базовая метка SO_MARK', fwOutIn)
					])
				])
			])
		]);

		var paneAuto = E('div', { 'class': 'rn-st-pane' }, [
			makeSection('Умный автовыбор сервера', 'Фоновый подбор самого быстрого узла и защита от лишних переключений.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Интервал перепроверки', 'Как часто балансер замеряет кандидатов в фоне', autoIntSeg.el, true),
					makeRow('Минимальный выигрыш по задержке', 'Сервер меняется, только если новый быстрее минимум на указанный порог', autoMarginSeg.el, true),
					makeRow('Предпочитаемые транспорты', 'Если ничего не отмечено, участвуют все поддерживаемые протоколы', transportChecks, true),
					makeRow('Подписки в режиме «Авто (все подписки)»', 'Снимите галочку, чтобы исключить подписку из общего автовыбора', autoSubsChecks, true),
					makeRow('Исключённые серверы', 'По одному правилу в строке: подстрока имени или точный ключ sub_id::имя. Строки с # игнорируются.', E('div', { 'class': 'rn-st-field' }, [
						autoSkipQuick,
						autoSkipSrvTa,
						E('div', { 'class': 'rn-st-row-desc' }, 'Отдельные серверы также можно исключать в один клик кнопкой «⊘ Авто» на вкладке подписок.')
					]), true)
				])
			]),
			makeSection('Замер задержки', 'Параметры проверки доступности и пинга узлов.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Способ замера', 'Проверка HTTP 204 через туннель даёт реальную задержку до интернета', pingModeSeg.el, true),
					makeRow('Адрес проверки (Test URL)', 'Оставьте пустым для стандартного адреса Google 204', pingUrlIn, true),
					makeRow('Параллельных потоков', 'Большее число ускоряет замер, но сильнее нагружает слабые роутеры', pingParSeg.el, true),
					makeRow('Таймаут одного сервера', 'Максимальное время ожидания ответа при проверке', pingToSeg.el, true)
				])
			])
		]);

		var paneSub = E('div', { 'class': 'rn-st-pane' }, [
			makeSection('Маскировка клиента подписок', 'Определяет, каким клиентом ryNet представляется серверу при загрузке подписки.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Профиль HTTP-запросов', 'Автоматический повтор с профилем Happ помогает, если панель фильтрует User-Agent', subClientSeg.el, true),
					subHeadersPanel
				])
			]),
			makeSection('Идентификатор устройства (HWID)', 'Помогает провайдеру учитывать роутер как одно устройство в лимите подписки.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Отправлять HWID провайдеру', 'Передаёт стабильный идентификатор в заголовках обновления подписки', sendHwidSw.el),
					makeRow('Свой HWID', 'Оставьте пустым, чтобы использовать автоматически сгенерированный ID роутера', hwidIn, true)
				])
			])
		]);

		var paneBackup = E('div', { 'class': 'rn-st-pane' }, [
			makeSection('Резервная копия', 'Сохраняет параметры ядра, маршрутизацию, раздельные правила по серверам, политики устройств и пользовательские правила без приватных ссылок подписок.', [
				E('div', { 'class': 'rn-st-action-row' }, [btnExport, btnImport, importFileIn])
			]),
			makeSection('Диагностика и модули', 'Уровень журналирования, проверка собранной конфигурации и расширение протоколов.', [
				E('div', { 'class': 'rn-st-list' }, [
					makeRow('Детализация системного журнала', 'Включайте debug только на время поиска неисправностей', logLvlSeg.el, true),
					makeRow('Инструменты обслуживания', 'Просмотр итоговых правил маршрутизации и управление WASM-плагинами', E('div', { 'class': 'rn-st-action-row' }, [
						btnInspect,
						E('a', { 'class': 'rn-st-btn', 'href': L.url('admin/services/rynet/plugins') }, 'Плагины (.rnp)')
					]), true)
				])
			])
		]);

		var paneLogs = E('div', { 'class': 'rn-st-pane' }, [
			makeSection('Журнал событий', 'Автоматически обновляется каждые 4 секунды.', [
				E('div', { 'class': 'rn-st-log-bar' }, [
					logKindSeg.el,
					E('div', { 'class': 'rn-st-log-tools' }, [logFilter, btnPauseLog, btnClearLog])
				]),
				logBox
			])
		]);

		var sections = [
			{ key: 'network', icon: 'network', title: 'Сеть и обход', pane: paneNetwork, saveable: true },
			{ key: 'auto', icon: 'auto', title: 'Автовыбор и пинг', pane: paneAuto, saveable: true },
			{ key: 'sub', icon: 'sub', title: 'Подписки', pane: paneSub, saveable: true },
			{ key: 'backup', icon: 'backup', title: 'Бэкап и система', pane: paneBackup, saveable: true },
			{ key: 'logs', icon: 'logs', title: 'Журнал', pane: paneLogs, saveable: false }
		];

		var activeCat = 'network';
		var navBtns = {};
		var mainHost = E('div', { 'class': 'rn-st-main' });

		function switchCat(key) {
			activeCat = key;
			sections.forEach(function(s) {
				var on = s.key === activeCat;
				navBtns[s.key].className = 'rn-st-nav-item' + (on ? ' is-active' : '');
				navBtns[s.key].setAttribute('aria-current', on ? 'page' : 'false');
				s.pane.style.display = on ? '' : 'none';
			});
			var cur = sections.find(function(s) { return s.key === activeCat; });
			var canSave = !!(cur && cur.saveable);
			btnSave.style.display = canSave ? '' : 'none';
			if (!canSave) dirtyEl.style.display = 'none';
			else dirtyEl.style.display = '';
		}

		var navEl = E('nav', { 'class': 'rn-st-nav', 'aria-label': 'Разделы настроек ryNet' }, sections.map(function(s) {
			var b = E('button', {
				'type': 'button',
				'class': 'rn-st-nav-item',
				'click': function() { switchCat(s.key); }
			}, [
				makeIcon(s.icon),
				E('span', {}, s.title)
			]);
			navBtns[s.key] = b;
			mainHost.appendChild(s.pane);
			return b;
		}));

		switchCat('network');

		var topbar = E('header', { 'class': 'rn-st-topbar' }, [
			E('div', { 'class': 'rn-st-topbar-title' }, [
				E('h1', { 'class': 'rn-st-page-title' }, 'Настройки ryNet'),
				dirtyEl
			]),
			btnSave
		]);

		return E('div', { 'class': 'rn-st-shell' }, [
			topbar,
			E('div', { 'class': 'rn-st-body' }, [navEl, mainHost])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
