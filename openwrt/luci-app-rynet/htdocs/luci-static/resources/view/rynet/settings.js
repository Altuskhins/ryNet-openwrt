'use strict';
'require view';
'require uci';
'require ui';
'require poll';
'require rynet.api as api';

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			uci.load('rynet'),
			api.listServers(''),
			api.getLogs('decisions', 100),
			api.getLogs('logs', 120)
		]);
	},

	render: function(data) {
		var srvData = data[1] || {};
		var servers = srvData.servers || [];
		var decList = (data[2] && data[2].decisions) || [];
		var sysList = (data[3] && data[3].logs) || [];
		var g = function(k, d) { var v = uci.get('rynet', 'main', k); return (v === null || v === undefined || v === '') ? d : v; };

		var ipv4Chk = E('input', { 'type': 'checkbox', 'checked': g('ipv4_only', '0') === '1' ? '' : null });
		var zapretChk = E('input', { 'type': 'checkbox', 'checked': g('bypass_zapret', '1') !== '0' ? '' : null });
		var fragChk = E('input', { 'type': 'checkbox', 'checked': g('fragment', '0') === '1' ? '' : null });
		var fragLenIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('fragment_length', '100-200') });
		var fragIntIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('fragment_interval', '10-20') });
		var rawSrvDns = g('server_dns', 'auto');
		var isPresetDns = (rawSrvDns === 'auto' || rawSrvDns === 'cloudflare' || rawSrvDns === 'google' || rawSrvDns === 'system');
		var srvDnsPreset = isPresetDns ? rawSrvDns : 'custom';
		var srvDnsCustomVal = isPresetDns ? '' : rawSrvDns.replace(/^custom:/, '');

		var srvDnsSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'auto', 'selected': srvDnsPreset === 'auto' ? '' : null }, 'Авто (DoH → системный)'),
			E('option', { 'value': 'cloudflare', 'selected': srvDnsPreset === 'cloudflare' ? '' : null }, 'Cloudflare DoH'),
			E('option', { 'value': 'google', 'selected': srvDnsPreset === 'google' ? '' : null }, 'Google DoH'),
			E('option', { 'value': 'system', 'selected': srvDnsPreset === 'system' ? '' : null }, 'Системный DNS роутера'),
			E('option', { 'value': 'custom', 'selected': srvDnsPreset === 'custom' ? '' : null }, 'Свой DNS (IP / DoH / DoT)')
		]);
		var srvDnsCustomIn = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': srvDnsCustomVal,
			'placeholder': '9.9.9.9, https://dns.quad9.net/dns-query, tls://1.1.1.1'
		});
		var srvDnsCustomWrap = E('div', { 'class': 'rynet-row', 'style': srvDnsPreset === 'custom' ? '' : 'display:none' }, [
			E('div', { 'class': 'rynet-field' }, [
				E('label', {}, 'Свой DNS для резолва VPN-сервера (через пробел или запятую: IP, tls://, https://)'),
				srvDnsCustomIn
			])
		]);
		srvDnsSel.addEventListener('change', function() {
			srvDnsCustomWrap.style.display = (srvDnsSel.value === 'custom') ? '' : 'none';
		});
		var customDnsIn = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': g('custom_dns', ''),
			'placeholder': 'Пусто = системный DNS роутера (например: 1.1.1.1 8.8.8.8 или https://dns.google/dns-query)'
		});
		var socksChk = E('input', { 'type': 'checkbox', 'checked': g('socks_enabled', '0') === '1' ? '' : null });
		var socksListenIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('socks_listen', '127.0.0.1') });
		var socksPortIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('socks_port', '10808') });
		var lanIfacesIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('lan_ifaces', 'br-lan') });
		var tpProxyIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('tproxy_proxy_port', '12345') });
		var tpRulesIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('tproxy_rules_port', '12346') });
		var routeTblIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': g('route_table', '105') });
		var fwOutIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('fwmark_outbound', '0x2d0') });
		var sendHwidChk = E('input', { 'type': 'checkbox', 'checked': g('send_hwid', '1') !== '0' ? '' : null });
		var hwidIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': g('hwid', ''), 'placeholder': 'Автогенерация' });
		var subClientSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'rynet', 'selected': g('sub_client', 'rynet') === 'rynet' ? '' : null }, 'ryNet (с автоповтором Happ)'),
			E('option', { 'value': 'happ', 'selected': g('sub_client', 'rynet') === 'happ' ? '' : null }, 'Happ')
		]);
		var logLvlSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'info', 'selected': g('log_level', 'info') === 'info' ? '' : null }, 'info'),
			E('option', { 'value': 'debug', 'selected': g('log_level', 'info') === 'debug' ? '' : null }, 'debug'),
			E('option', { 'value': 'warn', 'selected': g('log_level', 'info') === 'warn' ? '' : null }, 'warn')
		]);
		var curAutoInt = '' + g('auto_interval_secs', '300');
		var autoIntSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '60', 'selected': curAutoInt === '60' ? '' : null }, 'Каждую 1 мин'),
			E('option', { 'value': '180', 'selected': curAutoInt === '180' ? '' : null }, 'Каждые 3 мин'),
			E('option', { 'value': '300', 'selected': curAutoInt === '300' ? '' : null }, 'Каждые 5 мин (по умолч.)'),
			E('option', { 'value': '900', 'selected': curAutoInt === '900' ? '' : null }, 'Каждые 15 мин'),
			E('option', { 'value': '0', 'selected': curAutoInt === '0' ? '' : null }, 'Только при старте и сбое')
		]);

		var chainSel = E('select', { 'class': 'cbi-input-select' });
		chainSel.appendChild(E('option', { 'value': '' }, 'Выкл (без цепочки)'));
		var curChain = g('chain_sub', '') ? (g('chain_sub', '') + '::' + g('chain_server', '')) : '';
		servers.forEach(function(s) {
			if (!s.supported) return;
			var val = s.sub_id + '::' + s.remarks;
			var opt = E('option', { 'value': val }, s.remarks + ' (' + s.kind + ')');
			if (val === curChain) opt.selected = true;
			chainSel.appendChild(opt);
		});

		var btnSave = E('button', {
			'class': 'btn cbi-button-apply',
			'click': function() {
				var chVal = chainSel.value;
				var chSub = '', chSrv = '';
				if (chVal && chVal.indexOf('::') !== -1) {
					var i = chVal.indexOf('::');
					chSub = chVal.slice(0, i);
					chSrv = chVal.slice(i + 2);
				}
				var srvDnsVal = srvDnsSel.value;
				if (srvDnsVal === 'custom') {
					var rawCustom = srvDnsCustomIn.value.trim();
					if (!rawCustom) {
						ui.addNotification(null, E('p', 'Укажите хотя бы один DNS-сервер (IP, tls:// или https://)'), 'danger');
						return;
					}
					srvDnsVal = 'custom:' + rawCustom;
				}
				btnSave.disabled = true;
				api.saveSettings({
					ipv4_only: ipv4Chk.checked ? '1' : '0',
					bypass_zapret: zapretChk.checked ? '1' : '0',
					fragment: fragChk.checked ? '1' : '0',
					fragment_length: fragLenIn.value.trim() || '100-200',
					fragment_interval: fragIntIn.value.trim() || '10-20',
					server_dns: srvDnsVal,
					custom_dns: customDnsIn.value.trim(),
					auto_interval_secs: autoIntSel.value || '300',
					socks_enabled: socksChk.checked ? '1' : '0',
					socks_listen: socksListenIn.value.trim() || '127.0.0.1',
					socks_port: socksPortIn.value || '10808',
					lan_ifaces: lanIfacesIn.value.trim() || 'br-lan',
					tproxy_proxy_port: tpProxyIn.value || '12345',
					tproxy_rules_port: tpRulesIn.value || '12346',
					route_table: routeTblIn.value || '105',
					fwmark_outbound: fwOutIn.value.trim() || '0x2d0',
					send_hwid: sendHwidChk.checked ? '1' : '0',
					hwid: hwidIn.value.trim(),
					sub_client: subClientSel.value,
					log_level: logLvlSel.value,
					chain_sub: chSub,
					chain_server: chSrv
				}).then(function(r) {
					btnSave.disabled = false;
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else ui.addNotification(null, E('p', 'Настройки сохранены'), 'info');
				});
			}
		}, 'Сохранить настройки');

		// Live log viewer
		var logTab = 'decisions';
		var logFilter = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Фильтр (IP, домен, PROXY…)', 'style': 'max-width:240px' });
		var logBox = E('pre', { 'class': 'rynet-log-box' }, '');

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

		var btnTabDec = E('button', { 'class': 'btn cbi-button-action', 'click': function() { logTab = 'decisions'; btnTabDec.className = 'btn cbi-button-action'; btnTabSys.className = 'btn cbi-button-neutral'; renderLogBox(); } }, 'Решения маршрутизации');
		var btnTabSys = E('button', { 'class': 'btn cbi-button-neutral', 'click': function() { logTab = 'logs'; btnTabSys.className = 'btn cbi-button-action'; btnTabDec.className = 'btn cbi-button-neutral'; renderLogBox(); } }, 'Системный журнал');
		var btnClearLog = E('button', { 'class': 'btn cbi-button-negative', 'click': function() { api.clearLogs().then(function() { decList = []; sysList = []; renderLogBox(); }); } }, 'Очистить');

		logFilter.addEventListener('input', renderLogBox);
		renderLogBox();

		poll.add(function() {
			return Promise.all([api.getLogs('decisions', 100), api.getLogs('logs', 120)]).then(function(r) {
				decList = (r[0] && r[0].decisions) || [];
				sysList = (r[1] && r[1].logs) || [];
				renderLogBox();
			});
		}, 4);

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-grid-2' }, [
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Основные настройки ядра'),
					E('div', { 'class': 'rynet-row' }, [E('label', { 'class': 'rynet-switch' }, [zapretChk, 'Обходить zapret2 для VPN-туннеля (SO_MARK 0x400002d0)']) ]),
					E('div', { 'class': 'rynet-row' }, [E('label', { 'class': 'rynet-switch' }, [ipv4Chk, 'Только IPv4 (отключить IPv6 TPROXY)']) ]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'DNS для резолва VPN-сервера'), srvDnsSel]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Уровень лога'), logLvlSel])
					]),
					srvDnsCustomWrap,
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Свой DNS для трафика / движка (IP, tls://, https:// — опционально)'), customDnsIn])
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Интервал перепроверки автовыбора'), autoIntSel]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Цепочка (первый хоп перед основным сервером)'), chainSel])
					]),
					E('div', { 'class': 'rynet-row' }, [E('label', { 'class': 'rynet-switch' }, [fragChk, 'Фрагментация TLS ClientHello']) ]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Длина фрагмента (байт)'), fragLenIn]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Пауза (мс)'), fragIntIn])
					])
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Сеть, SOCKS5/HTTP и подписки'),
					E('div', { 'class': 'rynet-row' }, [E('label', { 'class': 'rynet-switch' }, [socksChk, 'Включить локальный SOCKS5 / HTTP прокси']) ]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'SOCKS адрес'), socksListenIn]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'SOCKS порт'), socksPortIn])
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'LAN-интерфейсы'), lanIfacesIn]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Таблица маршрутов'), routeTblIn])
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'TPROXY Proxy порт'), tpProxyIn]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'TPROXY Rules порт'), tpRulesIn]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'SO_MARK база'), fwOutIn])
					]),
					E('div', { 'class': 'rynet-row' }, [E('label', { 'class': 'rynet-switch' }, [sendHwidChk, 'Отправлять HWID провайдеру подписки']) ]),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Свой HWID'), hwidIn]),
						E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Клиент подписок'), subClientSel])
					])
				])
			]),
			E('div', { 'class': 'rynet-savebar' }, [btnSave]),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, [
					E('div', { 'class': 'rynet-actions' }, [btnTabDec, btnTabSys]),
					E('div', { 'class': 'rynet-actions' }, [logFilter, btnClearLog])
				]),
				logBox
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
