'use strict';
'require view';
'require uci';
'require ui';
'require rynet.api as api';

var DOMAIN_PRESETS = {
	'YouTube': ['youtube.com', 'googlevideo.com', 'ytimg.com', 'ggpht.com', 'youtu.be', 'yt3.ggpht.com'],
	'Instagram': ['instagram.com', 'cdninstagram.com', 'fbcdn.net'],
	'Discord': ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media', 'discordcdn.com'],
	'OpenAI / AI': ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'claude.ai', 'anthropic.com', 'gemini.google.com'],
	'X / Twitter': ['x.com', 'twitter.com', 'twimg.com', 't.co'],
	'Meta / FB': ['facebook.com', 'fb.com', 'fbcdn.net', 'messenger.com'],
	'Rutracker': ['rutracker.org', 'rutracker.cc', 't-ru.org']
};

var SUBNET_PRESETS = {
	'Telegram': ['91.108.4.0/22', '91.108.8.0/22', '91.108.12.0/22', '91.108.16.0/22', '91.108.20.0/22', '91.108.56.0/22', '149.154.160.0/20', '185.76.151.0/24', '2001:b28:f23d::/48', '2001:b28:f23f::/48', '2001:67c:4e8::/48'],
	'Discord Voice': ['66.22.192.0/18', '162.158.0.0/15'],
	'Cloudflare': ['104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '162.159.0.0/16']
};

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			uci.load('rynet'),
			api.getCustomRules()
		]);
	},

	render: function(data) {
		var customInfo = data[1] || {};
		var scope = uci.get('rynet', 'main', 'scope') || 'selective';
		var routingMode = uci.get('rynet', 'main', 'routing_mode') || 'direct';
		var includeRouter = uci.get('rynet', 'main', 'include_router') === '1';
		var sniEnabled = uci.get('rynet', 'main', 'sni_enabled') !== '0';
		var sniPorts = uci.get('rynet', 'main', 'sni_ports') || '80 443';
		var quicMode = uci.get('rynet', 'main', 'quic_mode') || 'sniff';
		var sniOverride = uci.get('rynet', 'main', 'sni_override_dest') !== '0';
		var dnsmasqNft = uci.get('rynet', 'main', 'dnsmasq_nftset') === '1';

		var proxyDomains = api.arrayToLines(uci.get('rynet', 'rules', 'proxy_domains'));
		var proxySubnets = api.arrayToLines(uci.get('rynet', 'rules', 'proxy_subnets'));
		var directDomains = api.arrayToLines(uci.get('rynet', 'rules', 'direct_domains'));
		var directSubnets = api.arrayToLines(uci.get('rynet', 'rules', 'direct_subnets'));
		var remoteDomLists = api.arrayToLines(uci.get('rynet', 'rules', 'remote_domain_lists'));
		var remoteSubLists = api.arrayToLines(uci.get('rynet', 'rules', 'remote_subnet_lists'));

		// Scope selector cards (4 clear one-click modes, including RU-direct / Foreign-proxy)
		var uiMode = (scope === 'all_lan' && routingMode === 'smart') ? 'smart_ru' : scope;
		var scopeCards = {};
		var routingModeWrap = E('div', { 'class': 'rynet-row' });
		var routingModeSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'subscription', 'selected': routingMode === 'subscription' ? '' : null }, 'Из подписки (routing / Happ)'),
			E('option', { 'value': 'global', 'selected': routingMode === 'global' ? '' : null }, 'Глобальный (вообще всё в VPN)'),
			E('option', { 'value': 'direct', 'selected': routingMode === 'direct' ? '' : null }, 'По умолчанию напрямую (только свои правила)')
		]);
		routingModeWrap.appendChild(E('span', { 'class': 'rynet-note' }, 'Режим движка для «Весь LAN-трафик»:'));
		routingModeWrap.appendChild(routingModeSel);

		function updateScopeUI() {
			Object.keys(scopeCards).forEach(function(k) {
				var active = (k === uiMode);
				scopeCards[k].el.className = 'rynet-scope-opt' + (active ? ' is-selected' : '');
				scopeCards[k].badge.textContent = active ? '✓ Выбран' : '';
				scopeCards[k].badge.style.display = active ? '' : 'none';
			});
			routingModeWrap.style.display = (uiMode === 'all_lan') ? '' : 'none';
		}

		function makeScopeCard(id, title, desc) {
			var badge = E('span', { 'class': 'rynet-badge rynet-badge-proxy', 'style': 'display:none;flex-shrink:0' }, '');
			var head = E('div', { 'class': 'rynet-scope-head' }, [
				E('strong', {}, title),
				badge
			]);
			var el = E('div', {
				'class': 'rynet-scope-opt',
				'click': function() { uiMode = id; updateScopeUI(); }
			}, [head, E('span', {}, desc)]);
			scopeCards[id] = { el: el, badge: badge };
			return el;
		}

		var routerChk = E('input', { 'type': 'checkbox', 'checked': includeRouter ? '' : null });
		var sniChk = E('input', { 'type': 'checkbox', 'checked': sniEnabled ? '' : null });
		var sniPortsIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': sniPorts, 'style': 'width:150px', 'placeholder': '80 443' });
		var quicSel = E('select', { 'class': 'cbi-input-select', 'style': 'flex:1 1 220px;max-width:100%' }, [
			E('option', { 'value': 'sniff', 'selected': quicMode === 'sniff' ? '' : null }, 'Сниффинг QUIC SNI (проксировать совпавшие)'),
			E('option', { 'value': 'block_matched', 'selected': quicMode === 'block_matched' ? '' : null }, 'Блокировать QUIC для VPN-доменов (откат на TCP)'),
			E('option', { 'value': 'off', 'selected': quicMode === 'off' ? '' : null }, 'Выкл (не перехватывать UDP 443)')
		]);
		var sniOverrideChk = E('input', { 'type': 'checkbox', 'checked': sniOverride ? '' : null });
		var dnsmasqChk = E('input', { 'type': 'checkbox', 'checked': dnsmasqNft ? '' : null });

		var taProxyDom = E('textarea', { 'class': 'rynet-textarea', 'placeholder': 'youtube.com\ninstagram.com\nfull:api.openai.com\nkeyword:discord\ngeosite:youtube' }, proxyDomains);
		var taProxySub = E('textarea', { 'class': 'rynet-textarea', 'placeholder': '91.108.56.0/22\n149.154.160.0/20\n2001:67c:4e8::/48\ngeoip:telegram' }, proxySubnets);
		var taDirectDom = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:90px', 'placeholder': 'ru\nsu\nxn--p1ai\ngosuslugi.ru' }, directDomains);
		var taDirectSub = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:90px', 'placeholder': '192.168.0.0/16\n10.0.0.0/8' }, directSubnets);
		var taRemoteDom = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:70px', 'placeholder': 'https://example.com/domains.txt (кэшируется в /tmp, 0 байт flash)' }, remoteDomLists);
		var taRemoteSub = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:70px', 'placeholder': 'https://example.com/subnets.txt (кэшируется в /tmp, 0 байт flash)' }, remoteSubLists);
		var taCustom = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:110px', 'placeholder': '# Синтаксис Mihomo:\n# SRC-IP-CIDR,192.168.1.50/32,PROXY\n# AND,((SRC-IP-CIDR,192.168.1.60/32),(DOMAIN-SUFFIX,youtube.com)),DIRECT' }, customInfo.text || '');

		function appendUnique(textarea, items) {
			var cur = api.linesToArray(textarea.value);
			items.forEach(function(item) {
				if (cur.indexOf(item) === -1) cur.push(item);
			});
			textarea.value = cur.join('\n');
		}

		var domPresetBar = E('div', { 'class': 'rynet-presets' }, Object.keys(DOMAIN_PRESETS).map(function(name) {
			return E('button', { 'type': 'button', 'class': 'rynet-chip', 'click': function() { appendUnique(taProxyDom, DOMAIN_PRESETS[name]); } }, '+ ' + name);
		}));

		var subPresetBar = E('div', { 'class': 'rynet-presets' }, Object.keys(SUBNET_PRESETS).map(function(name) {
			return E('button', { 'type': 'button', 'class': 'rynet-chip', 'click': function() { appendUnique(taProxySub, SUBNET_PRESETS[name]); } }, '+ ' + name);
		}));

		var btnUpdateGeo = E('button', {
			'class': 'btn cbi-button-neutral',
			'click': function() {
				btnUpdateGeo.disabled = true;
				btnUpdateGeo.textContent = 'Загрузка в /tmp…';
				api.updateGeo('0').then(function(r) {
					btnUpdateGeo.disabled = false;
					btnUpdateGeo.textContent = 'Обновить удалённые/geo списки (/tmp)';
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else {
						var u = (r && r.updated) ? r.updated.length : 0;
						var f = (r && r.failed) ? r.failed.length : 0;
						ui.addNotification(null, E('p', 'Обновлено списков в /tmp: ' + u + (f ? (', ошибок: ' + f) : '')), f ? 'warning' : 'info');
					}
				});
			}
		}, 'Обновить удалённые/geo списки (/tmp)');

		var btnInspect = E('button', {
			'class': 'btn cbi-button-neutral',
			'click': function() {
				api.inspectRouting().then(function(r) {
					ui.showModal('Эффективная таблица маршрутизации', [
						E('pre', { 'class': 'rynet-log-box' }, JSON.stringify(r, null, 2)),
						E('div', { 'class': 'right', 'style': 'margin-top:10px' }, [
							E('button', { 'class': 'btn cbi-button-neutral', 'click': ui.hideModal }, 'Закрыть')
						])
					]);
				});
			}
		}, 'Проверить правила (Inspect)');

		var btnSave = E('button', {
			'class': 'btn cbi-button-apply',
			'click': function() {
				btnSave.disabled = true;
				btnSave.textContent = (uiMode === 'smart_ru') ? 'Загрузка RU-баз и применение…' : 'Применение…';
				var saveScope = (uiMode === 'smart_ru') ? 'all_lan' : uiMode;
				var saveMode = (uiMode === 'smart_ru') ? 'smart' : ((uiMode === 'all_lan') ? routingModeSel.value : 'direct');
				api.saveRouting(
					saveScope,
					saveMode,
					routerChk.checked ? '1' : '0',
					sniChk.checked ? '1' : '0',
					sniPortsIn.value.trim() || '80 443',
					quicSel.value,
					sniOverrideChk.checked ? '1' : '0',
					dnsmasqChk.checked ? '1' : '0',
					api.linesToArray(taProxyDom.value),
					api.linesToArray(taProxySub.value),
					api.linesToArray(taDirectDom.value),
					api.linesToArray(taDirectSub.value),
					api.linesToArray(taRemoteDom.value),
					api.linesToArray(taRemoteSub.value),
					taCustom.value
				).then(function(r) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else ui.addNotification(null, E('p', 'Правила маршрутизации сохранены и применены'), 'info');
				}).catch(function(e) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Сохранить и применить');

		var scopeCardNodes = [
			makeScopeCard('selective', 'Выборочный (Подсети + SNI)', 'В VPN идут только указанные ниже подсети и SNI-домены. Остальной трафик остаётся напрямую в ядре.'),
			makeScopeCard('smart_ru', 'Зарубежка → VPN, Россия → напрямую', 'В одну кнопку: вся зарубежка идёт через VPN, а РФ-подсети (geoip:ru), .ru/.рф, банки, Яндекс, ВК и торренты — напрямую. Базы RU автозагружаются в /tmp.'),
			makeScopeCard('devices_only', 'Только выбранные устройства', 'Роутер и обычные клиенты не перехватываются. VPN работает только для устройств из вкладки «Устройства».'),
			makeScopeCard('all_lan', 'Весь LAN-трафик (Подписка / Global)', 'Весь трафик сети идёт через движок ryNet по правилам подписки или в глобальном режиме, кроме исключённых устройств.')
		];
		updateScopeUI();

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, 'Режим охвата трафика'),
				E('div', { 'class': 'rynet-scope-grid' }, scopeCardNodes),
				routingModeWrap,
				E('div', { 'class': 'rynet-row', 'style': 'margin-top:6px' }, [
					E('label', { 'class': 'rynet-switch' }, [routerChk, 'Включить для трафика самого роутера (OUTPUT) — по умолчанию выкл., чтобы не затрагивать сам роутер'])
				])
			]),
			E('div', { 'class': 'rynet-grid-2' }, [
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'SNI и домены → VPN'),
					E('div', { 'class': 'rynet-note' }, 'По одному в строке: домен (youtube.com — включает поддомены), full:, keyword:, regexp:, geosite:.'),
					domPresetBar,
					taProxyDom,
					E('div', { 'class': 'rynet-row', 'style': 'margin-top:10px' }, [
						E('label', { 'class': 'rynet-switch' }, [sniChk, 'SNI-инспекция TLS/HTTP']),
						E('span', { 'class': 'rynet-note' }, 'Порты TCP:'),
						sniPortsIn
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('span', { 'class': 'rynet-note' }, 'QUIC (UDP 443):'),
						quicSel
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('label', { 'class': 'rynet-switch' }, [sniOverrideChk, 'Подменять адрес по SNI (защита от подмены DNS провайдером)'])
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('label', { 'class': 'rynet-switch' }, [dnsmasqChk, 'Также заполнять nftset через dnsmasq-full (для не-TLS портов)'])
					])
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Подсети и IP (CIDR) → VPN'),
					E('div', { 'class': 'rynet-note' }, 'IPv4/IPv6 подсети (например 91.108.56.0/22) или geoip:. Весь TCP и UDP трафик к ним пойдёт в VPN напрямую через nftables.'),
					subPresetBar,
					taProxySub,
					E('div', { 'class': 'rynet-field', 'style': 'margin-top:10px' }, [
						E('label', {}, 'Удалённые URL-списки доменов (хранятся в /tmp)'),
						taRemoteDom
					]),
					E('div', { 'class': 'rynet-field', 'style': 'margin-top:8px' }, [
						E('label', {}, 'Удалённые URL-списки подсетей CIDR (хранятся в /tmp)'),
						taRemoteSub
					])
				])
			]),
			E('div', { 'class': 'rynet-grid-2' }, [
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Исключения: домены → Напрямую'),
					taDirectDom
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Исключения: подсети → Напрямую'),
					taDirectSub
				])
			]),
			E('details', { 'class': 'rynet-card' }, [
				E('summary', { 'class': 'rynet-card-title', 'style': 'cursor:pointer;margin-bottom:0' }, 'Продвинутые правила (синтаксис Mihomo: SRC-IP-CIDR, DST-PORT, GEOSITE, AND/OR)'),
				E('div', { 'style': 'margin-top:10px' }, [taCustom])
			]),
			E('div', { 'class': 'rynet-savebar' }, [btnUpdateGeo, btnInspect, btnSave])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
