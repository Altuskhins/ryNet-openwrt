'use strict';
'require view';
'require uci';
'require ui';
'require rynet.api as api';

var DOMAIN_PRESETS = {
	'YouTube': ['youtube.com', 'googlevideo.com', 'ytimg.com', 'ggpht.com', 'youtu.be', 'yt3.ggpht.com'],
	'OpenAI / ChatGPT': ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'auth0.openai.com'],
	'Claude': ['claude.ai', 'anthropic.com', 'claude.com'],
	'Gemini / AI': ['gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com', 'alkalimakersuite-pa.clients6.google.com'],
	'Discord': ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media', 'discordcdn.com'],
	'Instagram': ['instagram.com', 'cdninstagram.com', 'fbcdn.net'],
	'X / Twitter': ['x.com', 'twitter.com', 'twimg.com', 't.co'],
	'Twitch': ['twitch.tv', 'ttvnw.net', 'jtvnw.net'],
	'Meta / FB': ['facebook.com', 'fb.com', 'fbcdn.net', 'messenger.com'],
	'Rutracker': ['rutracker.org', 'rutracker.cc', 't-ru.org']
};

var SUBNET_PRESETS = {
	'Telegram': ['91.108.4.0/22', '91.108.8.0/22', '91.108.12.0/22', '91.108.16.0/22', '91.108.20.0/22', '91.108.56.0/22', '149.154.160.0/20', '185.76.151.0/24', '2001:b28:f23d::/48', '2001:b28:f23f::/48', '2001:67c:4e8::/48'],
	'Discord Voice': ['66.22.192.0/18', '162.158.0.0/15'],
	'Cloudflare': ['104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '162.159.0.0/16']
};

var SPLIT_PRESETS = [
	{ name: 'OpenAI + Claude + Gemini', kind: 'domain', entries: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'claude.ai', 'anthropic.com', 'gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com'] },
	{ name: 'YouTube', kind: 'domain', entries: DOMAIN_PRESETS['YouTube'] },
	{ name: 'Discord', kind: 'domain', entries: DOMAIN_PRESETS['Discord'] },
	{ name: 'Instagram', kind: 'domain', entries: DOMAIN_PRESETS['Instagram'] },
	{ name: 'Twitch', kind: 'domain', entries: DOMAIN_PRESETS['Twitch'] },
	{ name: 'Telegram (подсети)', kind: 'ip', entries: SUBNET_PRESETS['Telegram'] },
	{ name: 'Discord Voice (UDP)', kind: 'ip', entries: SUBNET_PRESETS['Discord Voice'] },
	{ name: 'РФ-сайты (напрямую)', kind: 'domain', entries: ['ru', 'su', 'xn--p1ai', 'gosuslugi.ru', 'sberbank.ru', 'tbank.ru'], action: 'direct' }
];

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			uci.load('rynet'),
			api.getCustomRules(),
			api.listSplitRules(),
			api.listServers(''),
			api.listDevices()
		]);
	},

	render: function(data) {
		var customInfo = data[1] || {};
		var splitRules = ((data[2] && data[2].rules) || []).slice();
		var servers = (data[3] && data[3].servers) || [];
		var lanDevices = (data[4] && data[4].devices) || [];

		var scope = uci.get('rynet', 'main', 'scope') || 'selective';
		var routingMode = uci.get('rynet', 'main', 'routing_mode') || 'direct';
		var includeRouter = uci.get('rynet', 'main', 'include_router') === '1';
		var sniEnabled = uci.get('rynet', 'main', 'sni_enabled') !== '0';
		var sniPorts = uci.get('rynet', 'main', 'sni_ports') || '80 443';
		var quicMode = uci.get('rynet', 'main', 'quic_mode') || 'sniff';
		var sniOverride = uci.get('rynet', 'main', 'sni_override_dest') !== '0';
		var sniffBypassDelay = uci.get('rynet', 'main', 'sniff_bypass_delay_ms') || '0';
		var dnsmasqNft = uci.get('rynet', 'main', 'dnsmasq_nftset') === '1';
		var bypassRuDirect = uci.get('rynet', 'main', 'bypass_ru_direct') === '1';

		var proxyDomains = api.arrayToLines(uci.get('rynet', 'rules', 'proxy_domains'));
		var proxySubnets = api.arrayToLines(uci.get('rynet', 'rules', 'proxy_subnets'));
		var directDomains = api.arrayToLines(uci.get('rynet', 'rules', 'direct_domains'));
		var directSubnets = api.arrayToLines(uci.get('rynet', 'rules', 'direct_subnets'));
		var remoteDomLists = api.arrayToLines(uci.get('rynet', 'rules', 'remote_domain_lists'));
		var remoteSubLists = api.arrayToLines(uci.get('rynet', 'rules', 'remote_subnet_lists'));
		var sniffExclude = api.arrayToLines(uci.get('rynet', 'rules', 'sniff_exclude'));

		var dirtyEl = E('span', { 'class': 'rn-dirty' }, 'Есть несохранённые изменения');
		function markDirty() { dirtyEl.className = 'rn-dirty is-visible'; }
		function clearDirty() { dirtyEl.className = 'rn-dirty'; }
		function watch(el) {
			el.addEventListener('input', markDirty);
			el.addEventListener('change', markDirty);
			return el;
		}

		// ── Scope radio cards ──
		var uiMode = (scope === 'all_lan' && routingMode === 'smart') ? 'smart_ru' : scope;
		var scopeCards = {};
		var routingModeSel = watch(E('select', { 'class': 'rn-select', 'style': 'max-width:380px' }, [
			E('option', { 'value': 'subscription', 'selected': routingMode === 'subscription' ? '' : null }, 'Из подписки (routing / Happ)'),
			E('option', { 'value': 'global', 'selected': routingMode === 'global' ? '' : null }, 'Глобальный (весь трафик в VPN)'),
			E('option', { 'value': 'direct', 'selected': routingMode === 'direct' ? '' : null }, 'По умолчанию напрямую (только свои правила)')
		]));
		var routingModePanel = E('div', { 'class': 'rn-subpanel', 'style': 'margin-top:12px' }, [
			E('div', { 'class': 'rn-field' }, [
				E('label', { 'class': 'rn-field-label' }, 'Режим движка для «Весь LAN-трафик»'),
				routingModeSel
			])
		]);

		function updateScopeUI() {
			Object.keys(scopeCards).forEach(function(k) {
				var active = (k === uiMode);
				scopeCards[k].className = 'rn-choice' + (active ? ' is-selected' : '');
				scopeCards[k].setAttribute('aria-checked', active ? 'true' : 'false');
			});
			routingModePanel.style.display = (uiMode === 'all_lan') ? '' : 'none';
		}

		function makeScopeCard(id, title, desc) {
			var el = E('button', {
				'type': 'button',
				'role': 'radio',
				'class': 'rn-choice',
				'click': function() {
					if (uiMode !== id) {
						uiMode = id;
						updateScopeUI();
						markDirty();
					}
				}
			}, [
				E('div', { 'class': 'rn-choice-head' }, [
					E('span', { 'class': 'rn-choice-title' }, title),
					E('span', { 'class': 'rn-choice-radio', 'aria-hidden': 'true' })
				]),
				E('span', { 'class': 'rn-choice-desc' }, desc)
			]);
			scopeCards[id] = el;
			return el;
		}

		// ── Per-Server Split Routing ──
		var splitListEl = E('div', { 'class': 'rn-rule-list' });
		var splitDirty = false;
		var btnSaveSplit = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-sm',
			'style': 'display:none',
			'click': function() { saveSplitOnly(); }
		}, 'Применить правила серверов');

		function markSplitDirty() {
			splitDirty = true;
			btnSaveSplit.style.display = '';
			markDirty();
		}

		function saveSplitOnly() {
			btnSaveSplit.disabled = true;
			btnSaveSplit.textContent = 'Применение…';
			return api.saveSplitRules(splitRules).then(function(r) {
				btnSaveSplit.disabled = false;
				btnSaveSplit.textContent = 'Применить правила серверов';
				if (r && r.error) {
					ui.addNotification(null, E('p', r.error), 'danger');
				} else {
					splitDirty = false;
					btnSaveSplit.style.display = 'none';
					ui.addNotification(null, E('p', 'Правила раздельной маршрутизации применены (' + (r.count || 0) + ')'), 'info');
				}
			}).catch(function(e) {
				btnSaveSplit.disabled = false;
				btnSaveSplit.textContent = 'Применить правила серверов';
				ui.addNotification(null, E('p', '' + e), 'danger');
			});
		}

		function deviceLabelByMacOrIp(mac, ip) {
			var found = lanDevices.find(function(d) {
				return (mac && d.mac && d.mac.toLowerCase() === mac.toLowerCase()) || (ip && d.ip === ip);
			});
			return found ? (found.name || found.ip || found.mac) : (ip || mac);
		}

		function serverExists(subId, srvName) {
			return servers.some(function(s) { return s.sub_id === subId && s.remarks === srvName; });
		}

		function openRuleModal(editIdx, preset) {
			var existing = (editIdx >= 0 && splitRules[editIdx]) ? splitRules[editIdx] : null;
			var draft = existing ? {
				name: existing.name || '',
				enabled: existing.enabled !== false,
				match_kind: existing.match_kind || 'domain',
				entries: (existing.entries || []).slice(),
				macs: (existing.macs || []).slice(),
				src_ips: (existing.src_ips || []).slice(),
				src_macs: (existing.src_macs || []).slice(),
				action: existing.action || 'server',
				target_sub: existing.target_sub || '',
				target_server: existing.target_server || ''
			} : {
				name: preset ? preset.name : '',
				enabled: true,
				match_kind: preset ? preset.kind : 'domain',
				entries: preset ? preset.entries.slice() : [],
				macs: [],
				src_ips: [],
				src_macs: [],
				action: (preset && preset.action) ? preset.action : 'server',
				target_sub: '',
				target_server: ''
			};

			var nameIn = E('input', { 'type': 'text', 'class': 'rn-input', 'value': draft.name, 'placeholder': 'Например: ChatGPT через США или Apple TV через Финляндию' });
			var entriesTa = E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:95px' }, draft.entries.join('\n'));
			var macsIn = E('input', { 'type': 'text', 'class': 'rn-input rn-input-mono', 'value': draft.macs.join(', '), 'placeholder': 'aa:bb:cc:dd:ee:ff (можно выбрать устройство ниже)' });
			var devPickWrap = E('div', { 'class': 'rn-quickbar' });
			var srcSel = E('select', { 'class': 'rn-select' });

			srcSel.appendChild(E('option', { 'value': '' }, 'Все устройства в сети'));
			var curSrc = (draft.src_macs.length > 0) ? ('mac:' + draft.src_macs[0]) : ((draft.src_ips.length > 0) ? ('ip:' + draft.src_ips[0]) : '');
			lanDevices.forEach(function(d) {
				var v = d.mac ? ('mac:' + d.mac.toLowerCase()) : ('ip:' + d.ip);
				var lbl = (d.name || d.ip || d.mac) + (d.ip ? (' (' + d.ip + ')') : '');
				var opt = E('option', { 'value': v }, lbl);
				if (v === curSrc) opt.selected = true;
				srcSel.appendChild(opt);
			});
			var srcWrap = E('div', { 'class': 'rn-field' }, [
				E('label', { 'class': 'rn-field-label' }, 'Ограничить конкретным устройством (опционально)'),
				srcSel
			]);

			var srvSel = E('select', { 'class': 'rn-select' },
				api.buildServerOptions(servers, draft.target_sub ? (draft.target_sub + '::' + draft.target_server) : '', 'Выберите сервер')
			);
			var srvAiSlot = E('div', { 'style': 'min-height:20px' });
			var srvAiTimer = null;
			function updateModalServerAi(force) {
				srvAiSlot.innerHTML = '';
				var v = srvSel.value || '';
				var sep = v.indexOf('::');
				if (sep === -1) return;
				var sId = v.slice(0, sep), sName = v.slice(sep + 2);
				var cached = !force ? api.getCachedAi(sId, sName) : null;
				var refresh = function() { updateModalServerAi(true); };
				if (cached) {
					srvAiSlot.appendChild(api.renderAiBadges(cached, false, refresh));
					return;
				}
				srvAiSlot.appendChild(api.renderAiBadges(null, true, null));
				api.fetchAi(sId, sName, !!force).then(function(res) {
					if (srvSel.value !== v) return;
					srvAiSlot.innerHTML = '';
					if (res) srvAiSlot.appendChild(api.renderAiBadges(res, false, refresh));
				});
			}
			srvSel.addEventListener('change', function() {
				if (srvAiTimer) window.clearTimeout(srvAiTimer);
				srvAiTimer = window.setTimeout(function() { updateModalServerAi(false); }, 250);
			});
			if (draft.target_sub && draft.target_server) updateModalServerAi(false);
			var srvWrap = E('div', { 'class': 'rn-field' }, [
				E('label', { 'class': 'rn-field-label' }, 'Целевой VPN-сервер (из любой подписки)'),
				srvSel,
				srvAiSlot
			]);

			var kindSeg = api.makeSegmented([
				{ value: 'domain', label: 'Домены и сайты' },
				{ value: 'ip', label: 'Подсети и IP' },
				{ value: 'device', label: 'Устройство LAN' }
			], draft.match_kind, function(v) {
				draft.match_kind = v;
				syncModal();
			});

			var actSeg = api.makeSegmented([
				{ value: 'server', label: 'Конкретный сервер' },
				{ value: 'proxy', label: 'Основной VPN' },
				{ value: 'direct', label: 'Напрямую' },
				{ value: 'block', label: 'Блокировать' }
			], draft.action, function(v) {
				draft.action = v;
				syncModal();
			});

			var entriesLbl = E('label', { 'class': 'rn-field-label' }, '');
			var presetQuickWrap = E('div', { 'class': 'rn-quickbar' });
			var macFieldWrap = E('div', { 'class': 'rn-field' }, [
				E('label', { 'class': 'rn-field-label' }, 'MAC-адреса устройств (через запятую, сохраняются при смене IP)'),
				macsIn,
				devPickWrap
			]);

			function renderDeviceChips() {
				devPickWrap.innerHTML = '';
				if (lanDevices.length === 0) return;
				devPickWrap.appendChild(E('span', {}, 'Добавить из сети:'));
				lanDevices.slice(0, 14).forEach(function(d) {
					var label = (d.name || d.ip || d.mac) + (d.ip ? (' (' + d.ip + ')') : '');
					devPickWrap.appendChild(E('button', {
						'type': 'button',
						'class': 'rn-quick-link',
						'click': function() {
							if (d.mac) {
								var list = macsIn.value.split(/[,\s]+/).map(function(x) { return x.trim().toLowerCase(); }).filter(Boolean);
								if (list.indexOf(d.mac.toLowerCase()) === -1) list.push(d.mac.toLowerCase());
								macsIn.value = list.join(', ');
							} else if (d.ip) {
								var lines = api.linesToArray(entriesTa.value);
								if (lines.indexOf(d.ip) === -1) lines.push(d.ip);
								entriesTa.value = lines.join('\n');
							}
							if (!nameIn.value.trim()) nameIn.value = d.name || d.ip || d.mac;
						}
					}, '+ ' + label));
				});
			}

			function syncModal() {
				srvWrap.style.display = (draft.action === 'server') ? '' : 'none';
				macFieldWrap.style.display = (draft.match_kind === 'device') ? '' : 'none';
				srcWrap.style.display = (draft.match_kind === 'device') ? 'none' : '';
				presetQuickWrap.innerHTML = '';

				if (draft.match_kind === 'domain') {
					entriesLbl.textContent = 'Домены или geosite (по одному в строке: youtube.com, full:, keyword:, geosite:)';
					entriesTa.placeholder = 'openai.com\nchatgpt.com\nclaude.ai\ngeosite:openai';
					presetQuickWrap.appendChild(E('span', {}, 'Наборы:'));
					Object.keys(DOMAIN_PRESETS).forEach(function(pname) {
						presetQuickWrap.appendChild(E('button', {
							'type': 'button',
							'class': 'rn-quick-link',
							'click': function() {
								var cur = api.linesToArray(entriesTa.value);
								DOMAIN_PRESETS[pname].forEach(function(x) { if (cur.indexOf(x) === -1) cur.push(x); });
								entriesTa.value = cur.join('\n');
								if (!nameIn.value.trim()) nameIn.value = pname;
							}
						}, '+ ' + pname));
					});
				} else if (draft.match_kind === 'ip') {
					entriesLbl.textContent = 'Подсети CIDR или geoip (по одной в строке)';
					entriesTa.placeholder = '91.108.56.0/22\n149.154.160.0/20\ngeoip:telegram';
					presetQuickWrap.appendChild(E('span', {}, 'Наборы:'));
					Object.keys(SUBNET_PRESETS).forEach(function(pname) {
						presetQuickWrap.appendChild(E('button', {
							'type': 'button',
							'class': 'rn-quick-link',
							'click': function() {
								var cur = api.linesToArray(entriesTa.value);
								SUBNET_PRESETS[pname].forEach(function(x) { if (cur.indexOf(x) === -1) cur.push(x); });
								entriesTa.value = cur.join('\n');
								if (!nameIn.value.trim()) nameIn.value = pname;
							}
						}, '+ ' + pname));
					});
				} else {
					entriesLbl.textContent = 'IP-адреса или LAN-подсети (опционально, если задан MAC)';
					entriesTa.placeholder = '192.168.1.50\n192.168.2.0/24';
					renderDeviceChips();
				}
			}

			syncModal();

			var btnOk = E('button', {
				'type': 'button',
				'class': 'rn-btn rn-btn-primary',
				'click': function() {
					var entries = api.linesToArray(entriesTa.value);
					var macs = (draft.match_kind === 'device')
						? macsIn.value.split(/[,\s]+/).map(function(x) { return x.trim().toLowerCase(); }).filter(Boolean)
						: [];
					if (entries.length === 0 && macs.length === 0) {
						ui.addNotification(null, E('p', 'Укажите хотя бы один домен, подсеть или устройство'), 'warning');
						return;
					}
					var tSub = '', tSrv = '';
					if (draft.action === 'server') {
						var sv = srvSel.value || '';
						var sep = sv.indexOf('::');
						if (sep === -1) {
							ui.addNotification(null, E('p', 'Выберите целевой сервер'), 'warning');
							return;
						}
						tSub = sv.slice(0, sep);
						tSrv = sv.slice(sep + 2);
					}
					var srcIps = [], srcMacs = [];
					if (draft.match_kind !== 'device' && srcSel.value) {
						if (srcSel.value.indexOf('mac:') === 0) srcMacs.push(srcSel.value.slice(4));
						else if (srcSel.value.indexOf('ip:') === 0) srcIps.push(srcSel.value.slice(3));
					}
					var item = {
						name: nameIn.value.trim() || (entries[0] || macs[0] || 'Правило'),
						enabled: draft.enabled,
						match_kind: draft.match_kind,
						entries: entries,
						macs: macs,
						src_ips: srcIps,
						src_macs: srcMacs,
						action: draft.action,
						target_sub: tSub,
						target_server: tSrv
					};
					if (editIdx >= 0) splitRules[editIdx] = item;
					else splitRules.push(item);
					ui.hideModal();
					markSplitDirty();
					renderSplitRules();
				}
			}, editIdx >= 0 ? 'Сохранить правило' : 'Добавить правило');

			ui.showModal(editIdx >= 0 ? 'Редактировать правило' : 'Новое правило маршрутизации', [
				E('div', { 'class': 'rn-modal-form' }, [
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'Название правила'), nameIn]),
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'Что сопоставлять'), kindSeg.el]),
					macFieldWrap,
					E('div', { 'class': 'rn-field' }, [entriesLbl, presetQuickWrap, entriesTa]),
					srcWrap,
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'Куда направить трафик'), actSeg.el]),
					srvWrap,
					E('div', { 'class': 'rn-modal-actions' }, [
						E('button', { 'type': 'button', 'class': 'rn-btn', 'click': ui.hideModal }, 'Отмена'),
						btnOk
					])
				])
			]);
		}

		function renderSplitRules() {
			splitListEl.innerHTML = '';
			if (splitRules.length === 0) {
				splitListEl.appendChild(E('div', { 'class': 'rn-note', 'style': 'padding:6px 0' },
					'Правил пока нет. Можно направить ChatGPT или Claude через сервер в США, YouTube через Финляндию, а конкретное устройство через выделенный узел.'
				));
				return;
			}
			splitRules.forEach(function(r, idx) {
				var kindName = r.match_kind === 'ip' ? 'Подсети' : (r.match_kind === 'device' ? 'Устройство' : 'Домены');
				var allItems = (r.macs || []).map(function(m) { return deviceLabelByMacOrIp(m, ''); }).concat(r.entries || []);
				var preview = allItems.slice(0, 4).join(', ') + (allItems.length > 4 ? (' +' + (allItems.length - 4)) : '');

				var targetPill;
				if (r.action === 'server') {
					var ok = serverExists(r.target_sub, r.target_server);
					targetPill = E('span', { 'class': 'rn-pill ' + (ok ? 'rn-pill-accent' : 'rn-pill-warn') },
						(r.target_server || '?') + (ok ? '' : ' (не найден)')
					);
				} else if (r.action === 'direct') {
					targetPill = E('span', { 'class': 'rn-pill rn-pill-ok' }, 'Напрямую');
				} else if (r.action === 'block') {
					targetPill = E('span', { 'class': 'rn-pill rn-pill-err' }, 'Блокировать');
				} else {
					targetPill = E('span', { 'class': 'rn-pill rn-pill-accent' }, 'Основной VPN');
				}

				var srcParts = [];
				(r.src_macs || []).forEach(function(m) { srcParts.push('Устройство: ' + deviceLabelByMacOrIp(m, '')); });
				(r.src_ips || []).forEach(function(ip) { srcParts.push('Устройство: ' + deviceLabelByMacOrIp('', ip)); });

				var sw = api.makeSwitch(r.enabled !== false, function(on) {
					r.enabled = on;
					markSplitDirty();
					renderSplitRules();
				});

				var row = E('div', { 'class': 'rn-rule-row' + (r.enabled === false ? ' is-disabled' : '') }, [
					sw.el,
					E('div', { 'class': 'rn-rule-main' }, [
						E('div', { 'class': 'rn-rule-head' }, [
							E('span', { 'class': 'rn-row-label' }, r.name || ('Правило #' + (idx + 1))),
							targetPill,
							E('span', { 'class': 'rn-note' }, [kindName].concat(srcParts).join(' · '))
						]),
						E('div', { 'class': 'rn-mono rn-note' }, preview || '-')
					]),
					E('div', { 'class': 'rn-actions' }, [
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-icon',
							'title': 'Выше по приоритету',
							'disabled': idx === 0 ? '' : null,
							'click': function() {
								var tmp = splitRules[idx - 1];
								splitRules[idx - 1] = splitRules[idx];
								splitRules[idx] = tmp;
								markSplitDirty();
								renderSplitRules();
							}
						}, '↑'),
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-icon',
							'title': 'Ниже по приоритету',
							'disabled': idx === splitRules.length - 1 ? '' : null,
							'click': function() {
								var tmp = splitRules[idx + 1];
								splitRules[idx + 1] = splitRules[idx];
								splitRules[idx] = tmp;
								markSplitDirty();
								renderSplitRules();
							}
						}, '↓'),
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-sm',
							'click': function() { openRuleModal(idx, null); }
						}, 'Изменить'),
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-sm rn-btn-danger',
							'click': function() {
								splitRules.splice(idx, 1);
								markSplitDirty();
								renderSplitRules();
							}
						}, 'Удалить')
					])
				]);
				splitListEl.appendChild(row);
			});
		}

		var splitQuickBar = E('div', { 'class': 'rn-quickbar' }, [E('span', {}, 'Быстрые шаблоны:')].concat(SPLIT_PRESETS.map(function(p) {
			return E('button', {
				'type': 'button',
				'class': 'rn-quick-link',
				'click': function() { openRuleModal(-1, p); }
			}, '+ ' + p.name);
		})));

		renderSplitRules();

		// ── Routing lists & SNI controls ──
		var routerSw = api.makeSwitch(includeRouter, markDirty);
		var sniSw = api.makeSwitch(sniEnabled, markDirty);
		var sniPortsIn = watch(E('input', { 'type': 'text', 'class': 'rn-input rn-input-mono', 'value': sniPorts, 'style': 'max-width:150px', 'placeholder': '80 443' }));
		var quicSel = watch(E('select', { 'class': 'rn-select' }, [
			E('option', { 'value': 'sniff', 'selected': quicMode === 'sniff' ? '' : null }, 'Сниффинг QUIC SNI (проксировать совпавшие)'),
			E('option', { 'value': 'block_matched', 'selected': quicMode === 'block_matched' ? '' : null }, 'Блокировать QUIC для VPN-доменов (откат на TCP)'),
			E('option', { 'value': 'off', 'selected': quicMode === 'off' ? '' : null }, 'Выкл (не перехватывать UDP 443)')
		]));
		var sniOverrideSw = api.makeSwitch(sniOverride, markDirty);
		var sniffDelayIn = watch(E('input', { 'type': 'number', 'min': '0', 'max': '5000', 'step': '50', 'class': 'rn-input rn-input-mono', 'value': sniffBypassDelay, 'style': 'max-width:120px', 'placeholder': '0' }));
		var dnsmasqSw = api.makeSwitch(dnsmasqNft, markDirty);
		var bypassRuSw = api.makeSwitch(bypassRuDirect, markDirty);
		var bypassRuWarn = E('div', { 'class': 'rn-note', 'style': 'margin-top:6px;color:var(--rn-warn,#b45309);display:none' }, '');
		function syncBypassRuWarn() {
			if (!bypassRuSw.chk.checked) {
				bypassRuWarn.style.display = 'none';
				return;
			}
			bypassRuWarn.style.display = '';
			bypassRuWarn.textContent = 'При доменных правилах проксирования, блокировки или выбора сервера ryNet отключит обход и сохранит проверку имени. Это действует и с dnsmasq-full, потому что часть запросов может идти через другой DNS.';
		}
		bypassRuSw.chk.addEventListener('change', syncBypassRuWarn);
		syncBypassRuWarn();

		var taProxyDom = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:130px', 'placeholder': 'youtube.com\ninstagram.com\nfull:api.openai.com\nkeyword:discord\ngeosite:youtube' }, proxyDomains));
		var taProxySub = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:130px', 'placeholder': '91.108.56.0/22\n149.154.160.0/20\n2001:67c:4e8::/48\ngeoip:telegram' }, proxySubnets));
		var taDirectDom = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:96px', 'placeholder': 'ru\nsu\nxn--p1ai\ngosuslugi.ru' }, directDomains));
		var taDirectSub = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:96px', 'placeholder': '192.168.0.0/16\n10.0.0.0/8' }, directSubnets));
		var taRemoteDom = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:76px', 'placeholder': 'https://example.com/domains.txt (кэшируется в /tmp, 0 байт flash)' }, remoteDomLists));
		var taRemoteSub = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:76px', 'placeholder': 'https://example.com/subnets.txt (кэшируется в /tmp, 0 байт flash)' }, remoteSubLists));
		var taSniffExcl = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:76px', 'placeholder': '198.41.192.0/24:7844@250ms\n198.41.200.0/24:7844@250ms\n:22\n:3306' }, sniffExclude));
		var taCustom = watch(E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:115px', 'placeholder': '# Синтаксис Mihomo:\n# SRC-IP-CIDR,192.168.1.50/32,PROXY\n# AND,((SRC-IP-CIDR,192.168.1.60/32),(DOMAIN-SUFFIX,youtube.com)),DIRECT' }, customInfo.text || ''));

		function appendUnique(textarea, items) {
			var cur = api.linesToArray(textarea.value);
			items.forEach(function(item) {
				if (cur.indexOf(item) === -1) cur.push(item);
			});
			textarea.value = cur.join('\n');
			markDirty();
		}

		var domPresetBar = E('div', { 'class': 'rn-quickbar' }, [E('span', {}, 'Добавить:')].concat(Object.keys(DOMAIN_PRESETS).map(function(name) {
			return E('button', { 'type': 'button', 'class': 'rn-quick-link', 'click': function() { appendUnique(taProxyDom, DOMAIN_PRESETS[name]); } }, '+ ' + name);
		})));

		var subPresetBar = E('div', { 'class': 'rn-quickbar' }, [E('span', {}, 'Добавить:')].concat(Object.keys(SUBNET_PRESETS).map(function(name) {
			return E('button', { 'type': 'button', 'class': 'rn-quick-link', 'click': function() { appendUnique(taProxySub, SUBNET_PRESETS[name]); } }, '+ ' + name);
		})));

		var btnUpdateGeo = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'click': function() {
				btnUpdateGeo.disabled = true;
				btnUpdateGeo.textContent = 'Загрузка в /tmp…';
				api.updateGeo('0').then(function(r) {
					btnUpdateGeo.disabled = false;
					btnUpdateGeo.textContent = 'Обновить списки (/tmp)';
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else {
						var u = (r && r.updated) ? r.updated.length : 0;
						var f = (r && r.failed) ? r.failed.length : 0;
						ui.addNotification(null, E('p', 'Обновлено списков в /tmp: ' + u + (f ? (', ошибок: ' + f) : '')), f ? 'warning' : 'info');
					}
				});
			}
		}, 'Обновить списки (/tmp)');

		var btnInspect = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'click': function() {
				api.inspectRouting().then(function(r) {
					ui.showModal('Эффективная таблица маршрутизации', [
						E('pre', { 'class': 'rn-console' }, JSON.stringify(r, null, 2)),
						E('div', { 'class': 'rn-modal-actions' }, [
							E('button', { 'type': 'button', 'class': 'rn-btn', 'click': ui.hideModal }, 'Закрыть')
						])
					]);
				});
			}
		}, 'Inspect');

		var btnSave = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-primary',
			'click': function() {
				btnSave.disabled = true;
				btnSave.textContent = (uiMode === 'smart_ru') ? 'Загрузка RU-баз…' : 'Сохранение…';
				var saveScope = (uiMode === 'smart_ru') ? 'all_lan' : uiMode;
				var saveMode = (uiMode === 'smart_ru') ? 'smart' : ((uiMode === 'all_lan') ? routingModeSel.value : 'direct');
				var p = splitDirty ? api.saveSplitRules(splitRules) : Promise.resolve({ ok: true });
				p.then(function() {
					splitDirty = false;
					btnSaveSplit.style.display = 'none';
					return api.saveRouting(
						saveScope,
						saveMode,
						routerSw.chk.checked ? '1' : '0',
						sniSw.chk.checked ? '1' : '0',
						sniPortsIn.value.trim() || '80 443',
						quicSel.value,
						sniOverrideSw.chk.checked ? '1' : '0',
						String(Math.max(0, Math.min(5000, parseInt(sniffDelayIn.value, 10) || 0))),
						dnsmasqSw.chk.checked ? '1' : '0',
						bypassRuSw.chk.checked ? '1' : '0',
						api.linesToArray(taProxyDom.value),
						api.linesToArray(taProxySub.value),
						api.linesToArray(taDirectDom.value),
						api.linesToArray(taDirectSub.value),
						api.linesToArray(taRemoteDom.value),
						api.linesToArray(taRemoteSub.value),
						api.linesToArray(taSniffExcl.value),
						taCustom.value
					);
				}).then(function(r) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					if (r && r.error) {
						ui.addNotification(null, E('p', r.error), 'danger');
					} else {
						clearDirty();
						ui.addNotification(null, E('p', 'Правила маршрутизации сохранены и применены'), 'info');
					}
				}).catch(function(e) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Сохранить и применить');

		var scopeCardNodes = [
			makeScopeCard('selective', 'Выборочный (Подсети и SNI)', 'В VPN идут только указанные подсети и SNI-домены. Остальной трафик остаётся напрямую в ядре.'),
			makeScopeCard('smart_ru', 'Зарубежка в VPN, РФ напрямую', 'Вся зарубежка идёт через VPN, а РФ-подсети (geoip:ru), .ru/.рф, банки, Яндекс, ВК и торренты идут напрямую.'),
			makeScopeCard('devices_only', 'Только выбранные устройства', 'Роутер и обычные клиенты не перехватываются. VPN работает только для клиентов из вкладки «Устройства».'),
			makeScopeCard('all_lan', 'Весь LAN-трафик', 'Весь трафик сети идёт через движок ryNet по правилам подписки или в глобальном режиме, кроме исключённых устройств.')
		];
		updateScopeUI();

		return E('div', { 'class': 'rn-page' }, [
			E('header', { 'class': 'rn-topbar' }, [
				E('div', { 'class': 'rn-topbar-left' }, [
					E('h1', { 'class': 'rn-h1' }, 'Маршрутизация'),
					dirtyEl
				]),
				E('div', { 'class': 'rn-actions' }, [btnUpdateGeo, btnInspect, btnSave])
			]),
			E('section', { 'class': 'rn-sec' }, [
				E('div', { 'class': 'rn-sec-head' }, [
					E('h2', { 'class': 'rn-h2' }, 'Режим охвата трафика')
				]),
				E('div', { 'class': 'rn-choice-grid', 'role': 'radiogroup' }, scopeCardNodes),
				routingModePanel,
				E('div', { 'class': 'rn-list', 'style': 'margin-top:14px' }, [
					E('div', { 'class': 'rn-row' }, [
						E('div', { 'class': 'rn-row-info' }, [
							E('div', { 'class': 'rn-row-label' }, 'Включить для трафика самого роутера (OUTPUT)'),
							E('div', { 'class': 'rn-row-desc' }, 'По умолчанию выключено, чтобы не затрагивать системные сервисы самого роутера')
						]),
						E('div', { 'class': 'rn-row-ctrl' }, [routerSw.el])
					])
				])
			]),
			E('section', { 'class': 'rn-sec' }, [
				E('div', { 'class': 'rn-sec-head' }, [
					E('div', {}, [
						E('h2', { 'class': 'rn-h2' }, 'Раздельная маршрутизация по серверам'),
						E('p', { 'class': 'rn-sec-desc' }, 'Направляйте отдельные сайты, подсети или устройства через разные VPN-серверы из любых подписок. Правила проверяются сверху вниз и имеют высший приоритет.')
					]),
					E('div', { 'class': 'rn-actions' }, [
						btnSaveSplit,
						E('button', {
							'type': 'button',
							'class': 'rn-btn',
							'click': function() { openRuleModal(-1, null); }
						}, '+ Добавить правило')
					])
				]),
				splitQuickBar,
				splitListEl
			]),
			E('div', { 'class': 'rn-split-2' }, [
				E('div', { 'class': 'rn-split-col' }, [
					E('div', {}, [
						E('h2', { 'class': 'rn-h2' }, 'Домены и SNI в основной VPN'),
						E('p', { 'class': 'rn-sec-desc' }, 'По одному в строке: домен (youtube.com включает поддомены), full:, keyword:, regexp:, geosite:.')
					]),
					domPresetBar,
					taProxyDom,
					E('div', { 'class': 'rn-list' }, [
						E('div', { 'class': 'rn-row' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, 'SNI-инспекция TLS / HTTP'),
								E('div', { 'class': 'rn-row-desc' }, 'Определяет домен по ClientHello в nftables и ядре')
							]),
							E('div', { 'class': 'rn-row-ctrl' }, [sniSw.el])
						]),
						E('div', { 'class': 'rn-row' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, 'Порты TCP для SNI')
							]),
							E('div', { 'class': 'rn-row-ctrl' }, [sniPortsIn])
						]),
						E('div', { 'class': 'rn-row rn-row-stack' }, [
							E('div', { 'class': 'rn-row-label' }, 'Обработка QUIC (UDP 443)'),
							quicSel
						]),
						E('div', { 'class': 'rn-row' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, 'Подменять адрес по SNI'),
								E('div', { 'class': 'rn-row-desc' }, 'Защита от подмены DNS на стороне провайдера')
							]),
							E('div', { 'class': 'rn-row-ctrl' }, [sniOverrideSw.el])
						]),
						E('div', { 'class': 'rn-row' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, 'Заполнять nftset через dnsmasq-full'),
								E('div', { 'class': 'rn-row-desc' }, 'Дополнительно для не-TLS портов по DNS-ответам')
							]),
							E('div', { 'class': 'rn-row-ctrl' }, [dnsmasqSw.el])
						]),
						E('div', { 'class': 'rn-row' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, 'Пропускать РФ-подсети (geoip:ru) мимо SNI в ядре'),
								E('div', { 'class': 'rn-row-desc' }, 'В выборочном режиме отправляет трафик к российским IP напрямую, если правила маршрутизации не требуют проверки имени. По умолчанию выключено.'),
								bypassRuWarn
							]),
							E('div', { 'class': 'rn-row-ctrl' }, [bypassRuSw.el])
						])
					]),
					E('details', { 'class': 'rn-disclosure', 'open': (sniffExclude || Number(sniffBypassDelay) > 0) ? '' : null }, [
						E('summary', {}, [
							api.svgIcon('chevron', 'rn-chevron'),
							E('span', {}, 'Исключения из сниффинга (CIDR и порты)')
						]),
						E('div', { 'class': 'rn-disclosure-body rn-field' }, [
							E('div', { 'class': 'rn-note' }, 'Совпавшие цели подключаются без буферизации 500 мс и локального SNI-сниффинга. Формат: CIDR:порт, :порт или CIDR:порт@250ms (задержка первого пакета после dial для обхода серверного destOverride, например cloudflared).'),
							E('div', { 'class': 'rn-quickbar' }, [
								E('span', {}, 'Добавить:'),
								E('button', { 'type': 'button', 'class': 'rn-quick-link', 'click': function() { appendUnique(taSniffExcl, ['198.41.192.0/24:7844@250ms', '198.41.200.0/24:7844@250ms']); } }, '+ Cloudflared (7844)'),
								E('button', { 'type': 'button', 'class': 'rn-quick-link', 'click': function() { appendUnique(taSniffExcl, [':22', ':25', ':587', ':3306']); } }, '+ SSH / SMTP / MySQL')
							]),
							taSniffExcl,
							E('div', { 'class': 'rn-row' }, [
								E('div', { 'class': 'rn-row-info' }, [
									E('div', { 'class': 'rn-row-label' }, 'Задержка первого пакета по умолчанию (мс)')
								]),
								E('div', { 'class': 'rn-row-ctrl' }, [sniffDelayIn])
							])
						])
					])
				]),
				E('div', { 'class': 'rn-split-col' }, [
					E('div', {}, [
						E('h2', { 'class': 'rn-h2' }, 'Подсети и IP (CIDR) в основной VPN'),
						E('p', { 'class': 'rn-sec-desc' }, 'IPv4/IPv6 подсети (например 91.108.56.0/22) или geoip:. Весь TCP и UDP трафик к ним пойдёт в VPN напрямую через nftables.')
					]),
					subPresetBar,
					taProxySub,
					E('div', { 'class': 'rn-field', 'style': 'margin-top:6px' }, [
						E('label', { 'class': 'rn-field-label' }, 'Удалённые URL-списки доменов (хранятся в /tmp)'),
						taRemoteDom
					]),
					E('div', { 'class': 'rn-field' }, [
						E('label', { 'class': 'rn-field-label' }, 'Удалённые URL-списки подсетей CIDR (хранятся в /tmp)'),
						taRemoteSub
					])
				])
			]),
			E('div', { 'class': 'rn-split-2' }, [
				E('div', { 'class': 'rn-split-col' }, [
					E('h2', { 'class': 'rn-h2' }, 'Исключения: домены напрямую'),
					taDirectDom
				]),
				E('div', { 'class': 'rn-split-col' }, [
					E('h2', { 'class': 'rn-h2' }, 'Исключения: подсети напрямую'),
					taDirectSub
				])
			]),
			E('section', { 'class': 'rn-sec' }, [
				E('details', { 'class': 'rn-disclosure', 'style': 'border-top:none;padding-top:0' }, [
					E('summary', {}, [
						api.svgIcon('chevron', 'rn-chevron'),
						E('span', {}, 'Продвинутые правила (синтаксис Mihomo: SRC-IP-CIDR, DST-PORT, GEOSITE, AND/OR)')
					]),
					E('div', { 'class': 'rn-disclosure-body' }, [taCustom])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
