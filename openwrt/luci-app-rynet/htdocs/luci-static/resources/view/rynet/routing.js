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

		var proxyDomains = api.arrayToLines(uci.get('rynet', 'rules', 'proxy_domains'));
		var proxySubnets = api.arrayToLines(uci.get('rynet', 'rules', 'proxy_subnets'));
		var directDomains = api.arrayToLines(uci.get('rynet', 'rules', 'direct_domains'));
		var directSubnets = api.arrayToLines(uci.get('rynet', 'rules', 'direct_subnets'));
		var remoteDomLists = api.arrayToLines(uci.get('rynet', 'rules', 'remote_domain_lists'));
		var remoteSubLists = api.arrayToLines(uci.get('rynet', 'rules', 'remote_subnet_lists'));
		var sniffExclude = api.arrayToLines(uci.get('rynet', 'rules', 'sniff_exclude'));

		// ── Scope selector cards ──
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
			var head = E('div', { 'class': 'rynet-scope-head' }, [E('strong', {}, title), badge]);
			var el = E('div', {
				'class': 'rynet-scope-opt',
				'click': function() { uiMode = id; updateScopeUI(); }
			}, [head, E('span', {}, desc)]);
			scopeCards[id] = { el: el, badge: badge };
			return el;
		}

		// ── Per-Server Split Routing section ──
		var splitListEl = E('div', { 'class': 'rynet-rule-list' });
		var splitDirty = false;
		var btnSaveSplit = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-apply',
			'style': 'display:none',
			'click': function() { saveSplitOnly(); }
		}, 'Применить правила серверов');

		function markSplitDirty() {
			splitDirty = true;
			btnSaveSplit.style.display = '';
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

			var nameIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': draft.name, 'placeholder': 'Например: ChatGPT → США или Apple TV → Финляндия' });
			var entriesTa = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:95px' }, draft.entries.join('\n'));
			var macsIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': draft.macs.join(', '), 'placeholder': 'aa:bb:cc:dd:ee:ff (можно выбрать устройство ниже)' });
			var devPickWrap = E('div', { 'class': 'rynet-presets' });
			var srcWrap = E('div', { 'class': 'rynet-field' });
			var srcSel = E('select', { 'class': 'cbi-input-select' });

			srcSel.appendChild(E('option', { 'value': '' }, 'Все устройства в сети'));
			var curSrc = (draft.src_macs.length > 0) ? ('mac:' + draft.src_macs[0]) : ((draft.src_ips.length > 0) ? ('ip:' + draft.src_ips[0]) : '');
			lanDevices.forEach(function(d) {
				var v = d.mac ? ('mac:' + d.mac.toLowerCase()) : ('ip:' + d.ip);
				var lbl = (d.name || d.ip || d.mac) + (d.ip ? (' (' + d.ip + ')') : '');
				var opt = E('option', { 'value': v }, lbl);
				if (v === curSrc) opt.selected = true;
				srcSel.appendChild(opt);
			});
			srcWrap.appendChild(E('label', {}, 'Ограничить конкретным устройством (опционально)'));
			srcWrap.appendChild(srcSel);

			var srvSel = E('select', { 'class': 'cbi-input-select' },
				api.buildServerOptions(servers, draft.target_sub ? (draft.target_sub + '::' + draft.target_server) : '', '— Выберите сервер —')
			);
			var srvAiSlot = E('div', { 'style': 'margin-top:4px;min-height:20px' });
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
			var srvWrap = E('div', { 'class': 'rynet-field' }, [
				E('label', {}, 'Целевой VPN-сервер (из любой подписки)'),
				srvSel,
				srvAiSlot
			]);

			var kindBtns = {};
			var kindBar = E('div', { 'class': 'rynet-seg' }, [
				['domain', 'Домены / Сайты'],
				['ip', 'Подсети / IP'],
				['device', 'Устройство LAN']
			].map(function(pair) {
				var b = E('button', {
					'type': 'button',
					'class': 'rynet-seg-btn',
					'click': function() { draft.match_kind = pair[0]; syncModal(); }
				}, pair[1]);
				kindBtns[pair[0]] = b;
				return b;
			}));

			var actBtns = {};
			var actBar = E('div', { 'class': 'rynet-seg' }, [
				['server', 'Конкретный сервер'],
				['proxy', 'Основной VPN'],
				['direct', 'Напрямую'],
				['block', 'Блокировать']
			].map(function(pair) {
				var b = E('button', {
					'type': 'button',
					'class': 'rynet-seg-btn',
					'click': function() { draft.action = pair[0]; syncModal(); }
				}, pair[1]);
				actBtns[pair[0]] = b;
				return b;
			}));

			var entriesLbl = E('label', {}, '');
			var presetChipsWrap = E('div', { 'class': 'rynet-presets' });
			var macFieldWrap = E('div', { 'class': 'rynet-field' }, [
				E('label', {}, 'MAC-адреса устройств (через запятую — работают даже при смене IP по DHCP)'),
				macsIn,
				devPickWrap
			]);

			function renderDeviceChips() {
				devPickWrap.innerHTML = '';
				lanDevices.slice(0, 16).forEach(function(d) {
					var label = (d.name || d.ip || d.mac) + (d.ip ? (' · ' + d.ip) : '');
					devPickWrap.appendChild(E('button', {
						'type': 'button',
						'class': 'rynet-chip',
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
				Object.keys(kindBtns).forEach(function(k) {
					kindBtns[k].className = 'rynet-seg-btn' + (draft.match_kind === k ? ' is-active' : '');
				});
				Object.keys(actBtns).forEach(function(k) {
					actBtns[k].className = 'rynet-seg-btn' + (draft.action === k ? ' is-active' : '');
				});
				srvWrap.style.display = (draft.action === 'server') ? '' : 'none';
				macFieldWrap.style.display = (draft.match_kind === 'device') ? '' : 'none';
				srcWrap.style.display = (draft.match_kind === 'device') ? 'none' : '';
				presetChipsWrap.innerHTML = '';

				if (draft.match_kind === 'domain') {
					entriesLbl.textContent = 'Домены / geosite (по одному в строке: youtube.com, full:, keyword:, geosite:)';
					entriesTa.placeholder = 'openai.com\nchatgpt.com\nclaude.ai\ngeosite:openai';
					Object.keys(DOMAIN_PRESETS).forEach(function(pname) {
						presetChipsWrap.appendChild(E('button', {
							'type': 'button',
							'class': 'rynet-chip',
							'click': function() {
								var cur = api.linesToArray(entriesTa.value);
								DOMAIN_PRESETS[pname].forEach(function(x) { if (cur.indexOf(x) === -1) cur.push(x); });
								entriesTa.value = cur.join('\n');
								if (!nameIn.value.trim()) nameIn.value = pname;
							}
						}, '+ ' + pname));
					});
				} else if (draft.match_kind === 'ip') {
					entriesLbl.textContent = 'Подсети CIDR или geoip: (по одной в строке)';
					entriesTa.placeholder = '91.108.56.0/22\n149.154.160.0/20\ngeoip:telegram';
					Object.keys(SUBNET_PRESETS).forEach(function(pname) {
						presetChipsWrap.appendChild(E('button', {
							'type': 'button',
							'class': 'rynet-chip',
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
				'class': 'btn cbi-button-apply',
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
				E('div', { 'class': 'rynet-modal-form' }, [
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Название правила'), nameIn]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Что сопоставлять'), kindBar]),
					macFieldWrap,
					E('div', { 'class': 'rynet-field' }, [entriesLbl, presetChipsWrap, entriesTa]),
					srcWrap,
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Куда направить трафик'), actBar]),
					srvWrap,
					E('div', { 'class': 'rynet-savebar' }, [
						E('button', { 'type': 'button', 'class': 'btn cbi-button-neutral', 'click': ui.hideModal }, 'Отмена'),
						btnOk
					])
				])
			]);
		}

		function renderSplitRules() {
			splitListEl.innerHTML = '';
			if (splitRules.length === 0) {
				splitListEl.appendChild(E('div', { 'class': 'rynet-note' },
					'Правил пока нет. Вы можете направить, например, ChatGPT/Claude через сервер в США, YouTube — через быструю Финляндию, а конкретное устройство (Apple TV / ПК) — через отдельный сервер.'
				));
				return;
			}
			splitRules.forEach(function(r, idx) {
				var kindName = r.match_kind === 'ip' ? 'Подсети' : (r.match_kind === 'device' ? 'Устройство' : 'Домены');
				var allItems = (r.macs || []).map(function(m) { return deviceLabelByMacOrIp(m, ''); }).concat(r.entries || []);
				var preview = allItems.slice(0, 4).join(', ') + (allItems.length > 4 ? (' +' + (allItems.length - 4)) : '');

				var targetBadge;
				if (r.action === 'server') {
					var ok = serverExists(r.target_sub, r.target_server);
					targetBadge = E('span', { 'class': 'rynet-badge ' + (ok ? 'rynet-badge-proxy' : 'rynet-badge-warn') },
						'→ ' + (r.target_server || '?') + (ok ? '' : ' (не найден!)')
					);
				} else if (r.action === 'direct') {
					targetBadge = E('span', { 'class': 'rynet-badge rynet-badge-direct' }, '→ Напрямую');
				} else if (r.action === 'block') {
					targetBadge = E('span', { 'class': 'rynet-badge rynet-badge-block' }, '→ Блокировать');
				} else {
					targetBadge = E('span', { 'class': 'rynet-badge rynet-badge-proxy' }, '→ Основной VPN');
				}

				var srcBadges = [];
				(r.src_macs || []).forEach(function(m) {
					srcBadges.push(E('span', { 'class': 'rynet-badge rynet-badge-muted' }, 'Устр.: ' + deviceLabelByMacOrIp(m, '')));
				});
				(r.src_ips || []).forEach(function(ip) {
					srcBadges.push(E('span', { 'class': 'rynet-badge rynet-badge-muted' }, 'Устр.: ' + deviceLabelByMacOrIp('', ip)));
				});

				var chk = E('input', { 'type': 'checkbox', 'checked': r.enabled !== false ? '' : null });
				chk.addEventListener('change', function() {
					r.enabled = chk.checked;
					markSplitDirty();
					renderSplitRules();
				});

				var row = E('div', { 'class': 'rynet-rule-row' + (r.enabled === false ? ' is-disabled' : '') }, [
					E('label', { 'class': 'rynet-toggle', 'title': 'Вкл/Выкл правило' }, [chk, E('span', { 'class': 'rynet-toggle-track' })]),
					E('div', { 'class': 'rynet-rule-main' }, [
						E('div', { 'class': 'rynet-rule-head' }, [
							E('strong', {}, r.name || ('Правило #' + (idx + 1))),
							E('span', { 'class': 'rynet-badge rynet-badge-muted' }, kindName),
							targetBadge
						].concat(srcBadges)),
						E('div', { 'class': 'rynet-rule-entries' }, preview || '—')
					]),
					E('div', { 'class': 'rynet-actions' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-neutral',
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
							'class': 'btn cbi-button-neutral',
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
							'class': 'btn cbi-button-neutral',
							'click': function() { openRuleModal(idx, null); }
						}, 'Изменить'),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-negative',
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

		var splitQuickBar = E('div', { 'class': 'rynet-presets' }, SPLIT_PRESETS.map(function(p) {
			return E('button', {
				'type': 'button',
				'class': 'rynet-chip',
				'click': function() { openRuleModal(-1, p); }
			}, '+ ' + p.name);
		}));

		renderSplitRules();

		// ── Classic routing lists & SNI controls ──
		var routerChk = E('input', { 'type': 'checkbox', 'checked': includeRouter ? '' : null });
		var sniChk = E('input', { 'type': 'checkbox', 'checked': sniEnabled ? '' : null });
		var sniPortsIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': sniPorts, 'style': 'width:150px', 'placeholder': '80 443' });
		var quicSel = E('select', { 'class': 'cbi-input-select', 'style': 'flex:1 1 220px;max-width:100%' }, [
			E('option', { 'value': 'sniff', 'selected': quicMode === 'sniff' ? '' : null }, 'Сниффинг QUIC SNI (проксировать совпавшие)'),
			E('option', { 'value': 'block_matched', 'selected': quicMode === 'block_matched' ? '' : null }, 'Блокировать QUIC для VPN-доменов (откат на TCP)'),
			E('option', { 'value': 'off', 'selected': quicMode === 'off' ? '' : null }, 'Выкл (не перехватывать UDP 443)')
		]);
		var sniOverrideChk = E('input', { 'type': 'checkbox', 'checked': sniOverride ? '' : null });
		var sniffDelayIn = E('input', { 'type': 'number', 'min': '0', 'max': '5000', 'step': '50', 'class': 'cbi-input-text', 'value': sniffBypassDelay, 'style': 'width:90px', 'placeholder': '0' });
		var dnsmasqChk = E('input', { 'type': 'checkbox', 'checked': dnsmasqNft ? '' : null });

		var taProxyDom = E('textarea', { 'class': 'rynet-textarea', 'placeholder': 'youtube.com\ninstagram.com\nfull:api.openai.com\nkeyword:discord\ngeosite:youtube' }, proxyDomains);
		var taProxySub = E('textarea', { 'class': 'rynet-textarea', 'placeholder': '91.108.56.0/22\n149.154.160.0/20\n2001:67c:4e8::/48\ngeoip:telegram' }, proxySubnets);
		var taDirectDom = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:90px', 'placeholder': 'ru\nsu\nxn--p1ai\ngosuslugi.ru' }, directDomains);
		var taDirectSub = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:90px', 'placeholder': '192.168.0.0/16\n10.0.0.0/8' }, directSubnets);
		var taRemoteDom = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:70px', 'placeholder': 'https://example.com/domains.txt (кэшируется в /tmp, 0 байт flash)' }, remoteDomLists);
		var taRemoteSub = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:70px', 'placeholder': 'https://example.com/subnets.txt (кэшируется в /tmp, 0 байт flash)' }, remoteSubLists);
		var taSniffExcl = E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:70px', 'placeholder': '198.41.192.0/24:7844@250ms\n198.41.200.0/24:7844@250ms\n:22\n:3306' }, sniffExclude);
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
				var p = splitDirty ? api.saveSplitRules(splitRules) : Promise.resolve({ ok: true });
				p.then(function() {
					splitDirty = false;
					btnSaveSplit.style.display = 'none';
					return api.saveRouting(
						saveScope,
						saveMode,
						routerChk.checked ? '1' : '0',
						sniChk.checked ? '1' : '0',
						sniPortsIn.value.trim() || '80 443',
						quicSel.value,
						sniOverrideChk.checked ? '1' : '0',
						String(Math.max(0, Math.min(5000, parseInt(sniffDelayIn.value, 10) || 0))),
						dnsmasqChk.checked ? '1' : '0',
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
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, [
					E('span', {}, 'Раздельная маршрутизация по серверам (приоритетные правила)'),
					E('div', { 'class': 'rynet-actions' }, [
						btnSaveSplit,
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-add',
							'click': function() { openRuleModal(-1, null); }
						}, '+ Добавить правило')
					])
				]),
				E('div', { 'class': 'rynet-note', 'style': 'margin-bottom:6px' }, 'Направляйте отдельные сайты, сервисы, подсети или LAN-устройства через разные VPN-серверы из любых подписок. Правила проверяются сверху вниз и имеют высший приоритет. Работает и при включённом автовыборе основного сервера!'),
				splitQuickBar,
				splitListEl
			]),
			E('div', { 'class': 'rynet-grid-2' }, [
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'SNI и домены → Основной VPN'),
					E('div', { 'class': 'rynet-note' }, 'По одному в строке: домен (youtube.com — включает поддомены), full:, keyword:, regexp:, geosite:.'),
					domPresetBar,
					taProxyDom,
					E('div', { 'class': 'rynet-row', 'style': 'margin-top:10px' }, [
						E('label', { 'class': 'rynet-switch' }, [sniChk, 'SNI-инспекция TLS/HTTP (в nftables и ядре)']),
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
					]),
					E('details', { 'style': 'margin-top:10px', 'open': (sniffExclude || Number(sniffBypassDelay) > 0) ? '' : null }, [
						E('summary', { 'class': 'rynet-note', 'style': 'cursor:pointer;font-weight:600' }, 'Исключения из сниффинга (CIDR / порты, обход серверного SNI)'),
						E('div', { 'class': 'rynet-note', 'style': 'margin:6px 0' }, 'Совпавшие цели подключаются без буферизации 500 мс и локального SNI-сниффинга. Формат: CIDR:порт, :порт или CIDR:порт@250ms (задержка 1-го пакета после dial для обхода серверного destOverride, напр. cloudflared).'),
						E('div', { 'class': 'rynet-presets' }, [
							E('button', { 'type': 'button', 'class': 'rynet-chip', 'click': function() { appendUnique(taSniffExcl, ['198.41.192.0/24:7844@250ms', '198.41.200.0/24:7844@250ms']); } }, '+ Cloudflared (7844)'),
							E('button', { 'type': 'button', 'class': 'rynet-chip', 'click': function() { appendUnique(taSniffExcl, [':22', ':25', ':587', ':3306']); } }, '+ SSH / SMTP / MySQL')
						]),
						taSniffExcl,
						E('div', { 'class': 'rynet-row', 'style': 'margin-top:6px' }, [
							E('span', { 'class': 'rynet-note' }, 'Задержка 1-го пакета по умолчанию для исключений (мс):'),
							sniffDelayIn
						])
					])
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Подсети и IP (CIDR) → Основной VPN'),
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
