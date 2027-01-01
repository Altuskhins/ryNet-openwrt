'use strict';
'require view';
'require poll';
'require ui';
'require rynet.api as api';

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			api.status(),
			api.listServers(''),
			api.getLogs('decisions', 20)
		]);
	},

	render: function(data) {
		var st = data[0] || {};
		var srvData = data[1] || {};
		var decData = data[2] || {};
		var servers = srvData.servers || [];

		var dotEl = E('span', { 'class': 'rn-dot' });
		var titleEl = E('h1', { 'class': 'rn-h1' }, 'ryNet');
		var subEl = E('div', { 'class': 'rn-topbar-sub' }, '');
		var statTraffic = E('div', { 'class': 'rn-metric-val' }, '-');
		var statSpeed = E('div', { 'class': 'rn-metric-sub' }, '-');
		var statFlows = E('div', { 'class': 'rn-metric-val' }, '-');
		var statFlowsSub = E('div', { 'class': 'rn-metric-sub' }, '-');
		var statSrv = E('div', { 'class': 'rn-metric-val' }, '-');
		var statSrvSub = E('div', { 'class': 'rn-metric-sub' }, '-');
		var statSrvAi = E('div', { 'style': 'margin-top:6px' });
		var statRes = E('div', { 'class': 'rn-metric-val' }, '-');
		var statResSub = E('div', { 'class': 'rn-metric-sub' }, '-');
		var decBody = E('tbody', {});
		var pingBadge = E('span', { 'class': 'rn-pill rn-pill-muted', 'style': 'display:none' }, '');
		var aiBar = E('span', { 'class': 'rynet-ai-bar' });
		var lastActiveAiKey = '';
		var selAiTimer = null;

		function updateAiSlot(host, subId, srv, force) {
			host.innerHTML = '';
			if (!subId || !srv || srv === '__auto__') return;
			var cached = !force ? api.getCachedAi(subId, srv) : null;
			var refresh = function() { updateAiSlot(host, subId, srv, true); };
			if (cached) {
				host.appendChild(api.renderAiBadges(cached, false, refresh));
				return;
			}
			host.appendChild(api.renderAiBadges(null, true, null));
			api.fetchAi(subId, srv, !!force).then(function(res) {
				host.innerHTML = '';
				if (res) host.appendChild(api.renderAiBadges(res, false, refresh));
			});
		}

		function syncDropdownAi(force) {
			var v = srvSelect.value || '';
			if (!v || v.indexOf('::') === -1) { aiBar.innerHTML = ''; return; }
			var idx = v.indexOf('::');
			var subId = v.slice(0, idx), srv = v.slice(idx + 2);
			if (srv === '__auto__') {
				subId = st.resolved_sub || '';
				srv = st.resolved_server || '';
			}
			updateAiSlot(aiBar, subId, srv, force);
		}

		var srvSelect = E('select', { 'class': 'rn-select', 'style': 'min-width:240px;max-width:420px;flex:1 1 240px' });
		if (servers.length === 0) {
			srvSelect.appendChild(E('option', { 'value': '' }, 'Нет серверов (добавьте подписку)'));
		} else {
			var bySub = {};
			var subOrder = [];
			servers.forEach(function(s) {
				var sid = s.sub_id || 'local';
				if (!bySub[sid]) {
					bySub[sid] = { id: sid, name: s.sub_name || (sid === 'local' ? 'Свои серверы' : sid), items: [] };
					subOrder.push(bySub[sid]);
				}
				bySub[sid].items.push(s);
			});

			var curSub = st.active_sub || srvData.active_sub || '';
			var curSrv = st.active_server || srvData.active_server || '';

			var autoGroup = E('optgroup', { 'label': 'Автовыбор (балансер по пингу)' });
			var optAll = E('option', { 'value': '__auto_all__::__auto__' }, 'Автовыбор: лучший из всех подписок');
			if (curSub === '__auto_all__' && curSrv === '__auto__') optAll.selected = true;
			autoGroup.appendChild(optAll);
			subOrder.forEach(function(g) {
				if (g.items.length >= 2) {
					var optSub = E('option', { 'value': g.id + '::__auto__' }, 'Автовыбор: ' + g.name);
					if (curSub === g.id && curSrv === '__auto__') optSub.selected = true;
					autoGroup.appendChild(optSub);
				}
			});
			srvSelect.appendChild(autoGroup);

			subOrder.forEach(function(g) {
				var og = E('optgroup', { 'label': g.name + ' (' + g.items.length + ')' });
				g.items.forEach(function(s) {
					var val = s.sub_id + '::' + s.remarks;
					var label = (s.remarks || '?') + ' (' + (s.kind || '') + ')';
					var opt = E('option', { 'value': val }, label);
					if (s.active) opt.selected = true;
					og.appendChild(opt);
				});
				srvSelect.appendChild(og);
			});
		}

		function modeKey(s) {
			if (s && s.scope === 'all_lan' && s.routing_mode === 'smart') return 'smart_ru';
			return (s && s.scope) || 'selective';
		}

		var scopeSelect = E('select', { 'class': 'rn-select', 'style': 'min-width:240px;max-width:360px' }, [
			E('option', { 'value': 'selective', 'selected': modeKey(st) === 'selective' ? '' : null }, 'Выборочный (Подсети + SNI)'),
			E('option', { 'value': 'smart_ru', 'selected': modeKey(st) === 'smart_ru' ? '' : null }, 'Зарубежка в VPN, Россия напрямую'),
			E('option', { 'value': 'devices_only', 'selected': modeKey(st) === 'devices_only' ? '' : null }, 'Только выбранные устройства'),
			E('option', { 'value': 'all_lan', 'selected': modeKey(st) === 'all_lan' ? '' : null }, 'Весь LAN-трафик (Подписка / Global)')
		]);
		var routerSw = api.makeSwitch(!!st.include_router);

		var btnStart = E('button', { 'type': 'button', 'class': 'rn-btn rn-btn-primary', 'click': function() { doAction('start'); } }, 'Запустить');
		var btnRestart = E('button', { 'type': 'button', 'class': 'rn-btn', 'click': function() { doAction('restart'); } }, 'Перезапустить');
		var btnStop = E('button', { 'type': 'button', 'class': 'rn-btn rn-btn-danger', 'click': function() { doAction('stop'); } }, 'Остановить');

		var btnReselect = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'style': 'display:none',
			'click': function() {
				btnReselect.disabled = true;
				btnReselect.textContent = 'Подбор…';
				api.reselectAuto().then(function(r) {
					btnReselect.disabled = false;
					btnReselect.textContent = 'Найти лучший';
					if (r && r.error) {
						ui.addNotification(null, E('p', r.error), 'danger');
					} else if (r && r.resolved_server) {
						ui.addNotification(null, E('p', 'Лучший сервер: ' + r.resolved_server + ' (' + r.resolved_ms + ' мс, ' + (r.alive || 0) + '/' + (r.total || 0) + ' живых)'), 'info');
					}
					return api.status().then(applyStatus);
				}).catch(function(e) {
					btnReselect.disabled = false;
					btnReselect.textContent = 'Найти лучший';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Найти лучший');

		function renderDecisions(list) {
			decBody.innerHTML = '';
			if (!list || list.length === 0) {
				decBody.appendChild(E('tr', {}, E('td', { 'colspan': '5', 'class': 'rn-note' }, 'Пока нет перехваченных подключений.')));
				return;
			}
			list.slice(0, 15).forEach(function(d) {
				var cls = d.action === 'proxy' ? 'rn-pill-accent' : (d.action === 'block' ? 'rn-pill-err' : 'rn-pill-ok');
				var routeLabel = d.action === 'proxy' ? 'Proxy' : (d.action === 'block' ? 'Block' : 'Direct');
				if (d.action === 'proxy' && d.via && d.via !== 'proxy' && d.via.indexOf('proxy-') !== 0) {
					routeLabel = d.via;
				}
				decBody.appendChild(E('tr', {}, [
					E('td', { 'class': 'rn-mono' }, api.fmtTime(d.ts)),
					E('td', { 'class': 'rn-mono' }, d.src || 'router'),
					E('td', { 'class': 'rn-mono' }, d.domain ? (d.domain + ' (' + d.dst + ')') : d.dst),
					E('td', { 'class': 'rn-note' }, (d.protocol || d.network || '-').toUpperCase()),
					E('td', {}, E('span', { 'class': 'rn-pill ' + cls }, routeLabel))
				]));
			});
		}

		function applyStatus(s) {
			st = s || {};
			dotEl.className = 'rn-dot ' + (st.running ? (st.nft_active ? 'is-on' : 'is-warn') : '');
			titleEl.textContent = st.running ? 'ryNet активен' : 'ryNet остановлен';
			btnStart.style.display = st.running ? 'none' : '';
			btnRestart.style.display = st.running ? '' : 'none';
			btnStop.style.display = st.running ? '' : 'none';

			var srvLabelShort = st.auto_mode
				? (st.resolved_server ? ('Авто: ' + st.resolved_server) : 'Автовыбор')
				: (st.active_server || '');
			var extra = [];
			if (st.split_rules_count > 0) extra.push('Правил:\u00A0' + st.split_rules_count);
			if (st.chain_server) extra.push('Цепочка:\u00A0' + st.chain_server);
			if (st.plugins_count > 0) extra.push('Плагинов:\u00A0' + st.plugins_count);
			subEl.textContent = st.running
				? (api.scopeLabel(st.scope, st.routing_mode) + ' · ' + (st.include_router ? 'Роутер и LAN' : 'Только LAN') + (st.nft_active ? ' · TPROXY активен' : ' · nftables не активен') + (extra.length ? (' · ' + extra.join(' · ')) : ''))
				: (srvLabelShort ? ('Выбран сервер: ' + srvLabelShort) : 'Выберите сервер во вкладке «Подписки и серверы»');

			statTraffic.textContent = '↓ ' + api.fmtBytes(st.down_bytes) + '  ↑ ' + api.fmtBytes(st.up_bytes);
			var vpnTot = (st.vpn_down_bytes || 0) + (st.vpn_up_bytes || 0);
			var dirTot = (st.direct_down_bytes || 0) + (st.direct_up_bytes || 0);
			var splitTraffic = (vpnTot > 0 || dirTot > 0)
				? (' · VPN: ' + api.fmtBytes(vpnTot) + ' / Прямо: ' + api.fmtBytes(dirTot))
				: '';
			statSpeed.textContent = '↓ ' + api.fmtSpeed(st.down_bps) + ' · ↑ ' + api.fmtSpeed(st.up_bps) + splitTraffic;

			statFlows.textContent = (st.tcp_active || 0) + ' TCP / ' + (st.udp_active || 0) + ' UDP';
			var udpDrop = (st.udp_dropped_rx || 0) + (st.udp_dropped_tx || 0);
			statFlowsSub.textContent = 'Всего TCP: ' + (st.tcp_total || 0) + ' · OK: ' + (st.proxy_ok || 0) + ' / Ошибок: ' + (st.proxy_fail || 0) + (udpDrop > 0 ? (' · Потери UDP: ' + udpDrop) : '');

			if (st.auto_mode) {
				statSrv.textContent = st.resolved_server
					? ('Авто: ' + st.resolved_server)
					: (st.auto_checking ? 'Подбор сервера…' : 'Автовыбор');
				var parts = [];
				if (st.protocol) parts.push(st.protocol);
				if (st.resolved_ms != null) parts.push(st.resolved_ms + ' мс');
				if (st.auto_total > 0) parts.push((st.auto_alive || 0) + '/' + st.auto_total + ' живых');
				if (st.active_sub === '__auto_all__' && st.resolved_sub_name) parts.push(st.resolved_sub_name);
				if (st.running) parts.push('Аптайм ' + api.fmtUptime(st.uptime_secs));
				statSrvSub.textContent = parts.join(' · ') || 'Автобалансер по задержке';
				btnReselect.style.display = st.running ? '' : 'none';
			} else {
				statSrv.textContent = st.active_server || 'Не выбран';
				statSrvSub.textContent = (st.protocol || '-') + (st.running ? (' · Аптайм ' + api.fmtUptime(st.uptime_secs)) : '');
				btnReselect.style.display = 'none';
			}

			var curAiSub = st.auto_mode ? (st.resolved_sub || '') : (st.active_sub || '');
			var curAiSrv = st.auto_mode ? (st.resolved_server || '') : (st.active_server || '');
			var curAiKey = (curAiSub && curAiSrv && curAiSrv !== '__auto__') ? (curAiSub + '::' + curAiSrv) : '';
			if (curAiKey !== lastActiveAiKey) {
				lastActiveAiKey = curAiKey;
				if (curAiKey) updateAiSlot(statSrvAi, curAiSub, curAiSrv, false);
				else statSrvAi.innerHTML = '';
			}

			var ovAvail = st.storage ? Math.round((st.storage.overlay_avail_kb || 0) / 1024 * 10) / 10 : 0;
			var tmpAvail = st.storage ? Math.round((st.storage.tmp_avail_kb || 0) / 1024) : 0;
			statRes.textContent = st.rss_kb ? (st.rss_kb / 1024).toFixed(1) + ' МБ RAM' : 'Остановлен';
			statResSub.textContent = 'Flash /overlay: ' + ovAvail + ' МБ · /tmp: ' + tmpAvail + ' МБ';

			scopeSelect.value = modeKey(st);
			routerSw.chk.checked = !!st.include_router;
		}

		function doAction(action) {
			ui.showModal('ryNet', [E('p', { 'class': 'spinning' }, 'Выполняется команда «' + action + '»…')]);
			api.serviceAction(action, '').then(function(res) {
				ui.hideModal();
				if (res && res.error) {
					ui.addNotification(null, E('p', res.error), 'danger');
				}
				return api.status().then(applyStatus);
			}).catch(function(e) {
				ui.hideModal();
				ui.addNotification(null, E('p', '' + e), 'danger');
			});
		}

		applyStatus(st);
		renderDecisions(decData.decisions || []);

		var btnSwitchSrv = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-primary',
			'click': function() {
				var v = srvSelect.value;
				if (!v || v.indexOf('::') === -1) return;
				var idx = v.indexOf('::');
				var subId = v.slice(0, idx), srv = v.slice(idx + 2);
				btnSwitchSrv.disabled = true;
				api.selectServer(subId, srv).then(function(res) {
					btnSwitchSrv.disabled = false;
					if (res && res.error) {
						ui.addNotification(null, E('p', res.error), 'danger');
					} else {
						var msg = (srv === '__auto__')
							? ('Включён автовыбор лучшего сервера' + (subId === '__auto_all__' ? ' (все подписки)' : ''))
							: ('Сервер переключён на «' + srv + '»');
						ui.addNotification(null, E('p', msg), 'info');
					}
					return api.status().then(applyStatus);
				}).catch(function(e) {
					btnSwitchSrv.disabled = false;
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Применить');

		var btnPingSrv = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'click': function() {
				var v = srvSelect.value;
				if (!v || v.indexOf('::') === -1) return;
				var idx = v.indexOf('::');
				var subId = v.slice(0, idx), srv = v.slice(idx + 2);
				if (srv === '__auto__') {
					if (st.resolved_sub && st.resolved_server) {
						subId = st.resolved_sub;
						srv = st.resolved_server;
					} else {
						ui.addNotification(null, E('p', 'Для автовыбора нажмите «Применить», затем «Найти лучший».'), 'info');
						return;
					}
				}
				pingBadge.style.display = '';
				pingBadge.className = 'rn-pill rn-pill-muted';
				pingBadge.textContent = 'пинг…';
				api.pingServers(subId, srv, 'proxy').then(function(res) {
					var item = res && res.results ? res.results[srv] : null;
					if (item && item.ms !== undefined) {
						pingBadge.className = 'rn-pill ' + (item.ms < 180 ? 'rn-pill-ok' : 'rn-pill-warn');
						pingBadge.textContent = item.ms + ' мс';
					} else {
						pingBadge.className = 'rn-pill rn-pill-err';
						pingBadge.textContent = (item && item.error) ? item.error : 'таймаут';
					}
				});
			}
		}, 'Пинг');

		srvSelect.addEventListener('change', function() {
			if (selAiTimer) window.clearTimeout(selAiTimer);
			selAiTimer = window.setTimeout(function() { syncDropdownAi(false); }, 250);
		});

		var btnApplyQuick = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'click': function() {
				var sel = scopeSelect.value;
				var saveScope = (sel === 'smart_ru') ? 'all_lan' : sel;
				var saveMode = (sel === 'smart_ru') ? 'smart' : ((sel === 'all_lan') ? (st.routing_mode === 'global' ? 'global' : 'subscription') : 'direct');
				btnApplyQuick.disabled = true;
				btnApplyQuick.textContent = (sel === 'smart_ru') ? 'Загрузка RU-баз…' : 'Применение…';
				api.saveRouting(
					saveScope, saveMode, routerSw.chk.checked ? '1' : '0',
					undefined, undefined, undefined, undefined, undefined, undefined,
					undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined
				).then(function(res) {
					btnApplyQuick.disabled = false;
					btnApplyQuick.textContent = 'Применить режим';
					if (res && res.error) ui.addNotification(null, E('p', res.error), 'danger');
					else ui.addNotification(null, E('p', 'Режим маршрутизации обновлён'), 'info');
					return api.status().then(applyStatus);
				}).catch(function(e) {
					btnApplyQuick.disabled = false;
					btnApplyQuick.textContent = 'Применить режим';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Применить режим');

		poll.add(function() {
			return Promise.all([api.status(), api.getLogs('decisions', 20)]).then(function(res) {
				applyStatus(res[0]);
				renderDecisions((res[1] && res[1].decisions) || []);
			});
		}, 3);

		return E('div', { 'class': 'rn-page' }, [
			E('header', { 'class': 'rn-topbar' }, [
				E('div', { 'class': 'rn-topbar-left' }, [
					dotEl,
					E('div', { 'class': 'rn-topbar-stack' }, [titleEl, subEl])
				]),
				E('div', { 'class': 'rn-actions' }, [btnStart, btnRestart, btnStop])
			]),
			E('div', { 'class': 'rn-metrics' }, [
				E('div', { 'class': 'rn-metric' }, [
					E('div', { 'class': 'rn-metric-label' }, 'Трафик'),
					statTraffic,
					statSpeed
				]),
				E('div', { 'class': 'rn-metric' }, [
					E('div', { 'class': 'rn-metric-label' }, 'Подключения'),
					statFlows,
					statFlowsSub
				]),
				E('div', { 'class': 'rn-metric' }, [
					E('div', { 'class': 'rn-metric-label' }, 'Активный сервер'),
					statSrv,
					statSrvSub,
					statSrvAi
				]),
				E('div', { 'class': 'rn-metric' }, [
					E('div', { 'class': 'rn-metric-label' }, 'Память и Flash'),
					statRes,
					statResSub
				])
			]),
			E('section', { 'class': 'rn-sec' }, [
				E('div', { 'class': 'rn-sec-head' }, [
					E('h2', { 'class': 'rn-h2' }, 'Быстрое управление')
				]),
				E('div', { 'class': 'rn-list' }, [
					E('div', { 'class': 'rn-row' }, [
						E('div', { 'class': 'rn-row-info' }, [
							E('div', { 'class': 'rn-row-label' }, 'Выбор сервера'),
							E('div', { 'class': 'rn-row-desc' }, 'Переключение активного узла или режима автобалансировки без обрыва прямых соединений')
						]),
						E('div', { 'class': 'rn-row-ctrl', 'style': 'flex:1 1 360px;justify-content:flex-end' }, [
							srvSelect,
							pingBadge,
							btnPingSrv,
							btnReselect,
							btnSwitchSrv,
							aiBar
						])
					]),
					E('div', { 'class': 'rn-row' }, [
						E('div', { 'class': 'rn-row-info' }, [
							E('div', { 'class': 'rn-row-label' }, 'Режим охвата трафика'),
							E('div', { 'class': 'rn-row-desc' }, 'Определяет, какие устройства и направления проходят через ryNet')
						]),
						E('div', { 'class': 'rn-row-ctrl', 'style': 'flex:1 1 360px;justify-content:flex-end' }, [
							scopeSelect,
							btnApplyQuick
						])
					]),
					E('div', { 'class': 'rn-row' }, [
						E('div', { 'class': 'rn-row-info' }, [
							E('div', { 'class': 'rn-row-label' }, 'Трафик самого роутера (OUTPUT)'),
							E('div', { 'class': 'rn-row-desc' }, 'По умолчанию выключено, чтобы системные сервисы и обновления OpenWrt шли напрямую')
						]),
						E('div', { 'class': 'rn-row-ctrl' }, [routerSw.el])
					])
				])
			]),
			E('section', { 'class': 'rn-sec' }, [
				E('div', { 'class': 'rn-sec-head' }, [
					E('h2', { 'class': 'rn-h2' }, 'Последние решения маршрутизации'),
					E('span', { 'class': 'rn-note' }, 'Автообновление каждые 3 с')
				]),
				E('div', { 'class': 'rn-table-wrap' }, [
					E('table', { 'class': 'rn-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, 'Время'),
							E('th', {}, 'Устройство'),
							E('th', {}, 'SNI и назначение'),
							E('th', {}, 'Протокол'),
							E('th', {}, 'Маршрут')
						])),
						decBody
					])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
