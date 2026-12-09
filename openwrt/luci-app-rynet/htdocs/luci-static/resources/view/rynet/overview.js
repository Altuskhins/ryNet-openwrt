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

		var dotEl = E('span', { 'class': 'rynet-dot' });
		var titleEl = E('div', { 'class': 'rynet-title' }, 'ryNet');
		var subEl = E('div', { 'class': 'rynet-subtitle' }, '');
		var statTraffic = E('div', { 'class': 'rynet-stat-val' }, '—');
		var statSpeed = E('div', { 'class': 'rynet-stat-sub' }, '—');
		var statFlows = E('div', { 'class': 'rynet-stat-val' }, '—');
		var statFlowsSub = E('div', { 'class': 'rynet-stat-sub' }, '—');
		var statSrv = E('div', { 'class': 'rynet-stat-val' }, '—');
		var statSrvSub = E('div', { 'class': 'rynet-stat-sub' }, '—');
		var statRes = E('div', { 'class': 'rynet-stat-val' }, '—');
		var statResSub = E('div', { 'class': 'rynet-stat-sub' }, '—');
		var decBody = E('tbody', {});
		var pingBadge = E('span', { 'class': 'rynet-badge rynet-badge-muted' }, '—');
		var aiBar = E('span', { 'class': 'rynet-ai-bar' });

		var srvSelect = E('select', { 'class': 'cbi-input-select', 'style': 'min-width:240px;flex:1' });
		if (servers.length === 0) {
			srvSelect.appendChild(E('option', { 'value': '' }, 'Нет серверов — добавьте подписку'));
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

			var autoGroup = E('optgroup', { 'label': '⚡ Автовыбор (балансер по пингу)' });
			var optAll = E('option', { 'value': '__auto_all__::__auto__' }, '⚡ Автовыбор — лучший из всех подписок');
			if (curSub === '__auto_all__' && curSrv === '__auto__') optAll.selected = true;
			autoGroup.appendChild(optAll);
			subOrder.forEach(function(g) {
				if (g.items.length >= 2) {
					var optSub = E('option', { 'value': g.id + '::__auto__' }, '⚡ Автовыбор — ' + g.name);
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

		var scopeSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'selective', 'selected': modeKey(st) === 'selective' ? '' : null }, 'Выборочный (Подсети + SNI)'),
			E('option', { 'value': 'smart_ru', 'selected': modeKey(st) === 'smart_ru' ? '' : null }, 'Зарубежка → VPN, Россия → напрямую'),
			E('option', { 'value': 'devices_only', 'selected': modeKey(st) === 'devices_only' ? '' : null }, 'Только выбранные устройства'),
			E('option', { 'value': 'all_lan', 'selected': modeKey(st) === 'all_lan' ? '' : null }, 'Весь LAN-трафик (Подписка / Global)')
		]);
		var routerChk = E('input', { 'type': 'checkbox', 'checked': st.include_router ? '' : null });

		var btnReselect = E('button', {
			'class': 'btn cbi-button-action',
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
				decBody.appendChild(E('tr', {}, E('td', { 'colspan': '5', 'class': 'rynet-note' }, 'Пока нет перехваченных подключений.')));
				return;
			}
			list.slice(0, 15).forEach(function(d) {
				var cls = d.action === 'proxy' ? 'rynet-badge-proxy' : (d.action === 'block' ? 'rynet-badge-block' : 'rynet-badge-direct');
				var routeLabel = (d.action || '').toUpperCase();
				if (d.action === 'proxy' && d.via && d.via !== 'proxy' && d.via.indexOf('proxy-') !== 0) {
					routeLabel = '→ ' + d.via;
				}
				decBody.appendChild(E('tr', {}, [
					E('td', { 'class': 'rynet-mono' }, api.fmtTime(d.ts)),
					E('td', { 'class': 'rynet-mono' }, d.src || 'router'),
					E('td', { 'class': 'rynet-mono' }, d.domain ? (d.domain + ' (' + d.dst + ')') : d.dst),
					E('td', {}, E('span', { 'class': 'rynet-badge rynet-badge-muted' }, (d.protocol || d.network || '').toUpperCase())),
					E('td', {}, E('span', { 'class': 'rynet-badge ' + cls }, routeLabel))
				]));
			});
		}

		function applyStatus(s) {
			st = s || {};
			dotEl.className = 'rynet-dot ' + (st.running ? (st.nft_active ? 'is-on' : 'is-warn') : '');
			titleEl.textContent = st.running ? 'ryNet активен' : 'ryNet остановлен';
			var srvLabelShort = st.auto_mode
				? (st.resolved_server ? ('⚡ Авто: ' + st.resolved_server) : '⚡ Автовыбор')
				: (st.active_server || '');
			var extra = [];
			if (st.split_rules_count > 0) extra.push('Правил серверов: ' + st.split_rules_count);
			if (st.chain_server) extra.push('Цепочка: ' + st.chain_server);
			if (st.plugins_count > 0) extra.push('Плагинов: ' + st.plugins_count);
			subEl.textContent = st.running
				? (api.scopeLabel(st.scope, st.routing_mode) + ' · ' + (st.include_router ? 'Роутер + LAN' : 'Только LAN (роутер мимо VPN)') + (st.nft_active ? ' · TPROXY OK' : ' · nftables не активен') + (extra.length ? (' · ' + extra.join(' · ')) : ''))
				: (srvLabelShort ? ('Выбран: ' + srvLabelShort) : 'Выберите сервер во вкладке «Подписки и серверы»');

			statTraffic.textContent = '↓ ' + api.fmtBytes(st.down_bytes) + '  ↑ ' + api.fmtBytes(st.up_bytes);
			statSpeed.textContent = 'Скорость: ↓ ' + api.fmtSpeed(st.down_bps) + ' · ↑ ' + api.fmtSpeed(st.up_bps);

			statFlows.textContent = (st.tcp_active || 0) + ' TCP / ' + (st.udp_active || 0) + ' UDP';
			statFlowsSub.textContent = 'Всего TCP: ' + (st.tcp_total || 0) + ' · Proxy OK: ' + (st.proxy_ok || 0) + ' / Ошибок: ' + (st.proxy_fail || 0);

			if (st.auto_mode) {
				statSrv.textContent = st.resolved_server
					? ('⚡ ' + st.resolved_server)
					: (st.auto_checking ? '⚡ Подбор сервера…' : '⚡ Автовыбор');
				var parts = [];
				if (st.protocol) parts.push(st.protocol);
				if (st.resolved_ms != null) parts.push(st.resolved_ms + ' мс');
				if (st.auto_total > 0) parts.push((st.auto_alive || 0) + '/' + st.auto_total + ' живых');
				if (st.active_sub === '__auto_all__' && st.resolved_sub_name) parts.push(st.resolved_sub_name);
				if (st.running) parts.push('Аптайм ' + api.fmtUptime(st.uptime_secs));
				statSrvSub.textContent = parts.join(' · ') || 'Автобалансер по пингу';
				btnReselect.style.display = st.running ? '' : 'none';
			} else {
				statSrv.textContent = st.active_server || 'Не выбран';
				statSrvSub.textContent = (st.protocol || '—') + (st.running ? (' · Аптайм ' + api.fmtUptime(st.uptime_secs)) : '');
				btnReselect.style.display = 'none';
			}

			var ovAvail = st.storage ? Math.round((st.storage.overlay_avail_kb || 0) / 1024 * 10) / 10 : 0;
			var tmpAvail = st.storage ? Math.round((st.storage.tmp_avail_kb || 0) / 1024) : 0;
			var ramMb = st.rss_kb ? (st.rss_kb / 1024).toFixed(1) + ' МБ RAM' : 'Остановлен';
			statRes.textContent = ramMb;
			statResSub.textContent = 'Flash /overlay свободно: ' + ovAvail + ' МБ · /tmp: ' + tmpAvail + ' МБ';

			scopeSelect.value = modeKey(st);
			routerChk.checked = !!st.include_router;
		}

		applyStatus(st);
		renderDecisions(decData.decisions || []);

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

		var btnStart = E('button', { 'class': 'btn cbi-button-action', 'click': function() { doAction('start'); } }, 'Запустить');
		var btnRestart = E('button', { 'class': 'btn cbi-button-neutral', 'click': function() { doAction('restart'); } }, 'Перезапустить');
		var btnStop = E('button', { 'class': 'btn cbi-button-negative', 'click': function() { doAction('stop'); } }, 'Остановить');

		var btnSwitchSrv = E('button', {
			'class': 'btn cbi-button-apply',
			'click': function() {
				var v = srvSelect.value;
				if (!v || v.indexOf('::') === -1) return;
				var idx = v.indexOf('::');
				var subId = v.slice(0, idx), srv = v.slice(idx + 2);
				api.selectServer(subId, srv).then(function(res) {
					if (res && res.error) {
						ui.addNotification(null, E('p', res.error), 'danger');
					} else {
						var msg = (srv === '__auto__')
							? ('Включён автовыбор лучшего сервера' + (subId === '__auto_all__' ? ' (все подписки)' : ''))
							: ('Сервер переключён на «' + srv + '»');
						ui.addNotification(null, E('p', msg), 'info');
					}
					return api.status().then(applyStatus);
				});
			}
		}, 'Применить сервер');

		var btnPingSrv = E('button', {
			'class': 'btn cbi-button-neutral',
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
						ui.addNotification(null, E('p', 'Для автовыбора нажмите «Применить сервер», затем «Найти лучший».'), 'info');
						return;
					}
				}
				pingBadge.className = 'rynet-badge rynet-badge-muted';
				pingBadge.textContent = 'пинг…';
				api.pingServers(subId, srv, 'proxy').then(function(res) {
					var item = res && res.results ? res.results[srv] : null;
					if (item && item.ms !== undefined) {
						pingBadge.className = 'rynet-badge ' + (item.ms < 180 ? 'rynet-badge-direct' : 'rynet-badge-warn');
						pingBadge.textContent = item.ms + ' мс';
					} else {
						pingBadge.className = 'rynet-badge rynet-badge-block';
						pingBadge.textContent = (item && item.error) ? item.error : 'ошибка';
					}
				});
			}
		}, 'Пинг');

		var btnCheckAi = E('button', {
			'class': 'btn cbi-button-neutral',
			'title': 'Проверить доступность ChatGPT, Claude и Gemini через выбранный сервер',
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
						ui.addNotification(null, E('p', 'Сначала дождитесь выбора сервера автобалансером.'), 'info');
						return;
					}
				}
				btnCheckAi.disabled = true;
				aiBar.innerHTML = '';
				aiBar.appendChild(E('span', { 'class': 'rynet-badge rynet-badge-muted' }, 'проверка ИИ…'));
				api.checkServices(subId, srv).then(function(res) {
					btnCheckAi.disabled = false;
					aiBar.innerHTML = '';
					if (!res || res.error || !res.services) {
						aiBar.appendChild(E('span', { 'class': 'rynet-badge rynet-badge-block' }, (res && res.error) || 'ошибка'));
						return;
					}
					[['chatgpt', 'ChatGPT'], ['claude', 'Claude'], ['gemini', 'Gemini']].forEach(function(pair) {
						var stv = res.services[pair[0]] || 'unknown';
						var c = stv === 'ok' ? 'rynet-badge-direct' : (stv === 'blocked' ? 'rynet-badge-block' : 'rynet-badge-muted');
						var mark = stv === 'ok' ? ' ✓' : (stv === 'blocked' ? ' ✕' : ' ?');
						aiBar.appendChild(E('span', { 'class': 'rynet-badge ' + c }, pair[1] + mark));
					});
				}).catch(function() {
					btnCheckAi.disabled = false;
					aiBar.innerHTML = '';
					aiBar.appendChild(E('span', { 'class': 'rynet-badge rynet-badge-block' }, 'таймаут'));
				});
			}
		}, 'Проверить ИИ');

		var btnApplyQuick = E('button', {
			'class': 'btn cbi-button-apply',
			'click': function() {
				var sel = scopeSelect.value;
				var saveScope = (sel === 'smart_ru') ? 'all_lan' : sel;
				var saveMode = (sel === 'smart_ru') ? 'smart' : ((sel === 'all_lan') ? (st.routing_mode === 'global' ? 'global' : 'subscription') : 'direct');
				btnApplyQuick.disabled = true;
				btnApplyQuick.textContent = (sel === 'smart_ru') ? 'Загрузка RU-баз…' : 'Применение…';
				api.saveRouting(
					saveScope, saveMode, routerChk.checked ? '1' : '0',
					undefined, undefined, undefined, undefined, undefined,
					undefined, undefined, undefined, undefined, undefined, undefined, undefined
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

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-header' }, [
				E('div', { 'class': 'rynet-status-left' }, [
					dotEl,
					E('div', {}, [titleEl, subEl])
				]),
				E('div', { 'class': 'rynet-actions' }, [btnStart, btnRestart, btnStop])
			]),
			E('div', { 'class': 'rynet-grid' }, [
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Трафик'),
					statTraffic,
					statSpeed
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Подключения'),
					statFlows,
					statFlowsSub
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Активный сервер'),
					statSrv,
					statSrvSub
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Память и Flash'),
					statRes,
					statResSub
				])
			]),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, 'Быстрое управление'),
				E('div', { 'class': 'rynet-row' }, [
					srvSelect,
					pingBadge,
					btnPingSrv,
					btnCheckAi,
					btnSwitchSrv,
					btnReselect,
					aiBar
				]),
				E('div', { 'class': 'rynet-row' }, [
					E('span', { 'class': 'rynet-note' }, 'Охват:'),
					scopeSelect,
					E('label', { 'class': 'rynet-switch' }, [routerChk, 'Включить для трафика самого роутера (OUTPUT)']),
					btnApplyQuick
				])
			]),
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, [
					E('span', {}, 'Последние решения маршрутизации (SNI / IP)'),
					E('span', { 'class': 'rynet-note' }, 'автообновление 3с')
				]),
				E('div', { 'class': 'rynet-table-wrap' }, [
					E('table', { 'class': 'rynet-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, 'Время'),
							E('th', {}, 'Устройство'),
							E('th', {}, 'SNI / Назначение'),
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
