'use strict';
'require view';
'require ui';
'require rynet.api as api';

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			api.listSubs(),
			api.listServers(''),
			api.getLocalLinks(),
			api.status()
		]);
	},

	render: function(data) {
		var subsInfo = data[0] || {};
		var srvInfo = data[1] || {};
		var localInfo = data[2] || {};
		var statusInfo = data[3] || {};
		var subs = subsInfo.subs || [];
		var servers = srvInfo.servers || [];
		var autoSkipServers = statusInfo.auto_skip_servers || srvInfo.auto_skip_servers || [];
		var pings = {};
		var aiStatus = {};
		var aiLoading = {};

		function checkServerAi(subId, remarks, force) {
			if (!subId || !remarks || remarks === '__auto__') return;
			var key = subId + '::' + remarks;
			if (!force) {
				var cached = api.getCachedAi(subId, remarks);
				if (cached) {
					aiStatus[key] = cached;
					renderServers();
					return;
				}
			}
			if (aiLoading[key]) return;
			aiLoading[key] = true;
			renderServers();
			api.fetchAi(subId, remarks, !!force).then(function(res) {
				delete aiLoading[key];
				if (res) aiStatus[key] = res;
				renderServers();
			});
		}

		function syncActiveServerAi() {
			var sub = isAutoMode() ? (statusInfo.resolved_sub || '') : activeSubId();
			var srv = isAutoMode() ? (statusInfo.resolved_server || '') : activeServerName();
			if (sub && srv && srv !== '__auto__') {
				checkServerAi(sub, srv, false);
			}
		}
		var selectedSub = '';
		var collapsedGroups = {};
		var sortByPing = false;
		var pingRunId = 0;
		var pingRunning = false;

		var subsContainer = E('div', { 'class': 'rynet-grid-2' });
		var autoBarEl = E('div', { 'style': 'margin-bottom:12px' });
		var subTabsEl = E('div', { 'class': 'rynet-sub-tabs' });
		var srvGroupsEl = E('div', { 'class': 'rynet-sub-groups' });
		var serversCardEl = null;
		var searchInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Поиск сервера…', 'style': 'max-width:220px' });
		var pingModeSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'proxy' }, 'Пинг через прокси (HTTP 204)'),
			E('option', { 'value': 'tcp' }, 'TCP-пинг до сервера')
		]);
		var sortPingChk = E('input', { 'type': 'checkbox' });
		var btnStopPing = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-negative',
			'style': 'display:none',
			'click': function() {
				pingRunId++;
				pingRunning = false;
				btnStopPing.style.display = 'none';
				btnPingAll.disabled = false;
				btnPingAll.textContent = 'Пинг всех';
			}
		}, 'Стоп');

		function activeSubId() {
			return statusInfo.active_sub || srvInfo.active_sub || '';
		}

		function activeServerName() {
			return statusInfo.active_server || srvInfo.active_server || '';
		}

		function isAutoMode() {
			return activeServerName() === '__auto__' || activeSubId() === '__auto_all__';
		}

		function buildGroups() {
			var order = [];
			var byId = {};
			var aSub = activeSubId();
			var aAuto = isAutoMode();
			var resSub = statusInfo.resolved_sub || '';
			subs.forEach(function(s) {
				var host = (s.url || '').replace(/^https?:\/\//i, '').split('/')[0];
				var g = {
					id: s.id,
					name: s.name || host || s.id,
					items: [],
					hasActive: (aAuto && (aSub === s.id || (aSub === '__auto_all__' && resSub === s.id)))
				};
				byId[s.id] = g;
				order.push(g);
			});
			servers.forEach(function(srv) {
				var sid = srv.sub_id || 'local';
				if (!byId[sid]) {
					var label = sid === 'local' ? 'Свои серверы' : (srv.sub_name || sid);
					var g = {
						id: sid,
						name: label,
						items: [],
						hasActive: (aAuto && (aSub === sid || (aSub === '__auto_all__' && resSub === sid)))
					};
					byId[sid] = g;
					order.push(g);
				}
				byId[sid].items.push(srv);
				if (srv.active) byId[sid].hasActive = true;
			});
			return order.filter(function(g) { return g.items.length > 0; });
		}

		function reloadAll() {
			return Promise.all([api.listSubs(), api.listServers(''), api.status()]).then(function(res) {
				subs = (res[0] && res[0].subs) || [];
				srvInfo = res[1] || {};
				servers = srvInfo.servers || [];
				statusInfo = res[2] || {};
				autoSkipServers = statusInfo.auto_skip_servers || srvInfo.auto_skip_servers || [];
				renderSubs();
				renderAutoBar();
				renderServerTabs();
				renderServers();
				syncActiveServerAi();
			});
		}

		function selectAuto(subId, label) {
			api.selectServer(subId, '__auto__').then(function(r) {
				if (r && r.error) {
					ui.addNotification(null, E('p', r.error), 'danger');
				} else {
					ui.addNotification(null, E('p', 'Включён автовыбор: ' + label + '. Идёт подбор самого быстрого сервера…'), 'info');
				}
				return reloadAll().then(function() {
					window.setTimeout(reloadAll, 2500);
				});
			});
		}

		function renderAutoBar() {
			autoBarEl.innerHTML = '';
			if (servers.length < 2) {
				autoBarEl.style.display = 'none';
				return;
			}
			autoBarEl.style.display = '';

			var autoAllActive = activeSubId() === '__auto_all__' && activeServerName() === '__auto__';
			var anyAuto = isAutoMode();
			var infoText;
			if (anyAuto) {
				var scopeTxt = autoAllActive ? 'все подписки' : ('подписка «' + (statusInfo.resolved_sub_name || activeSubId()) + '»');
				if (statusInfo.resolved_server) {
					var msTxt = (statusInfo.resolved_ms != null) ? (' · ' + statusInfo.resolved_ms + ' мс') : '';
					var aliveTxt = (statusInfo.auto_total > 0) ? (' · ' + (statusInfo.auto_alive || 0) + '/' + statusInfo.auto_total + ' живых') : '';
					infoText = '⚡ Автовыбор (' + scopeTxt + '): сейчас ' + statusInfo.resolved_server + msTxt + aliveTxt;
				} else {
					infoText = '⚡ Автовыбор (' + scopeTxt + '): подбор лучшего сервера…';
				}
			} else {
				infoText = 'Автоматически выбирает сервер с минимальным пингом и сам переключается при сбое (как в ryNet).';
			}

			if (autoSkipServers.length > 0) {
				infoText += ' · исключено из авто: ' + autoSkipServers.length;
			}

			var actions = [];
			var btnAutoAll = E('button', {
				'type': 'button',
				'class': 'btn ' + (autoAllActive ? 'cbi-button-positive' : 'cbi-button-apply'),
				'disabled': autoAllActive ? '' : null,
				'click': function() { selectAuto('__auto_all__', 'все подписки'); }
			}, autoAllActive ? '⚡ Авто (все) активен' : '⚡ Автовыбор (все подписки)');
			actions.push(btnAutoAll);

			if (anyAuto && statusInfo.running) {
				var btnResel = E('button', {
					'type': 'button',
					'class': 'btn cbi-button-action',
					'click': function() {
						btnResel.disabled = true;
						btnResel.textContent = 'Подбор…';
						api.reselectAuto().then(function(r) {
							btnResel.disabled = false;
							btnResel.textContent = 'Перевыбрать сейчас';
							if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
							else if (r && r.resolved_server) ui.addNotification(null, E('p', 'Выбран лучший: ' + r.resolved_server + ' (' + r.resolved_ms + ' мс)'), 'info');
							return reloadAll();
						}).catch(function(e) {
							btnResel.disabled = false;
							btnResel.textContent = 'Перевыбрать сейчас';
							ui.addNotification(null, E('p', '' + e), 'danger');
						});
					}
				}, 'Перевыбрать сейчас');
				actions.push(btnResel);
			}

			autoBarEl.appendChild(E('div', {
				'class': 'rynet-row',
				'style': 'padding:10px 12px;border-radius:8px;border:1px solid ' + (anyAuto ? '#2563eb' : 'var(--rn-card-border)') + ';background:' + (anyAuto ? 'rgba(37,99,235,0.08)' : 'rgba(128,128,128,0.04)')
			}, [
				E('div', { 'style': 'flex:1 1 260px' }, [
					E('div', { 'style': 'font-weight:600;font-size:13px' }, anyAuto ? '⚡ Авто-лучший сервер (балансер)' : 'Авто-лучший сервер'),
					E('div', { 'class': 'rynet-note', 'style': 'margin-top:2px' }, infoText)
				]),
				E('div', { 'class': 'rynet-actions' }, actions)
			]));
		}

		function renderServerTabs() {
			var groups = buildGroups();
			if (selectedSub && !groups.some(function(g) { return g.id === selectedSub; })) {
				selectedSub = '';
			}
			subTabsEl.innerHTML = '';
			if (groups.length <= 1) {
				subTabsEl.style.display = 'none';
				return;
			}
			subTabsEl.style.display = '';

			function makeTab(id, label, count, hasActive) {
				var children = [];
				if (hasActive) children.push(E('span', { 'class': 'rynet-sub-tab-dot', 'title': 'Активный сервер в этой подписке' }));
				children.push(E('span', {}, label));
				children.push(E('span', { 'class': 'rynet-badge rynet-badge-muted' }, '' + count));
				return E('button', {
					'type': 'button',
					'class': 'rynet-sub-tab' + (selectedSub === id ? ' is-active' : ''),
					'click': function() {
						selectedSub = id;
						renderServerTabs();
						renderServers();
					}
				}, children);
			}

			subTabsEl.appendChild(makeTab('', 'Все подписки', servers.length, false));
			groups.forEach(function(g) {
				subTabsEl.appendChild(makeTab(g.id, g.name, g.items.length, g.hasActive));
			});
		}

		// Chunked sequential ping (6 servers per RPC call) so rpcd never hits its 30s timeout
		// and latency badges stream into the UI in real time even with 50-100+ servers.
		function runChunkedPing(plan, triggerBtn, origLabel) {
			var BATCH_SIZE = 6;
			var chunks = [];
			var total = 0;
			plan.forEach(function(entry) {
				var names = entry.names || [];
				total += names.length;
				for (var i = 0; i < names.length; i += BATCH_SIZE) {
					chunks.push({ subId: entry.subId, names: names.slice(i, i + BATCH_SIZE) });
				}
			});
			if (total === 0) return;

			var myRun = ++pingRunId;
			pingRunning = true;
			var mode = pingModeSel.value;
			var done = 0;
			btnPingAll.disabled = true;
			btnStopPing.style.display = '';
			if (triggerBtn && triggerBtn !== btnPingAll) triggerBtn.disabled = true;

			function updateLabel() {
				var txt = 'Пинг ' + done + '/' + total + '…';
				btnPingAll.textContent = txt;
				if (triggerBtn && triggerBtn !== btnPingAll) triggerBtn.textContent = txt;
			}
			updateLabel();

			var idx = 0;
			function nextChunk() {
				if (myRun !== pingRunId || idx >= chunks.length) {
					if (myRun === pingRunId) {
						pingRunning = false;
						btnStopPing.style.display = 'none';
						btnPingAll.disabled = false;
						btnPingAll.textContent = 'Пинг всех';
						if (triggerBtn && triggerBtn !== btnPingAll) {
							triggerBtn.disabled = false;
							triggerBtn.textContent = origLabel;
						}
					}
					return;
				}
				var ch = chunks[idx++];
				api.pingServers(ch.subId, '', mode, ch.names).then(function(r) {
					if (myRun !== pingRunId) return;
					if (r && r.results) {
						Object.keys(r.results).forEach(function(name) {
							pings[ch.subId + '::' + name] = r.results[name];
						});
					} else {
						ch.names.forEach(function(name) {
							pings[ch.subId + '::' + name] = { error: (r && r.error) || 'таймаут' };
						});
					}
					done += ch.names.length;
					updateLabel();
					renderServers();
					nextChunk();
				}).catch(function(err) {
					if (myRun !== pingRunId) return;
					var msg = (err && err.message) ? ('' + err.message) : '';
					var label = /timeout|timed out/i.test(msg) ? 'таймаут' : (msg ? ('ошибка: ' + msg.slice(0, 48)) : 'ошибка RPC');
					ch.names.forEach(function(name) {
						pings[ch.subId + '::' + name] = { error: label };
					});
					done += ch.names.length;
					updateLabel();
					renderServers();
					nextChunk();
				});
			}
			nextChunk();
		}

		function renderSubs() {
			subsContainer.innerHTML = '';
			if (subs.length === 0) {
				subsContainer.appendChild(E('div', { 'class': 'rynet-note' }, 'Подписок пока нет — добавьте ссылку выше или вставьте серверы вручную ниже.'));
				return;
			}
			subs.forEach(function(s) {
				var used = (Number(s.upload) || 0) + (Number(s.download) || 0);
				var total = Number(s.total) || 0;
				var pct = total > 0 ? Math.min(100, Math.round(used * 100 / total)) : 0;
				var progCls = pct >= 90 ? 'is-err' : (pct >= 75 ? 'is-warn' : '');

				var host = (s.url || '').replace(/^https?:\/\//i, '').split('/')[0];
				var cardChildren = [
					E('div', { 'class': 'rynet-card-title' }, [
						E('span', {}, s.name || host || s.id),
						E('div', { 'class': 'rynet-actions' }, [
							s.plugin_id ? E('span', { 'class': 'rynet-badge rynet-badge-direct' }, 'Плагин') : null,
							E('span', { 'class': 'rynet-badge rynet-badge-proxy' }, (s.server_count || 0) + ' серв.')
						].filter(Boolean))
					]),
					E('div', { 'class': 'rynet-note rynet-mono' }, host + (s.update_interval > 0 ? (' · авто ' + s.update_interval + 'ч') : '') + (s.via_proxy ? ' · через прокси' : ''))
				];

				if (total > 0) {
					cardChildren.push(E('div', { 'class': 'rynet-progress ' + progCls }, E('div', { 'style': 'width:' + pct + '%' })));
					cardChildren.push(E('div', { 'class': 'rynet-note' }, 'Трафик: ' + api.fmtBytes(used) + ' из ' + api.fmtBytes(total) + ' (' + pct + '%)'));
				} else if (used > 0) {
					cardChildren.push(E('div', { 'class': 'rynet-note' }, 'Использовано: ' + api.fmtBytes(used)));
				}

				var metaParts = [];
				if (s.expire > 0) metaParts.push('До ' + api.fmtDate(s.expire));
				if (s.updated > 0) metaParts.push('Обновлена ' + api.fmtDate(s.updated) + ' ' + api.fmtTime(s.updated));
				if (metaParts.length > 0) {
					cardChildren.push(E('div', { 'class': 'rynet-note', 'style': 'margin-top:4px' }, metaParts.join(' · ')));
				}

				if (s.announce) {
					cardChildren.push(E('div', { 'class': 'rynet-announce' }, s.announce));
				}

				var btnShow = E('button', {
					'class': 'btn cbi-button-neutral',
					'click': function() {
						selectedSub = s.id;
						delete collapsedGroups[s.id];
						renderServerTabs();
						renderServers();
						if (serversCardEl && serversCardEl.scrollIntoView) {
							serversCardEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
						}
					}
				}, 'Серверы');

				var btnUpd = E('button', {
					'class': 'btn cbi-button-action',
					'click': function() {
						btnUpd.disabled = true;
						btnUpd.textContent = 'Обновление…';
						api.fetchSub(s.id).then(function(r) {
							btnUpd.disabled = false;
							btnUpd.textContent = 'Обновить';
							if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
							else ui.addNotification(null, E('p', 'Подписка «' + (s.name || host) + '» обновлена'), 'info');
							return reloadAll();
						}).catch(function(e) {
							btnUpd.disabled = false;
							btnUpd.textContent = 'Обновить';
							ui.addNotification(null, E('p', '' + e), 'danger');
						});
					}
				}, 'Обновить');

				var btnDel = E('button', {
					'class': 'btn cbi-button-negative',
					'click': function() {
						if (!confirm('Удалить подписку «' + (s.name || host) + '»?')) return;
						api.deleteSub(s.id).then(reloadAll);
					}
				}, 'Удалить');

				cardChildren.push(E('div', { 'class': 'rynet-actions', 'style': 'margin-top:10px' }, [btnShow, btnUpd, btnDel]));
				subsContainer.appendChild(E('div', { 'class': 'rynet-card' }, cardChildren));
			});
		}

		function buildServerRow(s) {
			var key = s.sub_id + '::' + s.remarks;
			var p = pings[key];
			var isResolvedAuto = isAutoMode() && statusInfo.resolved_sub === s.sub_id && statusInfo.resolved_server === s.remarks;
			var skipInfo = api.matchAutoSkip(s.sub_id, s.remarks, autoSkipServers);
			var pEl;
			if (!p) {
				pEl = E('span', { 'class': 'rynet-badge rynet-badge-muted' }, '—');
			} else if (p.ms !== undefined) {
				var cls = p.ms < 160 ? 'rynet-badge-direct' : (p.ms < 400 ? 'rynet-badge-warn' : 'rynet-badge-block');
				pEl = E('span', { 'class': 'rynet-badge ' + cls }, p.ms + ' мс');
			} else {
				pEl = E('span', { 'class': 'rynet-badge rynet-badge-block', 'title': p.error || '' }, 'таймаут');
			}

			var btnSel = E('button', {
				'class': 'btn ' + (s.active ? 'cbi-button-positive' : 'cbi-button-apply'),
				'disabled': (!s.supported || s.active) ? '' : null,
				'click': function() {
					api.selectServer(s.sub_id, s.remarks).then(function(r) {
						if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
						else ui.addNotification(null, E('p', 'Активный сервер: ' + s.remarks), 'info');
						return reloadAll().then(function() {
							checkServerAi(s.sub_id, s.remarks, false);
						});
					});
				}
			}, s.active ? 'Активен' : (s.supported ? 'Выбрать' : 'Не подд.'));

			var btnOnePing = E('button', {
				'class': 'btn cbi-button-neutral',
				'disabled': (!s.supported || pingRunning) ? '' : null,
				'click': function() {
					btnOnePing.disabled = true;
					api.pingServers(s.sub_id, s.remarks, pingModeSel.value).then(function(r) {
						btnOnePing.disabled = false;
						if (r && r.results && r.results[s.remarks]) {
							pings[key] = r.results[s.remarks];
							renderServers();
						}
					}).catch(function() {
						btnOnePing.disabled = false;
					});
				}
			}, 'Пинг');

			var btnSkipAuto = s.supported ? E('button', {
				'type': 'button',
				'class': 'btn cbi-button-neutral',
				'title': skipInfo.exact
					? 'Вернуть сервер в автовыбор'
					: (skipInfo.pattern
						? ('Исключён правилом «' + skipInfo.pattern + '» (Настройки → Автовыбор)')
						: 'Исключить сервер из автовыбора'),
				'click': function() {
					if (!skipInfo.exact && skipInfo.pattern) {
						ui.addNotification(null, E('p', 'Сервер «' + s.remarks + '» исключён общим правилом «' + skipInfo.pattern + '». Отредактируйте список в «Настройки → Автовыбор и пинг».'), 'info');
						return;
					}
					btnSkipAuto.disabled = true;
					var wantSkip = !skipInfo.exact;
					api.toggleAutoSkipServer(s.sub_id, s.remarks, wantSkip ? '1' : '0').then(function(r) {
						btnSkipAuto.disabled = false;
						if (r && r.error) {
							ui.addNotification(null, E('p', r.error), 'danger');
							return;
						}
						if (r && Array.isArray(r.auto_skip_servers)) {
							autoSkipServers = r.auto_skip_servers;
						}
						ui.addNotification(null, E('p', (wantSkip ? 'Исключён из автовыбора: ' : 'Возвращён в автовыбор: ') + s.remarks), 'info');
						renderAutoBar();
						renderServers();
						if (isAutoMode()) {
							window.setTimeout(reloadAll, 2000);
						}
					}).catch(function(e) {
						btnSkipAuto.disabled = false;
						ui.addNotification(null, E('p', '' + e), 'danger');
					});
				}
			}, skipInfo.exact ? '+ В авто' : (skipInfo.pattern ? '⊘ Фильтр' : '⊘ Авто')) : null;

			var nameCell = [E('strong', {}, s.remarks || '—')];
			if (isResolvedAuto) {
				nameCell.push(E('span', { 'class': 'rynet-badge rynet-badge-direct', 'style': 'margin-left:6px' }, '⚡ Авто'));
			}
			if (skipInfo.skipped) {
				nameCell.push(E('span', {
					'class': 'rynet-badge rynet-badge-warn',
					'style': 'margin-left:6px',
					'title': skipInfo.exact ? 'Исключён из автовыбора' : ('Исключён правилом «' + skipInfo.pattern + '»')
				}, skipInfo.exact ? '⊘ без авто' : ('⊘ авто: ' + skipInfo.pattern)));
			}
			var ai = aiStatus[key] || api.getCachedAi(s.sub_id, s.remarks);
			if (aiLoading[key] || ai) {
				nameCell.push(E('div', { 'style': 'margin-top:4px' }, [
					api.renderAiBadges(ai, !!aiLoading[key], function() { checkServerAi(s.sub_id, s.remarks, true); })
				]));
			}

			var rowActions = [btnOnePing];
			if (btnSkipAuto) rowActions.push(btnSkipAuto);
			rowActions.push(btnSel);

			return E('tr', { 'class': (s.active || isResolvedAuto) ? 'is-active' : '' }, [
				E('td', {}, nameCell),
				E('td', {}, E('span', { 'class': 'rynet-badge rynet-badge-muted' }, s.kind || '?')),
				E('td', { 'class': 'rynet-mono' }, s.address ? (s.address + ':' + s.port) : '—'),
				E('td', {}, pEl),
				E('td', {}, E('div', { 'class': 'rynet-actions' }, rowActions))
			]);
		}

		function sortGroupItems(items) {
			if (!sortByPing) return items;
			return items.slice().sort(function(a, b) {
				var pa = pings[a.sub_id + '::' + a.remarks];
				var pb = pings[b.sub_id + '::' + b.remarks];
				var va = (pa && pa.ms !== undefined) ? pa.ms : (pa ? 999999 : 500000);
				var vb = (pb && pb.ms !== undefined) ? pb.ms : (pb ? 999999 : 500000);
				return va - vb;
			});
		}

		function renderServers() {
			srvGroupsEl.innerHTML = '';
			var q = (searchInput.value || '').trim().toLowerCase();
			var groups = buildGroups();
			var visibleGroups = [];

			groups.forEach(function(g) {
				if (selectedSub && g.id !== selectedSub) return;
				var matched = g.items.filter(function(s) {
					if (!q) return true;
					return (s.remarks || '').toLowerCase().indexOf(q) !== -1 ||
						(s.kind || '').toLowerCase().indexOf(q) !== -1 ||
						(s.address || '').toLowerCase().indexOf(q) !== -1 ||
						(g.name || '').toLowerCase().indexOf(q) !== -1;
				});
				if (matched.length > 0) {
					visibleGroups.push({
						id: g.id,
						name: g.name,
						totalCount: g.items.length,
						hasActive: g.hasActive,
						items: sortGroupItems(matched)
					});
				}
			});

			if (visibleGroups.length === 0) {
				srvGroupsEl.appendChild(E('div', { 'class': 'rynet-note', 'style': 'padding:8px 2px' }, 'Серверы не найдены.'));
				return;
			}

			var curSub = activeSubId();
			var curSrv = activeServerName();

			visibleGroups.forEach(function(g) {
				var tbody = E('tbody', {}, g.items.map(buildServerRow));
				var tableWrap = E('div', { 'class': 'rynet-table-wrap' }, [
					E('table', { 'class': 'rynet-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, 'Сервер'),
							E('th', {}, 'Протокол'),
							E('th', {}, 'Адрес'),
							E('th', {}, 'Пинг'),
							E('th', {}, 'Действия')
						])),
						tbody
					])
				]);

				var hdrActions = [];
				if (g.totalCount >= 2) {
					var subAutoActive = (curSub === g.id && curSrv === '__auto__');
					var btnSubAuto = E('button', {
						'type': 'button',
						'class': 'btn ' + (subAutoActive ? 'cbi-button-positive' : 'cbi-button-apply'),
						'style': 'padding:2px 9px;font-size:12px',
						'disabled': subAutoActive ? '' : null,
						'click': function(ev) {
							ev.preventDefault();
							ev.stopPropagation();
							selectAuto(g.id, g.name);
						}
					}, subAutoActive ? '⚡ Авто активен' : '⚡ Авто');
					hdrActions.push(btnSubAuto);
				}

				var btnGroupPing = E('button', {
					'type': 'button',
					'class': 'btn cbi-button-neutral',
					'style': 'padding:2px 9px;font-size:12px',
					'disabled': pingRunning ? '' : null,
					'click': function(ev) {
						ev.preventDefault();
						ev.stopPropagation();
						var names = g.items.filter(function(x) { return x.supported; }).map(function(x) { return x.remarks; });
						runChunkedPing([{ subId: g.id, names: names }], btnGroupPing, 'Пинг');
					}
				}, 'Пинг');
				hdrActions.push(btnGroupPing);

				var countText = (q && g.items.length !== g.totalCount)
					? (g.items.length + ' из ' + g.totalCount)
					: (g.items.length + ' серв.');

				var leftBadges = [
					E('span', { 'class': 'rynet-sub-group-arrow' }, '▶'),
					E('span', { 'class': 'rynet-sub-group-title' }, g.name),
					E('span', { 'class': 'rynet-badge rynet-badge-proxy' }, countText)
				];
				if (g.hasActive) {
					leftBadges.push(E('span', { 'class': 'rynet-badge rynet-badge-direct' }, 'Активная'));
				}

				var detailsAttrs = { 'class': 'rynet-sub-group' };
				if (!collapsedGroups[g.id] || q || selectedSub === g.id) {
					detailsAttrs.open = '';
				}
				var groupEl = E('details', detailsAttrs, [
					E('summary', { 'class': 'rynet-sub-group-hdr' }, [
						E('div', { 'class': 'rynet-sub-group-left' }, leftBadges),
						E('div', { 'class': 'rynet-actions' }, hdrActions)
					]),
					tableWrap
				]);
				groupEl.addEventListener('toggle', function() {
					if (groupEl.open) delete collapsedGroups[g.id];
					else collapsedGroups[g.id] = true;
				});
				srvGroupsEl.appendChild(groupEl);
			});
		}

		// Add subscription form
		var urlIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'https://example.com/sub/…' });
		var nameIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Необязательно (возьмёт из заголовка)' });
		var clientSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '' }, 'По умолчанию (ryNet → Happ)'),
			E('option', { 'value': 'rynet' }, 'ryNet'),
			E('option', { 'value': 'happ' }, 'Happ')
		]);
		var intervalIn = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '24', 'min': '0', 'max': '720', 'style': 'width:90px' });
		var viaProxyChk = E('input', { 'type': 'checkbox' });

		var btnAddSub = E('button', {
			'class': 'btn cbi-button-add',
			'click': function() {
				var u = urlIn.value.trim();
				if (!u) return;
				btnAddSub.disabled = true;
				btnAddSub.textContent = 'Загрузка…';
				api.addSub(u, nameIn.value.trim(), clientSel.value, intervalIn.value || '24', viaProxyChk.checked ? '1' : '0').then(function(r) {
					btnAddSub.disabled = false;
					btnAddSub.textContent = 'Добавить подписку';
					if (r && r.error) {
						ui.addNotification(null, E('p', r.error), 'danger');
					} else {
						urlIn.value = '';
						nameIn.value = '';
						ui.addNotification(null, E('p', 'Подписка добавлена (' + ((r.meta && r.meta.server_count) || 0) + ' серверов)'), 'info');
						return reloadAll();
					}
				}).catch(function(e) {
					btnAddSub.disabled = false;
					btnAddSub.textContent = 'Добавить подписку';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Добавить подписку');

		// Manual links editor
		var localArea = E('textarea', { 'class': 'rynet-textarea', 'placeholder': 'vless://...\nhysteria2://...\ntrojan://...\nvmess://...\nss://...' }, localInfo.text || '');
		var btnSaveLocal = E('button', {
			'class': 'btn cbi-button-apply',
			'click': function() {
				api.saveLocalLinks(localArea.value).then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else ui.addNotification(null, E('p', 'Сохранено серверов: ' + (r.count || 0)), 'info');
					return reloadAll();
				});
			}
		}, 'Сохранить свои серверы');

		var btnPingAll = E('button', {
			'class': 'btn cbi-button-action',
			'click': function() {
				var groups = buildGroups();
				var plan = [];
				groups.forEach(function(g) {
					if (selectedSub && g.id !== selectedSub) return;
					var names = g.items.filter(function(x) { return x.supported; }).map(function(x) { return x.remarks; });
					if (names.length > 0) plan.push({ subId: g.id, names: names });
				});
				runChunkedPing(plan, btnPingAll, 'Пинг всех');
			}
		}, 'Пинг всех');

		searchInput.addEventListener('input', renderServers);
		sortPingChk.addEventListener('change', function() {
			sortByPing = !!sortPingChk.checked;
			renderServers();
		});

		renderSubs();
		renderAutoBar();
		renderServerTabs();
		renderServers();
		syncActiveServerAi();

		serversCardEl = E('div', { 'class': 'rynet-card' }, [
			E('div', { 'class': 'rynet-card-title' }, [
				E('span', {}, 'Серверы по подпискам'),
				E('div', { 'class': 'rynet-actions' }, [
					searchInput,
					pingModeSel,
					E('label', { 'class': 'rynet-switch', 'style': 'font-size:12px' }, [sortPingChk, 'Сорт. по пингу']),
					btnPingAll,
					btnStopPing
				])
			]),
			autoBarEl,
			subTabsEl,
			srvGroupsEl
		]);

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, 'Добавить подписку'),
				E('div', { 'class': 'rynet-row' }, [
					E('div', { 'class': 'rynet-field', 'style': 'flex:2 1 280px' }, [E('label', {}, 'URL подписки'), urlIn]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Название'), nameIn]),
					E('div', { 'class': 'rynet-field', 'style': 'flex:0 1 170px' }, [E('label', {}, 'User-Agent'), clientSel]),
					E('div', { 'class': 'rynet-field', 'style': 'flex:0 0 100px' }, [E('label', {}, 'Авто (ч)'), intervalIn])
				]),
				E('div', { 'class': 'rynet-row' }, [
					E('label', { 'class': 'rynet-switch' }, [viaProxyChk, 'Загружать через активный VPN-прокси (если панель заблокирована)']),
					E('div', { 'style': 'flex:1' }),
					btnAddSub
				])
			]),
			subsContainer,
			serversCardEl,
			E('details', { 'class': 'rynet-card' }, [
				E('summary', { 'class': 'rynet-card-title', 'style': 'cursor:pointer;margin-bottom:0' }, 'Свои серверы (вставка ссылок vless://, hysteria2://, trojan://, JSON)'),
				E('div', { 'style': 'margin-top:10px' }, [
					localArea,
					E('div', { 'class': 'rynet-savebar', 'style': 'margin-top:8px' }, [btnSaveLocal])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
