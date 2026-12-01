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
			api.getLocalLinks()
		]);
	},

	render: function(data) {
		var subsInfo = data[0] || {};
		var srvInfo = data[1] || {};
		var localInfo = data[2] || {};
		var subs = subsInfo.subs || [];
		var servers = srvInfo.servers || [];
		var pings = {};
		var selectedSub = '';
		var collapsedGroups = {};

		var subsContainer = E('div', { 'class': 'rynet-grid-2' });
		var subTabsEl = E('div', { 'class': 'rynet-sub-tabs' });
		var srvGroupsEl = E('div', { 'class': 'rynet-sub-groups' });
		var serversCardEl = null;
		var searchInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Поиск сервера…', 'style': 'max-width:240px' });
		var pingModeSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'proxy' }, 'Пинг через прокси (HTTP 204)'),
			E('option', { 'value': 'tcp' }, 'TCP-пинг до сервера')
		]);

		function buildGroups() {
			var order = [];
			var byId = {};
			subs.forEach(function(s) {
				var host = (s.url || '').replace(/^https?:\/\//i, '').split('/')[0];
				var g = { id: s.id, name: s.name || host || s.id, items: [], hasActive: false };
				byId[s.id] = g;
				order.push(g);
			});
			servers.forEach(function(srv) {
				var sid = srv.sub_id || 'local';
				if (!byId[sid]) {
					var label = sid === 'local' ? 'Свои серверы' : (srv.sub_name || sid);
					var g = { id: sid, name: label, items: [], hasActive: false };
					byId[sid] = g;
					order.push(g);
				}
				byId[sid].items.push(srv);
				if (srv.active) byId[sid].hasActive = true;
			});
			return order.filter(function(g) { return g.items.length > 0; });
		}

		function reloadAll() {
			return Promise.all([api.listSubs(), api.listServers('')]).then(function(res) {
				subs = (res[0] && res[0].subs) || [];
				servers = (res[1] && res[1].servers) || [];
				renderSubs();
				renderServerTabs();
				renderServers();
			});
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

		function pingGroup(subId, btnEl) {
			var origText = btnEl.textContent;
			btnEl.disabled = true;
			btnEl.textContent = 'Пингуем…';
			return api.pingServers(subId, '', pingModeSel.value).then(function(r) {
				btnEl.disabled = false;
				btnEl.textContent = origText;
				if (r && r.results) {
					Object.keys(r.results).forEach(function(name) {
						pings[subId + '::' + name] = r.results[name];
					});
					renderServers();
				}
			}).catch(function() {
				btnEl.disabled = false;
				btnEl.textContent = origText;
			});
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
						E('span', { 'class': 'rynet-badge rynet-badge-proxy' }, (s.server_count || 0) + ' серв.')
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
						return reloadAll();
					});
				}
			}, s.active ? 'Активен' : (s.supported ? 'Выбрать' : 'Не подд.'));

			var btnOnePing = E('button', {
				'class': 'btn cbi-button-neutral',
				'disabled': !s.supported ? '' : null,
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

			return E('tr', { 'class': s.active ? 'is-active' : '' }, [
				E('td', {}, E('strong', {}, s.remarks || '—')),
				E('td', {}, E('span', { 'class': 'rynet-badge rynet-badge-muted' }, s.kind || '?')),
				E('td', { 'class': 'rynet-mono' }, s.address ? (s.address + ':' + s.port) : '—'),
				E('td', {}, pEl),
				E('td', {}, E('div', { 'class': 'rynet-actions' }, [btnOnePing, btnSel]))
			]);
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
						items: matched
					});
				}
			});

			if (visibleGroups.length === 0) {
				srvGroupsEl.appendChild(E('div', { 'class': 'rynet-note', 'style': 'padding:8px 2px' }, 'Серверы не найдены.'));
				return;
			}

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

				var btnGroupPing = E('button', {
					'type': 'button',
					'class': 'btn cbi-button-neutral',
					'style': 'padding:2px 9px;font-size:12px',
					'click': function(ev) {
						ev.preventDefault();
						ev.stopPropagation();
						pingGroup(g.id, btnGroupPing);
					}
				}, 'Пинг');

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
						E('div', { 'class': 'rynet-actions' }, [btnGroupPing])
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
				var subIds = [];
				if (selectedSub) {
					subIds.push(selectedSub);
				} else {
					servers.forEach(function(s) { if (subIds.indexOf(s.sub_id) === -1) subIds.push(s.sub_id); });
				}
				if (subIds.length === 0) return;
				btnPingAll.disabled = true;
				btnPingAll.textContent = 'Пингуем…';
				Promise.all(subIds.map(function(sid) {
					return api.pingServers(sid, '', pingModeSel.value).then(function(r) {
						if (r && r.results) {
							Object.keys(r.results).forEach(function(name) {
								pings[sid + '::' + name] = r.results[name];
							});
						}
					});
				})).then(function() {
					btnPingAll.disabled = false;
					btnPingAll.textContent = 'Пинг всех';
					renderServers();
				}).catch(function() {
					btnPingAll.disabled = false;
					btnPingAll.textContent = 'Пинг всех';
				});
			}
		}, 'Пинг всех');

		searchInput.addEventListener('input', renderServers);

		renderSubs();
		renderServerTabs();
		renderServers();

		serversCardEl = E('div', { 'class': 'rynet-card' }, [
			E('div', { 'class': 'rynet-card-title' }, [
				E('span', {}, 'Серверы по подпискам'),
				E('div', { 'class': 'rynet-actions' }, [searchInput, pingModeSel, btnPingAll])
			]),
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
