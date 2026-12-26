'use strict';
'require view';
'require ui';
'require rynet.api as api';

return view.extend({
	load: function() {
		api.injectCss();
		return Promise.all([
			api.listDevices(),
			api.listServers('')
		]);
	},

	render: function(data) {
		var devices = (data[0] && data[0].devices) ? data[0].devices.slice() : [];
		var servers = (data[1] && data[1].servers) ? data[1].servers : [];
		var tbody = E('tbody', {});
		var searchIn = E('input', { 'type': 'text', 'class': 'rn-input rn-input-sm', 'placeholder': 'Поиск по имени, IP или MAC…', 'style': 'max-width:260px' });
		var statsEl = E('div', { 'class': 'rn-topbar-sub' }, '');
		var dirtyEl = E('span', { 'class': 'rn-dirty' }, 'Есть несохранённые изменения');

		function markDirty() { dirtyEl.className = 'rn-dirty is-visible'; }
		function clearDirty() { dirtyEl.className = 'rn-dirty'; }

		function updateStats() {
			var cProxy = 0, cSrv = 0, cSel = 0, cDir = 0;
			devices.forEach(function(d) {
				if (d.policy === 'proxy_all') cProxy++;
				else if (d.policy === 'server') cSrv++;
				else if (d.policy === 'selective') cSel++;
				else if (d.policy === 'direct') cDir++;
			});
			statsEl.textContent = 'Устройств: ' + devices.length
				+ ' · Основной VPN: ' + cProxy
				+ (cSrv ? (' · Свой сервер: ' + cSrv) : '')
				+ ' · По правилам: ' + cSel
				+ ' · Напрямую: ' + cDir;
		}

		function makeServerPicker(curSub, curSrv, onChange) {
			var curVal = curSub ? (curSub + '::' + curSrv) : '';
			var sel = E('select', { 'class': 'rn-select rn-select-sm', 'style': 'max-width:310px' },
				api.buildServerOptions(servers, curVal, 'Выберите сервер')
			);
			sel.addEventListener('change', function() {
				var v = sel.value || '';
				var sep = v.indexOf('::');
				if (sep !== -1) onChange(v.slice(0, sep), v.slice(sep + 2));
				else onChange('', '');
				markDirty();
			});
			return sel;
		}

		function renderTable() {
			tbody.innerHTML = '';
			updateStats();
			var q = (searchIn.value || '').trim().toLowerCase();
			var sorted = devices.slice().sort(function(a, b) {
				var pa = a.policy !== 'default' ? 0 : 1;
				var pb = b.policy !== 'default' ? 0 : 1;
				if (pa !== pb) return pa - pb;
				if (a.online !== b.online) return a.online ? -1 : 1;
				return (a.name || '').localeCompare(b.name || '');
			});

			var visible = sorted.filter(function(d) {
				if (!q) return true;
				return ((d.name || '') + ' ' + (d.ip || '') + ' ' + (d.mac || '')).toLowerCase().indexOf(q) !== -1;
			});

			if (visible.length === 0) {
				tbody.appendChild(E('tr', {}, E('td', { 'colspan': '5', 'class': 'rn-note' }, 'Устройства не найдены.')));
				return;
			}

			visible.forEach(function(d) {
				var sel = E('select', { 'class': 'rn-select rn-select-sm', 'style': 'max-width:310px' }, [
					E('option', { 'value': 'default', 'selected': d.policy === 'default' ? '' : null }, 'По умолчанию (общий режим)'),
					E('option', { 'value': 'proxy_all', 'selected': d.policy === 'proxy_all' ? '' : null }, 'Весь трафик через основной VPN'),
					E('option', { 'value': 'server', 'selected': d.policy === 'server' ? '' : null }, 'Весь трафик через свой сервер…'),
					E('option', { 'value': 'selective', 'selected': d.policy === 'selective' ? '' : null }, 'Только по правилам (Подсети/SNI)'),
					E('option', { 'value': 'direct', 'selected': d.policy === 'direct' ? '' : null }, 'Всегда напрямую (Обход)')
				]);
				var srvSel = makeServerPicker(d.target_sub || '', d.target_server || '', function(subId, srvName) {
					d.target_sub = subId;
					d.target_server = srvName;
				});
				var srvRow = E('div', { 'style': 'margin-top:6px;' + (d.policy === 'server' ? '' : 'display:none') }, [srvSel]);

				sel.addEventListener('change', function() {
					d.policy = sel.value;
					srvRow.style.display = (d.policy === 'server') ? '' : 'none';
					updateStats();
					markDirty();
				});

				var statusDot = E('span', {
					'class': 'rn-dot rn-dot-sm ' + (d.online ? 'is-on' : ''),
					'title': d.online ? 'В сети' : 'Не в сети'
				});
				var actions = [];
				if (d.custom) {
					actions.push(E('button', {
						'type': 'button',
						'class': 'rn-btn rn-btn-sm rn-btn-danger',
						'click': function() {
							var idx = devices.indexOf(d);
							if (idx !== -1) devices.splice(idx, 1);
							markDirty();
							renderTable();
						}
					}, 'Удалить'));
				}

				tbody.appendChild(E('tr', { 'class': d.policy !== 'default' ? 'is-active' : '' }, [
					E('td', {}, [statusDot, E('strong', {}, d.name || d.ip || d.mac)]),
					E('td', { 'class': 'rn-mono' }, d.ip || '-'),
					E('td', { 'class': 'rn-mono' }, d.mac || '-'),
					E('td', {}, [sel, srvRow]),
					E('td', {}, actions)
				]));
			});
		}

		// Manual add device / CIDR form
		var addName = E('input', { 'type': 'text', 'class': 'rn-input', 'placeholder': 'ТВ гостиная или Гостевая сеть' });
		var addMac = E('input', { 'type': 'text', 'class': 'rn-input rn-input-mono', 'placeholder': 'AA:BB:CC:DD:EE:FF (опц.)' });
		var addIp = E('input', { 'type': 'text', 'class': 'rn-input rn-input-mono', 'placeholder': '192.168.1.50 или 192.168.2.0/24' });
		var addPol = E('select', { 'class': 'rn-select' }, [
			E('option', { 'value': 'proxy_all' }, 'Весь трафик через основной VPN'),
			E('option', { 'value': 'server' }, 'Весь трафик через свой сервер…'),
			E('option', { 'value': 'selective' }, 'Только по правилам (Подсети/SNI)'),
			E('option', { 'value': 'direct' }, 'Всегда напрямую (Обход)')
		]);
		var addTarget = { sub: '', srv: '' };
		var addSrvSel = E('select', { 'class': 'rn-select' }, api.buildServerOptions(servers, '', 'Выберите сервер'));
		addSrvSel.addEventListener('change', function() {
			var v = addSrvSel.value || '';
			var sep = v.indexOf('::');
			addTarget.sub = sep !== -1 ? v.slice(0, sep) : '';
			addTarget.srv = sep !== -1 ? v.slice(sep + 2) : '';
		});
		var addSrvWrap = E('div', { 'class': 'rn-field', 'style': 'display:none' }, [
			E('label', { 'class': 'rn-field-label' }, 'Сервер для устройства'),
			addSrvSel
		]);
		addPol.addEventListener('change', function() {
			addSrvWrap.style.display = (addPol.value === 'server') ? '' : 'none';
		});

		var btnAdd = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'click': function() {
				var mac = addMac.value.trim().toLowerCase();
				var ip = addIp.value.trim();
				if (!mac && !ip) {
					ui.addNotification(null, E('p', 'Укажите MAC-адрес или IP/подсеть'), 'warning');
					return;
				}
				if (addPol.value === 'server' && (!addTarget.sub || !addTarget.srv)) {
					ui.addNotification(null, E('p', 'Выберите сервер для устройства'), 'warning');
					return;
				}
				devices.push({
					name: addName.value.trim() || ip || mac,
					mac: mac,
					ip: ip,
					policy: addPol.value,
					target_sub: addPol.value === 'server' ? addTarget.sub : '',
					target_server: addPol.value === 'server' ? addTarget.srv : '',
					online: false,
					custom: true
				});
				addName.value = '';
				addMac.value = '';
				addIp.value = '';
				markDirty();
				renderTable();
			}
		}, '+ Добавить');

		var btnRefresh = E('button', {
			'type': 'button',
			'class': 'rn-btn',
			'click': function() {
				api.listDevices().then(function(r) {
					devices = (r && r.devices) ? r.devices.slice() : [];
					clearDirty();
					renderTable();
				});
			}
		}, 'Обновить список');

		var btnSave = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-primary',
			'click': function() {
				for (var i = 0; i < devices.length; i++) {
					if (devices[i].policy === 'server' && (!devices[i].target_sub || !devices[i].target_server)) {
						ui.addNotification(null, E('p', 'Выберите сервер для устройства «' + (devices[i].name || devices[i].ip || devices[i].mac) + '»'), 'warning');
						return;
					}
				}
				btnSave.disabled = true;
				btnSave.textContent = 'Сохранение…';
				var payload = devices.filter(function(d) { return d.policy !== 'default'; }).map(function(d) {
					return {
						name: d.name || '',
						mac: d.mac || '',
						ip: d.ip || '',
						policy: d.policy,
						target_sub: d.policy === 'server' ? (d.target_sub || '') : '',
						target_server: d.policy === 'server' ? (d.target_server || '') : ''
					};
				});
				api.saveDevices(payload).then(function(r) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					if (r && r.error) {
						ui.addNotification(null, E('p', r.error), 'danger');
					} else {
						clearDirty();
						ui.addNotification(null, E('p', 'Политики устройств сохранены и применены'), 'info');
					}
				}).catch(function(e) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Сохранить и применить');

		searchIn.addEventListener('input', renderTable);
		renderTable();

		return E('div', { 'class': 'rn-page' }, [
			E('header', { 'class': 'rn-topbar' }, [
				E('div', { 'class': 'rn-topbar-left' }, [
					E('div', { 'class': 'rn-topbar-stack' }, [
						E('div', { 'style': 'display:flex;align-items:baseline;gap:12px;flex-wrap:wrap' }, [
							E('h1', { 'class': 'rn-h1' }, 'Устройства сети'),
							dirtyEl
						]),
						statsEl
					])
				]),
				E('div', { 'class': 'rn-actions' }, [btnRefresh, btnSave])
			]),
			E('section', { 'class': 'rn-sec' }, [
				E('div', { 'class': 'rn-sec-head' }, [
					E('div', {}, [
						E('h2', { 'class': 'rn-h2' }, 'Клиенты LAN (DHCP и ARP)'),
						E('p', { 'class': 'rn-sec-desc' }, 'Политика привязывается к MAC-адресу и сохраняется при смене IP по DHCP. Устройства в режиме «Всегда напрямую» полностью минуют ryNet и сохраняют аппаратный HWNAT.')
					]),
					searchIn
				]),
				E('div', { 'class': 'rn-table-wrap' }, [
					E('table', { 'class': 'rn-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, 'Устройство'),
							E('th', {}, 'IP-адрес'),
							E('th', {}, 'MAC-адрес'),
							E('th', {}, 'Политика и сервер'),
							E('th', {}, '')
						])),
						tbody
					])
				])
			]),
			E('section', { 'class': 'rn-sec rn-sec-tinted' }, [
				E('div', { 'class': 'rn-sec-head' }, [
					E('h2', { 'class': 'rn-h2' }, 'Добавить устройство или подсеть вручную')
				]),
				E('div', { 'class': 'rn-form-grid' }, [
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'Имя'), addName]),
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'MAC-адрес'), addMac]),
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'IP или CIDR'), addIp]),
					E('div', { 'class': 'rn-field' }, [E('label', { 'class': 'rn-field-label' }, 'Политика'), addPol]),
					addSrvWrap,
					E('div', { 'class': 'rn-field' }, [btnAdd])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
