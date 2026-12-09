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
		var searchIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Фильтр по имени, IP, MAC…', 'style': 'max-width:260px' });
		var statsEl = E('span', { 'class': 'rynet-note' }, '');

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
				+ ' · Обход (напрямую): ' + cDir;
		}

		function makeServerPicker(curSub, curSrv, onChange) {
			var curVal = curSub ? (curSub + '::' + curSrv) : '';
			var sel = E('select', { 'class': 'cbi-input-select', 'style': 'margin-top:6px;max-width:260px' },
				api.buildServerOptions(servers, curVal, '— Выберите сервер —')
			);
			sel.addEventListener('change', function() {
				var v = sel.value || '';
				var sep = v.indexOf('::');
				if (sep !== -1) onChange(v.slice(0, sep), v.slice(sep + 2));
				else onChange('', '');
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
				tbody.appendChild(E('tr', {}, E('td', { 'colspan': '5', 'class': 'rynet-note' }, 'Устройства не найдены.')));
				return;
			}

			visible.forEach(function(d) {
				var sel = E('select', { 'class': 'cbi-input-select' }, [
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
				srvSel.style.display = (d.policy === 'server') ? 'block' : 'none';

				sel.addEventListener('change', function() {
					d.policy = sel.value;
					srvSel.style.display = (d.policy === 'server') ? 'block' : 'none';
					updateStats();
				});

				var statusDot = E('span', { 'class': 'rynet-dot ' + (d.online ? 'is-on' : ''), 'style': 'width:8px;height:8px;display:inline-block;margin-right:6px' });
				var actions = [];
				if (d.custom) {
					actions.push(E('button', {
						'class': 'btn cbi-button-negative',
						'click': function() {
							var idx = devices.indexOf(d);
							if (idx !== -1) devices.splice(idx, 1);
							renderTable();
						}
					}, 'Удалить'));
				}

				tbody.appendChild(E('tr', { 'class': d.policy !== 'default' ? 'is-active' : '' }, [
					E('td', {}, [statusDot, E('strong', {}, d.name || d.ip || d.mac)]),
					E('td', { 'class': 'rynet-mono' }, d.ip || '—'),
					E('td', { 'class': 'rynet-mono' }, d.mac || '—'),
					E('td', {}, [sel, srvSel]),
					E('td', {}, actions)
				]));
			});
		}

		// Manual add device / CIDR form
		var addName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Например: ТВ гостиная / Гостевая сеть' });
		var addMac = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'AA:BB:CC:DD:EE:FF (опц.)' });
		var addIp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '192.168.1.50 или 192.168.2.0/24' });
		var addPol = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'proxy_all' }, 'Весь трафик через основной VPN'),
			E('option', { 'value': 'server' }, 'Весь трафик через свой сервер…'),
			E('option', { 'value': 'selective' }, 'Только по правилам (Подсети/SNI)'),
			E('option', { 'value': 'direct' }, 'Всегда напрямую (Обход)')
		]);
		var addTarget = { sub: '', srv: '' };
		var addSrvWrap = E('div', { 'class': 'rynet-field', 'style': 'display:none' }, [
			E('label', {}, 'Сервер для устройства'),
			makeServerPicker('', '', function(s, p) { addTarget.sub = s; addTarget.srv = p; })
		]);
		addPol.addEventListener('change', function() {
			addSrvWrap.style.display = (addPol.value === 'server') ? '' : 'none';
		});

		var btnAdd = E('button', {
			'class': 'btn cbi-button-add',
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
				renderTable();
			}
		}, 'Добавить');

		var btnRefresh = E('button', {
			'class': 'btn cbi-button-neutral',
			'click': function() {
				api.listDevices().then(function(r) {
					devices = (r && r.devices) ? r.devices.slice() : [];
					renderTable();
				});
			}
		}, 'Обновить список');

		var btnSave = E('button', {
			'class': 'btn cbi-button-apply',
			'click': function() {
				for (var i = 0; i < devices.length; i++) {
					if (devices[i].policy === 'server' && (!devices[i].target_sub || !devices[i].target_server)) {
						ui.addNotification(null, E('p', 'Выберите сервер для устройства «' + (devices[i].name || devices[i].ip || devices[i].mac) + '»'), 'warning');
						return;
					}
				}
				btnSave.disabled = true;
				btnSave.textContent = 'Применение…';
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
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else ui.addNotification(null, E('p', 'Политики устройств сохранены и применены'), 'info');
				}).catch(function(e) {
					btnSave.disabled = false;
					btnSave.textContent = 'Сохранить и применить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Сохранить и применить');

		searchIn.addEventListener('input', renderTable);
		renderTable();

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, [
					E('span', {}, 'Устройства в локальной сети (DHCP / ARP)'),
					E('div', { 'class': 'rynet-actions' }, [searchIn, btnRefresh])
				]),
				E('div', { 'class': 'rynet-row' }, [statsEl]),
				E('div', { 'class': 'rynet-note', 'style': 'margin-bottom:10px' }, 'Устройства привязываются по MAC-адресу — политика и привязка к конкретному серверу сохраняются даже при смене IP по DHCP. Устройства в режиме «Всегда напрямую» полностью минуют ryNet и сохраняют аппаратный HWNAT.'),
				E('div', { 'class': 'rynet-table-wrap' }, [
					E('table', { 'class': 'rynet-table' }, [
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
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, 'Добавить устройство или подсеть вручную'),
				E('div', { 'class': 'rynet-row' }, [
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Имя'), addName]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'MAC-адрес'), addMac]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'IP или CIDR'), addIp]),
					E('div', { 'class': 'rynet-field' }, [E('label', {}, 'Политика'), addPol]),
					addSrvWrap,
					E('div', { 'style': 'align-self:flex-end' }, btnAdd)
				])
			]),
			E('div', { 'class': 'rynet-savebar' }, [btnSave])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
