'use strict';
'require view';
'require ui';
'require rynet.api as api';

function plText(t) {
	if (!t) return '';
	if (typeof t === 'string') return t;
	return t.ru || t.en || '';
}

function kindLabel(m) {
	if (!m) return 'Протокол';
	if (m.kind === 'tunnel') return 'Туннель';
	if (m.kind === 'transport') return m.carries === 'datagram' ? 'Транспорт датаграмм' : 'Транспорт';
	return 'Протокол';
}

function dangerTitle(k, m) {
	if (k === 'net_any') return 'Любые адреса в интернете';
	if (k === 'net_lan') return 'Локальная сеть';
	if (k === 'memory') return 'Больше памяти: ' + ((m && m.permissions && m.permissions.memory_mb) || 64) + ' МБ';
	if (k === 'keepalive') return 'Работа в простое (таймеры)';
	return k;
}

function dangerText(k) {
	if (k === 'net_any') return 'Плагин сможет отправлять данные на любой сервер, не только на свой';
	if (k === 'net_lan') return 'Доступ к роутеру и устройствам в домашней сети';
	if (k === 'memory') return 'Может занимать больше оперативной памяти роутера';
	if (k === 'keepalive') return 'Запускает фоновые таймеры во время простоя';
	return '';
}

function makeToggle(checked, onChange) {
	var chk = E('input', { 'type': 'checkbox', 'checked': checked ? '' : null });
	chk.addEventListener('change', function() { onChange(chk.checked, chk); });
	return E('label', { 'class': 'rynet-toggle' }, [chk, E('span', { 'class': 'rynet-toggle-track' })]);
}

function arrayBufferToBase64(buf) {
	var bytes = new Uint8Array(buf);
	var bin = '';
	var chunk = 0x8000;
	for (var i = 0; i < bytes.length; i += chunk) {
		bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
	}
	return btoa(bin);
}

return view.extend({
	load: function() {
		api.injectCss();
		return api.listPlugins();
	},

	render: function(data) {
		var plugins = (data && data.plugins) || [];
		var listWrap = E('div', { 'style': 'display:flex;flex-direction:column;gap:12px' });
		var openedIds = {};
		var pluginLogsMap = {};

		function reload() {
			return api.listPlugins().then(function(r) {
				if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
				plugins = (r && r.plugins) || [];
				renderList();
			});
		}

		function showInspectModal(info, source) {
			var m = info.manifest || {};
			var asked = info.installed ? (info.new_dangerous || []) : (info.dangerous || []);
			var granted = {};

			var metaLines = [
				(m.name || m.id) + ' ' + (m.version || '') + (info.installed ? (' (сейчас: ' + info.installed + ')') : ''),
				m.author ? ('Автор: ' + m.author) : '',
				plText(m.description),
				kindLabel(m) + ': ' + ((m.protocols || []).join(', ') || '—'),
				(m.schemes && m.schemes.length) ? ('Ссылки: ' + m.schemes.map(function(s) { return s + '://'; }).join(', ')) : '',
				(m.permissions && m.permissions.hosts && m.permissions.hosts.length) ? ('Также обращается к: ' + m.permissions.hosts.join(', ')) : '',
				Math.max(1, Math.round((info.size || 0) / 1024)) + ' КБ · SHA-256 ' + (info.sha256 || '').slice(0, 16) + '…'
			].filter(Boolean);

			var body = [
				E('div', { 'style': 'display:flex;flex-direction:column;gap:8px' }, [
					E('div', { 'class': 'rynet-note', 'style': 'white-space:pre-line;color:inherit' }, metaLines.join('\n'))
				])
			];

			if (info.conflicts && info.conflicts.length > 0) {
				body.push(E('div', { 'class': 'rynet-danger-box', 'style': 'margin-top:10px;border-color:rgba(239,68,68,0.5);background:rgba(239,68,68,0.08)' },
					'Конфликт протоколов: ' + info.conflicts.join(', ') + '. Новый плагин установится выключенным.'
				));
			}

			if (asked.length > 0) {
				var dGroup = E('div', { 'class': 'rynet-group', 'style': 'margin-top:10px' }, asked.map(function(k) {
					return E('div', { 'class': 'rynet-setting-row' }, [
						E('div', { 'class': 'rynet-setting-info' }, [
							E('div', { 'class': 'rynet-setting-title' }, dangerTitle(k, m)),
							E('div', { 'class': 'rynet-setting-desc' }, dangerText(k))
						]),
						makeToggle(false, function(on) { granted[k] = on; })
					]);
				}));
				body.push(E('div', { 'class': 'rynet-section-title', 'style': 'margin-top:12px' }, 'Опасные разрешения (можно оставить выключенными)'));
				body.push(dGroup);
			}

			var btnConfirm = E('button', {
				'class': 'btn cbi-button-apply',
				'click': function() {
					var existing = plugins.find(function(x) { return x.manifest && x.manifest.id === m.id; });
					var oldDenied = existing ? (existing.denied || []) : [];
					var denied = oldDenied.concat(asked).filter(function(d, i, arr) {
						return !granted[d] && arr.indexOf(d) === i;
					});
					btnConfirm.disabled = true;
					btnConfirm.textContent = 'Установка…';
					api.pluginInstall(source.token || '', source.url || '', source.viaProxy ? '1' : '0', denied).then(function(r) {
						ui.hideModal();
						if (r && r.error) {
							ui.addNotification(null, E('p', 'Не удалось установить: ' + r.error), 'danger');
						} else {
							openedIds[m.id] = true;
							ui.addNotification(null, E('p', 'Плагин «' + (m.name || m.id) + '» установлен'), 'info');
							reload();
						}
					}).catch(function(e) {
						ui.hideModal();
						ui.addNotification(null, E('p', '' + e), 'danger');
					});
				}
			}, info.installed ? 'Обновить плагин' : 'Установить плагин');

			body.push(E('div', { 'class': 'rynet-savebar', 'style': 'margin-top:14px' }, [
				E('button', { 'class': 'btn cbi-button-neutral', 'click': ui.hideModal }, 'Отмена'),
				btnConfirm
			]));

			ui.showModal(info.installed ? 'Обновление плагина' : 'Установка плагина ryNet', body);
		}

		function buildGlobalForm(pl) {
			var fields = (pl.manifest && pl.manifest.global) || [];
			if (fields.length === 0) return null;
			var vals = Object.assign({}, pl.global || {});
			var secretsSet = pl.secrets || [];
			var rows = [];

			function isVisible(f) {
				if (!f.show_if || !f.show_if.key) return true;
				return vals[f.show_if.key] === f.show_if.equals;
			}

			var formBody = E('div', { 'style': 'display:flex;flex-direction:column;gap:8px' });

			function renderFields() {
				formBody.innerHTML = '';
				fields.forEach(function(f) {
					if (!isVisible(f)) return;
					if (f.type === 'section') {
						formBody.appendChild(E('div', { 'class': 'rynet-section-title' }, plText(f.label) || f.key));
						return;
					}
					var lbl = (plText(f.label) || f.key) + (f.required ? ' *' : '');
					var help = plText(f.help);
					if (f.type === 'bool') {
						var row = E('div', { 'class': 'rynet-group' }, [
							E('div', { 'class': 'rynet-setting-row' }, [
								E('div', { 'class': 'rynet-setting-info' }, [
									E('div', { 'class': 'rynet-setting-title' }, lbl),
									help ? E('div', { 'class': 'rynet-setting-desc' }, help) : null
								].filter(Boolean)),
								makeToggle(!!vals[f.key], function(on) {
									vals[f.key] = on;
									renderFields();
								})
							])
						]);
						formBody.appendChild(row);
						return;
					}
					if ((f.type === 'choice' || f.type === 'chips') && f.choices && f.choices.length) {
						var sel = E('select', { 'class': 'cbi-input-select' }, f.choices.map(function(ch) {
							return E('option', { 'value': ch.value, 'selected': vals[f.key] === ch.value ? '' : null }, plText(ch.label) || ch.value);
						}));
						sel.addEventListener('change', function() {
							vals[f.key] = sel.value;
							renderFields();
						});
						formBody.appendChild(E('div', { 'class': 'rynet-field' }, [
							E('label', {}, lbl),
							sel,
							help ? E('div', { 'class': 'rynet-note' }, help) : null
						].filter(Boolean)));
						return;
					}
					var curVal = vals[f.key];
					var strVal = (curVal === undefined || curVal === null) ? '' : (Array.isArray(curVal) ? curVal.join(', ') : String(curVal));
					var isSecret = f.type === 'secret';
					var hasSecret = isSecret && secretsSet.indexOf(f.key) !== -1;
					var ph = hasSecret ? '•••••••• (уже сохранён; оставьте пустым, чтобы не менять)' : plText(f.placeholder);
					var inp = (f.type === 'multiline')
						? E('textarea', { 'class': 'rynet-textarea', 'style': 'min-height:80px', 'placeholder': ph }, strVal)
						: E('input', {
							'type': isSecret ? 'password' : ((f.type === 'int' || f.type === 'port') ? 'number' : 'text'),
							'class': 'cbi-input-text',
							'value': strVal,
							'placeholder': ph
						});
					inp.addEventListener('input', function() {
						var t = inp.value.trim();
						if (f.type === 'int' || f.type === 'port') vals[f.key] = t === '' ? undefined : Number(t);
						else if (f.type === 'list') vals[f.key] = t ? t.split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [];
						else vals[f.key] = t === '' ? undefined : t;
					});
					formBody.appendChild(E('div', { 'class': 'rynet-field' }, [
						E('label', {}, lbl + (hasSecret ? ' · сохранён' : '')),
						inp,
						help ? E('div', { 'class': 'rynet-note' }, help + (f.type === 'list' ? ' (через запятую)' : '')) : null
					].filter(Boolean)));
				});
			}

			renderFields();
			var btnSave = E('button', {
				'class': 'btn cbi-button-apply',
				'click': function() {
					var clean = {};
					Object.keys(vals).forEach(function(k) {
						if (vals[k] !== undefined) clean[k] = vals[k];
					});
					btnSave.disabled = true;
					api.pluginGlobal(pl.manifest.id, clean).then(function(r) {
						btnSave.disabled = false;
						if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
						else {
							ui.addNotification(null, E('p', 'Настройки плагина сохранены'), 'info');
							reload();
						}
					});
				}
			}, 'Сохранить настройки плагина');

			return E('div', { 'style': 'display:flex;flex-direction:column;gap:8px' }, [
				E('div', { 'class': 'rynet-section-title' }, 'Настройки плагина'),
				formBody,
				E('div', { 'class': 'rynet-actions' }, [btnSave])
			]);
		}

		function renderList() {
			listWrap.innerHTML = '';
			if (!plugins || plugins.length === 0) {
				listWrap.appendChild(E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-note' }, 'Установленных плагинов пока нет. Вы можете загрузить файл плагина ryNet (.rnp или .wasm) или установить его по ссылке выше.')
				]));
				return;
			}

			plugins.forEach(function(pl) {
				var m = pl.manifest || {};
				var diag = pl.diag || {};
				var id = m.id || '';
				var isOpen = !!openedIds[id];

				var iconBox = E('div', { 'class': 'rynet-plugin-icon' });
				if (m.icon && m.icon.trim().indexOf('<svg') === 0) {
					iconBox.innerHTML = m.icon;
				} else {
					iconBox.textContent = (m.name || 'P').slice(0, 2).toUpperCase();
				}

				var statusBadge = diag.resting
					? E('span', { 'class': 'rynet-badge rynet-badge-warn' }, 'Отдыхает после сбоев')
					: (pl.enabled
						? E('span', { 'class': 'rynet-badge rynet-badge-direct' }, 'Включён')
						: E('span', { 'class': 'rynet-badge rynet-badge-muted' }, 'Выключен'));

				var protoBadges = (m.protocols || []).map(function(p) {
					return E('span', { 'class': 'rynet-badge rynet-badge-proxy' }, p);
				});

				var toggleEl = makeToggle(!!pl.enabled, function(on, chk) {
					chk.disabled = true;
					api.pluginEnable(id, on ? '1' : '0').then(function(r) {
						chk.disabled = false;
						if (r && r.error) {
							chk.checked = !on;
							ui.addNotification(null, E('p', r.error), 'danger');
						} else {
							reload();
						}
					});
				});

				var rightBtns = [];
				if (m.servers && pl.enabled) {
					var btnImp = E('button', {
						'type': 'button',
						'class': 'btn cbi-button-action',
						'click': function() {
							btnImp.disabled = true;
							btnImp.textContent = 'Загрузка серверов…';
							api.pluginImportServers(id, m.name || id).then(function(r) {
								btnImp.disabled = false;
								btnImp.textContent = 'Импорт серверов';
								if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
								else ui.addNotification(null, E('p', 'Импортировано серверов из «' + (m.name || id) + '»: ' + (r.server_count || 0) + '. Они появились во вкладке «Подписки и серверы».'), 'info');
							}).catch(function(e) {
								btnImp.disabled = false;
								btnImp.textContent = 'Импорт серверов';
								ui.addNotification(null, E('p', '' + e), 'danger');
							});
						}
					}, 'Импорт серверов');
					rightBtns.push(btnImp);
				}

				var btnDetails = E('button', {
					'type': 'button',
					'class': 'btn cbi-button-neutral',
					'click': function() {
						openedIds[id] = !openedIds[id];
						if (openedIds[id]) {
							api.pluginLogs(id).then(function(r) {
								pluginLogsMap[id] = (r && r.logs) || [];
								renderList();
							});
						} else {
							renderList();
						}
					}
				}, isOpen ? 'Скрыть ▲' : 'Настройки ▼');
				rightBtns.push(btnDetails);
				rightBtns.push(toggleEl);

				var card = E('div', { 'class': 'rynet-plugin-card' }, [
					E('div', { 'class': 'rynet-plugin-head' }, [
						E('div', { 'class': 'rynet-plugin-left' }, [
							iconBox,
							E('div', {}, [
								E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:6px' }, [
									E('strong', {}, (m.name || id) + ' ' + (m.version || '')),
									E('span', { 'class': 'rynet-badge rynet-badge-muted' }, kindLabel(m)),
									statusBadge
								].concat(protoBadges)),
								E('div', { 'class': 'rynet-note', 'style': 'margin-top:2px' },
									plText(m.description) || ('id: ' + id + (m.author ? (' · ' + m.author) : ''))
								)
							])
						]),
						E('div', { 'class': 'rynet-actions' }, rightBtns)
					])
				]);

				if (isOpen) {
					var bodyChildren = [];
					var metaText = [
						'Соединений: ' + (diag.connections || 0),
						diag.traps ? ('Сбоев: ' + diag.traps) : '',
						diag.last_error ? ('Последняя ошибка: ' + diag.last_error) : '',
						'ID: ' + id + ' · ' + Math.max(1, Math.round((pl.size || 0) / 1024)) + ' КБ · SHA-256 ' + (pl.sha256 || '').slice(0, 16) + '…' + (pl.sealed ? ' · секреты зашифрованы' : '')
					].filter(Boolean).join(' · ');
					bodyChildren.push(E('div', { 'class': 'rynet-note' }, metaText));

					if (pl.dangerous && pl.dangerous.length > 0) {
						var dRows = pl.dangerous.map(function(k) {
							var allowed = (pl.denied || []).indexOf(k) === -1;
							return E('div', { 'class': 'rynet-setting-row' }, [
								E('div', { 'class': 'rynet-setting-info' }, [
									E('div', { 'class': 'rynet-setting-title' }, dangerTitle(k, m)),
									E('div', { 'class': 'rynet-setting-desc' }, dangerText(k))
								]),
								makeToggle(allowed, function(on) {
									var cur = (pl.denied || []).slice();
									var next = on
										? cur.filter(function(x) { return x !== k; })
										: (cur.indexOf(k) === -1 ? cur.concat([k]) : cur);
									api.pluginDeny(id, next).then(function(r) {
										if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
										reload();
									});
								})
							]);
						});
						bodyChildren.push(E('div', { 'class': 'rynet-section-title' }, 'Разрешения песочницы'));
						bodyChildren.push(E('div', { 'class': 'rynet-group' }, dRows));
					}

					var gForm = buildGlobalForm(pl);
					if (gForm) bodyChildren.push(gForm);

					var logs = pluginLogsMap[id] || [];
					var logTxt = logs.length === 0
						? 'Журнал плагина пуст.'
						: logs.slice(-50).reverse().map(function(l) {
							var lvl = ['', 'E', 'W', 'I', 'D'][l.level] || '?';
							return api.fmtTime(Math.floor((l.time || 0) / 1000)) + ' ' + lvl + ' ' + (l.message || '');
						}).join('\n');
					bodyChildren.push(E('div', { 'class': 'rynet-section-title' }, 'Журнал плагина'));
					bodyChildren.push(E('pre', { 'class': 'rynet-log-box', 'style': 'max-height:180px' }, logTxt));
					bodyChildren.push(E('div', { 'class': 'rynet-actions' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-neutral',
							'click': function() {
								api.pluginLogs(id).then(function(r) {
									pluginLogsMap[id] = (r && r.logs) || [];
									renderList();
								});
							}
						}, 'Обновить журнал'),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-neutral',
							'click': function() {
								api.pluginClearLogs(id).then(function() {
									pluginLogsMap[id] = [];
									renderList();
								});
							}
						}, 'Очистить журнал'),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-negative',
							'click': function() {
								if (!confirm('Удалить плагин «' + (m.name || id) + '»? Серверы с этим протоколом перестанут подключаться.')) return;
								api.pluginRemove(id).then(function(r) {
									if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
									else {
										delete openedIds[id];
										ui.addNotification(null, E('p', 'Плагин удалён'), 'info');
										reload();
									}
								});
							}
						}, 'Удалить плагин')
					]));

					card.appendChild(E('div', { 'class': 'rynet-plugin-body' }, bodyChildren));
				}

				listWrap.appendChild(card);
			});
		}

		// Install from file (.rnp / .wasm) via chunked base64 upload
		var fileInput = E('input', { 'type': 'file', 'accept': '.rnp,.wasm' });
		var uploadNote = E('div', { 'class': 'rynet-note' }, '');
		var btnUpload = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-apply',
			'click': function() {
				var file = fileInput.files && fileInput.files[0];
				if (!file) {
					ui.addNotification(null, E('p', 'Выберите файл плагина .rnp или .wasm'), 'warning');
					return;
				}
				if (file.size > 16 * 1024 * 1024) {
					ui.addNotification(null, E('p', 'Файл слишком большой (максимум 16 МБ)'), 'danger');
					return;
				}
				btnUpload.disabled = true;
				uploadNote.textContent = 'Чтение файла…';
				var reader = new FileReader();
				reader.onload = function() {
					var b64 = arrayBufferToBase64(reader.result);
					var chunkSize = 36000;
					var total = Math.max(1, Math.ceil(b64.length / chunkSize));
					var token = 'pl_' + Date.now().toString(36) + '_' + Math.floor(Math.random() * 99999).toString(36);
					var i = 0;

					function sendNext() {
						if (i >= total) {
							uploadNote.textContent = 'Проверка манифеста WASM…';
							api.pluginInspect(token, '', '0').then(function(r) {
								btnUpload.disabled = false;
								uploadNote.textContent = '';
								if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
								else if (r && r.info) showInspectModal(r.info, { token: token });
							}).catch(function(e) {
								btnUpload.disabled = false;
								uploadNote.textContent = '';
								ui.addNotification(null, E('p', '' + e), 'danger');
							});
							return;
						}
						uploadNote.textContent = 'Загрузка на роутер: ' + Math.round(((i + 1) / total) * 100) + '%…';
						var part = b64.slice(i * chunkSize, (i + 1) * chunkSize);
						api.pluginUploadChunk(token, i, total, part).then(function(r) {
							if (r && r.error) {
								btnUpload.disabled = false;
								uploadNote.textContent = '';
								ui.addNotification(null, E('p', r.error), 'danger');
								return;
							}
							i++;
							sendNext();
						}).catch(function(e) {
							btnUpload.disabled = false;
							uploadNote.textContent = '';
							ui.addNotification(null, E('p', '' + e), 'danger');
						});
					}
					sendNext();
				};
				reader.readAsArrayBuffer(file);
			}
		}, 'Проверить и установить файл');

		// Install from URL
		var urlInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'https://example.com/tuic.rnp' });
		var urlViaChk = E('input', { 'type': 'checkbox' });
		var btnUrlInstall = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-action',
			'click': function() {
				var u = urlInput.value.trim();
				if (!/^https?:\/\//i.test(u)) {
					ui.addNotification(null, E('p', 'Укажите ссылку https:// на .rnp или .wasm файл'), 'warning');
					return;
				}
				btnUrlInstall.disabled = true;
				btnUrlInstall.textContent = 'Загрузка…';
				api.pluginInspect('', u, urlViaChk.checked ? '1' : '0').then(function(r) {
					btnUrlInstall.disabled = false;
					btnUrlInstall.textContent = 'Загрузить по ссылке';
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else if (r && r.info) showInspectModal(r.info, { url: u, viaProxy: urlViaChk.checked });
				}).catch(function(e) {
					btnUrlInstall.disabled = false;
					btnUrlInstall.textContent = 'Загрузить по ссылке';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Загрузить по ссылке');

		renderList();

		return E('div', { 'class': 'rynet-wrap' }, [
			E('div', { 'class': 'rynet-card' }, [
				E('div', { 'class': 'rynet-card-title' }, 'Плагины ryNet (WASM .rnp)'),
				E('div', { 'class': 'rynet-note' }, 'Добавляют новые протоколы, транспорты и провайдеров (например, TUIC, AmneziaWG/WireGuard, Mullvad, Simple-Obfs) без пересборки прошивки. Каждый плагин исполняется в изолированной WASM-песочнице wasmi с ограничением памяти, CPU и сети. Секреты плагинов шифруются ключом роутера (ChaCha20-Poly1305).')
			]),
			E('div', { 'class': 'rynet-grid-2' }, [
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Установить из файла (.rnp / .wasm)'),
					E('div', { 'class': 'rynet-row' }, [fileInput]),
					E('div', { 'class': 'rynet-row' }, [btnUpload, uploadNote])
				]),
				E('div', { 'class': 'rynet-card' }, [
					E('div', { 'class': 'rynet-card-title' }, 'Установить по ссылке'),
					E('div', { 'class': 'rynet-row' }, [
						E('div', { 'class': 'rynet-field' }, [urlInput])
					]),
					E('div', { 'class': 'rynet-row' }, [
						E('label', { 'class': 'rynet-switch' }, [urlViaChk, 'Скачивать через активный VPN']),
						btnUrlInstall
					])
				])
			]),
			listWrap
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
