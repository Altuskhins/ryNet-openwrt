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
		var listWrap = E('div', {});
		var countEl = E('div', { 'class': 'rn-topbar-sub' }, '');
		var openedIds = {};
		var pluginLogsMap = {};
		var installOpen = plugins.length === 0;

		function updateCount() {
			var onCount = plugins.filter(function(p) { return p.enabled; }).length;
			countEl.textContent = plugins.length === 0
				? 'WASM-песочница wasmi с шифрованием секретов (ChaCha20-Poly1305)'
				: ('Установлено: ' + plugins.length + ' · Активно: ' + onCount + ' · WASM-песочница wasmi');
		}

		function reload() {
			return api.listPlugins().then(function(r) {
				if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
				plugins = (r && r.plugins) || [];
				updateCount();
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
				kindLabel(m) + ': ' + ((m.protocols || []).join(', ') || '-'),
				(m.schemes && m.schemes.length) ? ('Ссылки: ' + m.schemes.map(function(s) { return s + '://'; }).join(', ')) : '',
				(m.permissions && m.permissions.hosts && m.permissions.hosts.length) ? ('Обращается к хостам: ' + m.permissions.hosts.join(', ')) : '',
				Math.max(1, Math.round((info.size || 0) / 1024)) + ' КБ · SHA-256 ' + (info.sha256 || '').slice(0, 16) + '…'
			].filter(Boolean);

			var body = [
				E('div', { 'class': 'rn-note', 'style': 'white-space:pre-line;color:var(--rn-ink)' }, metaLines.join('\n'))
			];

			if (info.conflicts && info.conflicts.length > 0) {
				body.push(E('div', { 'class': 'rn-alert' },
					'Конфликт протоколов: ' + info.conflicts.join(', ') + '. Новый плагин установится выключенным.'
				));
			}

			if (asked.length > 0) {
				body.push(E('div', { 'class': 'rn-field-label', 'style': 'margin-top:4px' }, 'Дополнительные разрешения (можно оставить выключенными)'));
				body.push(E('div', { 'class': 'rn-list' }, asked.map(function(k) {
					var sw = api.makeSwitch(false, function(on) { granted[k] = on; });
					return E('div', { 'class': 'rn-row' }, [
						E('div', { 'class': 'rn-row-info' }, [
							E('div', { 'class': 'rn-row-label' }, dangerTitle(k, m)),
							E('div', { 'class': 'rn-row-desc' }, dangerText(k))
						]),
						E('div', { 'class': 'rn-row-ctrl' }, [sw.el])
					]);
				})));
			}

			var btnConfirm = E('button', {
				'type': 'button',
				'class': 'rn-btn rn-btn-primary',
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

			body.push(E('div', { 'class': 'rn-modal-actions' }, [
				E('button', { 'type': 'button', 'class': 'rn-btn', 'click': ui.hideModal }, 'Отмена'),
				btnConfirm
			]));

			ui.showModal(info.installed ? 'Обновление плагина' : 'Установка плагина ryNet', [
				E('div', { 'class': 'rn-modal-form' }, body)
			]);
		}

		function buildGlobalForm(pl) {
			var fields = (pl.manifest && pl.manifest.global) || [];
			if (fields.length === 0) return null;
			var vals = Object.assign({}, pl.global || {});
			var secretsSet = pl.secrets || [];

			function isVisible(f) {
				if (!f.show_if || !f.show_if.key) return true;
				return vals[f.show_if.key] === f.show_if.equals;
			}

			var formBody = E('div', { 'class': 'rn-list' });

			function renderFields() {
				formBody.innerHTML = '';
				fields.forEach(function(f) {
					if (!isVisible(f)) return;
					if (f.type === 'section') {
						formBody.appendChild(E('div', { 'class': 'rn-h2', 'style': 'padding-top:12px' }, plText(f.label) || f.key));
						return;
					}
					var lbl = (plText(f.label) || f.key) + (f.required ? ' *' : '');
					var help = plText(f.help);
					if (f.type === 'bool') {
						var sw = api.makeSwitch(!!vals[f.key], function(on) {
							vals[f.key] = on;
							renderFields();
						});
						formBody.appendChild(E('div', { 'class': 'rn-row' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, lbl),
								help ? E('div', { 'class': 'rn-row-desc' }, help) : null
							].filter(Boolean)),
							E('div', { 'class': 'rn-row-ctrl' }, [sw.el])
						]));
						return;
					}
					if ((f.type === 'choice' || f.type === 'chips') && f.choices && f.choices.length) {
						var sel = E('select', { 'class': 'rn-select' }, f.choices.map(function(ch) {
							return E('option', { 'value': ch.value, 'selected': vals[f.key] === ch.value ? '' : null }, plText(ch.label) || ch.value);
						}));
						sel.addEventListener('change', function() {
							vals[f.key] = sel.value;
							renderFields();
						});
						formBody.appendChild(E('div', { 'class': 'rn-row rn-row-stack' }, [
							E('div', { 'class': 'rn-row-info' }, [
								E('div', { 'class': 'rn-row-label' }, lbl),
								help ? E('div', { 'class': 'rn-row-desc' }, help) : null
							].filter(Boolean)),
							sel
						]));
						return;
					}
					var curVal = vals[f.key];
					var strVal = (curVal === undefined || curVal === null) ? '' : (Array.isArray(curVal) ? curVal.join(', ') : String(curVal));
					var isSecret = f.type === 'secret';
					var hasSecret = isSecret && secretsSet.indexOf(f.key) !== -1;
					var ph = hasSecret ? 'Уже сохранён (оставьте пустым, чтобы не менять)' : plText(f.placeholder);
					var inp = (f.type === 'multiline')
						? E('textarea', { 'class': 'rn-textarea', 'style': 'min-height:80px', 'placeholder': ph }, strVal)
						: E('input', {
							'type': isSecret ? 'password' : ((f.type === 'int' || f.type === 'port') ? 'number' : 'text'),
							'class': 'rn-input' + ((f.type === 'int' || f.type === 'port' || isSecret) ? ' rn-input-mono' : ''),
							'value': strVal,
							'placeholder': ph
						});
					inp.addEventListener('input', function() {
						var t = inp.value.trim();
						if (f.type === 'int' || f.type === 'port') vals[f.key] = t === '' ? undefined : Number(t);
						else if (f.type === 'list') vals[f.key] = t ? t.split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [];
						else vals[f.key] = t === '' ? undefined : t;
					});
					formBody.appendChild(E('div', { 'class': 'rn-row rn-row-stack' }, [
						E('div', { 'class': 'rn-row-info' }, [
							E('div', { 'class': 'rn-row-label' }, lbl + (hasSecret ? ' (сохранён)' : '')),
							help ? E('div', { 'class': 'rn-row-desc' }, help + (f.type === 'list' ? ' (через запятую)' : '')) : null
						].filter(Boolean)),
						inp
					]));
				});
			}

			renderFields();
			var btnSave = E('button', {
				'type': 'button',
				'class': 'rn-btn rn-btn-primary rn-btn-sm',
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

			return E('div', { 'class': 'rn-field' }, [
				E('div', { 'class': 'rn-h2' }, 'Параметры плагина'),
				formBody,
				E('div', { 'class': 'rn-actions', 'style': 'margin-top:6px' }, [btnSave])
			]);
		}

		function renderList() {
			listWrap.innerHTML = '';
			if (!plugins || plugins.length === 0) {
				listWrap.appendChild(E('div', { 'class': 'rn-sec' }, [
					E('div', { 'class': 'rn-note' }, 'Установленных плагинов пока нет. Загрузите файл .rnp или .wasm либо укажите ссылку выше, чтобы добавить новые протоколы (например, TUIC, WireGuard, AmneziaWG) без пересборки прошивки.')
				]));
				return;
			}

			plugins.forEach(function(pl) {
				var m = pl.manifest || {};
				var diag = pl.diag || {};
				var id = m.id || '';
				var isOpen = !!openedIds[id];

				var iconBox = E('div', { 'class': 'rn-plugin-icon' });
				if (m.icon && m.icon.trim().indexOf('<svg') === 0) {
					iconBox.innerHTML = m.icon;
				} else {
					iconBox.textContent = (m.name || 'PL').slice(0, 2).toUpperCase();
				}

				var statusPill = diag.resting
					? E('span', { 'class': 'rn-pill rn-pill-warn' }, 'Пауза после сбоев')
					: (pl.enabled
						? E('span', { 'class': 'rn-pill rn-pill-ok' }, 'Активен')
						: E('span', { 'class': 'rn-pill rn-pill-muted' }, 'Выключен'));

				var sw = api.makeSwitch(!!pl.enabled, function(on, chk) {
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
						'class': 'rn-btn rn-btn-sm',
						'click': function() {
							btnImp.disabled = true;
							btnImp.textContent = 'Импорт…';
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
					'class': 'rn-btn rn-btn-sm',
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
				}, isOpen ? 'Свернуть' : 'Настроить');
				rightBtns.push(btnDetails);
				rightBtns.push(sw.el);

				var protoInfo = [kindLabel(m), (m.protocols || []).join(', ')].filter(Boolean).join(': ');
				var itemEl = E('div', { 'class': 'rn-plugin-item' }, [
					E('div', { 'class': 'rn-plugin-head' }, [
						E('div', { 'class': 'rn-plugin-left' }, [
							iconBox,
							E('div', { 'style': 'min-width:0' }, [
								E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:8px' }, [
									E('span', { 'class': 'rn-h2' }, (m.name || id) + (m.version ? (' ' + m.version) : '')),
									statusPill
								]),
								E('div', { 'class': 'rn-note', 'style': 'margin-top:2px' },
									[plText(m.description), protoInfo].filter(Boolean).join(' · ')
								)
							])
						]),
						E('div', { 'class': 'rn-actions' }, rightBtns)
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
					bodyChildren.push(E('div', { 'class': 'rn-note rn-mono' }, metaText));

					if (pl.dangerous && pl.dangerous.length > 0) {
						bodyChildren.push(E('div', { 'class': 'rn-h2' }, 'Разрешения песочницы'));
						bodyChildren.push(E('div', { 'class': 'rn-list' }, pl.dangerous.map(function(k) {
							var allowed = (pl.denied || []).indexOf(k) === -1;
							var dsw = api.makeSwitch(allowed, function(on) {
								var cur = (pl.denied || []).slice();
								var next = on
									? cur.filter(function(x) { return x !== k; })
									: (cur.indexOf(k) === -1 ? cur.concat([k]) : cur);
								api.pluginDeny(id, next).then(function(r) {
									if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
									reload();
								});
							});
							return E('div', { 'class': 'rn-row' }, [
								E('div', { 'class': 'rn-row-info' }, [
									E('div', { 'class': 'rn-row-label' }, dangerTitle(k, m)),
									E('div', { 'class': 'rn-row-desc' }, dangerText(k))
								]),
								E('div', { 'class': 'rn-row-ctrl' }, [dsw.el])
							]);
						})));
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
					bodyChildren.push(E('div', { 'class': 'rn-h2' }, 'Журнал плагина'));
					bodyChildren.push(E('pre', { 'class': 'rn-console', 'style': 'min-height:110px;max-height:200px' }, logTxt));
					bodyChildren.push(E('div', { 'class': 'rn-actions' }, [
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-sm',
							'click': function() {
								api.pluginLogs(id).then(function(r) {
									pluginLogsMap[id] = (r && r.logs) || [];
									renderList();
								});
							}
						}, 'Обновить журнал'),
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-sm',
							'click': function() {
								api.pluginClearLogs(id).then(function() {
									pluginLogsMap[id] = [];
									renderList();
								});
							}
						}, 'Очистить журнал'),
						E('button', {
							'type': 'button',
							'class': 'rn-btn rn-btn-sm rn-btn-danger',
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

					itemEl.appendChild(E('div', { 'class': 'rn-plugin-body' }, bodyChildren));
				}

				listWrap.appendChild(itemEl);
			});
		}

		// Install panel (segmented: File vs URL)
		var fileInput = E('input', { 'type': 'file', 'accept': '.rnp,.wasm', 'class': 'rn-input' });
		var uploadNote = E('div', { 'class': 'rn-note' }, '');
		var btnUpload = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-primary',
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
		}, 'Проверить и установить');

		var urlInput = E('input', { 'type': 'text', 'class': 'rn-input rn-input-mono', 'placeholder': 'https://example.com/tuic.rnp' });
		var urlViaSw = api.makeSwitch(false);
		var btnUrlInstall = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-primary',
			'click': function() {
				var u = urlInput.value.trim();
				if (!/^https?:\/\//i.test(u)) {
					ui.addNotification(null, E('p', 'Укажите ссылку https:// на .rnp или .wasm файл'), 'warning');
					return;
				}
				btnUrlInstall.disabled = true;
				btnUrlInstall.textContent = 'Загрузка…';
				api.pluginInspect('', u, urlViaSw.chk.checked ? '1' : '0').then(function(r) {
					btnUrlInstall.disabled = false;
					btnUrlInstall.textContent = 'Загрузить и проверить';
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					else if (r && r.info) showInspectModal(r.info, { url: u, viaProxy: urlViaSw.chk.checked });
				}).catch(function(e) {
					btnUrlInstall.disabled = false;
					btnUrlInstall.textContent = 'Загрузить и проверить';
					ui.addNotification(null, E('p', '' + e), 'danger');
				});
			}
		}, 'Загрузить и проверить');

		var filePane = E('div', { 'class': 'rn-form-grid', 'style': 'margin-top:14px' }, [
			E('div', { 'class': 'rn-field' }, [
				E('label', { 'class': 'rn-field-label' }, 'Файл плагина (.rnp или .wasm, до 16 МБ)'),
				fileInput
			]),
			E('div', { 'class': 'rn-actions' }, [btnUpload, uploadNote])
		]);

		var urlPane = E('div', { 'style': 'display:none;margin-top:14px' }, [
			E('div', { 'class': 'rn-field' }, [
				E('label', { 'class': 'rn-field-label' }, 'Прямая ссылка на плагин (.rnp или .wasm)'),
				urlInput
			]),
			E('div', { 'class': 'rn-row', 'style': 'border-top:none;padding-bottom:0' }, [
				E('div', { 'class': 'rn-row-info' }, [
					E('div', { 'class': 'rn-row-label' }, 'Скачивать через активный VPN'),
					E('div', { 'class': 'rn-row-desc' }, 'Включите, если источник плагина заблокирован напрямую')
				]),
				E('div', { 'class': 'rn-row-ctrl' }, [urlViaSw.el, btnUrlInstall])
			])
		]);

		var installModeSeg = api.makeSegmented([
			{ value: 'file', label: 'Из файла (.rnp / .wasm)' },
			{ value: 'url', label: 'По ссылке (URL)' }
		], 'file', function(v) {
			filePane.style.display = (v === 'file') ? '' : 'none';
			urlPane.style.display = (v === 'url') ? '' : 'none';
		});

		var installSection = E('section', { 'class': 'rn-sec rn-sec-tinted', 'style': installOpen ? '' : 'display:none' }, [
			E('div', { 'class': 'rn-sec-head' }, [
				E('h2', { 'class': 'rn-h2' }, 'Установка плагина'),
				installModeSeg.el
			]),
			filePane,
			urlPane
		]);

		var btnToggleInstall = E('button', {
			'type': 'button',
			'class': 'rn-btn rn-btn-primary',
			'click': function() {
				installOpen = !installOpen;
				installSection.style.display = installOpen ? '' : 'none';
				btnToggleInstall.textContent = installOpen ? 'Скрыть установку' : '+ Установить плагин';
			}
		}, installOpen ? 'Скрыть установку' : '+ Установить плагин');

		updateCount();
		renderList();

		return E('div', { 'class': 'rn-page' }, [
			E('header', { 'class': 'rn-topbar' }, [
				E('div', { 'class': 'rn-topbar-left' }, [
					E('div', { 'class': 'rn-topbar-stack' }, [
						E('h1', { 'class': 'rn-h1' }, 'Плагины протоколов'),
						countEl
					])
				]),
				E('div', { 'class': 'rn-actions' }, [btnToggleInstall])
			]),
			installSection,
			listWrap
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
