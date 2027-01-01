'use strict';
'require baseclass';
'require rpc';

return baseclass.extend({
	injectCss: function() {
		if (document.getElementById('rynet-css')) return;
		var link = document.createElement('link');
		link.id = 'rynet-css';
		link.rel = 'stylesheet';
		link.href = L.resource('view/rynet/rynet.css') + '?v=7';
		document.head.appendChild(link);
	},

	status: rpc.declare({ object: 'luci.rynet', method: 'status', expect: {} }),
	serviceAction: rpc.declare({ object: 'luci.rynet', method: 'serviceAction', params: ['action', 'enabled'], expect: {} }),
	listSubs: rpc.declare({ object: 'luci.rynet', method: 'listSubs', expect: {} }),
	addSub: rpc.declare({ object: 'luci.rynet', method: 'addSub', params: ['url', 'name', 'client_override', 'update_interval', 'via_proxy'], expect: {} }),
	fetchSub: rpc.declare({ object: 'luci.rynet', method: 'fetchSub', params: ['id'], expect: {} }),
	updateSubMeta: rpc.declare({ object: 'luci.rynet', method: 'updateSubMeta', params: ['id', 'name', 'update_interval', 'via_proxy', 'client_override'], expect: {} }),
	deleteSub: rpc.declare({ object: 'luci.rynet', method: 'deleteSub', params: ['id'], expect: {} }),
	getLocalLinks: rpc.declare({ object: 'luci.rynet', method: 'getLocalLinks', expect: {} }),
	saveLocalLinks: rpc.declare({ object: 'luci.rynet', method: 'saveLocalLinks', params: ['text'], expect: {} }),
	listServers: rpc.declare({ object: 'luci.rynet', method: 'listServers', params: ['sub_id'], expect: {} }),
	selectServer: rpc.declare({ object: 'luci.rynet', method: 'selectServer', params: ['sub_id', 'server'], expect: {} }),
	reselectAuto: rpc.declare({ object: 'luci.rynet', method: 'reselectAuto', expect: {} }),
	toggleAutoSkipServer: rpc.declare({ object: 'luci.rynet', method: 'toggleAutoSkipServer', params: ['sub_id', 'server', 'skip'], expect: {} }),
	pingServers: rpc.declare({ object: 'luci.rynet', method: 'pingServers', params: ['sub_id', 'server', 'mode', 'servers'], expect: {} }),
	checkServices: rpc.declare({ object: 'luci.rynet', method: 'checkServices', params: ['sub_id', 'server'], expect: {} }),
	listDevices: rpc.declare({ object: 'luci.rynet', method: 'listDevices', expect: {} }),
	saveDevices: rpc.declare({ object: 'luci.rynet', method: 'saveDevices', params: ['devices'], expect: {} }),
	listSplitRules: rpc.declare({ object: 'luci.rynet', method: 'listSplitRules', expect: {} }),
	saveSplitRules: rpc.declare({ object: 'luci.rynet', method: 'saveSplitRules', params: ['rules'], expect: {} }),
	saveRouting: rpc.declare({
		object: 'luci.rynet',
		method: 'saveRouting',
		params: [
			'scope', 'routing_mode', 'include_router', 'sni_enabled', 'sni_ports',
			'quic_mode', 'sni_override_dest', 'sniff_bypass_delay_ms', 'dnsmasq_nftset',
			'bypass_ru_direct',
			'proxy_domains', 'proxy_subnets', 'direct_domains', 'direct_subnets',
			'remote_domain_lists', 'remote_subnet_lists', 'sniff_exclude', 'custom_rules'
		],
		expect: {}
	}),
	getCustomRules: rpc.declare({ object: 'luci.rynet', method: 'getCustomRules', expect: {} }),
	saveSettings: rpc.declare({ object: 'luci.rynet', method: 'saveSettings', params: ['settings'], expect: {} }),
	listPlugins: rpc.declare({ object: 'luci.rynet', method: 'listPlugins', expect: {} }),
	pluginUploadChunk: rpc.declare({ object: 'luci.rynet', method: 'pluginUploadChunk', params: ['token', 'index', 'total', 'b64'], expect: {} }),
	pluginInspect: rpc.declare({ object: 'luci.rynet', method: 'pluginInspect', params: ['token', 'url', 'via_proxy'], expect: {} }),
	pluginInstall: rpc.declare({ object: 'luci.rynet', method: 'pluginInstall', params: ['token', 'url', 'via_proxy', 'denied'], expect: {} }),
	pluginEnable: rpc.declare({ object: 'luci.rynet', method: 'pluginEnable', params: ['id', 'on'], expect: {} }),
	pluginDeny: rpc.declare({ object: 'luci.rynet', method: 'pluginDeny', params: ['id', 'denied'], expect: {} }),
	pluginGlobal: rpc.declare({ object: 'luci.rynet', method: 'pluginGlobal', params: ['id', 'values'], expect: {} }),
	pluginRemove: rpc.declare({ object: 'luci.rynet', method: 'pluginRemove', params: ['id'], expect: {} }),
	pluginLogs: rpc.declare({ object: 'luci.rynet', method: 'pluginLogs', params: ['id'], expect: {} }),
	pluginClearLogs: rpc.declare({ object: 'luci.rynet', method: 'pluginClearLogs', params: ['id'], expect: {} }),
	pluginImportServers: rpc.declare({ object: 'luci.rynet', method: 'pluginImportServers', params: ['id', 'name'], expect: {} }),
	exportConfig: rpc.declare({ object: 'luci.rynet', method: 'exportConfig', expect: {} }),
	importConfig: rpc.declare({ object: 'luci.rynet', method: 'importConfig', params: ['bundle'], expect: {} }),
	updateGeo: rpc.declare({ object: 'luci.rynet', method: 'updateGeo', params: ['via_proxy'], expect: {} }),
	inspectRouting: rpc.declare({ object: 'luci.rynet', method: 'inspectRouting', expect: {} }),
	getLogs: rpc.declare({ object: 'luci.rynet', method: 'getLogs', params: ['kind', 'limit'], expect: {} }),
	clearLogs: rpc.declare({ object: 'luci.rynet', method: 'clearLogs', expect: {} }),

	fmtBytes: function(b) {
		b = Number(b) || 0;
		var units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
		var i = 0;
		while (b >= 1024 && i < units.length - 1) {
			b /= 1024;
			i++;
		}
		return (i === 0 ? Math.round(b) : b.toFixed(i >= 3 ? 2 : 1)) + ' ' + units[i];
	},

	fmtSpeed: function(bps) {
		return this.fmtBytes(bps) + '/с';
	},

	fmtUptime: function(sec) {
		sec = Math.max(0, Number(sec) || 0);
		var d = Math.floor(sec / 86400);
		var h = Math.floor((sec % 86400) / 3600);
		var m = Math.floor((sec % 3600) / 60);
		var s = Math.floor(sec % 60);
		if (d > 0) return d + 'д ' + h + 'ч ' + m + 'м';
		if (h > 0) return h + 'ч ' + m + 'м ' + s + 'с';
		if (m > 0) return m + 'м ' + s + 'с';
		return s + 'с';
	},

	fmtDate: function(ts) {
		ts = Number(ts) || 0;
		if (!ts) return '-';
		var d = new Date(ts * 1000);
		var pad = function(n) { return n < 10 ? '0' + n : '' + n; };
		return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear();
	},

	fmtTime: function(ts) {
		ts = Number(ts) || 0;
		if (!ts) return '-';
		var d = new Date(ts * 1000);
		var pad = function(n) { return n < 10 ? '0' + n : '' + n; };
		return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
	},

	scopeLabel: function(scope, routingMode) {
		if (scope === 'devices_only') return 'Только выбранные устройства';
		if (scope === 'all_lan') {
			if (routingMode === 'smart') return 'Зарубежка в VPN, Россия напрямую';
			if (routingMode === 'global') return 'Весь LAN-трафик (Global)';
			if (routingMode === 'subscription') return 'Весь LAN-трафик (Подписка)';
			return 'Весь LAN-трафик';
		}
		return 'Выборочный (Подсети + SNI)';
	},

	linesToArray: function(text) {
		return (text || '').split(/\r?\n/).map(function(s) { return s.trim(); }).filter(Boolean);
	},

	arrayToLines: function(arr) {
		if (!arr) return '';
		if (Array.isArray(arr)) return arr.join('\n');
		return '' + arr;
	},

	matchAutoSkip: function(subId, remarks, list) {
		var lowRem = (remarks || '').trim().toLowerCase();
		var exact = false;
		var pattern = null;
		(list || []).forEach(function(raw) {
			var p = ('' + raw).trim();
			if (!p || p.charAt(0) === '#') return;
			var sep = p.indexOf('::');
			if (sep !== -1) {
				var ps = p.slice(0, sep).trim();
				var pr = p.slice(sep + 2).trim();
				if (ps === subId && (pr === remarks || pr.toLowerCase() === lowRem)) {
					exact = true;
				}
			} else if (lowRem.indexOf(p.toLowerCase()) !== -1) {
				if (!pattern) pattern = p;
			}
		});
		return { skipped: exact || !!pattern, exact: exact, pattern: pattern };
	},

	buildServerOptions: function(servers, selectedVal, emptyLabel) {
		var frag = [];
		if (emptyLabel !== null && emptyLabel !== undefined) {
			frag.push(E('option', { 'value': '' }, emptyLabel));
		}
		var bySub = {};
		var order = [];
		(servers || []).forEach(function(s) {
			if (!s.supported) return;
			var sid = s.sub_id || 'local';
			if (!bySub[sid]) {
				bySub[sid] = { id: sid, name: s.sub_name || (sid === 'local' ? 'Свои серверы' : sid), items: [] };
				order.push(bySub[sid]);
			}
			bySub[sid].items.push(s);
		});
		order.forEach(function(g) {
			var og = E('optgroup', { 'label': g.name + ' (' + g.items.length + ')' });
			g.items.forEach(function(s) {
				var val = s.sub_id + '::' + s.remarks;
				var opt = E('option', { 'value': val }, (s.remarks || '?') + ' (' + (s.kind || '') + ')');
				if (val === selectedVal) opt.selected = true;
				og.appendChild(opt);
			});
			frag.push(og);
		});
		return frag;
	},

	_aiInFlight: {},

	_readAiCache: function() {
		try {
			return JSON.parse(window.localStorage.getItem('rynet_ai_cache_v2') || '{}') || {};
		} catch (e) {
			return {};
		}
	},

	_writeAiCache: function(cache) {
		try {
			window.localStorage.setItem('rynet_ai_cache_v2', JSON.stringify(cache));
		} catch (e) {}
	},

	_packAi: function(services, details) {
		if (!services) return null;
		var out = Object.assign({}, services);
		if (details && typeof details === 'object') out._details = details;
		return out;
	},

	getCachedAi: function(subId, server) {
		if (!subId || !server || server === '__auto__') return null;
		var key = subId + '::' + server;
		var entry = this._readAiCache()[key];
		if (!entry || !entry.services) return null;
		if ((Date.now() - (entry.ts || 0)) > 30 * 60 * 1000) return null;
		return this._packAi(entry.services, entry.details);
	},

	fetchAi: function(subId, server, force) {
		var self = this;
		if (!subId || !server || server === '__auto__') return Promise.resolve(null);
		var key = subId + '::' + server;
		if (!force) {
			var cached = this.getCachedAi(subId, server);
			if (cached) return Promise.resolve(cached);
		}
		if (this._aiInFlight[key]) return this._aiInFlight[key];
		var p = this.checkServices(subId, server).then(function(r) {
			delete self._aiInFlight[key];
			if (r && r.services) {
				var c = self._readAiCache();
				c[key] = { ts: Date.now(), services: r.services, details: r.details || {} };
				self._writeAiCache(c);
				return self._packAi(r.services, r.details);
			}
			return null;
		}).catch(function() {
			delete self._aiInFlight[key];
			return null;
		});
		this._aiInFlight[key] = p;
		return p;
	},

	renderAiBadges: function(services, loading, onRefresh) {
		var wrap = E('span', {
			'class': 'rynet-ai-bar',
			'style': onRefresh ? 'cursor:pointer' : '',
			'title': onRefresh ? 'Статус ИИ-сервисов (нажмите, чтобы перепроверить)' : 'Статус ИИ-сервисов',
			'click': onRefresh || null
		});
		if (loading) {
			wrap.appendChild(E('span', { 'class': 'rn-pill rn-pill-muted' }, 'проверка ИИ…'));
			return wrap;
		}
		if (!services) return wrap;
		var details = services._details || {};
		[['chatgpt', 'GPT'], ['claude', 'Claude'], ['gemini', 'Gemini']].forEach(function(pair) {
			var key = pair[0], label = pair[1];
			var v = services[key] || 'unknown';
			var d = details[key] || '';
			var c = v === 'ok' ? 'rynet-badge-direct' : (v === 'blocked' ? 'rynet-badge-block' : 'rynet-badge-muted');
			var sym = v === 'ok' ? ' ✓' : (v === 'blocked' ? ' ✕' : ' ?');
			var stateRu = v === 'ok' ? 'доступен' : (v === 'blocked' ? 'заблокирован' : 'не удалось определить');
			var tip = label + ': ' + stateRu + (d ? ' (' + d + ')' : '') + (onRefresh ? ' (нажмите для перепроверки)' : '');
			wrap.appendChild(E('span', { 'class': 'rn-pill ' + (v === 'ok' ? 'rn-pill-ok' : (v === 'blocked' ? 'rn-pill-err' : 'rn-pill-muted')), 'title': tip }, label + sym));
		});
		return wrap;
	},

	_icons: {
		network: '<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a13.5 13.5 0 0 1 0 18 13.5 13.5 0 0 1 0-18Z"/>',
		auto: '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z"/>',
		sub: '<path d="M10 13a5 5 0 0 0 7.07 0l2.12-2.12a5 5 0 0 0-7.07-7.07L10.7 5.2"/><path d="M14 11a5 5 0 0 0-7.07 0L4.8 13.12a5 5 0 0 0 7.07 7.07l1.4-1.4"/>',
		backup: '<path d="M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><rect x="1" y="3" width="22" height="5" rx="1"/><path d="M10 12h4"/>',
		logs: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
		chevron: '<polyline points="9 6 15 12 9 18"/>',
		plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
		refresh: '<path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/>',
		plug: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a6 6 0 0 1-12 0V8Z"/>'
	},

	svgIcon: function(key, cls) {
		var el = E('span', { 'class': cls || 'rn-icon', 'aria-hidden': 'true' });
		el.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' + (this._icons[key] || '') + '</svg>';
		return el;
	},

	makeSwitch: function(checked, onChange) {
		var chk = E('input', { 'type': 'checkbox', 'checked': checked ? '' : null });
		chk.addEventListener('change', function() {
			if (onChange) onChange(chk.checked, chk);
		});
		return {
			chk: chk,
			el: E('label', { 'class': 'rn-switch' }, [chk, E('span', { 'class': 'rn-switch-track' })])
		};
	},

	makeSegmented: function(items, initial, onPick) {
		var current = String(initial);
		var btns = {};
		var wrap = E('div', { 'class': 'rn-seg', 'role': 'radiogroup' });
		function sync() {
			Object.keys(btns).forEach(function(k) {
				var on = k === current;
				btns[k].className = 'rn-seg-opt' + (on ? ' is-active' : '');
				btns[k].setAttribute('aria-checked', on ? 'true' : 'false');
			});
		}
		items.forEach(function(it) {
			var val = String(it.value);
			var b = E('button', {
				'type': 'button',
				'role': 'radio',
				'class': 'rn-seg-opt',
				'click': function() {
					if (current === val) return;
					current = val;
					sync();
					if (onPick) onPick(val);
				}
			}, it.label);
			btns[val] = b;
			wrap.appendChild(b);
		});
		sync();
		return {
			el: wrap,
			get: function() { return current; },
			set: function(v) { current = String(v); sync(); }
		};
	}
});
