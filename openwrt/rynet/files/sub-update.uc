#!/usr/bin/ucode
'use strict';

import { cursor } from 'uci';
import { popen, access } from 'fs';

const uci = cursor();
uci.load('rynet');

function sh(s) {
	return `'${replace(s ?? '', "'", "'\\''")}'`;
}

const main = uci.get_all('rynet', 'main') || {};
const now = time();
let activeUpdated = false;
let changed = false;

uci.foreach('rynet', 'subscription', s => {
	const id = s['.name'];
	if (s.enabled === '0' || !s.url) return;
	const intervalHours = int(s.update_interval || '0') || 0;
	if (intervalHours <= 0) return;
	const updated = int(s.updated || '0') || 0;
	if ((now - updated) < intervalHours * 3600) return;

	const client = s.client_override || main.sub_client || 'rynet';
	const sendHwid = (main.send_hwid === '0') ? '0' : '1';
	const viaProxy = (s.via_proxy === '1' && access('/var/run/rynet/runtime.json')) ? '--via-runtime /var/run/rynet/runtime.json' : '';
	const cmd = `/usr/bin/rynetd sub fetch --url ${sh(s.url)} --out ${sh('/etc/rynet/subs/' + id + '.txt')} --routing-out ${sh('/etc/rynet/subs/' + id + '.routing.json')} --client ${sh(client)} --send-hwid ${sendHwid} ${viaProxy} 2>/dev/null`;
	const p = popen(cmd);
	if (!p) return;
	const raw = p.read('all');
	const rc = p.close();
	if (rc !== 0) return;

	let meta;
	try { meta = json(raw); } catch (e) { return; }
	if (!meta || meta.error) return;

	if (meta.url && meta.url !== s.url) uci.set('rynet', id, 'url', meta.url);
	if (meta.title && !s.name) uci.set('rynet', id, 'name', meta.title);
	uci.set('rynet', id, 'upload', '' + (meta.upload || 0));
	uci.set('rynet', id, 'download', '' + (meta.download || 0));
	uci.set('rynet', id, 'total', '' + (meta.total || 0));
	uci.set('rynet', id, 'expire', '' + (meta.expire || 0));
	uci.set('rynet', id, 'updated', '' + (meta.updated || now));
	uci.set('rynet', id, 'announce', meta.announce || '');
	uci.set('rynet', id, 'server_count', '' + (meta.server_count || 0));
	changed = true;
	if (main.active_sub === id) activeUpdated = true;
});

if (changed) {
	uci.commit('rynet');
}
if (activeUpdated && main.enabled === '1') {
	system('/etc/init.d/rynet reload >/dev/null 2>&1');
}

// Periodically refresh RAM geo lists (e.g. geoip:ru / geosite:category-ru in smart mode) every 24h
if (main.enabled === '1' && main.routing_mode === 'smart') {
	const stamp = '/tmp/rynet/geo/.updated';
	const p = popen(`[ ! -f ${stamp} ] || [ $(( $(date +%s) - $(cat ${stamp} 2>/dev/null || echo 0) )) -ge 86400 ] && echo 1 || echo 0`);
	const needGeo = p ? (trim(p.read('all') || '') === '1') : false;
	if (p) p.close();
	if (needGeo) {
		system('ucode /usr/share/rynet/uci2json.uc > /tmp/rynet/geo_input.json 2>/dev/null && /usr/bin/rynetd geo --config /tmp/rynet/geo_input.json >/dev/null 2>&1 && date +%s > /tmp/rynet/geo/.updated && /etc/init.d/rynet reload >/dev/null 2>&1');
	}
}
