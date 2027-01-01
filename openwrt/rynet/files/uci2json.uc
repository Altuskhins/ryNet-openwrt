#!/usr/bin/ucode
'use strict';

import { cursor } from 'uci';
import { access } from 'fs';

const uci = cursor();
uci.load('rynet');

function asBool(v, def) {
	if (v == null || v === '') return def;
	return (v === '1' || v === 'true' || v === true);
}

function asInt(v, def) {
	if (v == null || v === '') return def;
	let s = trim('' + v);
	if (substr(s, 0, 2) === '0x' || substr(s, 0, 2) === '0X') {
		let n = int(s, 16);
		return (n === null || n !== n) ? def : n;
	}
	let n = int(s);
	return (n === null || n !== n) ? def : n;
}

function asList(v) {
	if (type(v) === 'array') return v;
	if (type(v) === 'string' && length(trim(v)) > 0) return [trim(v)];
	return [];
}

function splitWords(v) {
	if (type(v) === 'array') return v;
	if (type(v) !== 'string') return [];
	return filter(split(trim(v), /[ \t\r\n,]+/), x => length(x) > 0);
}

const main = uci.get_all('rynet', 'main') || {};
const rules = uci.get_all('rynet', 'rules') || {};

const activeSub = main.active_sub || '';
const activeServer = main.active_server || '';
const chainSub = main.chain_sub || '';
const subsDir = '/etc/rynet/subs';

const allSubSources = [];
const subNameMap = {};
uci.foreach('rynet', 'subscription', s => {
	const id = s['.name'];
	subNameMap[id] = s.name || s.url || id;
	if (s.enabled === '0') return;
	const f = `${subsDir}/${id}.txt`;
	if (!access(f)) return;
	const rf = `${subsDir}/${id}.routing.json`;
	push(allSubSources, {
		id: id,
		name: subNameMap[id],
		file: f,
		routing_file: access(rf) ? rf : ''
	});
});
if (access(`${subsDir}/local.txt`)) {
	push(allSubSources, {
		id: 'local',
		name: 'Свои серверы',
		file: `${subsDir}/local.txt`,
		routing_file: ''
	});
}

let subFile = (length(activeSub) > 0 && activeSub !== '__auto_all__') ? `${subsDir}/${activeSub}.txt` : '';
let subRoutingPath = (length(activeSub) > 0 && activeSub !== '__auto_all__') ? `${subsDir}/${activeSub}.routing.json` : '';
let subRoutingFile = (length(subRoutingPath) > 0 && access(subRoutingPath)) ? subRoutingPath : '';
const chainSubFile = length(chainSub) > 0 ? `${subsDir}/${chainSub}.txt` : '';

let autoSubs = [];
if (activeSub === '__auto_all__') {
	autoSubs = allSubSources;
	if (length(allSubSources) > 0) {
		subFile = allSubSources[0].file;
		subRoutingFile = allSubSources[0].routing_file;
	}
} else if (activeServer === '__auto__' && length(subFile) > 0 && access(subFile)) {
	autoSubs = [{
		id: activeSub,
		name: (activeSub === 'local') ? 'Свои серверы' : (subNameMap[activeSub] || activeSub),
		file: subFile,
		routing_file: subRoutingFile
	}];
}

let sniPorts = map(splitWords(main.sni_ports || '80 443'), x => asInt(x, 0));
sniPorts = filter(sniPorts, p => p > 0 && p <= 65535);
if (length(sniPorts) === 0) sniPorts = [80, 443];

let lanIfaces = splitWords(main.lan_ifaces || 'br-lan');
if (length(lanIfaces) === 0) lanIfaces = ['br-lan'];

const devices = [];
uci.foreach('rynet', 'device', s => {
	const tSub = s.target_sub || '';
	push(devices, {
		name: s.name || '',
		mac: s.mac || '',
		ip: s.ip || '',
		policy: s.policy || 'default',
		target_sub: tSub,
		target_sub_file: length(tSub) > 0 ? `${subsDir}/${tSub}.txt` : '',
		target_server: s.target_server || '',
		enabled: asBool(s.enabled, true)
	});
});

const splitRules = [];
uci.foreach('rynet', 'route_rule', s => {
	const tSub = s.target_sub || '';
	push(splitRules, {
		id: s['.name'],
		name: s.name || '',
		enabled: asBool(s.enabled, true),
		match_kind: s.match_kind || 'domain',
		entries: asList(s.entry),
		macs: asList(s.mac),
		src_ips: asList(s.src_ip),
		src_macs: asList(s.src_mac),
		action: s.action || 'server',
		target_sub: tSub,
		target_sub_file: length(tSub) > 0 ? `${subsDir}/${tSub}.txt` : '',
		target_server: s.target_server || ''
	});
});

const out = {
	scope: main.scope || 'selective',
	include_router: asBool(main.include_router, false),
	routing_mode: main.routing_mode || 'direct',
	active_sub: activeSub,
	active_server: activeServer,
	sub_file: subFile,
	sub_routing_file: subRoutingFile,
	auto_interval_secs: asInt(main.auto_interval_secs, 300),
	auto_margin_ms: asInt(main.auto_margin_ms, 30),
	auto_transports: splitWords(main.auto_transports || ''),
	auto_skip_subs: splitWords(main.auto_skip_subs || ''),
	auto_skip_servers: asList(main.auto_skip_servers),
	auto_subs: autoSubs,
	ping_mode: main.ping_mode || 'proxy',
	ping_url: main.ping_url || '',
	ping_timeout_ms: asInt(main.ping_timeout_ms, 3500),
	ping_parallel: asInt(main.ping_parallel, 8),
	chain_sub_file: chainSubFile,
	chain_server: main.chain_server || '',
	lan_ifaces: lanIfaces,
	tproxy_proxy_port: asInt(main.tproxy_proxy_port, 12345),
	tproxy_rules_port: asInt(main.tproxy_rules_port, 12346),
	fwmark_tproxy: asInt(main.fwmark_tproxy, 0x100),
	fwmark_outbound: asInt(main.fwmark_outbound, 0x2d0),
	fwmark_direct: asInt(main.fwmark_direct, 0x2d0),
	bypass_zapret: asBool(main.bypass_zapret, true),
	route_table: asInt(main.route_table, 105),
	sni_enabled: asBool(main.sni_enabled, true),
	sni_ports: sniPorts,
	quic_mode: main.quic_mode || 'sniff',
	sni_override_dest: asBool(main.sni_override_dest, true),
	sniff_exclude: asList(rules.sniff_exclude),
	sniff_bypass_delay_ms: asInt(main.sniff_bypass_delay_ms, 0),
	dnsmasq_nftset: asBool(main.dnsmasq_nftset, false),
	bypass_ru_direct: asBool(main.bypass_ru_direct, false),
	ipv4_only: asBool(main.ipv4_only, false),
	keepalive: asBool(main.keepalive, false),
	socks_enabled: asBool(main.socks_enabled, false),
	socks_listen: main.socks_listen || '127.0.0.1',
	socks_port: asInt(main.socks_port, 10808),
	server_dns: main.server_dns || 'auto',
	custom_dns: splitWords(main.custom_dns || ''),
	fragment: asBool(main.fragment, false),
	fragment_length: main.fragment_length || '100-200',
	fragment_interval: main.fragment_interval || '10-20',
	sub_headers: main.sub_headers || '',
	log_level: main.log_level || 'info',
	geo_dir: '/tmp/rynet/geo',
	plugins_dir: '/etc/rynet/plugins',
	control_sock: '/var/run/rynet/control.sock',
	custom_rules_file: '/etc/rynet/custom_rules.txt',
	proxy_domains: asList(rules.proxy_domains),
	proxy_subnets: asList(rules.proxy_subnets),
	direct_domains: asList(rules.direct_domains),
	direct_subnets: asList(rules.direct_subnets),
	remote_domain_lists: asList(rules.remote_domain_lists),
	remote_subnet_lists: asList(rules.remote_subnet_lists),
	split_rules: splitRules,
	devices: devices,
	server_ips: []
};

print(sprintf('%J\n', out));
