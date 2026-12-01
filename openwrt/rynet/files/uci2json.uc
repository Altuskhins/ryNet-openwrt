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
const chainSub = main.chain_sub || '';
const subsDir = '/etc/rynet/subs';

const subFile = length(activeSub) > 0 ? `${subsDir}/${activeSub}.txt` : '';
const subRoutingPath = length(activeSub) > 0 ? `${subsDir}/${activeSub}.routing.json` : '';
const subRoutingFile = (length(subRoutingPath) > 0 && access(subRoutingPath)) ? subRoutingPath : '';
const chainSubFile = length(chainSub) > 0 ? `${subsDir}/${chainSub}.txt` : '';

let sniPorts = map(splitWords(main.sni_ports || '80 443'), x => asInt(x, 0));
sniPorts = filter(sniPorts, p => p > 0 && p <= 65535);
if (length(sniPorts) === 0) sniPorts = [80, 443];

let lanIfaces = splitWords(main.lan_ifaces || 'br-lan');
if (length(lanIfaces) === 0) lanIfaces = ['br-lan'];

const devices = [];
uci.foreach('rynet', 'device', s => {
	push(devices, {
		name: s.name || '',
		mac: s.mac || '',
		ip: s.ip || '',
		policy: s.policy || 'default',
		enabled: asBool(s.enabled, true)
	});
});

const out = {
	scope: main.scope || 'selective',
	include_router: asBool(main.include_router, false),
	routing_mode: main.routing_mode || 'direct',
	active_sub: activeSub,
	active_server: main.active_server || '',
	sub_file: subFile,
	sub_routing_file: subRoutingFile,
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
	dnsmasq_nftset: asBool(main.dnsmasq_nftset, false),
	ipv4_only: asBool(main.ipv4_only, false),
	socks_enabled: asBool(main.socks_enabled, false),
	socks_listen: main.socks_listen || '127.0.0.1',
	socks_port: asInt(main.socks_port, 10808),
	server_dns: main.server_dns || 'auto',
	custom_dns: splitWords(main.custom_dns || ''),
	fragment: asBool(main.fragment, false),
	fragment_length: main.fragment_length || '100-200',
	fragment_interval: main.fragment_interval || '10-20',
	log_level: main.log_level || 'info',
	geo_dir: '/tmp/rynet/geo',
	control_sock: '/var/run/rynet/control.sock',
	custom_rules_file: '/etc/rynet/custom_rules.txt',
	proxy_domains: asList(rules.proxy_domains),
	proxy_subnets: asList(rules.proxy_subnets),
	direct_domains: asList(rules.direct_domains),
	direct_subnets: asList(rules.direct_subnets),
	remote_domain_lists: asList(rules.remote_domain_lists),
	remote_subnet_lists: asList(rules.remote_subnet_lists),
	devices: devices,
	server_ips: []
};

print(sprintf('%J\n', out));
