use std::io;
use std::net::IpAddr;

use windows_sys::Win32::Foundation::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::core::GUID;

use super::Net;
use super::dns_guard::{App, FilterSession, check};

const NAME: &str = "ryNet kill switch";
const KEY: u128 = 0x51c8_0f3e_b6a2_4d07_8e94_3b7d_2a60_0000;
const RULES: u128 = 16;
const LAYERS: [(GUID, bool); 4] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true),
];
const LAN: [&str; 9] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];
const VIRTUAL: u32 = 53;
const UDP: u8 = 17;

fn key(n: u128) -> GUID {
    GUID::from_u128(KEY + n)
}

fn is(field: GUID, kind: FWP_DATA_TYPE, set: impl FnOnce(&mut FWP_CONDITION_VALUE0_0)) -> FWPM_FILTER_CONDITION0 {
    let mut c = FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: FWP_MATCH_EQUAL, ..Default::default() };
    c.conditionValue.r#type = kind;
    set(&mut c.conditionValue.Anonymous);
    c
}

fn port(n: u16) -> FWPM_FILTER_CONDITION0 {
    is(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, |v| v.uint16 = n)
}

fn lan() -> impl Iterator<Item = Net> {
    LAN.iter().filter_map(|n| n.split_once('/')).filter_map(|(ip, len)| Some((ip.parse().ok()?, len.parse().ok()?)))
}

fn turn(session: &FilterSession, work: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    check(unsafe { FwpmTransactionBegin0(session.0, 0) })?;
    match work() {
        Ok(()) => check(unsafe { FwpmTransactionCommit0(session.0) }),
        Err(e) => {
            unsafe { FwpmTransactionAbort0(session.0) };
            Err(e)
        }
    }
}

fn clear(session: &FilterSession) -> io::Result<()> {
    let gone = |status: u32| {
        if [FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND].contains(&(status as i32)) { Ok(()) } else { check(status) }
    };
    for n in 1..=LAYERS.len() as u128 * RULES {
        gone(unsafe { FwpmFilterDeleteByKey0(session.0, &key(n)) })?;
    }
    gone(unsafe { FwpmSubLayerDeleteByKey0(session.0, &key(0)) })
}

pub fn raise(direct: &[Net]) -> io::Result<()> {
    let app = App::me()?;
    let session = FilterSession::open(false)?;
    let nets: Vec<Net> = lan().chain(direct.iter().copied()).collect();
    let mut v4: Vec<FWP_V4_ADDR_AND_MASK> = nets
        .iter()
        .filter_map(|&(ip, len)| match ip {
            IpAddr::V4(ip) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
                Some(FWP_V4_ADDR_AND_MASK { addr: u32::from(ip) & mask, mask })
            }
            IpAddr::V6(_) => None,
        })
        .collect();
    let mut v6: Vec<FWP_V6_ADDR_AND_MASK> = nets
        .iter()
        .filter_map(|&(ip, len)| match ip {
            IpAddr::V6(ip) => Some(FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: len }),
            IpAddr::V4(_) => None,
        })
        .collect();
    let near4: Vec<_> = v4.iter_mut().map(|n| is(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, |v| v.v4AddrMask = n)).collect();
    let near6: Vec<_> = v6.iter_mut().map(|n| is(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, |v| v.v6AddrMask = n)).collect();
    turn(&session, || {
        clear(&session)?;
        let mut name: Vec<u16> = NAME.encode_utf16().chain(Some(0)).collect();
        let mut owner: Vec<u16> = std::process::id().to_string().encode_utf16().chain(Some(0)).collect();
        let mut layer = FWPM_SUBLAYER0 { subLayerKey: key(0), weight: u16::MAX - 1, ..Default::default() };
        layer.displayData.name = name.as_mut_ptr();
        layer.displayData.description = owner.as_mut_ptr();
        check(unsafe { FwpmSubLayerAdd0(session.0, &layer, std::ptr::null_mut()) })?;
        for (n, &(at, six)) in LAYERS.iter().enumerate() {
            let mut loopback = is(FWPM_CONDITION_FLAGS, FWP_UINT32, |v| v.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK);
            loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
            let dhcp = [is(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, |v| v.uint8 = UDP), port(if six { 547 } else { 67 })];
            let rules = [
                (15, FWP_ACTION_PERMIT, vec![loopback]),
                (15, FWP_ACTION_PERMIT, vec![is(FWPM_CONDITION_INTERFACE_TYPE, FWP_UINT32, |v| v.uint32 = VIRTUAL)]),
                (15, FWP_ACTION_PERMIT, vec![is(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, |v| v.byteBlob = app.0)]),
                (15, FWP_ACTION_PERMIT, dhcp.to_vec()),
                (14, FWP_ACTION_BLOCK, vec![port(53)]),
                (13, FWP_ACTION_PERMIT, if six { near6.clone() } else { near4.clone() }),
                (0, FWP_ACTION_BLOCK, vec![]),
            ];
            for (i, (weight, action, mut when)) in rules.into_iter().enumerate() {
                session.add(NAME, &mut when, |f| {
                    f.filterKey = key(1 + n as u128 * RULES + i as u128);
                    f.layerKey = at;
                    f.subLayerKey = key(0);
                    f.action.r#type = action;
                    f.weight.r#type = FWP_UINT8;
                    f.weight.Anonymous.uint8 = weight;
                })?;
            }
        }
        Ok(())
    })
}

pub fn lower() -> io::Result<()> {
    let session = FilterSession::open(false)?;
    turn(&session, || clear(&session))
}

pub fn owner() -> Option<u32> {
    let session = FilterSession::open(false).ok()?;
    let mut layer: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
    check(unsafe { FwpmSubLayerGetByKey0(session.0, &key(0), &mut layer) }).ok()?;
    unsafe {
        let text = (*layer).displayData.description;
        let len = if text.is_null() { 0 } else { (0..16).take_while(|&n| *text.add(n) != 0).count() };
        let pid = if len == 0 { String::new() } else { String::from_utf16_lossy(std::slice::from_raw_parts(text, len)) };
        FwpmFreeMemory0((&raw mut layer).cast());
        Some(pid.parse().unwrap_or(0))
    }
}
