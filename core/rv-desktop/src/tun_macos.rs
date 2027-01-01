use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path as File;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rv_mac::store::Store;
use rv_mac::{net, wire};
use serde_json::{Value, json};

use crate::netpath::{Path, Way, identity};

pub const V4: (Ipv4Addr, Ipv4Addr) = {
    let (a, b) = rv_mac::V4;
    (Ipv4Addr::new(a[0], a[1], a[2], a[3]), Ipv4Addr::new(b[0], b[1], b[2], b[3]))
};
pub const V6: (Ipv6Addr, Ipv6Addr) = {
    let (a, b) = rv_mac::V6;
    (Ipv6Addr::new(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]), Ipv6Addr::new(b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]))
};
const ANSWER: Duration = Duration::from_secs(15);

type Nets = Vec<(IpAddr, u8)>;

#[derive(Default)]
struct Live {
    link: Option<UnixStream>,
    up: bool,
    direct: Nets,
    capture: Nets,
}

static LIVE: Mutex<Live> = Mutex::new(Live { link: None, up: false, direct: Vec::new(), capture: Vec::new() });
static UPLINK: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

fn live() -> MutexGuard<'static, Live> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

impl Live {
    fn ask(&mut self, v: &Value) -> Result<(Value, Option<OwnedFd>), String> {
        let talk = |s: &UnixStream| -> io::Result<_> {
            wire::send(s, v, None)?;
            wire::receive(s)?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        };
        let mut answer = self.link.as_ref().map(talk);
        if !matches!(answer, Some(Ok(_))) {
            self.link = None;
            let s = UnixStream::connect(rv_mac::SOCKET).and_then(|s| s.set_read_timeout(Some(ANSWER)).map(|()| s));
            answer = Some(s.and_then(|s| {
                let r = talk(&s);
                self.link = r.is_ok().then_some(s);
                r
            }));
        }
        let (v, fd) = match answer {
            Some(Ok(a)) => a,
            Some(Err(e)) => return Err(e.to_string()),
            None => return Err(String::new()),
        };
        for e in v["errors"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            tracing::warn!("tun route: {e}");
        }
        match v["error"].as_str() {
            Some(e) => Err(e.into()),
            None => Ok((v, fd)),
        }
    }

    fn nets(&mut self) {
        if !self.up {
            return;
        }
        let show = |n: &Nets| n.iter().map(|(a, l)| format!("{a}/{l}")).collect::<Vec<_>>();
        let v = json!({ "op": "nets", "direct": show(&self.direct), "capture": show(&self.capture) });
        if let Err(e) = self.ask(&v) {
            tracing::warn!("tun nets: {e}");
        }
    }
}

pub fn capable() -> bool {
    rv_mac::installed() && rv_mac::grouped()
}

fn bind(fd: RawFd, level: libc::c_int, what: libc::c_int, index: u32) -> bool {
    let size = std::mem::size_of::<u32>() as libc::socklen_t;
    unsafe { libc::setsockopt(fd, level, what, (&raw const index).cast(), size) == 0 }
}

pub fn protect() -> rv_net::Protect {
    if UPLINK.iter().all(|u| u.load(Ordering::Relaxed) == 0) {
        path();
    }
    Arc::new(|fd: RawFd| {
        let [v4, v6] = [&UPLINK[0], &UPLINK[1]].map(|u| u.load(Ordering::Relaxed));
        if bind(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, v4)
            || bind(fd, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, if v6 == 0 { v4 } else { v6 })
        {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    })
}

pub fn path() -> Path {
    let Some(s) = Store::open() else { return Path::default() };
    let [v4, v6] = [false, true].map(|v6| {
        let up = s.uplink(v6)?;
        let mut local: Vec<IpAddr> = up.addresses.iter().filter_map(|&a| identity(a)).collect();
        local.sort();
        local.dedup();
        Some(Way { index: net::index(&up.iface), hop: Some(up.gateway), local })
    });
    for (to, way) in UPLINK.iter().zip([&v4, &v6]) {
        to.store(way.as_ref().map_or(0, |w| w.index), Ordering::Relaxed);
    }
    Path { v4, v6 }
}

fn network() -> (Vec<IpAddr>, Vec<String>) {
    Store::open().map(|s| s.dns()).unwrap_or_default()
}

pub fn system_dns() -> Vec<IpAddr> {
    network().0.into_iter().filter(|a| !a.is_loopback()).collect()
}

pub fn search_domains() -> Vec<String> {
    network().1
}

pub async fn config(
    mtu: usize,
    kill_switch: bool,
    ipv4_only: bool,
    network: tokio::sync::watch::Receiver<u64>,
) -> Result<rv_tun::Config, String> {
    if !capable() {
        return Err(rv_core::lang::t(
            "Нет прав на режим «Весь трафик»: разрешите его в настройках",
            "No permission for “All traffic” mode: allow it in settings",
        )
        .into());
    }
    let mut now = live();
    (now.direct, now.capture, now.up) = (Vec::new(), Vec::new(), false);
    let failed = |e: String| format!("{}: {e}", rv_core::lang::t("Не удалось создать интерфейс", "Couldn't create the interface"));
    let (v, fd) = now.ask(&json!({ "op": "up", "mtu": mtu, "kill": kill_switch, "ipv4Only": ipv4_only })).map_err(failed)?;
    let fd = fd.ok_or_else(|| failed("fd".into()))?.into_raw_fd();
    now.up = true;
    tracing::info!("tun {} up, mtu {mtu}, kill switch {kill_switch}", v["name"].as_str().unwrap_or(""));
    let v6 = (!ipv4_only).then_some(V6);
    Ok(rv_tun::Config { fd, mtu, v4: Some(V4), v6, network, stack: rv_tun::Stack::User, tso: false })
}

pub fn capture(nets: &[(IpAddr, u8)]) {
    let mut now = live();
    if now.capture != nets {
        now.capture = nets.to_vec();
        now.nets();
    }
}

pub fn direct(nets: &[(IpAddr, u8)], _keep_flows: bool) {
    let mut now = live();
    if now.direct != nets {
        now.direct = nets.to_vec();
        now.nets();
    }
}

pub fn network_changed() {
    let mut now = live();
    if now.up
        && !gone(&now)
        && let Err(e) = now.ask(&json!({ "op": "refresh" }))
    {
        tracing::warn!("tun routes: {e}");
    }
}

fn gone(now: &Live) -> bool {
    let Some(s) = &now.link else { return true };
    let mut b = [0u8; 1];
    unsafe { libc::recv(s.as_raw_fd(), b.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) == 0 }
}

pub fn lost() -> bool {
    let now = live();
    now.up && gone(&now)
}

pub fn block() -> Result<(), String> {
    if !capable() {
        return Err(rv_core::lang::t("нет прав", "no permission").into());
    }
    let mut now = live();
    now.up = false;
    now.ask(&json!({ "op": "block" })).map(|_| ())
}

pub fn leftover() -> Option<bool> {
    if !capable() || !File::new(rv_mac::STATE).exists() {
        return None;
    }
    let (v, _) = live().ask(&json!({ "op": "state" })).ok()?;
    if v["up"] == true { None } else { Some(v["walled"] == true) }
}

pub fn down() {
    let mut now = live();
    if capable() && (now.link.is_some() || File::new(rv_mac::STATE).exists()) {
        if let Err(e) = now.ask(&json!({ "op": "down" })) {
            tracing::warn!("tun: {e}");
        }
        now.link = None;
    }
    now.up = false;
}
