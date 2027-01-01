use std::ffi::{c_char, c_int};
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};

use rv_mac::net::{self, Way};
use rv_mac::rules::{self, ALL, ALL6, ANCHOR, LAN};
use rv_mac::store::{Item, SERVICE, Store};
use rv_mac::{STATE, V4, V6, wire};
use serde_json::{Value, json};

const TICK_MS: c_int = 4000;
const TICKS: u32 = 5;

type Net = (IpAddr, u8);

unsafe extern "C" {
    fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, count: *mut usize) -> c_int;
}

#[derive(Default)]
struct Live {
    owner: u64,
    name: Option<String>,
    kill: bool,
    walled: bool,
    ipv4_only: bool,
    token: Option<String>,
    store: Option<Store>,
    direct: Vec<Net>,
    capture: Vec<Net>,
    routes: Vec<(Net, Way)>,
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);

fn live() -> MutexGuard<'static, Option<Live>> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

fn pfctl(args: &[&str], input: &str) -> io::Result<String> {
    let mut c = Command::new("/sbin/pfctl").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    if let Some(mut to) = c.stdin.take() {
        to.write_all(input.as_bytes())?;
    }
    let out = c.wait_with_output()?;
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    if out.status.success() { Ok(text) } else { Err(io::Error::other(format!("pfctl: {}", text.trim()))) }
}

fn tool(program: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(program).args(args).output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())))
}

fn show(n: &Net) -> String {
    format!("{}/{}", n.0, n.1)
}

impl Live {
    fn restore() -> Option<Self> {
        let v: Value = serde_json::from_slice(&fs::read(STATE).ok()?).ok()?;
        let way = |s: &str| match s.parse() {
            Ok(g) => Way::Gateway(g),
            Err(_) if s == "-" => Way::Refused,
            Err(_) => Way::Link(s.into()),
        };
        Some(Self {
            kill: v["walled"] == true,
            walled: v["walled"] == true || v["token"].is_string(),
            token: v["token"].as_str().map(str::to_string),
            routes: v["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| Some((rules::net(r[0].as_str()?)?, way(r[1].as_str()?))))
                .collect(),
            ..Self::default()
        })
    }

    fn save(&self) {
        let way = |w: &Way| match w {
            Way::Gateway(g) => g.to_string(),
            Way::Link(l) => l.clone(),
            Way::Refused => "-".into(),
        };
        let routes: Vec<Value> = self.routes.iter().map(|(n, w)| json!([show(n), way(w)])).collect();
        let _ = fs::write(STATE, json!({ "walled": self.walled && self.kill, "token": self.token, "routes": routes }).to_string());
    }

    fn wall(&mut self, iface: Option<&str>) -> io::Result<()> {
        if !pfctl(&["-s", "rules"], "")?.contains("anchor \"com.apple/*\"") {
            pfctl(&["-f", "/etc/pf.conf"], "")?;
        }
        pfctl(&["-a", ANCHOR, "-f", "-"], &rules::wall(iface, self.kill, !self.ipv4_only))?;
        self.walled = true;
        if self.token.is_none() {
            let text = pfctl(&["-E"], "")?;
            self.token = text.lines().find_map(|l| l.strip_prefix("Token : ")).map(|t| t.trim().to_string());
        }
        self.save();
        Ok(())
    }

    fn unwall(&mut self) {
        if std::mem::take(&mut self.walled) {
            let _ = pfctl(&["-a", ANCHOR, "-F", "rules"], "");
        }
        if let Some(t) = self.token.take() {
            let _ = pfctl(&["-X", &t], "");
        }
    }

    fn unroute(&mut self) {
        for (n, w) in self.routes.drain(..) {
            let _ = net::route(false, n, &w);
        }
    }

    fn unname(&mut self) {
        if let Some(s) = self.store.take() {
            for k in ["DNS", "IPv6", "IPv4"] {
                s.drop_key(&format!("State:/Network/Service/{SERVICE}/{k}"));
            }
        }
        self.name = None;
    }

    fn names(&self) -> io::Result<()> {
        let (Some(s), Some(name)) = (&self.store, &self.name) else { return Ok(()) };
        let (own, peer) = (Ipv4Addr::from(V4.0).to_string(), Ipv4Addr::from(V4.1).to_string());
        let key = |k: &str| format!("State:/Network/Service/{SERVICE}/{k}");
        let mut ok = s.lend(
            &key("IPv4"),
            &[
                ("Addresses", Item::List(&[&own])),
                ("DestAddresses", Item::List(&[&peer])),
                ("SubnetMasks", Item::List(&["255.255.255.252"])),
                ("InterfaceName", Item::Text(name)),
            ],
        );
        ok &= s.lend(&key("DNS"), &[("ServerAddresses", Item::List(&[&peer])), ("SupplementalMatchDomains", Item::List(&[""]))]);
        if !self.ipv4_only {
            let (own, peer) = (Ipv6Addr::from(V6.0).to_string(), Ipv6Addr::from(V6.1).to_string());
            ok &= s.lend(
                &key("IPv6"),
                &[
                    ("Addresses", Item::List(&[&own])),
                    ("DestAddresses", Item::List(&[&peer])),
                    ("Router", Item::Text(&peer)),
                    ("InterfaceName", Item::Text(name)),
                ],
            );
        }
        if ok { Ok(()) } else { Err(io::Error::other("SCDynamicStore")) }
    }

    fn wanted(&self) -> Vec<(Net, Way)> {
        let (Some(store), Some(name)) = (&self.store, &self.name) else { return Vec::new() };
        let mut out: Vec<(Net, Way)> = Vec::new();
        let mut add = |n: Net, w: Way| {
            if !out.iter().any(|o| o.0 == n) {
                out.push((n, w));
            }
        };
        let v6 = ALL6.iter().filter(|_| !self.ipv4_only);
        let all = ALL.iter().chain(v6).filter_map(|n| rules::net(n));
        self.capture.iter().copied().chain(all).for_each(|n| add(n, Way::Link(name.clone())));
        for v6 in [false, true] {
            let Some(up) = store.uplink(v6) else { continue };
            let way = match up.gateway {
                IpAddr::V6(g) if g.is_unicast_link_local() => Way::Link(up.iface),
                g => Way::Gateway(g),
            };
            let lan = LAN.iter().filter(|l| !v6 && !l.starts_with("224")).filter_map(|l| rules::net(l));
            lan.chain(self.direct.iter().copied().filter(|n| n.0.is_ipv6() == v6)).for_each(|n| add(n, way.clone()));
        }
        if self.ipv4_only
            && let Some(n) = rules::net("2000::/3")
        {
            add(n, Way::Refused);
        }
        out
    }

    fn reroute(&mut self) -> Vec<String> {
        let want = self.wanted();
        let mut errors = Vec::new();
        for (n, w) in std::mem::take(&mut self.routes) {
            let keep = want.iter().any(|(m, v)| *v == w && (*m == n || rules::halves(*m).is_some_and(|h| h.contains(&n))));
            if keep {
                self.routes.push((n, w));
            } else {
                let _ = net::route(false, n, &w);
            }
        }
        for (n, w) in want {
            let parts = rules::halves(n);
            if self.routes.iter().any(|r| r.1 == w && (r.0 == n || parts.is_some_and(|h| h[0] == r.0))) {
                continue;
            }
            let mut r = net::route(true, n, &w).map(|()| vec![n]);
            if r.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::EEXIST)) {
                r = match (&w, parts) {
                    (Way::Link(_), Some(h)) => h.iter().try_for_each(|&h| net::route(true, h, &w)).map(|()| h.to_vec()),
                    _ => Ok(Vec::new()),
                };
            }
            match r {
                Ok(done) => self.routes.extend(done.into_iter().map(|n| (n, w.clone()))),
                Err(e) => errors.push(format!("{} {w:?}: {e}", show(&n))),
            }
        }
        self.save();
        errors
    }

    fn up(&mut self, mtu: u64) -> io::Result<OwnedFd> {
        if self.kill {
            self.wall(None)?;
        }
        let (fd, name) = net::utun()?;
        let (own, peer) = (Ipv4Addr::from(V4.0).to_string(), Ipv4Addr::from(V4.1).to_string());
        let mtu = mtu.to_string();
        tool("/sbin/ifconfig", &[&name, "inet", &own, &peer, "netmask", "255.255.255.252", "mtu", &mtu, "up"])?;
        if !self.ipv4_only {
            tool("/sbin/ifconfig", &[&name, "inet6", &Ipv6Addr::from(V6.0).to_string(), "prefixlen", "126"])?;
        }
        self.store = Store::open();
        self.name = Some(name.clone());
        self.names()?;
        let r = self.wall(Some(&name));
        if self.kill {
            r?;
        }
        Ok(fd)
    }
}

pub fn clean() {
    if let Some(mut old) = live().take().or_else(Live::restore) {
        old.unname();
        old.unroute();
        old.unwall();
    }
    let _ = fs::remove_file(STATE);
}

fn block(owner: u64) -> io::Result<()> {
    let mut now = live();
    let mut l = now.take().or_else(Live::restore).unwrap_or_default();
    l.unname();
    l.unroute();
    l.owner = owner;
    l.kill = true;
    let r = l.wall(None);
    *now = Some(l);
    r
}

fn nets(v: &Value) -> Vec<Net> {
    v.as_array().into_iter().flatten().filter_map(|n| rules::net(n.as_str()?)).collect()
}

fn answer(id: u64, ask: &Value) -> io::Result<(Value, Option<OwnedFd>)> {
    let ok = || Ok((json!({ "ok": true }), None));
    match ask["op"].as_str().unwrap_or("") {
        "state" => {
            let now = live();
            let old = if now.is_none() { Live::restore() } else { None };
            let l = now.as_ref().or(old.as_ref());
            Ok((json!({ "ok": true, "walled": l.map(|l| l.walled && l.kill), "up": l.is_some_and(|l| l.name.is_some()) }), None))
        }
        "up" => {
            let mut now = live();
            let mut l = now.take().or_else(Live::restore).unwrap_or_default();
            l.unname();
            l.unroute();
            l.owner = id;
            l.kill = ask["kill"].as_bool().unwrap_or(false);
            l.ipv4_only = ask["ipv4Only"].as_bool().unwrap_or(false);
            (l.direct, l.capture) = (nets(&ask["direct"]), nets(&ask["capture"]));
            let r = l.up(ask["mtu"].as_u64().unwrap_or(1500).clamp(1280, 65535));
            let errors = if r.is_ok() { l.reroute() } else { Vec::new() };
            let name = l.name.clone();
            if r.is_err() {
                l.unname();
            }
            *now = Some(l);
            r.map(|fd| (json!({ "ok": true, "name": name, "errors": errors }), Some(fd)))
        }
        "nets" | "refresh" => {
            let mut now = live();
            let Some(l) = now.as_mut().filter(|l| l.name.is_some()) else { return ok() };
            if ask["op"] == "nets" {
                (l.direct, l.capture) = (nets(&ask["direct"]), nets(&ask["capture"]));
            } else {
                let have = l.store.as_ref().is_some_and(|s| s.get(&format!("State:/Network/Service/{SERVICE}/IPv4")).is_some());
                if !have {
                    l.names()?;
                }
                if l.walled && !pfctl(&["-a", ANCHOR, "-s", "rules"], "").is_ok_and(|r| r.contains("block")) {
                    let name = l.name.clone();
                    l.wall(name.as_deref())?;
                }
            }
            Ok((json!({ "ok": true, "errors": l.reroute() }), None))
        }
        "block" => block(id).and_then(|()| ok()),
        "down" => {
            clean();
            ok()
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

fn serve(id: u64, from: UnixStream) {
    while let Ok(Some((ask, _))) = wire::receive(&from) {
        if ask["op"] == "remove" {
            let _ = wire::send(&from, &json!({ "ok": true }), None);
            crate::setup::remove();
            return;
        }
        let (reply, fd) = answer(id, &ask).unwrap_or_else(|e| (json!({ "error": e.to_string() }), None));
        if wire::send(&from, &reply, fd.as_ref().map(|f| f.as_raw_fd())).is_err() {
            break;
        }
    }
    let kill = live().as_ref().filter(|l| l.owner == id).map(|l| l.kill);
    match kill {
        Some(true) => {
            let _ = block(0);
        }
        Some(false) => clean(),
        None => {}
    }
}

fn listener() -> io::Result<UnixListener> {
    let (mut fds, mut n) = (std::ptr::null_mut(), 0);
    let r = unsafe { launch_activate_socket(c"Listener".as_ptr(), &mut fds, &mut n) };
    if r != 0 || n == 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    let fd = unsafe { *fds };
    unsafe { libc::free(fds.cast()) };
    Ok(unsafe { UnixListener::from_raw_fd(fd) })
}

fn allowed(s: &UnixStream, uid: u32) -> bool {
    let (mut who, mut group) = (u32::MAX, 0);
    unsafe { libc::getpeereid(s.as_raw_fd(), &mut who, &mut group) == 0 && (who == uid || who == 0) }
}

pub fn run(app: &str, uid: u32) -> Result<(), String> {
    let l = listener().map_err(|e| e.to_string())?;
    let app = Path::new(app);
    let busy = Arc::new(());
    let (mut id, mut idle, mut gone) = (0, 0, 0);
    loop {
        let mut p = libc::pollfd { fd: l.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut p, 1, TICK_MS) };
        if n == 0 {
            gone = if app.exists() { 0 } else { gone + 1 };
            idle = if gone > 0 || Arc::strong_count(&busy) > 1 { 0 } else { idle + 1 };
            if gone == TICKS {
                crate::setup::forget_start(uid);
                crate::setup::remove();
            }
            if gone == TICKS || idle == TICKS {
                return Ok(());
            }
        }
        if n <= 0 {
            continue;
        }
        let Ok((s, _)) = l.accept() else { continue };
        let _ = s.set_nonblocking(false);
        if !allowed(&s, uid) {
            continue;
        }
        (id, idle) = (id + 1, 0);
        let (id, busy) = (id, busy.clone());
        std::thread::spawn(move || {
            serve(id, s);
            drop(busy);
        });
    }
}
