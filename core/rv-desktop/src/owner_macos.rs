use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock, PoisonError};

const LIST_FDS: libc::c_int = 1;
const SOCKET_INFO: libc::c_int = 3;
const SOCKET: u32 = 2;
const KIND_TCP: u32 = 2;
const V4: u8 = 1;
const PSI: usize = 24;
const KIND: usize = PSI + 232;
const PROTOCOL: usize = PSI + 156;
const INET: usize = PSI + 240;
const RECENT: usize = 16;

static PIDS: Mutex<Vec<i32>> = Mutex::new(Vec::new());

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Fd {
    fd: i32,
    kind: u32,
}

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap_or_default())
}

fn local(b: &[u8]) -> Option<(bool, SocketAddr)> {
    let tcp = word(b, KIND) == KIND_TCP;
    if !tcp && word(b, PROTOCOL) != libc::IPPROTO_UDP as u32 {
        return None;
    }
    let port = u16::from_be(word(b, INET + 4) as u16);
    let ip: [u8; 16] = b[INET + 48..INET + 64].try_into().ok()?;
    let ip = if b[INET + 24] & V4 != 0 {
        IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]))
    } else {
        let v6 = Ipv6Addr::from(ip);
        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    };
    Some((tcp, SocketAddr::new(ip, port)))
}

fn sockets(pid: i32, fds: &mut Vec<Fd>, mut each: impl FnMut(bool, SocketAddr) -> bool) -> bool {
    let one = size_of::<Fd>();
    let need = unsafe { libc::proc_pidinfo(pid, LIST_FDS, 0, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return false;
    }
    fds.resize(need as usize / one + 8, Fd::default());
    let got = unsafe { libc::proc_pidinfo(pid, LIST_FDS, 0, fds.as_mut_ptr().cast(), (fds.len() * one) as i32) };
    let count = got.max(0) as usize / one;
    fds[..count.min(fds.len())].iter().filter(|f| f.kind == SOCKET).any(|f| {
        let mut b = [0u8; 1024];
        let n = unsafe { libc::proc_pidfdinfo(pid, f.fd, SOCKET_INFO, b.as_mut_ptr().cast(), b.len() as i32) };
        n as usize >= INET + 64 && local(&b).is_some_and(|(tcp, at)| each(tcp, at))
    })
}

fn pids() -> Vec<i32> {
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) }.max(0) as usize;
    let mut all = vec![0i32; count + 32];
    let got = unsafe { libc::proc_listallpids(all.as_mut_ptr().cast(), (all.len() * 4) as i32) }.max(0) as usize;
    all.truncate(got);
    all.reverse();
    all
}

fn holder(tcp: bool, src: SocketAddr) -> Option<i32> {
    let mut recent = PIDS.lock().unwrap_or_else(PoisonError::into_inner);
    let mut fds = Vec::new();
    let exact = |pid: i32, fds: &mut Vec<Fd>| sockets(pid, fds, |t, at| t == tcp && at == src);
    let mut found = recent.iter().copied().find(|p| exact(*p, &mut fds));
    if found.is_none() {
        let mut open = None;
        found = pids().into_iter().find(|&pid| {
            sockets(pid, &mut fds, |t, at| {
                if !tcp && !t && open.is_none() && at.port() == src.port() && at.ip().is_unspecified() {
                    open = Some(pid);
                }
                t == tcp && at == src
            })
        });
        found = found.or(open);
    }
    let pid = found?;
    recent.retain(|p| *p != pid);
    recent.insert(0, pid);
    recent.truncate(RECENT);
    Some(pid)
}

fn blamed(pid: i32) -> i32 {
    type Blame = unsafe extern "C" fn(i32) -> i32;
    static FIND: OnceLock<Option<Blame>> = OnceLock::new();
    let find = FIND.get_or_init(|| unsafe {
        let f = libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_get_pid_responsible_for_pid".as_ptr());
        (!f.is_null()).then(|| std::mem::transmute::<*mut libc::c_void, Blame>(f))
    });
    find.map(|f| unsafe { f(pid) }).filter(|p| *p > 0).unwrap_or(pid)
}

fn path(pid: i32) -> Option<String> {
    let mut b = [0u8; 4096];
    let n = unsafe { libc::proc_pidpath(pid, b.as_mut_ptr().cast(), b.len() as u32) };
    (n > 0).then(|| String::from_utf8_lossy(&b[..n as usize]).into_owned())
}

pub fn name_of(path: &str) -> String {
    let parts = || path.split('/');
    let app = parts().find_map(|p| p.strip_suffix(".app"));
    app.or_else(|| parts().next_back()).unwrap_or(path).to_string()
}

fn process_of(pid: i32) -> Option<String> {
    let own = path(pid)?;
    if own.contains(".app/") || !own.contains(".xpc/") {
        return Some(name_of(&own));
    }
    Some(name_of(&path(blamed(pid)).unwrap_or(own)))
}

pub fn owner() -> rv_core::engine::Owner {
    std::sync::Arc::new(|tcp, src, _dst| holder(tcp, src).and_then(process_of))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            name_of("/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/x"),
            "Google Chrome"
        );
        assert_eq!(name_of("/usr/bin/curl"), "curl");
    }

    #[test]
    fn finds_self() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(holder(true, l.local_addr().unwrap()), Some(std::process::id() as i32));
        let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), u.local_addr().unwrap().port());
        assert_eq!(holder(false, src), Some(std::process::id() as i32));
        assert_eq!(holder(true, src), None);
    }
}
