use std::io;
use std::mem::{size_of, zeroed};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{c_int, c_void};

fn check(r: c_int) -> io::Result<c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn socket(domain: c_int, kind: c_int, protocol: c_int) -> io::Result<OwnedFd> {
    let fd = unsafe { OwnedFd::from_raw_fd(check(libc::socket(domain, kind, protocol))?) };
    check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(fd)
}

pub fn index(name: &str) -> u32 {
    std::ffi::CString::new(name).map_or(0, |n| unsafe { libc::if_nametoindex(n.as_ptr()) })
}

pub fn utun() -> io::Result<(OwnedFd, String)> {
    let s = socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL)?;
    unsafe {
        let mut info: libc::ctl_info = zeroed();
        for (to, from) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
            *to = *from as _;
        }
        check(libc::ioctl(s.as_raw_fd(), libc::CTLIOCGINFO, &mut info))?;
        let mut to: libc::sockaddr_ctl = zeroed();
        to.sc_len = size_of::<libc::sockaddr_ctl>() as _;
        to.sc_family = libc::AF_SYSTEM as _;
        to.ss_sysaddr = libc::AF_SYS_CONTROL as _;
        to.sc_id = info.ctl_id;
        check(libc::connect(s.as_raw_fd(), (&raw const to).cast(), size_of::<libc::sockaddr_ctl>() as _))?;
        let mut name = [0u8; libc::IFNAMSIZ];
        let mut len = name.len() as libc::socklen_t;
        let (level, what) = (libc::SYSPROTO_CONTROL, libc::UTUN_OPT_IFNAME);
        check(libc::getsockopt(s.as_raw_fd(), level, what, name.as_mut_ptr().cast(), &mut len))?;
        check(libc::fcntl(s.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK))?;
        let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
        Ok((s, String::from_utf8_lossy(&name[..end]).into_owned()))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Way {
    Gateway(IpAddr),
    Link(String),
    Refused,
}

fn put<T>(to: &mut Vec<u8>, v: &T) {
    let bytes = unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), size_of::<T>()) };
    to.extend_from_slice(bytes);
    to.resize(to.len().next_multiple_of(4), 0);
}

fn address(to: &mut Vec<u8>, a: IpAddr) {
    unsafe {
        match a {
            IpAddr::V4(a) => {
                let mut s: libc::sockaddr_in = zeroed();
                s.sin_len = size_of::<libc::sockaddr_in>() as _;
                s.sin_family = libc::AF_INET as _;
                s.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
                put(to, &s);
            }
            IpAddr::V6(a) => {
                let mut s: libc::sockaddr_in6 = zeroed();
                s.sin6_len = size_of::<libc::sockaddr_in6>() as _;
                s.sin6_family = libc::AF_INET6 as _;
                s.sin6_addr.s6_addr = a.octets();
                put(to, &s);
            }
        }
    }
}

fn mask(v6: bool, len: u8) -> IpAddr {
    if v6 {
        IpAddr::V6(u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0).into())
    } else {
        IpAddr::V4(u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0).into())
    }
}

pub fn route(add: bool, (net, len): (IpAddr, u8), way: &Way) -> io::Result<()> {
    let s = socket(libc::PF_ROUTE, libc::SOCK_RAW, 0)?;
    let mut flags = libc::RTF_UP | libc::RTF_STATIC;
    let mut tail = Vec::new();
    address(&mut tail, net);
    match way {
        Way::Gateway(g) => {
            flags |= libc::RTF_GATEWAY;
            address(&mut tail, *g);
        }
        Way::Refused => {
            flags |= libc::RTF_GATEWAY | libc::RTF_REJECT;
            address(&mut tail, if net.is_ipv4() { IpAddr::V4([127, 0, 0, 1].into()) } else { IpAddr::V6(1u128.into()) });
        }
        Way::Link(name) => {
            let mut link: libc::sockaddr_dl = unsafe { zeroed() };
            link.sdl_len = size_of::<libc::sockaddr_dl>() as _;
            link.sdl_family = libc::AF_LINK as _;
            link.sdl_index = index(name) as _;
            put(&mut tail, &link);
        }
    }
    address(&mut tail, mask(net.is_ipv6(), len));
    let mut head: libc::rt_msghdr = unsafe { zeroed() };
    head.rtm_msglen = (size_of::<libc::rt_msghdr>() + tail.len()) as _;
    head.rtm_version = libc::RTM_VERSION as _;
    head.rtm_type = if add { libc::RTM_ADD } else { libc::RTM_DELETE } as _;
    head.rtm_flags = flags;
    head.rtm_addrs = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK;
    head.rtm_pid = std::process::id() as _;
    head.rtm_seq = 1;
    let mut m = Vec::new();
    put(&mut m, &head);
    m.extend(tail);
    let n = unsafe { libc::write(s.as_raw_fd(), m.as_ptr().cast::<c_void>(), m.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
