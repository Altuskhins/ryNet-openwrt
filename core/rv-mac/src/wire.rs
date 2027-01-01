use std::io::{self, IoSlice, IoSliceMut};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use serde_json::Value;

const ROOM: usize = 64;
const LONGEST: usize = 1 << 20;

fn message(iov: &mut libc::iovec, control: &mut [u64; ROOM / 8]) -> libc::msghdr {
    let mut m: libc::msghdr = unsafe { zeroed() };
    m.msg_iov = iov;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    m.msg_controllen = ROOM as _;
    m
}

pub fn send(to: &UnixStream, v: &Value, fd: Option<RawFd>) -> io::Result<()> {
    let mut line = v.to_string().into_bytes();
    line.push(b'\n');
    let mut rest = &line[..];
    let mut fd = fd;
    while !rest.is_empty() {
        let part = IoSlice::new(rest);
        let mut iov = libc::iovec { iov_base: part.as_ptr() as *mut _, iov_len: part.len() };
        let mut control = [0u64; ROOM / 8];
        let mut m = message(&mut iov, &mut control);
        unsafe {
            match fd.take() {
                Some(fd) => {
                    m.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as _;
                    let c = libc::CMSG_FIRSTHDR(&m);
                    (*c).cmsg_level = libc::SOL_SOCKET;
                    (*c).cmsg_type = libc::SCM_RIGHTS;
                    (*c).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
                    libc::CMSG_DATA(c).cast::<RawFd>().write_unaligned(fd);
                }
                None => {
                    m.msg_control = std::ptr::null_mut();
                    m.msg_controllen = 0;
                }
            }
            let n = libc::sendmsg(to.as_raw_fd(), &m, 0);
            if n <= 0 {
                return Err(io::Error::last_os_error());
            }
            rest = &rest[n as usize..];
        }
    }
    Ok(())
}

pub fn receive(from: &UnixStream) -> io::Result<Option<(Value, Option<OwnedFd>)>> {
    let (mut line, mut got) = (Vec::new(), None);
    loop {
        let mut byte = [0u8; 1024];
        let part = IoSliceMut::new(&mut byte);
        let mut iov = libc::iovec { iov_base: part.as_ptr() as *mut _, iov_len: part.len() };
        let mut control = [0u64; ROOM / 8];
        let mut m = message(&mut iov, &mut control);
        let n = unsafe { libc::recvmsg(from.as_raw_fd(), &mut m, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m);
            if !c.is_null() && (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let fd = OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned());
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                got = Some(fd);
            }
        }
        if n == 0 {
            return if line.is_empty() { Ok(None) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
        }
        line.extend_from_slice(&byte[..n as usize]);
        if line.last() == Some(&b'\n') {
            return Ok(Some((serde_json::from_slice(&line)?, got)));
        }
        if line.len() > LONGEST {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}
