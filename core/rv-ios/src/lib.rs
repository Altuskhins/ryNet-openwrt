#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::atomic::{AtomicBool, Ordering};

use rv_host::app::{self, Core, Resolver};
use rv_host::journal;

pub type ExitCb = extern "C" fn(ctx: *mut c_void, why: *const c_char);
pub type PingCb = extern "C" fn(ctx: *mut c_void, name: *const c_char, ms: i32, err: *const c_char);
pub type ProgressCb = extern "C" fn(ctx: *mut c_void, phase: i32, value: f64, fraction: f64);
pub type ServerCb = extern "C" fn(ctx: *mut c_void, json: *const c_char);

struct Ctx(*mut c_void);
unsafe impl Send for Ctx {}

fn init_log() {
    journal::init(journal::Hooks { warn: |_| {}, buffered: || {}, opened: || {} });
}

fn s(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

fn out(v: impl Into<Vec<u8>>) -> *mut c_char {
    let mut v = v.into();
    v.retain(|&b| b != 0);
    CString::new(v).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

fn set_err(err: *mut *mut c_char, msg: &str) {
    if !err.is_null() {
        unsafe { *err = out(msg) };
    }
}

fn reply(r: Result<String, String>, err: *mut *mut c_char) -> *mut c_char {
    match r {
        Ok(v) => out(v),
        Err(e) => {
            set_err(err, &e);
            std::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_free(p: *mut c_char) {
    if !p.is_null() {
        drop(unsafe { CString::from_raw(p) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_tun_fd() -> i32 {
    #[cfg(target_vendor = "apple")]
    {
        const SYSPROTO_CONTROL: libc::c_int = 2;
        const UTUN_OPT_IFNAME: libc::c_int = 2;
        for fd in 0..1024 {
            let mut name = [0u8; 32];
            let mut len = name.len() as libc::socklen_t;
            let r = unsafe { libc::getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name.as_mut_ptr().cast(), &mut len) };
            if r == 0 && name.starts_with(b"utun") {
                return fd;
            }
        }
    }
    -1
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn rv_start(
    fd: i32,
    config: *const c_char,
    profile: *const c_char,
    hosts: *const c_char,
    mtu: i32,
    geo_dir: *const c_char,
    options: *const c_char,
    on_exit: Option<ExitCb>,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> *mut c_void {
    init_log();
    let dup = unsafe { libc::dup(fd) };
    if dup < 0 {
        set_err(err, &format!("utun: {}", std::io::Error::last_os_error()));
        return std::ptr::null_mut();
    }
    match start(dup, &s(config), &s(profile), &s(hosts), mtu, &s(geo_dir), &s(options), on_exit, Ctx(ctx)) {
        Ok(core) => Box::into_raw(core).cast(),
        Err(e) => {
            unsafe { libc::close(dup) };
            set_err(err, &e);
            std::ptr::null_mut()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start(
    fd: i32,
    config: &str,
    profile: &str,
    hosts: &str,
    mtu: i32,
    geo_dir: &str,
    options: &str,
    on_exit: Option<ExitCb>,
    ctx: Ctx,
) -> Result<Box<Core>, String> {
    let (_, generation) = app::begin(options)?;
    let prepared = app::prepare(config, profile, hosts, geo_dir, options, &Default::default())?;
    let platform = app::Platform {
        protect: None,
        runtime: |b| b,
        on_start: Box::new(|_| {}),
        on_exit: Box::new(move |why| {
            let ctx = ctx;
            if let Some(cb) = on_exit {
                let why = out(why);
                cb(ctx.0, why);
                rv_free(why);
            }
        }),
    };
    let tun = |network| rv_tun::Config {
        fd,
        mtu: mtu as usize,
        v4: Some(app::TUN_V4),
        v6: None,
        network,
        stack: rv_tun::Stack::System,
        tso: false,
    };
    Core::start(prepared, generation, 0, tun, platform).map(Box::new)
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_stop(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    unsafe { Box::from_raw(handle.cast::<Core>()) }.stop();
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_network_changed(handle: *mut c_void, dns: *const c_char) {
    if handle.is_null() {
        return;
    }
    unsafe { &*handle.cast::<Core>() }.network_changed(&s(dns));
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_reconfigure(
    handle: *mut c_void,
    config: *const c_char,
    profile: *const c_char,
    hosts: *const c_char,
    geo_dir: *const c_char,
    options: *const c_char,
    err: *mut *mut c_char,
) -> i32 {
    if handle.is_null() {
        set_err(err, "core is not running");
        return 0;
    }
    let core = unsafe { &*handle.cast::<Core>() };
    let r = app::prepare(&s(config), &s(profile), &s(hosts), &s(geo_dir), &s(options), &core.system_dns).and_then(|p| core.reconfigure(p));
    match r {
        Ok(()) => 1,
        Err(e) => {
            set_err(err, &e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_resolver(handle: *mut c_void) -> *mut c_void {
    if handle.is_null() {
        return std::ptr::null_mut();
    }
    let core = unsafe { &*handle.cast::<Core>() };
    Box::into_raw(Box::new(core.resolver.clone())).cast()
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_resolver_free(resolver: *mut c_void) {
    if !resolver.is_null() {
        drop(unsafe { Box::from_raw(resolver.cast::<Resolver>()) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_resolver_resolve(resolver: *mut c_void, name: *const c_char) -> *mut c_char {
    if resolver.is_null() {
        return std::ptr::null_mut();
    }
    let resolver = unsafe { &*resolver.cast::<Resolver>() };
    resolver.resolve(s(name)).map_or(std::ptr::null_mut(), |ip| out(ip.to_string()))
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_add_hosts(hosts: *const c_char) {
    rv_net::add_hosts(app::parse_hosts(&s(hosts)));
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_flush_log() {
    journal::flush();
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_describe(text: *const c_char, err: *mut *mut c_char) -> *mut c_char {
    reply(rv_core::describe::describe(&s(text)).map(|v| v.to_string()).map_err(|e| e.to_string()), err)
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn rv_ping(
    config: *const c_char,
    remarks: *const c_char,
    mode: i32,
    parallel: i32,
    timeout_ms: i32,
    ping_url: *const c_char,
    tune: *const c_char,
    cb: Option<PingCb>,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> *mut c_char {
    init_log();
    let opts = rv_core::ping::Opts::for_batch(parallel.max(0) as usize, timeout_ms.max(0) as u64, &s(ping_url));
    let r = app::ping(0, &s(config), &s(remarks), &s(tune), mode, opts, None, |name, ms, e| {
        let Some(cb) = cb else { return };
        let n = out(name);
        let e = e.map_or(std::ptr::null_mut(), out);
        cb(ctx, n, ms, e);
        rv_free(n);
        rv_free(e);
    });
    reply(r, err)
}

static SPEEDTEST_CANCEL: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
pub extern "C" fn rv_speedtest_cancel() {
    SPEEDTEST_CANCEL.store(true, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn rv_speedtest(
    config: *const c_char,
    remarks: *const c_char,
    tune: *const c_char,
    progress: Option<ProgressCb>,
    server: Option<ServerCb>,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> *mut c_char {
    init_log();
    SPEEDTEST_CANCEL.store(false, Ordering::Relaxed);
    let r = app::speedtest(
        &s(config),
        &s(remarks),
        &s(tune),
        None,
        &SPEEDTEST_CANCEL,
        |phase, v, f| {
            if let Some(cb) = progress {
                cb(ctx, phase as i32, v, f);
            }
        },
        |json| {
            if let Some(cb) = server {
                let json = out(json);
                cb(ctx, json);
                rv_free(json);
            }
        },
    );
    reply(r, err)
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_bootstrap_hosts(names: *const c_char, mode: *const c_char, err: *mut *mut c_char) -> *mut c_char {
    reply(app::bootstrap_hosts(&s(names), &s(mode), None), err)
}

#[unsafe(no_mangle)]
pub extern "C" fn rv_share_link(config: *const c_char, remarks: *const c_char) -> *mut c_char {
    let Ok(all) = rv_config::parse_subscription(&s(config)) else { return std::ptr::null_mut() };
    let name = s(remarks);
    rv_config::find_profile(&all, &name)
        .and_then(|p| p.main_outbound().and_then(|o| rv_core::link::share_link(o, &p.remarks)))
        .map_or(std::ptr::null_mut(), out)
}
