pub mod rules;

#[cfg(target_os = "macos")]
pub mod net;
#[cfg(target_os = "macos")]
pub mod store;
#[cfg(target_os = "macos")]
pub mod wire;

pub const LABEL: &str = "dev.yzewe.rynet.helper";
pub const SOCKET: &str = "/var/run/dev.yzewe.rynet.1.sock";
pub const STATE: &str = "/var/run/dev.yzewe.rynet.state";
pub const TOOLS: &str = "/Library/PrivilegedHelperTools";
pub const HELPER: &str = "/Library/PrivilegedHelperTools/dev.yzewe.rynet.helper";
pub const RUNNER: &str = "/Library/PrivilegedHelperTools/dev.yzewe.rynet.run";
pub const DAEMON: &str = "/Library/LaunchDaemons/dev.yzewe.rynet.helper.plist";

pub const V4: ([u8; 4], [u8; 4]) = ([172, 19, 0, 1], [172, 19, 0, 2]);
pub const V6: ([u16; 8], [u16; 8]) = ([0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 1], [0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 2]);

#[cfg(target_os = "macos")]
pub fn installed() -> bool {
    std::path::Path::new(SOCKET).exists() && std::path::Path::new(RUNNER).exists()
}

#[cfg(target_os = "macos")]
pub fn remove() -> std::io::Result<()> {
    let s = std::os::unix::net::UnixStream::connect(SOCKET)?;
    wire::send(&s, &serde_json::json!({ "op": "remove" }), None)?;
    wire::receive(&s)?;
    for _ in 0..100 {
        if !installed() && !std::path::Path::new(HELPER).exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(std::io::ErrorKind::TimedOut.into())
}

#[cfg(target_os = "macos")]
pub fn grouped() -> bool {
    unsafe { libc::getegid() == rules::GROUP }
}

#[cfg(target_os = "macos")]
pub fn enter() {
    use std::os::unix::process::CommandExt;
    const TRIED: &str = "RYNET_GROUP";
    if !installed() || grouped() || std::env::var_os(TRIED).is_some() {
        return;
    }
    if let Ok(me) = std::env::current_exe() {
        let _ = std::process::Command::new(RUNNER).arg(me).args(std::env::args_os().skip(1)).env(TRIED, "1").exec();
    }
}
