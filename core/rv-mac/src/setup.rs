use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rv_mac::rules::GROUP;
use rv_mac::{DAEMON, HELPER, LABEL, RUNNER, SOCKET, TOOLS};

use crate::daemon;

fn launchctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("/bin/launchctl").args(args).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(format!("launchctl {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim())) }
}

fn put(to: &str, bytes: &[u8], group: u32, mode: u32) -> io::Result<()> {
    let tmp = PathBuf::from(format!("{to}.new"));
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, bytes)?;
    chown(&tmp, Some(0), Some(group))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, to)
}

fn plist(app: &str, uid: u32) -> String {
    let app = app.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>AssociatedBundleIdentifiers</key>
	<string>dev.yzewe.rynet</string>
	<key>ProgramArguments</key>
	<array>
		<string>{HELPER}</string>
		<string>daemon</string>
		<string>{app}</string>
		<string>{uid}</string>
	</array>
	<key>Sockets</key>
	<dict>
		<key>Listener</key>
		<dict>
			<key>SockPathName</key>
			<string>{SOCKET}</string>
			<key>SockPathMode</key>
			<integer>384</integer>
			<key>SockPathOwner</key>
			<integer>{uid}</integer>
		</dict>
	</dict>
	<key>WatchPaths</key>
	<array>
		<string>{app}</string>
	</array>
	<key>ThrottleInterval</key>
	<integer>1</integer>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#
    )
}

fn unload() {
    if launchctl(&["bootout", &format!("system/{LABEL}")]).is_ok() {
        for _ in 0..50 {
            if launchctl(&["print", &format!("system/{LABEL}")]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub fn install(app: &str, uid: u32) -> Result<(), String> {
    if !Path::new(app).is_absolute() || !Path::new(app).is_dir() {
        return Err(app.into());
    }
    let me = std::env::current_exe().and_then(fs::read).map_err(|e| e.to_string())?;
    unload();
    daemon::clean();
    let files = || -> io::Result<()> {
        if !Path::new(TOOLS).exists() {
            fs::create_dir_all(TOOLS)?;
            fs::set_permissions(TOOLS, fs::Permissions::from_mode(0o1755))?;
        }
        put(HELPER, &me, 0, 0o544)?;
        put(RUNNER, &me, GROUP, 0o2755)?;
        put(DAEMON, plist(app, uid).as_bytes(), 0, 0o644)
    };
    files().map_err(|e| e.to_string())?;
    let _ = launchctl(&["enable", &format!("system/{LABEL}")]);
    let mut last = Ok(());
    for _ in 0..10 {
        last = launchctl(&["bootstrap", "system", DAEMON]);
        if last.is_ok() && Path::new(SOCKET).exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    last.and(Err(SOCKET.into()))
}

pub fn forget_start(uid: u32) {
    let home = unsafe {
        let who = libc::getpwuid(uid);
        if who.is_null() {
            return;
        }
        std::ffi::CStr::from_ptr((*who).pw_dir).to_string_lossy().into_owned()
    };
    let _ = fs::remove_file(format!("{home}/Library/LaunchAgents/dev.yzewe.rynet.plist"));
}

pub fn remove() {
    daemon::clean();
    for f in [DAEMON, RUNNER, HELPER, SOCKET] {
        let _ = fs::remove_file(f);
    }
    unload();
}
