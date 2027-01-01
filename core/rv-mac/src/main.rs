#[cfg(target_os = "macos")]
mod daemon;
#[cfg(target_os = "macos")]
mod setup;

#[cfg(target_os = "macos")]
fn main() {
    use std::os::unix::process::CommandExt;
    let mut args = std::env::args_os().skip(1);
    if std::env::current_exe().is_ok_and(|p| p.ends_with(rv_mac::RUNNER)) {
        if let Some(program) = args.next() {
            eprintln!("{}", std::process::Command::new(program).args(args).exec());
        }
        std::process::exit(127);
    }
    let args: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["daemon", app, uid] => daemon::run(app, uid.parse().unwrap_or(0)),
        ["install", app, uid] => uid.parse().map_err(|_| "uid".to_string()).and_then(|uid| setup::install(app, uid)),
        ["remove"] => {
            setup::remove();
            Ok(())
        }
        _ => Err("rynet-helper install <app> <uid> | remove".into()),
    };
    if let Err(e) = r {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {}
