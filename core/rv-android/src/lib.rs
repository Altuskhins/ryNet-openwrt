mod journal;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use jni::JNIEnv;
use jni::objects::{GlobalRef, JClass, JObject, JString};
use jni::sys::{jint, jlong, jstring};
use rv_host::app::{self, Prepared, Resolver};
use serde_json::{Value, json};

struct Core {
    app: app::Core,
    tid: i32,
    keep_owner: u64,
}

struct Request {
    config: String,
    profile: String,
    hosts: String,
    geo_dir: String,
    options: String,
}

impl Request {
    fn read(env: &mut JNIEnv, args: [&JString; 5]) -> Self {
        let [config, profile, hosts, geo_dir, options] = args.map(|a| jstr(env, a));
        Self { config, profile, hosts, geo_dir, options }
    }

    fn prepare(&self, env: &mut JNIEnv, service: &JObject, system_dns: &rv_core::engine::SystemDns) -> Result<Prepared, String> {
        let mut p = app::prepare(&config_file(&self.config)?, &self.profile, &self.hosts, &self.geo_dir, &self.options, system_dns)?;
        p.opts.owner = make_owner(env, service).ok();
        p.opts.on_failing = make_failing(env, service).ok();
        Ok(p)
    }
}

fn throw(env: &mut JNIEnv, msg: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", msg);
}

fn reply(env: &mut JNIEnv, r: Result<String, String>) -> jstring {
    match r {
        Ok(s) => env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => {
            throw(env, &e);
            std::ptr::null_mut()
        }
    }
}

fn clear_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn globals(env: &mut JNIEnv, service: &JObject) -> Result<(jni::JavaVM, GlobalRef), String> {
    Ok((env.get_java_vm().map_err(|e| e.to_string())?, env.new_global_ref(service).map_err(|e| e.to_string())?))
}

fn start(env: &mut JNIEnv, service: &JObject, fd: jint, mtu: jint, req: &Request) -> Result<Box<Core>, String> {
    let keep_owner = make_keepalive(env, service).map(rv_stats::own_keepalive).unwrap_or(0);
    match start_app(env, service, fd, mtu, req) {
        Ok((app, tid)) => Ok(Box::new(Core { app, tid, keep_owner })),
        Err(e) => {
            rv_stats::release_keepalive(keep_owner);
            Err(e)
        }
    }
}

fn start_app(env: &mut JNIEnv, service: &JObject, fd: jint, mtu: jint, req: &Request) -> Result<(app::Core, i32), String> {
    let protect = make_protect(env, service)?;
    let (options, generation) = app::begin(&req.options)?;
    let prepared = req.prepare(env, service, &Default::default())?;
    let stack = match options["tcpStack"].as_str() {
        Some("system") => rv_tun::Stack::System,
        _ => rv_tun::Stack::User,
    };
    let proxy_port = options["proxyPort"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(10808);
    let (vm, svc) = globals(env, service)?;
    let jvm = env.get_java_vm().map_err(|e| e.to_string())?;
    let tid = Arc::new(AtomicI32::new(0));
    let core_tid = tid.clone();
    let platform = app::Platform {
        protect: Some(protect),
        runtime: rv_net::pace::attach,
        on_start: Box::new(move |local| {
            let _ = jvm.attach_current_thread_permanently();
            core_tid.store(unsafe { libc::gettid() }, Ordering::SeqCst);
            local.spawn_local(journal::sampler());
        }),
        on_exit: Box::new(move |why| {
            let Ok(mut env) = vm.attach_current_thread_permanently() else { return };
            if let Ok(why) = env.new_string(why) {
                let _ = env.call_method(&svc, "onCoreExit", "(ILjava/lang/String;)V", &[unsafe { libc::gettid() }.into(), (&why).into()]);
            }
            clear_exception(&mut env);
        }),
    };
    let tun = |network| rv_tun::Config {
        fd,
        mtu: mtu as usize,
        v4: Some(app::TUN_V4),
        v6: Some(("fdfe:dcba:9876::1".parse().unwrap(), "fdfe:dcba:9876::2".parse().unwrap())),
        network,
        stack,
        tso: true,
    };
    let core = app::Core::start(prepared, generation, proxy_port, tun, platform)?;
    Ok((core, tid.load(Ordering::SeqCst)))
}

fn make_protect(env: &mut JNIEnv, service: &JObject) -> Result<rv_net::Protect, String> {
    let (vm, svc) = globals(env, service)?;
    Ok(Arc::new(move |fd| {
        let mut env = vm.attach_current_thread_permanently().map_err(std::io::Error::other)?;
        let r = env.call_method(&svc, "protect", "(I)Z", &[fd.into()]).and_then(|v| v.z());
        clear_exception(&mut env);
        if r.map_err(std::io::Error::other)? { Ok(()) } else { Err(std::io::Error::other("VpnService.protect failed")) }
    }))
}

fn call_service(vm: &jni::JavaVM, svc: &GlobalRef, name: &str, sig: &str, args: &[jni::objects::JValue]) {
    let mut env = match vm.attach_current_thread_permanently() {
        Ok(env) => env,
        Err(e) => {
            tracing::warn!(target: "rv::core", "jni {name}: attach: {e}");
            return;
        }
    };
    let r = env.call_method(svc, name, sig, args);
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
    if let Err(e) = r {
        tracing::warn!(target: "rv::core", "jni {name}{sig}: {e}");
    }
}

fn make_failing(env: &mut JNIEnv, service: &JObject) -> Result<rv_core::engine::Failing, String> {
    let (vm, svc) = globals(env, service)?;
    Ok(Arc::new(move |failing| call_service(&vm, &svc, if failing { "onServerFailing" } else { "onServerBack" }, "()V", &[])))
}

fn make_keepalive(env: &mut JNIEnv, service: &JObject) -> Result<Arc<dyn Fn(bool) + Send + Sync>, String> {
    let (vm, svc) = globals(env, service)?;
    Ok(Arc::new(move |on| call_service(&vm, &svc, "onKeepAlive", "(Z)V", &[on.into()])))
}

fn make_owner(env: &mut JNIEnv, service: &JObject) -> Result<rv_core::engine::Owner, String> {
    let (vm, svc) = globals(env, service)?;
    Ok(Arc::new(move |tcp, src, dst| {
        let mut env = vm.attach_current_thread_permanently().ok()?;
        let s = env.new_string(src.ip().to_string()).ok()?;
        let d = env.new_string(dst.ip().to_string()).ok()?;
        let r = env
            .call_method(
                &svc,
                "ownerPackage",
                "(ZLjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;",
                &[tcp.into(), (&s).into(), (src.port() as i32).into(), (&d).into(), (dst.port() as i32).into()],
            )
            .and_then(|v| v.l());
        clear_exception(&mut env);
        let _ = env.delete_local_ref(s);
        let _ = env.delete_local_ref(d);
        let obj = r.ok()?;
        if obj.is_null() {
            return None;
        }
        let js = jni::objects::JString::from(obj);
        let out: Option<String> = env.get_string(&js).ok().map(Into::into);
        let _ = env.delete_local_ref(js);
        out
    }))
}

fn protect_for(env: &mut JNIEnv, service: &JObject) -> Result<Option<rv_net::Protect>, String> {
    if service.is_null() { Ok(None) } else { make_protect(env, service).map(Some) }
}

fn timeout(ms: jint, default: u64) -> std::time::Duration {
    std::time::Duration::from_millis(if ms > 0 { ms as u64 } else { default })
}

fn countries(
    env: &mut JNIEnv,
    service: &JObject,
    config: &str,
    remarks: &str,
    parallel: jint,
    timeout_ms: jint,
    tune: &str,
) -> Result<String, String> {
    let wanted: Vec<String> = serde_json::from_str(remarks).map_err(|e| e.to_string())?;
    let (all, tune) = app::dial_profiles(config, tune)?;
    let profiles: Vec<rv_config::Profile> =
        wanted.iter().filter_map(|r| rv_config::find_profile(&all, r)).filter_map(|mut p| tune.apply(&mut p).ok().map(|()| p)).collect();
    let names: Vec<String> = profiles.iter().map(|p| p.remarks.clone()).collect();
    let protect = protect_for(env, service)?;
    let cancel = app::ping_cancel(0);
    let since = cancel.ticket();
    let res = app::block_on(async {
        tokio::select! {
            out = rv_core::ping::countries(profiles, protect, parallel.max(0) as usize, timeout(timeout_ms, 5000)) => out,
            () = cancel.cancelled(since) => Vec::new(),
        }
    })?;
    let map: serde_json::Map<String, Value> = names.into_iter().zip(res).filter_map(|(n, c)| Some((n, json!(c?)))).collect();
    Ok(Value::Object(map).to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_countries<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    service: JObject<'l>,
    config: JString<'l>,
    remarks: JString<'l>,
    parallel: jint,
    timeout_ms: jint,
    tune: JString<'l>,
) -> jstring {
    journal::init();
    let config = jstr(&mut env, &config);
    let remarks = jstr(&mut env, &remarks);
    let tune = jstr(&mut env, &tune);
    let r = config_file(&config).and_then(|c| countries(&mut env, &service, &c, &remarks, parallel, timeout_ms, &tune));
    purge();
    reply(&mut env, r)
}

fn services(env: &mut JNIEnv, service: &JObject, config: &str, remarks: &str, timeout_ms: jint, tune: &str) -> Result<String, String> {
    let list = rv_core::services::Service::list(&serde_json::from_str(tune).unwrap_or_default());
    let (all, tune) = app::dial_profiles(config, tune)?;
    let mut profile = rv_config::find_profile(&all, remarks).ok_or("server not found")?;
    tune.apply(&mut profile)?;
    let protect = protect_for(env, service)?;
    let res = app::block_on(rv_core::services::services(&profile, protect, timeout(timeout_ms, 10000), &list))?;
    let map: serde_json::Map<String, Value> = res.into_iter().map(|(k, a)| (k, json!(a.name()))).collect();
    Ok(Value::Object(map).to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_services<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    service: JObject<'l>,
    config: JString<'l>,
    remarks: JString<'l>,
    timeout_ms: jint,
    tune: JString<'l>,
) -> jstring {
    journal::init();
    let config = jstr(&mut env, &config);
    let remarks = jstr(&mut env, &remarks);
    let tune = jstr(&mut env, &tune);
    let r = config_file(&config).and_then(|c| services(&mut env, &service, &c, &remarks, timeout_ms, &tune));
    purge();
    reply(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_details<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    config: JString<'l>,
    remarks: JString<'l>,
) -> jstring {
    let config = jstr(&mut env, &config);
    let remarks = jstr(&mut env, &remarks);
    let r = config_file(&config).and_then(|c| rv_core::describe::details(&c, &remarks)).map(|v| v.to_string());
    purge();
    reply(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_rawProfile<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    config: JString<'l>,
    remarks: JString<'l>,
) -> jstring {
    let config = jstr(&mut env, &config);
    let remarks = (!remarks.is_null()).then(|| jstr(&mut env, &remarks));
    let found = config_file(&config).ok().and_then(|c| rv_config::raw_profile(&c, remarks.as_deref()));
    purge();
    found.map_or(std::ptr::null_mut(), |v| reply(&mut env, Ok(v.to_string())))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_importRules<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    text: JString<'l>,
) -> jstring {
    let text = jstr(&mut env, &text);
    let r = rv_core::happ::import_rules(&text).map(|(rules, skipped)| json!({ "rules": rules, "skipped": skipped }).to_string());
    reply(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_describe<'l>(mut env: JNIEnv<'l>, _cls: JClass<'l>, text: JString<'l>) -> jstring {
    let text = jstr(&mut env, &text);
    described(&mut env, Ok(text))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_describeFile<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    path: JString<'l>,
) -> jstring {
    let path = jstr(&mut env, &path);
    described(&mut env, config_file(&path))
}

fn described(env: &mut JNIEnv, text: Result<String, String>) -> jstring {
    let r = text.and_then(|t| rv_core::describe::describe(&t).map(|v| v.to_string()).map_err(|e| e.to_string()));
    purge();
    reply(env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_plugins<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    op: JString<'l>,
    arg: JString<'l>,
    bytes: jni::objects::JByteArray<'l>,
) -> jstring {
    let op = jstr(&mut env, &op);
    let arg: Value = serde_json::from_str(&jstr(&mut env, &arg)).unwrap_or_default();
    let bytes = if bytes.is_null() { None } else { env.convert_byte_array(&bytes).ok() };
    reply(&mut env, rv_core::plugin::call(&op, &arg, bytes.as_deref()).map(|v| v.to_string()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_geo<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    dir: JString<'l>,
    op: JString<'l>,
    arg: JString<'l>,
) -> jstring {
    let (dir, op) = (jstr(&mut env, &dir), jstr(&mut env, &op));
    let arg: Value = serde_json::from_str(&jstr(&mut env, &arg)).unwrap_or_default();
    let r = rv_core::geodat::call(std::path::Path::new(&dir), &op, &arg).map(|v| v.to_string());
    purge();
    reply(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_smartRules<'l>(mut env: JNIEnv<'l>, _cls: JClass<'l>) -> jstring {
    reply(&mut env, Ok(rv_core::engine::smart_rules_json().to_string()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_traffic<'l>(mut env: JNIEnv<'l>, _cls: JClass<'l>) -> jstring {
    reply(&mut env, Ok(rv_core::traffic::snapshot().to_string()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_ping<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    scope: jint,
    service: JObject<'l>,
    config: JString<'l>,
    remarks: JString<'l>,
    mode: jint,
    parallel: jint,
    timeout_ms: jint,
    sink: JObject<'l>,
    ping_url: JString<'l>,
    tune: JString<'l>,
) -> jstring {
    journal::init();
    let config = jstr(&mut env, &config);
    let remarks = jstr(&mut env, &remarks);
    let ping_url = jstr(&mut env, &ping_url);
    let tune = jstr(&mut env, &tune);
    let opts = rv_core::ping::Opts::for_batch(parallel.max(0) as usize, timeout_ms.max(0) as u64, &ping_url);
    let r = protect_for(&mut env, &service).and_then(|protect| {
        app::ping(scope, &config_file(&config)?, &remarks, &tune, mode, opts, protect, |name, ms, err| {
            if sink.is_null() {
                return;
            }
            let Ok(name) = env.new_string(name) else { return };
            let err = match err.map(|e| env.new_string(e)) {
                Some(Ok(s)) => JObject::from(s),
                _ => JObject::null(),
            };
            let _ =
                env.call_method(&sink, "result", "(Ljava/lang/String;ILjava/lang/String;)V", &[(&name).into(), ms.into(), (&err).into()]);
            clear_exception(&mut env);
            let _ = env.delete_local_ref(name);
            let _ = env.delete_local_ref(err);
        })
    });
    purge();
    reply(&mut env, r)
}

static SPEEDTEST_CANCEL: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_speedtest<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    service: JObject<'l>,
    config: JString<'l>,
    remarks: JString<'l>,
    tune: JString<'l>,
    sink: JObject<'l>,
) -> jstring {
    journal::init();
    let config = jstr(&mut env, &config);
    let remarks = jstr(&mut env, &remarks);
    let tune = jstr(&mut env, &tune);
    let r = config_file(&config).and_then(|c| speedtest(&mut env, &service, &c, &remarks, &tune, &sink));
    reply(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_pingCancel(_env: JNIEnv, _cls: JClass, scope: jint) {
    app::ping_cancel(scope).cancel();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_speedtestCancel(_env: JNIEnv, _cls: JClass) {
    SPEEDTEST_CANCEL.store(true, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_speedtestReset(_env: JNIEnv, _cls: JClass) {
    SPEEDTEST_CANCEL.store(false, Ordering::Relaxed);
}

fn speedtest(env: &mut JNIEnv, service: &JObject, config: &str, remarks: &str, tune: &str, sink: &JObject) -> Result<String, String> {
    let protect = protect_for(env, service)?;
    let env = std::cell::RefCell::new(env);
    let call = |method: &str, sig: &str, args: &[jni::objects::JValue]| {
        let mut env = env.borrow_mut();
        let _ = env.call_method(sink, method, sig, args);
        clear_exception(&mut env);
    };
    app::speedtest(
        config,
        remarks,
        tune,
        protect,
        &SPEEDTEST_CANCEL,
        |phase, v, f| call("progress", "(IDD)V", &[(phase as i32).into(), v.into(), f.into()]),
        |json| {
            let Ok(js) = env.borrow_mut().new_string(json) else { return };
            call("server", "(Ljava/lang/String;)V", &[(&js).into()]);
            let _ = env.borrow_mut().delete_local_ref(js);
        },
    )
}

fn purge() {
    #[cfg(target_os = "android")]
    {
        static MALLOPT: std::sync::OnceLock<Option<unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int>> =
            std::sync::OnceLock::new();
        let f = MALLOPT.get_or_init(|| {
            let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"mallopt".as_ptr()) };
            (!p.is_null()).then(|| unsafe {
                std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int>(p)
            })
        });
        const M_PURGE: libc::c_int = -101;
        if let Some(f) = f {
            unsafe { f(M_PURGE, 0) };
        }
    }
}

fn config_file(path: &str) -> Result<String, String> {
    rv_config::read_file(path).map_err(|e| e.to_string())
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_start<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    service: JObject<'l>,
    fd: jint,
    config: JString<'l>,
    profile: JString<'l>,
    hosts: JString<'l>,
    mtu: jint,
    geo_dir: JString<'l>,
    options: JString<'l>,
) -> jlong {
    journal::init();
    let req = Request::read(&mut env, [&config, &profile, &hosts, &geo_dir, &options]);
    let r = start(&mut env, &service, fd, mtu, &req);
    drop(req);
    purge();
    match r {
        Ok(core) => Box::into_raw(core) as jlong,
        Err(e) => {
            throw(&mut env, &e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_setQuiet(_env: JNIEnv, _cls: JClass, quiet: jni::sys::jboolean) {
    let quiet = quiet != 0;
    if rv_core::engine::set_quiet(quiet) && !quiet {
        journal::wake_sampler();
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_setEnglish(_env: JNIEnv, _cls: JClass, en: jni::sys::jboolean) {
    rv_core::lang::set_english(en != 0);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_stop(_env: JNIEnv, _cls: JClass, handle: jlong) {
    if handle == 0 {
        return;
    }
    let core = unsafe { Box::from_raw(handle as *mut Core) };
    core.app.stop();
    rv_stats::release_keepalive(core.keep_owner);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_coreTid(_env: JNIEnv, _cls: JClass, handle: jlong) -> jint {
    if handle == 0 {
        return 0;
    }
    unsafe { &*(handle as *const Core) }.tid
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_networkChanged<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    handle: jlong,
    dns: JString<'l>,
    cut: jni::sys::jboolean,
) {
    if handle == 0 {
        return;
    }
    let core = unsafe { &*(handle as *const Core) };
    let dns = jstr(&mut env, &dns);
    if cut != 0 { core.app.network_changed(&dns) } else { core.app.dns_changed(&dns) }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_flushLog(_env: JNIEnv, _cls: JClass) {
    rv_host::journal::flush();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_setRoots<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    certs: jni::objects::JObjectArray<'l>,
) -> jint {
    journal::init();
    let n = env.get_array_length(&certs).unwrap_or(0);
    let mut ders = Vec::with_capacity(n.max(0) as usize);
    for i in 0..n {
        let Ok(obj) = env.get_object_array_element(&certs, i) else { break };
        let arr = jni::objects::JByteArray::from(obj);
        if let Ok(der) = env.convert_byte_array(&arr) {
            ders.push(der);
        }
        let _ = env.delete_local_ref(arr);
    }
    clear_exception(&mut env);
    let accepted = rv_tls::set_roots(&ders);
    tracing::info!(target: "rv::core", "CA roots from Android: {accepted} of {}", ders.len());
    accepted as jint
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_reconfigure<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    service: JObject<'l>,
    handle: jlong,
    config: JString<'l>,
    profile: JString<'l>,
    hosts: JString<'l>,
    geo_dir: JString<'l>,
    options: JString<'l>,
) {
    if handle == 0 {
        throw(&mut env, "core is not running");
        return;
    }
    let core = unsafe { &*(handle as *const Core) };
    let req = Request::read(&mut env, [&config, &profile, &hosts, &geo_dir, &options]);
    let r = req.prepare(&mut env, &service, &core.app.system_dns).and_then(|p| core.app.reconfigure(p));
    drop(req);
    purge();
    if let Err(e) = r {
        throw(&mut env, &e);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_resolver(_env: JNIEnv, _cls: JClass, handle: jlong) -> jlong {
    if handle == 0 {
        return 0;
    }
    let core = unsafe { &*(handle as *const Core) };
    Box::into_raw(Box::new(core.app.resolver.clone())) as jlong
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_resolve<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    resolver: jlong,
    name: JString<'l>,
) -> jstring {
    if resolver == 0 {
        return std::ptr::null_mut();
    }
    let resolver = unsafe { &*(resolver as *const Resolver) };
    let ip = resolver.resolve(jstr(&mut env, &name));
    match ip.map(|ip| env.new_string(ip.to_string())) {
        Some(Ok(s)) => s.into_raw(),
        _ => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_freeResolver(_env: JNIEnv, _cls: JClass, resolver: jlong) {
    if resolver != 0 {
        drop(unsafe { Box::from_raw(resolver as *mut Resolver) });
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_addHosts<'l>(mut env: JNIEnv<'l>, _cls: JClass<'l>, hosts: JString<'l>) {
    let hosts = jstr(&mut env, &hosts);
    rv_net::add_hosts(app::parse_hosts(&hosts));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_yzewe_rynet_core_Native_bootstrapHosts<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    service: JObject<'l>,
    names: JString<'l>,
    mode: JString<'l>,
) -> jstring {
    let names = jstr(&mut env, &names);
    let mode = jstr(&mut env, &mode);
    let r = protect_for(&mut env, &service).and_then(|protect| app::bootstrap_hosts(&names, &mode, protect));
    reply(&mut env, r)
}
