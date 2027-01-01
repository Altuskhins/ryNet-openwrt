use std::ffi::{CStr, c_char, c_void};
use std::net::IpAddr;

type Ref = *const c_void;

const UTF8: u32 = 0x0800_0100;
pub const SERVICE: &str = "dev.yzewe.rynet";

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFRelease(v: Ref);
    fn CFGetTypeID(v: Ref) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFStringCreateWithBytes(alloc: Ref, bytes: *const u8, len: isize, encoding: u32, external: u8) -> Ref;
    fn CFStringGetCString(s: Ref, to: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFArrayCreate(alloc: Ref, values: *const Ref, n: isize, callbacks: *const c_void) -> Ref;
    fn CFArrayGetCount(a: Ref) -> isize;
    fn CFArrayGetValueAtIndex(a: Ref, i: isize) -> Ref;
    fn CFDictionaryCreate(alloc: Ref, keys: *const Ref, values: *const Ref, n: isize, k: *const c_void, v: *const c_void) -> Ref;
    fn CFDictionaryGetValue(d: Ref, key: Ref) -> Ref;
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(alloc: Ref, name: Ref, callback: Ref, context: Ref) -> Ref;
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCDynamicStoreCopyKeyList(store: Ref, pattern: Ref) -> Ref;
    fn SCDynamicStoreAddTemporaryValue(store: Ref, key: Ref, value: Ref) -> u8;
    fn SCDynamicStoreRemoveValue(store: Ref, key: Ref) -> u8;
}

struct Own(Ref);

impl Drop for Own {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

pub enum Item<'a> {
    Text(&'a str),
    List(&'a [&'a str]),
}

fn text(s: &str) -> Own {
    Own(unsafe { CFStringCreateWithBytes(std::ptr::null(), s.as_ptr(), s.len() as isize, UTF8, 0) })
}

fn made(item: &Item) -> Own {
    match item {
        Item::Text(s) => text(s),
        Item::List(l) => {
            let own: Vec<Own> = l.iter().map(|s| text(s)).collect();
            let refs: Vec<Ref> = own.iter().map(|o| o.0).collect();
            Own(unsafe { CFArrayCreate(std::ptr::null(), refs.as_ptr(), refs.len() as isize, &raw const kCFTypeArrayCallBacks) })
        }
    }
}

fn string(v: Ref) -> Option<String> {
    if v.is_null() || unsafe { CFGetTypeID(v) != CFStringGetTypeID() } {
        return None;
    }
    let mut buf = [0 as c_char; 512];
    let ok = unsafe { CFStringGetCString(v, buf.as_mut_ptr(), buf.len() as isize, UTF8) };
    (ok != 0).then(|| unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned())
}

fn strings(v: Ref) -> Vec<String> {
    if v.is_null() || unsafe { CFGetTypeID(v) != CFArrayGetTypeID() } {
        return Vec::new();
    }
    (0..unsafe { CFArrayGetCount(v) }).filter_map(|i| string(unsafe { CFArrayGetValueAtIndex(v, i) })).collect()
}

pub struct Dict(Own);

impl Dict {
    fn at(&self, key: &str) -> Ref {
        unsafe { CFDictionaryGetValue(self.0.0, text(key).0) }
    }

    pub fn text(&self, key: &str) -> Option<String> {
        string(self.at(key))
    }

    pub fn list(&self, key: &str) -> Vec<String> {
        strings(self.at(key))
    }
}

pub struct Store(Own);

unsafe impl Send for Store {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uplink {
    pub service: String,
    pub iface: String,
    pub gateway: IpAddr,
    pub addresses: Vec<IpAddr>,
}

impl Store {
    pub fn open() -> Option<Self> {
        let s = unsafe { SCDynamicStoreCreate(std::ptr::null(), text(SERVICE).0, std::ptr::null(), std::ptr::null()) };
        (!s.is_null()).then_some(Self(Own(s)))
    }

    pub fn get(&self, key: &str) -> Option<Dict> {
        let v = Own(unsafe { SCDynamicStoreCopyValue(self.0.0, text(key).0) });
        (!v.0.is_null() && unsafe { CFGetTypeID(v.0) == CFDictionaryGetTypeID() }).then_some(Dict(v))
    }

    fn keys(&self, pattern: &str) -> Vec<String> {
        strings(Own(unsafe { SCDynamicStoreCopyKeyList(self.0.0, text(pattern).0) }).0)
    }

    pub fn lend(&self, key: &str, items: &[(&str, Item)]) -> bool {
        let keys: Vec<Own> = items.iter().map(|i| text(i.0)).collect();
        let values: Vec<Own> = items.iter().map(|i| made(&i.1)).collect();
        let (k, v): (Vec<Ref>, Vec<Ref>) = keys.iter().zip(&values).map(|(k, v)| (k.0, v.0)).unzip();
        let key = text(key);
        unsafe {
            let (kc, vc) = (&raw const kCFTypeDictionaryKeyCallBacks, &raw const kCFTypeDictionaryValueCallBacks);
            let d = Own(CFDictionaryCreate(std::ptr::null(), k.as_ptr(), v.as_ptr(), k.len() as isize, kc, vc));
            SCDynamicStoreRemoveValue(self.0.0, key.0);
            SCDynamicStoreAddTemporaryValue(self.0.0, key.0, d.0) != 0
        }
    }

    pub fn drop_key(&self, key: &str) {
        unsafe { SCDynamicStoreRemoveValue(self.0.0, text(key).0) };
    }

    pub fn uplink(&self, v6: bool) -> Option<Uplink> {
        let family = if v6 { "IPv6" } else { "IPv4" };
        let order = self.get("Setup:/Network/Global/IPv4").map(|d| d.list("ServiceOrder")).unwrap_or_default();
        let mut all: Vec<String> = self
            .keys(&format!("State:/Network/Service/[^/]+/{family}"))
            .iter()
            .filter_map(|k| k.split('/').nth(3).map(str::to_string))
            .filter(|s| s != SERVICE)
            .collect();
        all.sort_by_key(|s| order.iter().position(|o| o == s).unwrap_or(usize::MAX));
        all.into_iter().find_map(|service| {
            let d = self.get(&format!("State:/Network/Service/{service}/{family}"))?;
            Some(Uplink {
                iface: d.text("InterfaceName")?,
                gateway: d.text("Router")?.split('%').next()?.parse().ok()?,
                addresses: d.list("Addresses").iter().filter_map(|a| a.parse().ok()).collect(),
                service,
            })
        })
    }

    pub fn dns(&self) -> (Vec<IpAddr>, Vec<String>) {
        let services: Vec<String> = [false, true].into_iter().filter_map(|v6| self.uplink(v6)).map(|u| u.service).collect();
        let (mut servers, mut domains) = (Vec::new(), Vec::new());
        for s in services {
            for place in ["Setup", "State"] {
                let Some(d) = self.get(&format!("{place}:/Network/Service/{s}/DNS")) else { continue };
                for a in d.list("ServerAddresses").iter().filter_map(|a| a.split('%').next()?.parse::<IpAddr>().ok()) {
                    if !servers.contains(&a) {
                        servers.push(a);
                    }
                }
                for n in d.list("SearchDomains").into_iter().chain(d.text("DomainName")) {
                    let n = n.trim_matches('.').to_ascii_lowercase();
                    if !n.is_empty() && !domains.contains(&n) {
                        domains.push(n);
                    }
                }
                if !servers.is_empty() {
                    break;
                }
            }
        }
        (servers, domains)
    }
}
