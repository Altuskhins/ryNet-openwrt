use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
static BASE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(u32::from_be_bytes([198, 19, 0, 0]));

fn base() -> u32 {
    BASE.load(std::sync::atomic::Ordering::Relaxed)
}
pub fn set_base(net: Ipv4Addr) -> bool {
    let o = net.octets();
    if o[0] != 198 || o[1] & 0xfe != 18 {
        return false;
    }
    BASE.store(u32::from_be_bytes([o[0], o[1], 0, 0]), std::sync::atomic::Ordering::Relaxed);
    true
}
const SIZE: u32 = 1 << 16;
pub const TTL: u32 = 10;
#[derive(Clone, Copy, Default)]
struct Slot {
    start: u32,
    len: u16,
    hash: u64,
}
const ARENA: usize = 4 << 20;

struct Pool {
    next: u32,
    slots: Vec<Slot>,
    arena: Vec<u8>,
    head: usize,
    index: HashMap<u64, u32>,
    file: Option<std::fs::File>,
    path: Option<std::path::PathBuf>,
    lines: usize,
}

fn hash(name: &[u8]) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(name)
}

impl Pool {
    fn new() -> Self {
        Pool { next: 1, slots: Vec::new(), arena: Vec::new(), head: 0, index: HashMap::new(), file: None, path: None, lines: 0 }
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    fn name(&self, off: u32) -> Option<&str> {
        let s = self.slots.get(off as usize).filter(|s| s.len > 0)?;
        let b = self.arena.get(s.start as usize..s.start as usize + s.len as usize)?;
        if hash(b) != s.hash {
            return None;
        }
        std::str::from_utf8(b).ok()
    }

    fn find(&self, name: &str) -> Option<u32> {
        let off = *self.index.get(&hash(name.as_bytes()))?;
        (self.name(off) == Some(name)).then_some(off)
    }

    fn journal_limit(&self) -> usize {
        JOURNAL_MAX.max(2 * self.len())
    }

    fn compact(&mut self) {
        use std::io::Write;
        let Some(path) = self.path.clone() else { return };
        let mut buf = String::new();
        for k in 0..SIZE {
            let off = (self.next + k) % SIZE;
            if let Some(name) = self.name(off) {
                buf.push_str(&format!("{off} {name}\n"));
            }
        }
        let tmp = path.with_extension("tmp");
        let written = std::fs::File::create(&tmp)
            .and_then(|mut f| f.write_all(buf.as_bytes()).and_then(|_| f.sync_data()))
            .and_then(|_| std::fs::rename(&tmp, &path));
        match written {
            Ok(()) => self.lines = self.len(),
            Err(e) => {
                tracing::warn!("fakedns journal: {e}");
                let _ = std::fs::remove_file(&tmp);
            }
        }
        self.file = std::fs::OpenOptions::new().create(true).append(true).open(&path).ok();
    }

    fn put(&mut self, off: u32, name: &str) {
        if self.slots.is_empty() {
            self.slots = vec![Slot::default(); SIZE as usize];
        }
        let old = self.slots[off as usize];
        if old.len > 0 && self.index.get(&old.hash) == Some(&off) {
            self.index.remove(&old.hash);
        }
        self.slots[off as usize] = Slot::default();
        let b = name.as_bytes();
        if b.is_empty() || b.len() > u16::MAX as usize {
            return;
        }
        if self.head + b.len() > ARENA {
            self.head = 0;
        }
        let end = self.head + b.len();
        if self.arena.len() < end {
            if self.arena.capacity() == 0 {
                self.arena.reserve_exact(ARENA);
            }
            self.arena.resize(end, 0);
        }
        self.arena[self.head..end].copy_from_slice(b);
        let h = hash(b);
        self.slots[off as usize] = Slot { start: self.head as u32, len: b.len() as u16, hash: h };
        self.index.insert(h, off);
        self.head = end;
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn recycles_offsets_and_survives_an_arena_wrap() {
        let mut p = Pool::new();
        p.put(1, "a.test");
        p.put(2, "b.test");
        assert_eq!(p.find("a.test"), Some(1));
        assert_eq!(p.name(2), Some("b.test"));
        p.put(1, "c.test");
        assert_eq!(p.find("a.test"), None);
        assert_eq!(p.find("c.test"), Some(1));
        assert_eq!(p.len(), 2);
        let long = "x".repeat(60000);
        for k in 3..200 {
            p.put(k, &format!("{k}{long}"));
        }
        assert_eq!(p.name(2), None, "the arena wrapped over it");
        assert_eq!(p.find("b.test"), None);
        assert_eq!(p.find(&format!("199{long}")), Some(199));
        assert!(p.len() <= 200 && p.arena.len() <= ARENA);
    }
}

static POOL: Mutex<Option<Pool>> = Mutex::new(None);

const JOURNAL_MAX: usize = 4096;

pub fn persist(path: &std::path::Path) {
    use std::io::BufRead;
    let mut g = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let p = g.get_or_insert_with(Pool::new);
    if p.len() == 0
        && let Ok(f) = std::fs::File::open(path)
    {
        let mut lines = 0;
        for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
            lines += 1;
            let Some((off, name)) = line.split_once(' ') else { continue };
            let Ok(off) = off.parse::<u32>() else { continue };
            if off == 0 || off >= SIZE - 1 || name.is_empty() {
                continue;
            }
            p.put(off, name);
            p.next = if off + 1 >= SIZE - 1 { 1 } else { off + 1 };
        }
        p.lines = lines;
    }
    p.path = Some(path.to_path_buf());
    if p.lines > p.journal_limit() {
        p.compact();
    } else {
        p.file = std::fs::OpenOptions::new().create(true).append(true).open(path).ok();
    }
}
pub fn valid(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|l| (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'))
}
pub fn overlaps(ip: IpAddr, len: u8) -> bool {
    let IpAddr::V4(a) = ip else { return false };
    let m = u32::MAX.checked_shl(32 - u32::from(len.min(16))).unwrap_or(0);
    u32::from(a) & m == base() & m
}

pub fn is_fake(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(a) if u32::from(a) >> 16 == base() >> 16)
}

pub fn ip_for(name: &str) -> Ipv4Addr {
    let mut g = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let p = g.get_or_insert_with(Pool::new);
    if let Some(off) = p.find(name) {
        return Ipv4Addr::from(base() + off);
    }
    let off = p.next;
    p.next = if p.next + 1 >= SIZE - 1 { 1 } else { p.next + 1 };
    p.put(off, name);
    if let Some(f) = p.file.as_mut()
        && valid(name)
    {
        use std::io::Write;
        let _ = writeln!(f, "{off} {name}");
        p.lines += 1;
        if p.lines > 4 * p.journal_limit() {
            p.compact();
        }
    }
    Ipv4Addr::from(base() + off)
}

pub fn name_for(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(a) = ip else { return None };
    let off = u32::from(a).checked_sub(base())?;
    POOL.lock().unwrap_or_else(|e| e.into_inner()).as_ref()?.name(off).map(str::to_owned)
}
