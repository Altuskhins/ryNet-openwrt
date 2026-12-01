#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: Option<&'static str>,
    pub domain: Option<String>,
}

pub fn sniff(b: &[u8]) -> Sniffed {
    if let Some(d) = tls_sni(b) {
        return Sniffed { protocol: Some("tls"), domain: d };
    }
    if let Some(d) = http_host(b) {
        return Sniffed { protocol: Some("http"), domain: d };
    }
    if b.starts_with(b"\x13BitTorrent protocol") {
        return Sniffed { protocol: Some("bittorrent"), domain: None };
    }
    Sniffed::default()
}

pub fn need_more(b: &[u8]) -> bool {
    if b.len() >= 5 && b[0] == 0x16 && b[1] == 3 {
        let rec = u16::from_be_bytes([b[3], b[4]]) as usize;
        return rec <= 16384 && b.len() < 5 + rec;
    }
    const METHODS: [&[u8]; 4] = [b"GET ", b"POST ", b"HEAD ", b"PUT "];
    METHODS.iter().any(|m| b.starts_with(m)) && b.len() < 4096 && !b.windows(4).any(|w| w == b"\r\n\r\n")
}

fn tls_sni(b: &[u8]) -> Option<Option<String>> {
    if b.len() < 6 || b[0] != 0x16 || b[1] != 3 || b[5] != 1 {
        return None;
    }
    Some(client_hello_sni(b))
}

fn client_hello_sni(b: &[u8]) -> Option<String> {
    if b.len() < 5 + 4 {
        return None;
    }
    client_hello_body_sni(&b[5 + 4..])
}

fn client_hello_body_sni(mut r: &[u8]) -> Option<String> {
    let skip = |r: &mut &[u8], n: usize| -> Option<()> {
        if r.len() < n {
            return None;
        }
        *r = &r[n..];
        Some(())
    };
    let u8v = |r: &&[u8]| r.first().copied().map(usize::from);
    let u16v = |r: &&[u8]| (r.len() >= 2).then(|| u16::from_be_bytes([r[0], r[1]]) as usize);
    skip(&mut r, 2 + 32)?;
    let n = u8v(&r)?;
    skip(&mut r, 1 + n)?;
    let n = u16v(&r)?;
    skip(&mut r, 2 + n)?;
    let n = u8v(&r)?;
    skip(&mut r, 1 + n)?;
    let ext_len = u16v(&r)?;
    skip(&mut r, 2)?;
    let mut e = &r[..ext_len.min(r.len())];
    while e.len() >= 4 {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        e = &e[4..];
        if e.len() < l {
            break;
        }
        if t == 0 {
            let s = &e[..l];
            if s.len() >= 5 && s[2] == 0 {
                let nl = u16::from_be_bytes([s[3], s[4]]) as usize;
                if let Some(name) = s.get(5..5 + nl)
                    && let Ok(name) = std::str::from_utf8(name)
                    && valid_domain(name)
                {
                    return Some(name.to_ascii_lowercase());
                }
            }
            return None;
        }
        e = &e[l..];
    }
    None
}

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_V1_SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
const QUIC_V2_SALT: [u8; 20] = [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];

struct HkdfLen(usize);
impl ring::hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &ring::hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let mut info = [0u8; 64];
    let total = 2 + 1 + 6 + label.len() + 1;
    if total > info.len() {
        return None;
    }
    let len_bytes = (out.len() as u16).to_be_bytes();
    info[0] = len_bytes[0];
    info[1] = len_bytes[1];
    info[2] = (6 + label.len()) as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0;
    let slice = [&info[..total]];
    let okm = prk.expand(&slice, HkdfLen(out.len())).ok()?;
    okm.fill(out).ok()
}

fn quic_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &byte in &b[1..len] {
        v = (v << 8) | u64::from(byte);
    }
    Some((v, len))
}

/// Quick header check: returns true if `packet` looks like a QUIC v1 or v2 Initial long-header datagram.
pub fn is_quic_initial(packet: &[u8]) -> bool {
    if packet.len() < 24 {
        return false;
    }
    let first = packet[0];
    if first & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let ptype = (first >> 4) & 0x03;
    matches!((version, ptype), (QUIC_V1, 0) | (QUIC_V2, 1))
}

/// Decrypt a QUIC v1/v2 Initial packet and return extracted CRYPTO frame `(offset, payload)` chunks.
fn quic_initial_crypto(packet: &[u8]) -> Option<Vec<(usize, Vec<u8>)>> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use ring::hkdf::{HKDF_SHA256, Prk, Salt};

    if packet.len() < 24 {
        return None;
    }
    let first = packet[0];
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let ptype = (first >> 4) & 0x03;
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        QUIC_V1 if ptype == 0 => (&QUIC_V1_SALT, b"quic key", b"quic iv", b"quic hp"),
        QUIC_V2 if ptype == 1 => (&QUIC_V2_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        _ => return None,
    };

    let mut pos = 5usize;
    let dcid_len = *packet.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > packet.len() {
        return None;
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *packet.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > packet.len() {
        return None;
    }
    pos += scid_len;

    let (token_len, n) = quic_varint(packet.get(pos..)?)?;
    pos += n;
    let token_len = usize::try_from(token_len).ok()?;
    if pos.checked_add(token_len)? > packet.len() {
        return None;
    }
    pos += token_len;

    let (payload_len, n) = quic_varint(packet.get(pos..)?)?;
    pos += n;
    let pn_offset = pos;
    let payload_len = usize::try_from(payload_len).ok()?;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > packet.len() || pn_offset + 20 > packet.len() {
        return None;
    }

    let initial_secret = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let mut client_in = [0u8; 32];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_in)?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_in);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp)?;

    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
    let mut blk = aes::Block::from(sample);
    aes::Aes128::new_from_slice(&hp).ok()?.encrypt_block(&mut blk);
    let mask = blk.as_slice();

    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > packet_end {
        return None;
    }
    let mut header = Vec::with_capacity(pn_offset + pn_len);
    header.push(unmasked_first);
    header.extend_from_slice(&packet[1..pn_offset]);
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        header.push(b);
        pn = (pn << 8) | u64::from(b);
    }

    let mut nonce_bytes = iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_bytes[i];
    }
    let mut payload = packet[pn_offset + pn_len..packet_end].to_vec();
    let open_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?);
    let plain = open_key.open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(&header), &mut payload).ok()?;

    let mut fragments: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut fpos = 0usize;
    while fpos < plain.len() {
        let ft = plain[fpos];
        fpos += 1;
        match ft {
            0x00 | 0x01 => continue,
            0x06 => {
                let (off, n1) = quic_varint(plain.get(fpos..)?)?;
                fpos += n1;
                let (len, n2) = quic_varint(plain.get(fpos..)?)?;
                fpos += n2;
                let off = usize::try_from(off).ok()?;
                let len = usize::try_from(len).ok()?;
                if fpos.checked_add(len)? > plain.len() {
                    break;
                }
                if off < 16384 && len <= 16384 {
                    fragments.push((off, plain[fpos..fpos + len].to_vec()));
                }
                fpos += len;
            }
            0x02 | 0x03 => {
                for _ in 0..4 {
                    let (_, n) = quic_varint(plain.get(fpos..)?)?;
                    fpos += n;
                }
                break;
            }
            _ => break,
        }
    }
    (!fragments.is_empty()).then_some(fragments)
}

/// Extract TLS ClientHello SNI across one or more QUIC v1/v2 Initial datagrams
/// (handles post-quantum ML-KEM ClientHello split across 2 Initial packets in Chrome 131+).
pub fn sniff_quic_packets(packets: &[&[u8]]) -> Option<String> {
    let mut fragments: Vec<(usize, Vec<u8>)> = Vec::new();
    for p in packets {
        if let Some(f) = quic_initial_crypto(p) {
            fragments.extend(f);
        }
    }
    if fragments.is_empty() {
        return None;
    }
    fragments.sort_by_key(|(off, _)| *off);
    let mut crypto = Vec::new();
    for (off, data) in fragments {
        if off <= crypto.len() {
            let overlap = crypto.len() - off;
            if overlap < data.len() {
                crypto.extend_from_slice(&data[overlap..]);
            }
        }
    }
    if crypto.len() < 4 || crypto[0] != 1 {
        return None;
    }
    client_hello_body_sni(&crypto[4..])
}

/// Extract TLS ClientHello SNI from a single QUIC v1 (RFC 9001) or QUIC v2 (RFC 9369) Initial datagram.
pub fn sniff_quic(packet: &[u8]) -> Option<String> {
    sniff_quic_packets(&[packet])
}

fn http_host(b: &[u8]) -> Option<Option<String>> {
    const METHODS: [&[u8]; 9] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];
    if !METHODS.iter().any(|m| b.starts_with(m)) {
        return None;
    }
    let head = &b[..b.len().min(4096)];
    let head = &head[..head.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1)];
    for line in head.split(|&c| c == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let v = std::str::from_utf8(&line[5..]).ok()?.trim();
            let host = if v.starts_with('[') {
                return Some(None);
            } else {
                v.rsplit_once(':').map_or(v, |(h, _)| h)
            };
            return Some(valid_domain(host).then(|| host.to_ascii_lowercase()));
        }
    }
    Some(None)
}

fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.parse::<std::net::IpAddr>().is_err()
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_')
}

#[cfg(kani)]
#[path = "proofs/sniff.rs"]
mod proofs;

#[cfg(fuzzing)]
#[path = "fuzzing/sniff.rs"]
pub mod fuzzing;

#[cfg(test)]
mod tests {
    #[test]
    fn http_host_needs_whole_line() {
        assert_eq!(super::http_host(b"GET / HTTP/1.1\r\nHost: exam"), Some(None));
        assert_eq!(super::http_host(b"GET / HTTP/1.1\r\nHost: example.com\r\n"), Some(Some("example.com".into())));
    }

    use super::*;

    fn client_hello(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        let name = sni.as_bytes();
        let mut sn = vec![0u8];
        sn.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sn.extend_from_slice(name);
        let mut list = (sn.len() as u16).to_be_bytes().to_vec();
        list.extend(sn);
        ext.extend_from_slice(&[0, 23, 0, 0]);
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend(list);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(32);
        body.extend([1u8; 32]);
        body.extend([0, 2, 0x13, 0x01, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![0x16, 3, 1, (hs.len() >> 8) as u8, hs.len() as u8];
        rec.extend(hs);
        rec
    }

    #[test]
    fn tls_sni_found() {
        let s = sniff(&client_hello("WWW.Example.COM"));
        assert_eq!(s, Sniffed { protocol: Some("tls"), domain: Some("www.example.com".into()) });
    }

    #[test]
    fn http_host_found() {
        let s = sniff(b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: ya.ru:8080\r\n\r\n");
        assert_eq!(s, Sniffed { protocol: Some("http"), domain: Some("ya.ru".into()) });
        let s = sniff(b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n");
        assert_eq!(s.domain, None);
    }

    #[test]
    fn bittorrent_and_garbage() {
        assert_eq!(sniff(b"\x13BitTorrent protocol....").protocol, Some("bittorrent"));
        assert_eq!(sniff(b"\x00\x01garbage"), Sniffed::default());
        assert_eq!(sniff(&client_hello("x.com")[..20]).protocol, Some("tls"));
    }

    fn build_quic_initial(version: u32, dcid: &[u8], sni: &str) -> Vec<u8> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::hkdf::{HKDF_SHA256, Prk, Salt};

        let ch_record = client_hello(sni);
        let ch_handshake = &ch_record[5..]; // strip 5-byte TLS record header
        let mut plain = Vec::new();
        plain.push(0x06); // CRYPTO frame
        plain.push(0x00); // offset = 0
        let clen = ch_handshake.len() as u16;
        plain.push(0x40 | ((clen >> 8) as u8));
        plain.push((clen & 0xff) as u8);
        plain.extend_from_slice(ch_handshake);
        while plain.len() < 64 {
            plain.push(0x00); // PADDING
        }

        let (first, salt, key_l, iv_l, hp_l): (u8, &[u8], &[u8], &[u8], &[u8]) = if version == QUIC_V2 {
            (0xd1, &QUIC_V2_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
        } else {
            (0xc1, &QUIC_V1_SALT, b"quic key", b"quic iv", b"quic hp")
        };
        let pn: u16 = 0x0002; // 2-byte PN (low bits = 0x01)
        let pn_bytes = pn.to_be_bytes();
        let payload_len = (pn_bytes.len() + plain.len() + 16) as u16;

        let mut hdr = Vec::new();
        hdr.push(first);
        hdr.extend_from_slice(&version.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0); // scid len
        hdr.push(0); // token len
        hdr.push(0x40 | ((payload_len >> 8) as u8));
        hdr.push((payload_len & 0xff) as u8);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn_bytes);

        let initial_secret = Salt::new(HKDF_SHA256, salt).extract(dcid);
        let mut client_in = [0u8; 32];
        hkdf_expand_label(&initial_secret, b"client in", &mut client_in).unwrap();
        let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_in);
        let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        hkdf_expand_label(&client_prk, key_l, &mut key).unwrap();
        hkdf_expand_label(&client_prk, iv_l, &mut iv).unwrap();
        hkdf_expand_label(&client_prk, hp_l, &mut hp).unwrap();

        let mut nonce = iv;
        let pn64 = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn64[i];
        }
        let seal_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
        let mut ct = plain;
        seal_key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&hdr), &mut ct).unwrap();

        let mut pkt = hdr;
        pkt.extend_from_slice(&ct);
        let mut sample = [0u8; 16];
        sample.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
        let mut blk = aes::Block::from(sample);
        aes::Aes128::new_from_slice(&hp).unwrap().encrypt_block(&mut blk);
        let mask = blk.as_slice();
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt[pn_offset + 1] ^= mask[2];
        pkt
    }

    #[test]
    fn quic_v1_and_v2_sni_found() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let v1 = build_quic_initial(QUIC_V1, &dcid, "YouTube.COM");
        assert_eq!(sniff_quic(&v1).as_deref(), Some("youtube.com"));
        let v2 = build_quic_initial(QUIC_V2, &dcid, "rr1---sn-test.googlevideo.com");
        assert_eq!(sniff_quic(&v2).as_deref(), Some("rr1---sn-test.googlevideo.com"));
        assert_eq!(sniff_quic(&v1[..20]), None);
        assert_eq!(sniff_quic(b"not a quic packet at all 1234567890"), None);
    }

    fn build_quic_initial_chunk(dcid: &[u8], pn: u16, offset: u16, chunk: &[u8]) -> Vec<u8> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::hkdf::{HKDF_SHA256, Prk, Salt};

        let mut plain = Vec::new();
        plain.push(0x06); // CRYPTO
        plain.push(0x40 | ((offset >> 8) as u8));
        plain.push((offset & 0xff) as u8);
        let clen = chunk.len() as u16;
        plain.push(0x40 | ((clen >> 8) as u8));
        plain.push((clen & 0xff) as u8);
        plain.extend_from_slice(chunk);
        while plain.len() < 48 {
            plain.push(0x00);
        }

        let pn_bytes = pn.to_be_bytes();
        let payload_len = (pn_bytes.len() + plain.len() + 16) as u16;
        let mut hdr = Vec::new();
        hdr.push(0xc1);
        hdr.extend_from_slice(&QUIC_V1.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0);
        hdr.push(0);
        hdr.push(0x40 | ((payload_len >> 8) as u8));
        hdr.push((payload_len & 0xff) as u8);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn_bytes);

        let initial_secret = Salt::new(HKDF_SHA256, &QUIC_V1_SALT).extract(dcid);
        let mut client_in = [0u8; 32];
        hkdf_expand_label(&initial_secret, b"client in", &mut client_in).unwrap();
        let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_in);
        let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        hkdf_expand_label(&client_prk, b"quic key", &mut key).unwrap();
        hkdf_expand_label(&client_prk, b"quic iv", &mut iv).unwrap();
        hkdf_expand_label(&client_prk, b"quic hp", &mut hp).unwrap();

        let mut nonce = iv;
        let pn64 = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn64[i];
        }
        let seal_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
        let mut ct = plain;
        seal_key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&hdr), &mut ct).unwrap();

        let mut pkt = hdr;
        pkt.extend_from_slice(&ct);
        let mut sample = [0u8; 16];
        sample.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
        let mut blk = aes::Block::from(sample);
        aes::Aes128::new_from_slice(&hp).unwrap().encrypt_block(&mut blk);
        let mask = blk.as_slice();
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt[pn_offset + 1] ^= mask[2];
        pkt
    }

    #[test]
    fn quic_split_two_initial_packets_sni_found() {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let ch_record = client_hello("www.google.com");
        let ch_hs = &ch_record[5..];
        let split_at = ch_hs.len() - 10;
        let p1 = build_quic_initial_chunk(&dcid, 1, 0, &ch_hs[..split_at]);
        let p2 = build_quic_initial_chunk(&dcid, 2, split_at as u16, &ch_hs[split_at..]);
        assert!(is_quic_initial(&p1));
        assert_eq!(sniff_quic(&p1), None);
        assert_eq!(sniff_quic_packets(&[&p1, &p2]).as_deref(), Some("www.google.com"));
    }
}
