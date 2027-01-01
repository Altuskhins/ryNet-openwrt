use crate::browser::{Headers, get};
pub use crate::camouflage::decode_body;

const FRAME: u32 = 16384;
const STREAM_WINDOW: u32 = 6 << 20;
const CONNECTION_WINDOW: u32 = 15 << 20;
const DEFAULT_WINDOW: u32 = 65535;
const MAX_WINDOW: u32 = (1 << 31) - 1;
const DATA_FRAME_BUDGET: usize = 1 << 29;
pub const MAX_DATA: usize = FRAME as usize - 9;

const ORDER: [&str; 19] = [
    "pragma",
    "cache-control",
    "",
    "sec-ch-ua-platform",
    "user-agent",
    "sec-ch-ua",
    "dnt",
    "content-type",
    "sec-ch-ua-mobile",
    "accept",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Params {
    pub header_table: u32,
    pub read_frame: u32,
    pub connection_window: u32,
    pub stream_window: u32,
}

fn hold(window: u32) -> u32 {
    window / 2 - window / 64
}

pub fn client(params: &Params) -> h2::client::Builder {
    let or = |v: u32, range: std::ops::RangeInclusive<u32>, default| if range.contains(&v) { v } else { default };
    let stream = or(params.stream_window, 1..=MAX_WINDOW, STREAM_WINDOW);
    let set = (DEFAULT_WINDOW..=MAX_WINDOW).contains(&params.connection_window);
    let connection = if set { params.connection_window } else { CONNECTION_WINDOW };
    let frame = or(params.read_frame, 1..=(1 << 24) - 1, FRAME).max(FRAME);
    let mut builder = h2::client::Builder::new();
    builder
        .header_table_size(or(params.header_table, 1..=u32::MAX, 65536))
        .enable_push(false)
        .initial_window_size(stream)
        .initial_connection_window_size(connection)
        .max_header_list_size(256 << 10)
        .data_frame_budget(DATA_FRAME_BUDGET)
        .window_refresh(h2::WindowRefresh::Above { stream: hold(stream), connection: hold(connection), on_receipt: !set });
    if frame != FRAME {
        builder.max_frame_size(frame);
    }
    builder
}

fn weight(priority: Option<&str>) -> u8 {
    let urgency = priority
        .into_iter()
        .flat_map(|p| p.split(','))
        .filter_map(|p| p.split(';').next()?.trim().strip_prefix("u=")?.parse::<u8>().ok())
        .rfind(|u| *u <= 7);
    (255.9 / 7.0 * f64::from(7 - urgency.map_or(1, |u| u.min(5)))) as u8
}

pub fn request(method: &str, uri: &str, headers: &Headers, length: Option<usize>, gzip: bool) -> http::Result<http::Request<()>> {
    let mut b = http::Request::builder()
        .method(method)
        .uri(uri)
        .extension(h2::ext::PseudoHeaderOrder::Chromium { weight: weight(get(headers, "priority")) });
    if let Some(n) = length.filter(|n| *n > 0 || matches!(method, "POST" | "PUT" | "PATCH")) {
        b = b.header("content-length", n);
    }
    let mut fields: Vec<(usize, String, &str)> =
        headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.as_str())).map(|(k, v)| (rank(&k), k, v)).collect();
    if gzip {
        fields.push((rank("accept-encoding"), "accept-encoding".into(), "gzip"));
    }
    fields.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    for (_, k, v) in &fields {
        match k.as_str() {
            "host" | "content-length" | "connection" | "proxy-connection" | "transfer-encoding" | "upgrade" | "keep-alive" => {}
            "user-agent" if v.is_empty() => {}
            "cookie" => {
                for crumb in v.split(';').map(|c| c.trim_start_matches(' ')).filter(|c| !c.is_empty()) {
                    b = b.header("cookie", crumb);
                }
            }
            _ => b = b.header(k, *v),
        }
    }
    if get(headers, "user-agent").is_none() {
        b = b.header("user-agent", "Go-http-client/2.0");
    }
    b.body(())
}

fn rank(name: &str) -> usize {
    ORDER.iter().position(|x| *x == name).unwrap_or(2)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::browser::{Variant, apply_defaults, set};

    #[test]
    fn weights_are_those_of_chromium() {
        for (header, want) in
            [(None, 219), (Some("u=0, i"), 255), (Some("u=1, i"), 219), (Some("i, u=3"), 146), (Some("u=7"), 73), (Some("u=9"), 219)]
        {
            assert_eq!(weight(header), want, "{header:?}");
        }
    }

    #[test]
    fn headers_go_in_the_order_of_a_fetch() {
        let mut h = vec![("X-Session".into(), "s".into()), ("A".into(), "1".into()), ("Connection".into(), "close".into())];
        apply_defaults(&mut h, Variant::Fetch);
        set(&mut h, "Referer", "https://a/");
        set(&mut h, "Cookie", "x=1; y=2");
        let r = request("POST", "https://a/b", &h, Some(0), true).unwrap();
        let names: Vec<&str> = r.headers().keys().map(|k| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "content-length",
                "pragma",
                "cache-control",
                "a",
                "x-session",
                "sec-ch-ua-platform",
                "user-agent",
                "sec-ch-ua",
                "dnt",
                "sec-ch-ua-mobile",
                "accept",
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-dest",
                "referer",
                "accept-encoding",
                "accept-language",
                "cookie",
                "priority"
            ]
        );
        assert_eq!(r.headers().get_all("cookie").iter().collect::<Vec<_>>(), ["x=1", "y=2"]);
        assert!(request("GET", "https://a/b", &h, Some(0), false).unwrap().headers().get("content-length").is_none());
    }

    async fn frame(s: &mut tokio::io::DuplexStream) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0; 9];
        s.read_exact(&mut head).await.unwrap();
        let mut body = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        s.read_exact(&mut body).await.unwrap();
        (head[3], head[4], u32::from_be_bytes(head[5..].try_into().unwrap()), body)
    }

    #[tokio::test]
    async fn the_first_frames_and_the_windows_are_those_of_chromium() {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let (send, conn) = client_of(client).await;
        let driver = tokio::spawn(conn);
        let mut preface = [0; 24];
        server.read_exact(&mut preface).await.unwrap();
        let settings: Vec<u8> = [(1u16, 65536u32), (2, 0), (4, 6 << 20), (6, 256 << 10)]
            .iter()
            .flat_map(|(id, v)| id.to_be_bytes().into_iter().chain(v.to_be_bytes()))
            .collect();
        assert_eq!(frame(&mut server).await, (4, 0, 0, settings));
        assert_eq!(frame(&mut server).await, (8, 0, 0, ((15u32 << 20) - 65535).to_be_bytes().to_vec()));
        server.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
        let ask = |priority: &str| request("GET", "https://a/", &vec![("Priority".into(), priority.into())], None, false).unwrap();
        let mut send = send.ready().await.unwrap();
        let (first, _) = send.send_request(ask("u=1, i"), true).unwrap();
        assert_eq!(frame(&mut server).await, (4, 1, 0, vec![]));
        let (kind, flags, id, body) = frame(&mut server).await;
        assert_eq!((kind, flags, id, &body[..5]), (1, 0x25, 1, &[0x80, 0, 0, 0, 219][..]));
        assert_eq!(body[5], 0x82);
        let mut send = send.ready().await.unwrap();
        let _second = send.send_request(ask("u=3"), true).unwrap();
        let (kind, flags, id, body) = frame(&mut server).await;
        assert_eq!((kind, flags, id, &body[..5]), (1, 0x25, 3, &[0, 0, 0, 0, 146][..]));
        server.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88]).await.unwrap();
        let (mut server, mut write) = tokio::io::split(server);
        let sent = tokio::spawn(async move {
            let mut f = vec![0, 0x40, 0, 0, 0, 0, 0, 0, 1];
            f.resize(9 + 16384, 7);
            for _ in 0..1280 {
                write.write_all(&f).await.unwrap();
            }
            write
        });
        let mut body = first.await.unwrap().into_body();
        let mut left = 1280 * 16384;
        let (mut stream, mut connection) = (Vec::new(), Vec::new());
        while left > 0 {
            let chunk = body.data().await.unwrap().unwrap();
            left -= chunk.len();
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        let _write = sent.await.unwrap();
        let mut head = [0; 13];
        while tokio::time::timeout(std::time::Duration::from_millis(200), server.read_exact(&mut head)).await.is_ok() {
            assert_eq!(head[3], 8);
            let n = u32::from_be_bytes(head[9..].try_into().unwrap());
            if head[8] == 0 { &mut connection } else { &mut stream }.push(n);
        }
        for (window, sent) in [(6 << 20, stream), (15 << 20, connection)] {
            assert_eq!(sent.len() as u32, (20 << 20) / ((hold(window) / 16384 + 1) * 16384), "{sent:?}");
            assert!(sent.iter().all(|n| *n > hold(window)), "{sent:?}");
        }
        driver.abort();
    }

    async fn client_of(
        io: tokio::io::DuplexStream,
    ) -> (h2::client::SendRequest<Bytes>, h2::client::Connection<tokio::io::DuplexStream, Bytes>) {
        client(&Params::default()).handshake(io).await.unwrap()
    }

    #[test]
    fn set_windows_win() {
        let b = format!("{:?}", client(&Params { stream_window: 1 << 20, connection_window: 2 << 20, ..Default::default() }));
        assert!(b.contains("on_receipt: false"), "{b}");
        let b = format!("{:?}", client(&Params { connection_window: 32768, ..Default::default() }));
        assert!(b.contains("on_receipt: true"), "{b}");
    }
}
