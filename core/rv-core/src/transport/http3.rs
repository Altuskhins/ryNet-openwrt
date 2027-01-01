use crate::Error;
use rv_config::{Outbound, QuicParams, Security};
use rv_net::Protect;
use rv_xhttp::transport::H3Connector;
use std::{
    io,
    net::SocketAddr,
    rc::Rc,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

pub(super) fn connector(
    ob: &Outbound,
    address: &str,
    port: u16,
    protect: Option<Protect>,
    keepalive: i64,
) -> Result<(H3Connector, Option<Duration>), Error> {
    let Security::Tls(tls) = &ob.stream.security else {
        return Err(Error::Config("xhttp h3 requires TLS".into()));
    };
    let name = if tls.server_name.is_empty() { address } else { &tls.server_name }.to_string();
    let pins = rv_tls::Pins { sha256: tls.pinned_sha256.clone(), names: tls.verify_names.clone() };
    let mut q = ob.stream.finalmask.quic.clone().unwrap_or_else(QuicParams::xhttp);
    let chrome = !q.disable_chrome_parrot;
    let crypto = crate::quic::crypto(&name, tls.allow_insecure, &pins, &[b"h3".to_vec()], chrome)?;
    q.max_stream_window = q.max_stream_window.max(q.init_stream_window);
    q.max_conn_window = q.max_conn_window.max(q.init_conn_window);
    if (1..8).contains(&q.max_incoming_streams) {
        return Err(Error::Config("maxIncomingStreams must be at least 8".into()));
    }
    if q.keep_alive_period == 0 {
        q.keep_alive_period = match keepalive {
            0 => 10,
            n if n > 0 => n as u64,
            _ => 0,
        };
    }
    if !cfg!(any(target_os = "linux", target_os = "android", target_os = "windows", target_os = "macos", target_os = "ios")) {
        q.disable_path_mtu_discovery = true;
    }
    if !matches!(q.congestion.as_str(), "" | "bbr" | "reno" | "force-brutal") {
        return Err(Error::Config("xhttp h3: invalid QUIC congestion".into()));
    }
    let masks = crate::quic::masks(ob)?;
    let bps = Arc::new(AtomicU64::new(if q.congestion == "force-brutal" { q.brutal_up } else { 0 }));
    let cfg = crate::quic::client_config(crypto, &q, q.max_incoming_streams.max(0) as u64, false, bps, chrome)?;
    let address = address.to_string();
    let family = ob.stream.sockopt.family;
    let keepalive = (q.keep_alive_period > 0).then(|| Duration::from_secs(q.keep_alive_period));
    let connect: H3Connector = Rc::new(move || {
        let (address, name, protect, q, masks, cfg) =
            (address.clone(), name.clone(), protect.clone(), q.clone(), masks.clone(), cfg.clone());
        Box::pin(async move {
            let dial = async {
                let ip = match crate::quic::mask_ip(&masks) {
                    Some(ip) => ip,
                    None => {
                        let ips = rv_net::resolve_protected(&address, protect.as_ref()).await?;
                        crate::outbound::dial::udp_ip(&ips, family)
                            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "xhttp h3: no address"))?
                    }
                };
                let port = crate::quic::first_port(port, &q, &masks);
                let endpoint = crate::quic::socket_endpoint(SocketAddr::new(ip, port), &q, &masks, protect.as_ref(), 0, chrome)?;
                let t0 = std::time::Instant::now();
                rv_stats::add(rv_stats::Slot::Handshakes, 1);
                let conn = endpoint.connect_with(cfg, SocketAddr::new(ip, port), &name).map_err(io::Error::other)?.await;
                tracing::debug!(target: "rv::dial", "{ip}:{port} quic_ms={} keepalive_s={} idle_s={} err={}", t0.elapsed().as_millis(), q.keep_alive_period, q.max_idle_timeout, conn.as_ref().err().map(ToString::to_string).unwrap_or_default());
                let conn = conn.map_err(io::Error::other)?;
                Ok((conn, endpoint))
            };
            let r = tokio::time::timeout(Duration::from_secs(10), dial).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            if r.is_err() {
                rv_net::forget_host(&address);
            }
            r
        })
    });
    Ok((connect, keepalive))
}

#[cfg(test)]
mod tests;
