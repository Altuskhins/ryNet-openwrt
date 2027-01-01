use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::SeqCst};
use std::time::Duration;

fn reply(q: &[u8], last: u8) -> Vec<u8> {
    let mut r = q.to_vec();
    (r[2], r[3]) = (0x81, 0x80);
    if q[q.len() - 3] == 1 {
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, last]);
    }
    r
}

#[tokio::test]
async fn server_address_from_encrypted_dns_is_looked_up_again_after_a_network_change_or_a_failed_dial() {
    let dns = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    rv_net::bootstrap::configure(&format!("custom:{}", dns.local_addr().unwrap())).unwrap();
    let (last, delay) = (Arc::new(AtomicU8::new(1)), Arc::new(AtomicU8::new(0)));
    let silent = Arc::new(AtomicBool::new(false));
    let (l, d, mute) = (last.clone(), delay.clone(), silent.clone());
    tokio::spawn(async move {
        let mut b = [0u8; 512];
        while let Ok((n, from)) = dns.recv_from(&mut b).await {
            if mute.load(SeqCst) {
                continue;
            }
            let r = reply(&b[..n], l.load(SeqCst));
            let (dns, wait) = (dns.clone(), Duration::from_millis(d.load(SeqCst).into()));
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                let _ = dns.send_to(&r, from).await;
            });
        }
    });
    let ask = || rv_net::resolve_protected("server.test", None);
    let ip = |last| vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))];
    assert_eq!(ask().await.unwrap(), ip(1));
    last.store(2, SeqCst);
    assert_eq!(ask().await.unwrap(), ip(1), "kept while the network is the same");
    assert_eq!(rv_net::known_hosts("server.test"), Some(ip(1)));
    rv_net::forget_lookups();
    assert_eq!(ask().await.unwrap(), ip(2));

    rv_net::forget_lookups();
    delay.store(50, SeqCst);
    let change = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        rv_net::forget_lookups();
        last.store(3, SeqCst);
    };
    assert_eq!(tokio::join!(ask(), change).0.unwrap(), ip(2));
    assert_eq!(ask().await.unwrap(), ip(3), "an answer of the old network is not kept");

    last.store(4, SeqCst);
    let closed = std::net::TcpListener::bind("127.0.0.3:0").unwrap().local_addr().unwrap().port();
    assert!(rv_net::dial_tcp("server.test", closed, &Default::default()).await.is_err());
    assert_eq!(ask().await.unwrap(), ip(4));

    silent.store(true, SeqCst);
    assert!(rv_net::dial_tcp("server.test", closed, &Default::default()).await.is_err());
    assert_eq!(ask().await.unwrap(), ip(4), "the last known address while DNS is silent");
    let again = std::time::Instant::now();
    assert_eq!(ask().await.unwrap(), ip(4));
    assert!(again.elapsed() < Duration::from_millis(100), "no wait for the silent DNS each time");
    silent.store(false, SeqCst);
    last.store(5, SeqCst);
    assert!(rv_net::dial_tcp("server.test", closed, &Default::default()).await.is_err());
    assert_eq!(ask().await.unwrap(), ip(5), "a failed dial asks DNS again");
    silent.store(true, SeqCst);
    rv_net::forget_lookups();
    assert!(ask().await.is_err(), "nothing is kept from another network");
    silent.store(false, SeqCst);

    rv_net::add_hosts([("server.test".to_string(), ip(9))].into());
    rv_net::forget_lookups();
    assert_eq!(ask().await.unwrap(), ip(9), "a given address stays");
}
