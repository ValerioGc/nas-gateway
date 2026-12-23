use nas_os_gateway::watchdog::{answers, interval, keep, notify, probe_address};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr as TcpAddress},
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn server(reply: &'static [u8]) -> TcpAddress {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0u8; 256];
            let _ = stream.read(&mut request).await;
            let _ = stream.write_all(reply).await;
        }
    });
    address
}

#[test]
fn asks_the_screen_listener_first_and_the_loopback_for_every_address() {
    let lan = IpAddr::from([192, 168, 1, 10]);
    let loopback = IpAddr::from(Ipv4Addr::LOCALHOST);
    assert_eq!(
        probe_address(Some(8081), lan, 80),
        TcpAddress::from((loopback, 8081))
    );
    assert_eq!(
        probe_address(None, IpAddr::from([0, 0, 0, 0]), 80),
        TcpAddress::from((loopback, 80))
    );
    assert_eq!(probe_address(None, lan, 80), TcpAddress::from((lan, 80)));
}

#[tokio::test]
async fn any_http_answer_counts_and_anything_else_does_not() {
    let redirected = server(b"HTTP/1.1 308 Permanent Redirect\r\nContent-Length: 0\r\n\r\n").await;
    assert!(answers(redirected, Duration::from_secs(2)).await);
    let other = server(b"SSH-2.0-OpenSSH\r\n").await;
    assert!(!answers(other, Duration::from_secs(2)).await);
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(!answers(closed, Duration::from_secs(2)).await);
}

#[test]
fn says_it_is_alive_three_times_in_the_time_systemd_allows() {
    assert_eq!(interval(Some("120000000")), Some(Duration::from_secs(40)));
    assert_eq!(interval(Some("0")), None);
    assert_eq!(interval(Some("soon")), None);
    assert_eq!(interval(None), None);
}

#[tokio::test]
async fn sends_the_message_to_a_path_and_to_an_abstract_socket() {
    let path = std::env::temp_dir().join(format!("gateway-notify-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let receiver = UnixDatagram::bind(&path).unwrap();
    notify(path.to_str().unwrap(), "WATCHDOG=1").await.unwrap();
    let mut buffer = [0u8; 32];
    let read = receiver.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"WATCHDOG=1");
    let _ = std::fs::remove_file(&path);

    let name = format!("gateway-notify-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let receiver = UnixDatagram::bind_addr(&address).unwrap();
    notify(&format!("@{name}"), "WATCHDOG=1").await.unwrap();
    let read = receiver.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"WATCHDOG=1");
}

#[tokio::test]
async fn does_nothing_when_systemd_does_not_watch() {
    if std::env::var_os("WATCHDOG_USEC").is_none() {
        let address = TcpAddress::from((Ipv4Addr::LOCALHOST, 1));
        tokio::time::timeout(Duration::from_secs(1), keep(address))
            .await
            .unwrap();
    }
}
