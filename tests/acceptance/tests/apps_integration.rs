//! Application protocol integration: transfer, DNS, DHCP and UDP boundaries.

use stack_app::dhcp::{
    ClientMac, DhcpClient, DhcpClientEvent, DhcpConfig, DhcpMessage, DhcpMessageType, DhcpServer,
};
use stack_app::dns::{
    DnsName, DnsResolver, DnsServer, DnsType, DnsZone, QueryStart, ResolverEvent,
};
use stack_app::transfer::{
    decode_request, encode_request, encode_response, fnv1a32, FileCatalog, TransferClient,
    TransferServer, TransferState, STATUS_NOT_FOUND, STATUS_OK,
};
use stack_app::udp::{UdpConfig, UdpDatagram, UdpEndpoint};
use stack_ip::ipv4::Ipv4Addr;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[test]
fn transfer_round_trips_many_sizes_and_statuses() {
    for size in [0usize, 1, 2, 7, 255, 256, 1024, 8192, 65535] {
        let mut catalog = FileCatalog::new(4, 128 * 1024);
        catalog.add_generated("file.bin", size).unwrap();
        let expected = catalog.get("file.bin").unwrap().to_vec();
        let server = TransferServer::new(catalog);
        let response = server.handle(&encode_request("file.bin").unwrap());
        let mut client = TransferClient::new();
        client.request("file.bin").unwrap();
        for chunk in response.chunks(17) {
            client.on_bytes(chunk).unwrap();
        }
        assert_eq!(client.state(), TransferState::Done, "size={size}");
        assert_eq!(client.file().unwrap(), &expected[..]);
        assert_eq!(fnv1a32(client.file().unwrap()), fnv1a32(&expected));
    }
    let server = TransferServer::new(FileCatalog::default());
    let response = server.handle(&encode_request("missing.bin").unwrap());
    assert_eq!(response[5], STATUS_NOT_FOUND);
    let mut corrupt = encode_response(STATUS_OK, "a.bin", b"payload");
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let mut client = TransferClient::new();
    client.request("a.bin").unwrap();
    assert!(client.on_bytes(&corrupt).is_err());
    assert_eq!(client.state(), TransferState::Failed);
}

#[test]
fn dns_zone_cname_nxdomain_and_resolver_cache() {
    let mut zone = DnsZone::new(DnsName::parse("stack.local").unwrap(), 16);
    zone.add_a("files.stack.local", "10.0.1.10", 120).unwrap();
    zone.add_cname("www.stack.local", "files.stack.local", 120)
        .unwrap();
    let server = DnsServer::new(zone);
    let mut resolver = DnsResolver::new(1);
    let wire = match resolver.query("www.stack.local", DnsType::A, 0).unwrap() {
        QueryStart::Sent { wire, .. } => wire,
        _ => panic!("expected send"),
    };
    let response = server.handle(&wire, 0).unwrap();
    let answer = resolver.on_response(&response, 10).unwrap();
    assert_eq!(answer.rcode, 0);
    assert_eq!(answer.first_a(), Some(ip("10.0.1.10")));
    assert!(answer.records.iter().any(|r| r.rtype == DnsType::Cname));
    match resolver.query("www.stack.local", DnsType::A, 20).unwrap() {
        QueryStart::Cached(cached) => assert!(cached.cached),
        _ => panic!("cache expected"),
    }
    let wire = match resolver
        .query("missing.stack.local", DnsType::A, 0)
        .unwrap()
    {
        QueryStart::Sent { wire, .. } => wire,
        _ => panic!("expected send"),
    };
    let response = server.handle(&wire, 0).unwrap();
    let answer = resolver.on_response(&response, 10).unwrap();
    assert_eq!(answer.rcode, 3);
    assert!(answer.records.is_empty());
    assert!(decode_request(b"STK1").is_err());
}

#[test]
fn dns_resolver_retransmits_and_expires() {
    let mut resolver = DnsResolver::with_timing(9, 1000, 2);
    let id = match resolver.query("a.stack.local", DnsType::A, 0).unwrap() {
        QueryStart::Sent { id, .. } => id,
        _ => panic!(),
    };
    let events = resolver.poll(1000);
    assert!(events
        .iter()
        .any(|e| matches!(e, ResolverEvent::Send { id: got, .. } if *got == id)));
    let events = resolver.poll(2000);
    assert!(events
        .iter()
        .any(|e| matches!(e, ResolverEvent::Timeout { id: got } if *got == id)));
    assert_eq!(resolver.pending(), 0);
}

#[test]
fn dhcp_full_lifecycle_release_and_expiry() {
    let config = DhcpConfig::slash24(ip("10.0.0.1"), 100, 105, 30);
    let mut server = DhcpServer::new(config);
    let mac = ClientMac([2, 0, 0, 0, 0, 42]);
    let mut client = DhcpClient::new(mac, 77);
    let discover = client.start(0);
    let offer = server.handle(&discover, 0).unwrap();
    assert_eq!(offer.message_type(), Some(DhcpMessageType::Offer));
    let request = match client.on_message(&offer, 10) {
        DhcpClientEvent::Send(request) => request,
        other => panic!("{other:?}"),
    };
    let ack = server.handle(&request, 20).unwrap();
    let bound = match client.on_message(&ack, 30) {
        DhcpClientEvent::Bound(bound) => bound,
        other => panic!("{other:?}"),
    };
    assert_eq!(bound.ip, ip("10.0.0.100"));
    assert_eq!(bound.subnet_mask, ip("255.255.255.0"));
    assert_eq!(server.len(), 1);
    let release = client.release(40).unwrap();
    assert_eq!(release.message_type(), Some(DhcpMessageType::Release));
    assert!(server.handle(&release, 50).is_none());
    assert!(server.is_empty());
    // A malformed request type is ignored rather than allocating.
    let mut bad = DhcpMessage::client(1, mac, DhcpMessageType::Discover);
    bad.chaddr[0] = 0xff;
    bad.hlen = 6;
    let _ = server.handle(&bad, 0);
    assert_eq!(
        server.handle(
            &DhcpMessage::client(2, mac, DhcpMessageType::Unknown(99)),
            0
        ),
        None
    );
}

#[test]
fn udp_socket_delivery_and_checksum_errors() {
    let mut udp = UdpEndpoint::new(UdpConfig::default());
    let port = udp.bind(ip("10.0.0.1"), 0).unwrap();
    let mut datagram = UdpDatagram::new(1234, port, b"payload".to_vec()).unwrap();
    let wire = datagram.encode(ip("10.0.0.2"), ip("10.0.0.1")).unwrap();
    assert!(UdpDatagram::parse(&wire, ip("10.0.0.2"), ip("10.0.0.1"), true).is_ok());
    let mut corrupt = wire;
    // Flip a payload byte while keeping the length valid.
    let len = corrupt.len();
    corrupt[len - 1] ^= 0x20;
    assert_eq!(
        UdpDatagram::parse(&corrupt, ip("10.0.0.2"), ip("10.0.0.1"), true),
        Err(stack_app::AppError::BadChecksum)
    );
    let parsed = UdpDatagram::parse(&corrupt, ip("10.0.0.2"), ip("10.0.0.1"), false).unwrap();
    assert!(udp.input(ip("10.0.0.1"), ip("10.0.0.2"), parsed));
    assert_eq!(udp.recv(ip("10.0.0.1"), port).unwrap().payload.len(), 7);
}
