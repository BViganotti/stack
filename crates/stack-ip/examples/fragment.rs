//! Fragment an IPv4 packet at a 600-byte MTU and reassemble it.
use stack_ip::icmp::IcmpPacket;
use stack_ip::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Protocol};
use stack_ip::reassembly::{Reassembler, ReassemblyConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let mut icmp = IcmpPacket::echo_request(7, 1, &vec![0xa5; 4000])?;
    let payload = icmp.encode()?;
    let mut header = Ipv4Header::new(src, dst, Protocol::Icmp);
    header.identification = 0x1234;
    let packet = Ipv4Packet::new(header, payload)?;
    let fragments = packet.fragment(600)?;
    println!(
        "original={} bytes fragments={}",
        packet.len(),
        fragments.len()
    );
    let mut reassembler = Reassembler::new(ReassemblyConfig::default());
    let mut complete = None;
    for (i, fragment) in fragments.iter().enumerate().rev() {
        // Reverse order deliberately.
        if let Some(full) = reassembler.insert(fragment, i as u64)? {
            complete = Some(full);
        }
    }
    let full = complete.ok_or("reassembly did not complete")?;
    assert_eq!(full.payload, packet.payload);
    println!(
        "reassembled={} bytes checksum_ok={}",
        full.len(),
        Ipv4Packet::parse(&full.encode()?, true).is_ok()
    );
    Ok(())
}
