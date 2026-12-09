//! Authoritative DNS server + resolver over an in-memory UDP exchange.
use stack_app::dns::{
    DnsName, DnsResolver, DnsServer, DnsType, DnsZone, QueryStart, ResolverEvent,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut zone = DnsZone::new(DnsName::parse("stack.local")?, 8);
    zone.add_a("files.stack.local", "10.0.1.10", 60)?;
    let server = DnsServer::new(zone);
    let mut resolver = DnsResolver::new(7);
    let (id, wire) = match resolver.query("files.stack.local", DnsType::A, 0)? {
        QueryStart::Sent { id, wire } => (id, wire),
        QueryStart::Cached(answer) => {
            println!("cached={:?}", answer);
            return Ok(());
        }
    };
    let response = server.handle(&wire, 0)?;
    let answer = resolver.on_response(&response, 1_000)?;
    println!(
        "id={} rcode={} first_a={:?} records={} cache={} retransmits={:?}",
        id,
        answer.rcode,
        answer.first_a(),
        answer.records.len(),
        resolver.cache_len(),
        resolver.poll(1_000_000)
    );
    let _ = ResolverEvent::Timeout { id };
    Ok(())
}
