//! Run the deterministic lossy DHCP/DNS/TCP demo headlessly.
use stack_sim::{RunState, Simulation};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut sim = Simulation::demo(0x5eed)?;
    sim.run_until_done(12_000_000);
    println!(
        "state={:?} time_us={} events={}",
        sim.state(),
        sim.now_us(),
        sim.processed_events()
    );
    println!("metrics: {}", sim.metrics().summary());
    println!(
        "trace_hash={:016x} trace_events={}",
        sim.trace().hash(),
        sim.trace().total()
    );
    for event in sim.trace().recent(12) {
        println!(
            "{:>9.3}ms {:?} {}",
            event.time_us as f64 / 1000.0,
            event.kind,
            event.summary
        );
    }
    assert_eq!(sim.state(), RunState::Complete);
    assert!(sim.metrics().transfer_verified);
    Ok(())
}
