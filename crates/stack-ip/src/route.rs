//! Static longest-prefix routing and a bounded distance-vector protocol.

use crate::error::{IpError, Result};
use crate::ipv4::{Ipv4Addr, Ipv4Prefix};
use std::collections::BTreeMap;

/// One route entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Destination prefix.
    pub prefix: Ipv4Prefix,
    /// Next hop, or `None` for a directly connected network.
    pub next_hop: Option<Ipv4Addr>,
    /// Local interface index.
    pub interface: u32,
    /// Administrative metric; lower wins.
    pub metric: u32,
}

impl Route {
    /// A directly connected route.
    pub fn connected(prefix: Ipv4Prefix, interface: u32) -> Self {
        Self {
            prefix,
            next_hop: None,
            interface,
            metric: 0,
        }
    }

    /// A route through a gateway.
    pub fn via(prefix: Ipv4Prefix, next_hop: Ipv4Addr, interface: u32, metric: u32) -> Self {
        Self {
            prefix,
            next_hop: Some(next_hop),
            interface,
            metric,
        }
    }

    /// A short display string.
    pub fn summary(&self) -> String {
        match self.next_hop {
            Some(next) => format!(
                "{} via {} dev {} metric {}",
                self.prefix, next, self.interface, self.metric
            ),
            None => format!("{} dev {} connected", self.prefix, self.interface),
        }
    }
}

/// A bounded static routing table. Lookups are longest-prefix match; ties are
/// resolved by lower metric then by interface and next hop for determinism.
#[derive(Debug, Clone)]
pub struct RoutingTable {
    routes: Vec<Route>,
    capacity: usize,
}

impl Default for RoutingTable {
    fn default() -> Self {
        Self::new(256)
    }
}

impl RoutingTable {
    /// Creates a table with a hard route cap.
    pub fn new(capacity: usize) -> Self {
        Self {
            routes: Vec::new(),
            capacity: capacity.max(1),
        }
    }

    /// Inserts or replaces a route with the same prefix and interface. When the
    /// table is full a never-better route is refused.
    pub fn add(&mut self, route: Route) -> Result<()> {
        if let Some(existing) = self
            .routes
            .iter_mut()
            .find(|r| r.prefix == route.prefix && r.interface == route.interface)
        {
            *existing = route;
            return Ok(());
        }
        if self.routes.len() >= self.capacity {
            return Err(IpError::RoutingTableFull);
        }
        self.routes.push(route);
        Ok(())
    }

    /// Removes all routes for a prefix, returning how many were removed.
    pub fn remove(&mut self, prefix: Ipv4Prefix) -> usize {
        let before = self.routes.len();
        self.routes.retain(|r| r.prefix != prefix);
        before - self.routes.len()
    }

    /// Longest prefix match.
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.prefix.contains(dst))
            .min_by_key(|r| {
                (
                    std::cmp::Reverse(r.prefix.len),
                    r.metric,
                    r.interface,
                    r.next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED).to_u32(),
                )
            })
    }

    /// All routes in insertion order.
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Route count.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clears the table.
    pub fn clear(&mut self) {
        self.routes.clear();
    }
}

/// Maximum distance-vector metric; 16 is "unreachable" as in RIP.
pub const DV_INFINITY: u16 = 16;

/// A learned distance-vector route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvRoute {
    /// Destination.
    pub prefix: Ipv4Prefix,
    /// Metric from this router (0 for connected).
    pub metric: u16,
    /// Next hop; `None` for a connected network.
    pub next_hop: Option<Ipv4Addr>,
    /// Interface toward the destination.
    pub interface: u32,
}

/// Observable change produced by a distance-vector update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteChange {
    /// A new destination.
    Added(DvRoute),
    /// An existing destination changed metric or next hop.
    Updated(DvRoute),
    /// A destination was withdrawn.
    Removed(Ipv4Prefix),
}

/// A bounded distance-vector table with split-horizon advertisements.
///
/// The implementation deliberately uses the classic 16-hop infinity and
/// refuses to install or advertise unreachable entries. It is small but real:
/// routes learn from neighbours, update when a better metric appears, and are
/// withdrawn when a neighbour stops advertising them.
#[derive(Debug, Clone)]
pub struct DistanceVector {
    routes: BTreeMap<Ipv4Prefix, DvRoute>,
    capacity: usize,
    updates: u64,
    withdrawals: u64,
}

impl Default for DistanceVector {
    fn default() -> Self {
        Self::new(256)
    }
}

impl DistanceVector {
    /// Creates a table with a hard destination cap.
    pub fn new(capacity: usize) -> Self {
        Self {
            routes: BTreeMap::new(),
            capacity: capacity.max(1),
            updates: 0,
            withdrawals: 0,
        }
    }

    /// Installs a directly connected prefix with metric zero.
    pub fn add_connected(&mut self, prefix: Ipv4Prefix, interface: u32) -> Result<()> {
        if !self.routes.contains_key(&prefix) && self.routes.len() >= self.capacity {
            return Err(IpError::RoutingTableFull);
        }
        self.routes.insert(
            prefix,
            DvRoute {
                prefix,
                metric: 0,
                next_hop: None,
                interface,
            },
        );
        Ok(())
    }

    /// Processes advertisements from a neighbour.
    ///
    /// * `neighbor` is the router that sent the update.
    /// * `interface` is the receiving interface.
    /// * `advertised` entries with metric >= 16 are ignored.
    ///
    /// Routes previously learned through this neighbour that are absent from
    /// this update are withdrawn. Split horizon on the sending side and the
    /// infinity cap prevent persistent two-node loops.
    pub fn update_from(
        &mut self,
        neighbor: Ipv4Addr,
        interface: u32,
        advertised: &[(Ipv4Prefix, u16)],
    ) -> Vec<RouteChange> {
        self.updates = self.updates.saturating_add(1);
        let mut changes = Vec::new();
        let mut seen: Vec<Ipv4Prefix> = Vec::new();
        for &(prefix, metric) in advertised {
            seen.push(prefix);
            if metric >= DV_INFINITY {
                if self
                    .routes
                    .get(&prefix)
                    .is_some_and(|existing| existing.next_hop == Some(neighbor))
                {
                    self.routes.remove(&prefix);
                    self.withdrawals = self.withdrawals.saturating_add(1);
                    changes.push(RouteChange::Removed(prefix));
                }
                continue;
            }
            let candidate = metric.saturating_add(1);
            if candidate >= DV_INFINITY {
                continue;
            }
            let new_route = DvRoute {
                prefix,
                metric: candidate,
                next_hop: Some(neighbor),
                interface,
            };
            match self.routes.get(&prefix).copied() {
                Some(existing) if existing.next_hop == Some(neighbor) => {
                    if existing.metric != candidate {
                        self.routes.insert(prefix, new_route);
                        changes.push(RouteChange::Updated(new_route));
                    }
                }
                Some(existing) if candidate >= existing.metric => {}
                Some(_) => {
                    self.routes.insert(prefix, new_route);
                    changes.push(RouteChange::Updated(new_route));
                }
                None => {
                    if self.routes.len() >= self.capacity {
                        continue;
                    }
                    self.routes.insert(prefix, new_route);
                    changes.push(RouteChange::Added(new_route));
                }
            }
        }
        // Withdraw routes learned from this neighbour that it no longer
        // advertises. Connected routes are never withdrawn this way.
        let stale: Vec<Ipv4Prefix> = self
            .routes
            .iter()
            .filter(|(prefix, route)| route.next_hop == Some(neighbor) && !seen.contains(prefix))
            .map(|(prefix, _)| *prefix)
            .collect();
        for prefix in stale {
            self.routes.remove(&prefix);
            self.withdrawals = self.withdrawals.saturating_add(1);
            changes.push(RouteChange::Removed(prefix));
        }
        changes
    }

    /// Advertisements to send to `neighbor`, applying split horizon: a route
    /// learned from that neighbour is not sent back to it.
    pub fn advertisements_for(&self, neighbor: Ipv4Addr) -> Vec<(Ipv4Prefix, u16)> {
        self.routes
            .values()
            .filter(|route| route.next_hop != Some(neighbor))
            .filter(|route| route.metric < DV_INFINITY)
            .map(|route| (route.prefix, route.metric))
            .collect()
    }

    /// All advertisements including poison-reverse entries for routes learned
    /// from the neighbour (metric 16). Useful for triggering immediate
    /// withdrawal on the peer.
    pub fn poison_reverse_for(&self, neighbor: Ipv4Addr) -> Vec<(Ipv4Prefix, u16)> {
        self.routes
            .values()
            .map(|route| {
                let metric = if route.next_hop == Some(neighbor) {
                    DV_INFINITY
                } else {
                    route.metric
                };
                (route.prefix, metric)
            })
            .collect()
    }

    /// Look up a destination using longest prefix match.
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<DvRoute> {
        self.routes
            .values()
            .filter(|r| r.prefix.contains(dst))
            .max_by_key(|r| (r.prefix.len, std::cmp::Reverse(r.metric)))
            .copied()
    }

    /// Iterates learned routes.
    pub fn routes(&self) -> impl Iterator<Item = &DvRoute> {
        self.routes.values()
    }

    /// Number of destinations.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Number of processed neighbour updates.
    pub fn updates(&self) -> u64 {
        self.updates
    }

    /// Number of withdrawn routes.
    pub fn withdrawals(&self) -> u64 {
        self.withdrawals
    }

    /// Converts to static routes. Learned routes use their next hop; connected
    /// routes become directly connected entries.
    pub fn to_routing_table(&self) -> RoutingTable {
        let mut table = RoutingTable::new(self.capacity.max(1));
        for route in self.routes.values() {
            let entry = match route.next_hop {
                Some(next) => {
                    Route::via(route.prefix, next, route.interface, u32::from(route.metric))
                }
                None => Route::connected(route.prefix, route.interface),
            };
            let _ = table.add(entry);
        }
        table
    }

    /// Clears all destinations.
    pub fn clear(&mut self) {
        self.routes.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Ipv4Prefix {
        s.parse().unwrap()
    }

    fn a(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn longest_prefix_match_and_metrics() {
        let mut table = RoutingTable::default();
        table
            .add(Route::via(p("0.0.0.0/0"), a("10.0.0.1"), 0, 100))
            .unwrap();
        table.add(Route::connected(p("10.0.0.0/24"), 1)).unwrap();
        table
            .add(Route::via(p("10.0.0.0/16"), a("10.0.1.1"), 2, 5))
            .unwrap();
        table
            .add(Route::via(p("10.0.0.9/32"), a("10.0.0.9"), 1, 9))
            .unwrap();
        assert_eq!(
            table.lookup(a("10.0.0.9")).unwrap().prefix,
            p("10.0.0.9/32")
        );
        assert_eq!(
            table.lookup(a("10.0.0.8")).unwrap().prefix,
            p("10.0.0.0/24")
        );
        assert_eq!(
            table.lookup(a("10.0.5.1")).unwrap().prefix,
            p("10.0.0.0/16")
        );
        assert_eq!(table.lookup(a("8.8.8.8")).unwrap().prefix, p("0.0.0.0/0"));
        assert_eq!(table.len(), 4);
    }

    #[test]
    fn replacing_and_removing_routes() {
        let mut table = RoutingTable::new(2);
        table.add(Route::connected(p("10.0.0.0/24"), 0)).unwrap();
        table
            .add(Route::via(p("10.1.0.0/24"), a("10.0.0.2"), 0, 5))
            .unwrap();
        assert_eq!(
            table.add(Route::connected(p("10.2.0.0/24"), 0)),
            Err(IpError::RoutingTableFull)
        );
        table
            .add(Route::via(p("10.0.0.0/24"), a("10.0.0.9"), 0, 1))
            .unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!(table.remove(p("10.0.0.0/24")), 1);
        assert!(table.add(Route::connected(p("10.2.0.0/24"), 0)).is_ok());
        table.clear();
        assert!(table.is_empty());
    }

    #[test]
    fn distance_vector_learns_and_splits_horizon() {
        let mut dv = DistanceVector::new(16);
        dv.add_connected(p("10.0.0.0/24"), 0).unwrap();
        let neighbor = a("10.0.0.2");
        let changes = dv.update_from(neighbor, 0, &[(p("10.1.0.0/24"), 0), (p("10.2.0.0/24"), 3)]);
        assert_eq!(changes.len(), 2);
        assert_eq!(dv.lookup(a("10.1.0.9")).unwrap().metric, 1);
        assert_eq!(dv.lookup(a("10.2.0.9")).unwrap().metric, 4);
        let back = dv.advertisements_for(neighbor);
        assert!(back.iter().all(|(prefix, _)| *prefix != p("10.1.0.0/24")));
        assert!(back.iter().any(|(prefix, _)| *prefix == p("10.0.0.0/24")));
        let poison = dv.poison_reverse_for(neighbor);
        assert!(poison
            .iter()
            .any(|(prefix, metric)| *prefix == p("10.1.0.0/24") && *metric == DV_INFINITY));
    }

    #[test]
    fn distance_vector_withdraws_stale_routes() {
        let mut dv = DistanceVector::new(16);
        let neighbor = a("192.168.1.1");
        let _ = dv.update_from(neighbor, 1, &[(p("172.16.0.0/16"), 1)]);
        assert_eq!(dv.len(), 1);
        let changes = dv.update_from(neighbor, 1, &[]);
        assert_eq!(changes, vec![RouteChange::Removed(p("172.16.0.0/16"))]);
        assert!(dv.is_empty());
        assert_eq!(dv.withdrawals(), 1);
    }

    #[test]
    fn infinity_and_capacity_are_enforced() {
        let mut dv = DistanceVector::new(1);
        let neighbor = a("10.0.0.2");
        let _ = dv.update_from(neighbor, 0, &[(p("10.9.0.0/16"), 15)]);
        assert!(dv.is_empty(), "metric 16 is unreachable");
        let _ = dv.update_from(
            neighbor,
            0,
            &[(p("10.9.0.0/16"), 0), (p("10.10.0.0/16"), 0)],
        );
        assert_eq!(dv.len(), 1);
        let t = dv.to_routing_table();
        assert_eq!(t.lookup(a("10.9.1.1")).unwrap().metric, 1);
    }

    #[test]
    fn poison_reverse_withdraws_route() {
        let mut dv = DistanceVector::new(8);
        let neighbor = a("10.0.0.2");
        let _ = dv.update_from(neighbor, 0, &[(p("10.7.0.0/16"), 0)]);
        assert_eq!(dv.len(), 1);
        let changes = dv.update_from(neighbor, 0, &[(p("10.7.0.0/16"), DV_INFINITY)]);
        assert_eq!(changes, vec![RouteChange::Removed(p("10.7.0.0/16"))]);
        assert!(dv.is_empty());
    }

    #[test]
    fn better_route_via_other_neighbor_wins() {
        let mut dv = DistanceVector::new(8);
        let n1 = a("10.0.0.2");
        let n2 = a("10.0.0.3");
        let _ = dv.update_from(n1, 0, &[(p("10.5.0.0/16"), 5)]);
        let _ = dv.update_from(n2, 1, &[(p("10.5.0.0/16"), 1)]);
        let route = dv.lookup(a("10.5.1.1")).unwrap();
        assert_eq!(route.metric, 2);
        assert_eq!(route.next_hop, Some(n2));
        // A worse advertisement from the selected next hop is still a real
        // path change and is installed.
        let _ = dv.update_from(n2, 1, &[(p("10.5.0.0/16"), 9)]);
        assert_eq!(dv.lookup(a("10.5.1.1")).unwrap().metric, 10);
    }
}
