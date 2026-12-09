//! Immutable-ish topology documents: nodes, interfaces, links and routes.
//!
//! Validation is strict and happens once before the event loop starts, so the
//! hot path never indexes an invalid interface.

use crate::error::{SimError, SimResult};
use crate::ids::{LinkId, NodeId};
use stack_ip::ipv4::{Ipv4Addr, Ipv4Prefix};
use stack_ip::route::Route;
use stack_link::ethernet::MacAddr;
use stack_link::link::LinkConfig;

/// Role of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// End host running DHCP client, DNS resolver and file transfer client.
    Client,
    /// End host running DNS and file transfer services.
    Server,
    /// IPv4 router; may also host a DHCP server.
    Router,
    /// Layer-2 learning bridge.
    Switch,
}

impl NodeKind {
    /// Stable lowercase name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
            Self::Router => "router",
            Self::Switch => "switch",
        }
    }

    /// True for end hosts.
    pub const fn is_host(self) -> bool {
        matches!(self, Self::Client | Self::Server)
    }
}

/// Interface definition. IP is optional to model a DHCP booting host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// MAC address.
    pub mac: MacAddr,
    /// Static address, if assigned at boot.
    pub ip: Option<Ipv4Addr>,
    /// Prefix length for the static address.
    pub prefix_len: u8,
    /// Link attached to this interface.
    pub link: LinkId,
}

impl InterfaceConfig {
    /// Builds a static IPv4 interface.
    pub fn ipv4(mac: MacAddr, ip: Ipv4Addr, prefix_len: u8, link: LinkId) -> Self {
        Self {
            mac,
            ip: Some(ip),
            prefix_len,
            link,
        }
    }

    /// Builds an unnumbered interface awaiting DHCP.
    pub fn dhcp(mac: MacAddr, link: LinkId) -> Self {
        Self {
            mac,
            ip: None,
            prefix_len: 0,
            link,
        }
    }
}

/// A node definition with its interfaces and static routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeConfig {
    /// Stable id.
    pub id: NodeId,
    /// Display name.
    pub name: String,
    /// Role.
    pub kind: NodeKind,
    /// Interfaces, indexed 0..n.
    pub interfaces: Vec<InterfaceConfig>,
    /// Statically configured routes. Connected routes are added at runtime.
    pub routes: Vec<Route>,
}

impl NodeConfig {
    /// Creates a node with no interfaces.
    pub fn new(id: NodeId, name: &str, kind: NodeKind) -> Self {
        Self {
            id,
            name: name.to_string(),
            kind,
            interfaces: Vec::new(),
            routes: Vec::new(),
        }
    }

    /// Adds an interface and returns its index.
    pub fn add_interface(&mut self, iface: InterfaceConfig) -> usize {
        self.interfaces.push(iface);
        self.interfaces.len() - 1
    }

    /// Adds a static route.
    pub fn add_route(&mut self, route: Route) {
        self.routes.push(route);
    }

    /// Interface slice.
    pub fn interface(&self, index: usize) -> Option<&InterfaceConfig> {
        self.interfaces.get(index)
    }

    /// True when the node has the address configured on some interface.
    pub fn has_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces.iter().any(|i| i.ip == Some(ip))
    }
}

/// One end of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceRef {
    /// Node.
    pub node: NodeId,
    /// Interface index.
    pub interface: usize,
}

impl InterfaceRef {
    /// Constructor.
    pub const fn new(node: NodeId, interface: usize) -> Self {
        Self { node, interface }
    }
}

/// Link definition attached to exactly two interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSpec {
    /// Stable id.
    pub id: LinkId,
    /// First endpoint.
    pub a: InterfaceRef,
    /// Second endpoint.
    pub b: InterfaceRef,
    /// Impairments and capacity.
    pub config: LinkConfig,
}

/// A validated scenario topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    nodes: Vec<NodeConfig>,
    links: Vec<LinkSpec>,
}

impl Topology {
    /// Creates an empty topology.
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            links: Vec::new(),
        }
    }

    /// Adds a node after basic field checks. Duplicate ids are rejected by
    /// [`Self::validate`].
    pub fn add_node(&mut self, node: NodeConfig) -> SimResult<()> {
        if node.interfaces.len() > 8 {
            return Err(SimError::InvalidTopology("node has more than 8 interfaces"));
        }
        if node.name.is_empty() || node.name.len() > 64 {
            return Err(SimError::InvalidTopology("node name length out of range"));
        }
        self.nodes.push(node);
        Ok(())
    }

    /// Adds a link.
    pub fn add_link(&mut self, link: LinkSpec) -> SimResult<()> {
        self.links.push(link);
        Ok(())
    }

    /// Validates ids, endpoints, interface/link consistency and address masks.
    pub fn validate(&self) -> SimResult<()> {
        if self.nodes.is_empty() {
            return Err(SimError::InvalidTopology("no nodes"));
        }
        if self.nodes.len() > 64 {
            return Err(SimError::InvalidTopology("too many nodes"));
        }
        if self.links.len() > 128 {
            return Err(SimError::InvalidTopology("too many links"));
        }
        let mut node_ids = std::collections::BTreeSet::new();
        let mut iface_links = std::collections::BTreeSet::new();
        for node in &self.nodes {
            if node.id.0 == 0 {
                return Err(SimError::InvalidTopology("node id zero"));
            }
            if !node_ids.insert(node.id) {
                return Err(SimError::InvalidTopology("duplicate node id"));
            }
            if node.kind.is_host() && node.interfaces.len() != 1 {
                return Err(SimError::InvalidTopology("host must have one interface"));
            }
            if node.interfaces.is_empty() {
                return Err(SimError::InvalidTopology("node has no interfaces"));
            }
            for (index, iface) in node.interfaces.iter().enumerate() {
                if iface.mac.is_multicast() || iface.mac == MacAddr::ZERO {
                    return Err(SimError::InvalidTopology("invalid interface MAC"));
                }
                if iface.prefix_len > 32 {
                    return Err(SimError::InvalidTopology("prefix length > 32"));
                }
                if iface.ip.is_some() && iface.prefix_len == 0 {
                    return Err(SimError::InvalidTopology("IP interface with /0 prefix"));
                }
                if !iface_links.insert((node.id, index, iface.link)) {
                    return Err(SimError::InvalidTopology("duplicate interface"));
                }
            }
        }
        let mut link_ids = std::collections::BTreeSet::new();
        for link in &self.links {
            if !link_ids.insert(link.id) {
                return Err(SimError::InvalidTopology("duplicate link id"));
            }
            if link.a == link.b {
                return Err(SimError::InvalidTopology("link endpoints identical"));
            }
            self.check_endpoint(link.a, link)?;
            self.check_endpoint(link.b, link)?;
        }
        // Every interface's link exists and is attached to that interface.
        for node in &self.nodes {
            for iface in &node.interfaces {
                if !self.links.iter().any(|link| link.id == iface.link) {
                    return Err(SimError::InvalidTopology("interface references missing link"));
                }
            }
        }
        Ok(())
    }

    fn check_endpoint(&self, endpoint: InterfaceRef, link: &LinkSpec) -> SimResult<()> {
        let node = self
            .nodes
            .iter()
            .find(|n| n.id == endpoint.node)
            .ok_or(SimError::InvalidTopology("link endpoint node missing"))?;
        let iface = node
            .interfaces
            .get(endpoint.interface)
            .ok_or(SimError::InvalidTopology("link endpoint interface missing"))?;
        if iface.link != link.id {
            return Err(SimError::InvalidTopology("interface link id mismatch"));
        }
        Ok(())
    }

    /// Nodes in insertion order.
    pub fn nodes(&self) -> &[NodeConfig] {
        &self.nodes
    }

    /// Links in insertion order.
    pub fn links(&self) -> &[LinkSpec] {
        &self.links
    }

    /// Mutable node lookup.
    pub fn node_mut(&mut self, id: NodeId) -> Option<&mut NodeConfig> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    /// Node lookup.
    pub fn node(&self, id: NodeId) -> Option<&NodeConfig> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Link lookup.
    pub fn link(&self, id: LinkId) -> Option<&LinkSpec> {
        self.links.iter().find(|l| l.id == id)
    }

    /// The other endpoint of a link.
    pub fn peer(&self, link: &LinkSpec, from: NodeId) -> Option<NodeId> {
        if link.a.node == from {
            Some(link.b.node)
        } else if link.b.node == from {
            Some(link.a.node)
        } else {
            None
        }
    }

    /// Finds the interface index on `node` attached to `link`.
    pub fn interface_for_link(&self, node_id: NodeId, link: LinkId) -> Option<usize> {
        let node = self.node(node_id)?;
        node.interfaces
            .iter()
            .position(|iface| iface.link == link)
    }

    /// Connected route helper for an interface.
    pub fn connected_route(iface: &InterfaceConfig, index: usize) -> SimResult<Route> {
        let ip = iface
            .ip
            .ok_or(SimError::InvalidTopology("DHCP interface has no static route"))?;
        let prefix = Ipv4Prefix::new(ip, iface.prefix_len)?;
        Ok(Route::connected(prefix, index as u32))
    }
}

impl Default for Topology {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(seed: u64) -> MacAddr {
        MacAddr::from_seed(seed)
    }

    fn base() -> Topology {
        let mut t = Topology::new();
        let mut client = NodeConfig::new(NodeId(1), "client", NodeKind::Client);
        client.add_interface(InterfaceConfig::ipv4(
            mac(1),
            Ipv4Addr::new(10, 0, 0, 10),
            24,
            LinkId(1),
        ));
        t.add_node(client).unwrap();
        let mut router = NodeConfig::new(NodeId(2), "router", NodeKind::Router);
        router.add_interface(InterfaceConfig::ipv4(
            mac(2),
            Ipv4Addr::new(10, 0, 0, 1),
            24,
            LinkId(1),
        ));
        t.add_node(router).unwrap();
        t.add_link(LinkSpec {
            id: LinkId(1),
            a: InterfaceRef::new(NodeId(1), 0),
            b: InterfaceRef::new(NodeId(2), 0),
            config: LinkConfig::clean(),
        })
        .unwrap();
        t
    }

    #[test]
    fn validates_a_sound_topology() {
        let t = base();
        assert!(t.validate().is_ok());
        assert_eq!(t.nodes().len(), 2);
        assert_eq!(t.links().len(), 1);
        assert_eq!(t.peer(&t.links()[0], NodeId(1)), Some(NodeId(2)));
        assert_eq!(t.interface_for_link(NodeId(2), LinkId(1)), Some(0));
    }

    #[test]
    fn rejects_duplicate_nodes_and_missing_endpoints() {
        let mut t = base();
        t.add_node(NodeConfig::new(NodeId(1), "dup", NodeKind::Router))
            .unwrap();
        assert!(t.validate().is_err());

        let mut t = base();
        t.links[0].b.interface = 9;
        assert!(t.validate().is_err());

        let mut t = base();
        t.links[0].a.node = NodeId(99);
        assert!(t.validate().is_err());

        let mut t = base();
        let duplicate = t.links[0].clone();
        t.links.push(duplicate);
        assert!(t.validate().is_err());
    }

    #[test]
    fn rejects_bad_hosts_and_interfaces() {
        let mut t = Topology::new();
        let mut host = NodeConfig::new(NodeId(1), "host", NodeKind::Client);
        host.add_interface(InterfaceConfig::ipv4(
            mac(1),
            Ipv4Addr::new(10, 0, 0, 1),
            24,
            LinkId(1),
        ));
        host.add_interface(InterfaceConfig::ipv4(
            mac(2),
            Ipv4Addr::new(10, 0, 1, 1),
            24,
            LinkId(2),
        ));
        t.add_node(host).unwrap();
        assert!(matches!(
            t.validate(),
            Err(SimError::InvalidTopology("host must have one interface"))
        ));

        let mut t = Topology::new();
        let mut host = NodeConfig::new(NodeId(1), "host", NodeKind::Client);
        host.add_interface(InterfaceConfig::dhcp(mac(1), LinkId(1)));
        t.add_node(host).unwrap();
        assert!(t.validate().is_err(), "interface references no link");
    }

    #[test]
    fn connected_route_math() {
        let iface = InterfaceConfig::ipv4(
            mac(1),
            Ipv4Addr::new(192, 168, 7, 9),
            24,
            LinkId(1),
        );
        let route = Topology::connected_route(&iface, 0).unwrap();
        assert_eq!(route.prefix.to_string(), "192.168.7.0/24");
        assert!(Topology::connected_route(&InterfaceConfig::dhcp(mac(2), LinkId(1)), 0).is_err());
    }
}
