# Seed corpus

Hand-built valid packets used as mutation seeds:

| file | contents |
|---|---|
| `arp-request.bin` | Ethernet + ARP request |
| `ipv4-icmp.bin` | Ethernet + IPv4 + ICMP echo with FCS |
| `ipv4-tcp-syn.bin` | Ethernet + IPv4 + TCP SYN with checksums |
| `ipv4-dns-query.bin` | Ethernet + IPv4 + UDP + DNS A query |
| `dhcp-discover.bin` | BOOTP/DHCP DISCOVER with magic cookie |

Frames with an FCS use the standard little-endian CRC-32; the others are valid
Ethernet payloads without a trailer so parsers that do not verify an FCS can
also consume them.
