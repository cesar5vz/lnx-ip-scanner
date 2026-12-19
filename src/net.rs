//! Redes locales y tabla de vecinos (ARP) del núcleo.
use crate::range;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Network {
    pub iface: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

impl Network {
    /// Rango sugerido. Las redes más grandes que /22 se limitan al /24 propio.
    pub fn range(&self) -> String {
        let bits = if self.prefix < 22 { 24 } else { self.prefix };
        let (first, last) = range::hosts_of(self.ip.into(), bits);
        range::format_span(first, last)
    }

    pub fn mac(&self) -> Option<[u8; 6]> {
        let text = std::fs::read_to_string(format!("/sys/class/net/{}/address", self.iface)).ok()?;
        let bytes: Vec<u8> =
            text.trim().split(':').filter_map(|p| u8::from_str_radix(p, 16).ok()).collect();
        bytes.try_into().ok().filter(|m| *m != [0; 6])
    }
}

/// Redes IPv4 activas; la primera es la de la ruta por defecto.
pub fn networks() -> Vec<Network> {
    let mut found = Vec::new();
    // SAFETY: se recorre la lista enlazada que devuelve getifaddrs y se libera una sola vez.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return found;
        }
        let mut cur = head;
        while let Some(ifa) = cur.as_ref() {
            cur = ifa.ifa_next;
            let up = libc::IFF_UP as u32;
            let loopback = libc::IFF_LOOPBACK as u32;
            if ifa.ifa_addr.is_null()
                || ifa.ifa_netmask.is_null()
                || i32::from((*ifa.ifa_addr).sa_family) != libc::AF_INET
                || ifa.ifa_flags & up == 0
                || ifa.ifa_flags & loopback != 0
            {
                continue;
            }
            let addr = |p: *mut libc::sockaddr| {
                u32::from_be((*p.cast::<libc::sockaddr_in>()).sin_addr.s_addr)
            };
            found.push(Network {
                iface: std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned(),
                ip: addr(ifa.ifa_addr).into(),
                prefix: addr(ifa.ifa_netmask).count_ones() as u8,
            });
        }
        libc::freeifaddrs(head);
    }
    let default = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|routes| default_iface(&routes));
    found.sort_by_key(|n| Some(&n.iface) != default.as_ref());
    found
}

fn default_iface(routes: &str) -> Option<String> {
    routes
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 7 && f[1] == "00000000" && f[7] == "00000000")
                .then(|| (f[6].parse::<u32>().unwrap_or(u32::MAX), f[0].to_string()))
        })
        .min()
        .map(|(_, name)| name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Respondió ARP hace instantes: el equipo está encendido.
    Confirmed,
    /// Hay una MAC guardada, pero todavía no se confirmó que siga ahí.
    Doubtful,
    Failed,
}

#[derive(Debug, Clone, Copy)]
pub struct Neighbor {
    pub mac: Option<[u8; 6]>,
    pub reach: Reach,
}

/// Lee la tabla de vecinos por netlink (no necesita permisos especiales).
pub fn neighbors() -> io::Result<HashMap<Ipv4Addr, Neighbor>> {
    let mut sock = Socket::new(
        Domain::from(libc::AF_NETLINK),
        Type::RAW.cloexec(),
        Some(Protocol::from(libc::NETLINK_ROUTE)),
    )?;
    sock.set_read_timeout(Some(Duration::from_secs(1)))?;

    // nlmsghdr (16 bytes) + ndmsg (12 bytes)
    let mut req = Vec::with_capacity(28);
    req.extend(28u32.to_ne_bytes());
    req.extend(libc::RTM_GETNEIGH.to_ne_bytes());
    req.extend(((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    req.extend(1u32.to_ne_bytes());
    req.extend(0u32.to_ne_bytes());
    req.push(libc::AF_INET as u8);
    req.extend([0u8; 11]);
    sock.send(&req)?;

    let mut table = HashMap::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = sock.read(&mut buf)?;
        if n == 0 || parse_neighbors(&buf[..n], &mut table) {
            return Ok(table);
        }
    }
}

fn u16_at(b: &[u8], i: usize) -> usize {
    u16::from_ne_bytes([b[i], b[i + 1]]) as usize
}

/// Devuelve `true` cuando el volcado terminó.
fn parse_neighbors(mut data: &[u8], table: &mut HashMap<Ipv4Addr, Neighbor>) -> bool {
    while data.len() >= 16 {
        let len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if len < 16 || len > data.len() {
            return true;
        }
        let kind = u16_at(data, 4);
        if kind == libc::NLMSG_DONE as usize || kind == libc::NLMSG_ERROR as usize {
            return true;
        }
        let msg = &data[..len];
        if kind == libc::RTM_NEWNEIGH as usize && len >= 28 {
            let state = u16_at(msg, 24) as u16;
            let (mut ip, mut mac) = (None, None);
            let mut attrs = &msg[28..];
            while attrs.len() >= 4 {
                let alen = u16_at(attrs, 0);
                if alen < 4 || alen > attrs.len() {
                    break;
                }
                let value = &attrs[4..alen];
                match u16_at(attrs, 2) as u16 {
                    libc::NDA_DST => ip = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from),
                    libc::NDA_LLADDR => mac = <[u8; 6]>::try_from(value).ok(),
                    _ => {}
                }
                attrs = &attrs[alen.next_multiple_of(4).min(attrs.len())..];
            }
            let reach = if state & libc::NUD_REACHABLE != 0 {
                Reach::Confirmed
            } else if state & (libc::NUD_STALE | libc::NUD_DELAY | libc::NUD_PROBE) != 0 {
                Reach::Doubtful
            } else {
                Reach::Failed
            };
            if let Some(ip) = ip {
                table.insert(ip, Neighbor { mac, reach });
            }
        }
        data = &data[len.next_multiple_of(4).min(data.len())..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruta_por_defecto() {
        let t = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
                 eth0 00000000 0114A8C0 0003 0 0 600 00000000 0 0 0\n\
                 wlan0 00000000 0114A8C0 0003 0 0 100 00000000 0 0 0\n\
                 tun0 0000000A 00000000 0001 0 0 0 000000FF 0 0 0\n";
        assert_eq!(default_iface(t).as_deref(), Some("wlan0"));
    }

    #[test]
    fn rango_sugerido_acotado() {
        let net = |prefix| Network { iface: "x".into(), ip: Ipv4Addr::new(10, 1, 2, 3), prefix };
        assert_eq!(net(24).range(), "10.1.2.1-254");
        assert_eq!(net(8).range(), "10.1.2.1-254");
    }

    #[test]
    fn lee_tabla_de_vecinos() {
        neighbors().unwrap();
    }
}
