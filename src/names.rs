//! Nombre de un equipo: /etc/hosts, DNS inverso, mDNS y NetBIOS, consultados a la vez.
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const DNS_ID: u16 = 0x4c49;
const MDNS_ID: u16 = 0x4c4d;
const NETBIOS_ID: u16 = 0x4c4e;

pub struct Resolver {
    dns: Option<SocketAddrV4>,
    hosts: String,
}

impl Resolver {
    pub fn from_system() -> Self {
        let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let dns = conf.lines().find_map(|l| {
            let ip = l.trim().strip_prefix("nameserver")?.trim().parse().ok()?;
            Some(SocketAddrV4::new(ip, 53))
        });
        Self { dns, hosts: std::fs::read_to_string("/etc/hosts").unwrap_or_default() }
    }

    pub fn lookup(&self, ip: Ipv4Addr, timeout: Duration, go: &dyn Fn() -> bool) -> Option<String> {
        from_hosts(&self.hosts, ip).or_else(|| self.query(ip, timeout, go))
    }

    fn query(&self, ip: Ipv4Addr, timeout: Duration, go: &dyn Fn() -> bool) -> Option<String> {
        let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
        if let Some(dns) = self.dns {
            let _ = sock.send_to(&ptr_query(DNS_ID, ip), dns);
        }
        let mdns = ptr_query(MDNS_ID, ip);
        let _ = sock.send_to(&mdns, (ip, 5353));
        let _ = sock.send_to(&mdns, (Ipv4Addr::new(224, 0, 0, 251), 5353));
        let _ = sock.send_to(&netbios_query(), (ip, 137));

        let deadline = Instant::now() + timeout;
        let mut fallback: Option<(u8, String)> = None; // prioridad menor = mejor
        let mut buf = [0u8; 2048];
        while go() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left.min(Duration::from_millis(100)))).ok()?;
            let Ok((n, SocketAddr::V4(from))) = sock.recv_from(&mut buf) else { continue };
            let msg = &buf[..n];
            if n < 12 {
                continue;
            }
            match u16::from_be_bytes([msg[0], msg[1]]) {
                DNS_ID if Some(from) == self.dns => {
                    if let Some(name) = ptr_answer(msg) {
                        return Some(name);
                    }
                }
                MDNS_ID | 0 if *from.ip() == ip => {
                    if let Some(name) = ptr_answer(msg) {
                        fallback = Some((1, name));
                    }
                }
                NETBIOS_ID if *from.ip() == ip => {
                    if let Some(name) = netbios_answer(msg)
                        && fallback.is_none()
                    {
                        fallback = Some((2, name));
                    }
                }
                _ => {}
            }
        }
        fallback.map(|(_, name)| name)
    }
}

fn from_hosts(hosts: &str, ip: Ipv4Addr) -> Option<String> {
    hosts.lines().find_map(|l| {
        let mut f = l.split('#').next()?.split_whitespace();
        (f.next()?.parse() == Ok(ip)).then(|| f.next().map(str::to_string))?
    })
}

fn header(id: u16, flags: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    for word in [id, flags, 1, 0, 0, 0] {
        q.extend(word.to_be_bytes());
    }
    q
}

fn ptr_query(id: u16, ip: Ipv4Addr) -> Vec<u8> {
    let mut q = header(id, if id == DNS_ID { 0x0100 } else { 0 });
    let [a, b, c, d] = ip.octets();
    for label in [&d.to_string(), &c.to_string(), &b.to_string(), &a.to_string(), "in-addr", "arpa"] {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 12, 0, 1]);
    q
}

/// Consulta NBSTAT del nombre comodín `*`.
fn netbios_query() -> Vec<u8> {
    let mut q = header(NETBIOS_ID, 0);
    q.push(32);
    q.extend(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    q.extend([0, 0, 0x21, 0, 1]);
    q
}

fn word(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]))
}

/// Lee un nombre DNS (con compresión). Devuelve el nombre y la posición siguiente.
fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(at)? as usize;
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(at + 1)));
        }
        if len & 0xc0 == 0xc0 {
            end.get_or_insert(at + 2);
            at = word(msg, at)? as usize & 0x3fff;
        } else {
            labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).into_owned());
            at += len + 1;
        }
    }
    None
}

/// Posición, tipo y datos de cada respuesta.
fn answers(msg: &[u8]) -> Option<Vec<(usize, u16)>> {
    if word(msg, 2)? & 0x8000 == 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..word(msg, 4)? {
        at = read_name(msg, at)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..word(msg, 6)? {
        at = read_name(msg, at)?.1;
        out.push((at + 10, word(msg, at)?));
        at += 10 + word(msg, at + 8)? as usize;
    }
    Some(out)
}

fn ptr_answer(msg: &[u8]) -> Option<String> {
    let (at, _) = answers(msg)?.into_iter().find(|(_, kind)| *kind == 12)?;
    clean(&read_name(msg, at)?.0)
}

fn netbios_answer(msg: &[u8]) -> Option<String> {
    let (at, _) = answers(msg)?.into_iter().find(|(_, kind)| *kind == 0x21)?;
    let count = *msg.get(at)? as usize;
    (0..count).find_map(|i| {
        let e = msg.get(at + 1 + i * 18..at + 19 + i * 18)?;
        let group = e[16] & 0x80 != 0;
        (e[15] == 0 && !group).then(|| clean(&String::from_utf8_lossy(&e[..15])))?
    })
}

/// El nombre lo envía otro equipo: se descartan caracteres de control.
fn clean(name: &str) -> Option<String> {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    let name = name.trim().trim_end_matches('.');
    let name = name.strip_suffix(".local").unwrap_or(name);
    (!name.is_empty()).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respuesta_ptr_con_compresion() {
        let mut m = ptr_query(DNS_ID, Ipv4Addr::new(10, 0, 0, 7));
        m[2] = 0x81;
        m[7] = 1;
        m.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 9, 0, 10]);
        m.extend(b"\x02pc\x05local\x00");
        assert_eq!(ptr_answer(&m).as_deref(), Some("pc"));
        for n in 0..m.len() {
            let _ = ptr_answer(&m[..n]); // mensajes truncados: nunca debe fallar
        }
    }

    #[test]
    fn puntero_circular() {
        let mut m = header(DNS_ID, 0x8000);
        m.extend([0xc0, 12]);
        assert!(ptr_answer(&m).is_none());
    }

    #[test]
    fn respuesta_netbios() {
        let mut m = header(NETBIOS_ID, 0x8400);
        m[5] = 0;
        m[7] = 1;
        m.extend([0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 37, 2]);
        m.extend(b"GRUPO          \x00\x84\x00");
        m.extend(b"PC-VENTAS      \x00\x04\x00");
        assert_eq!(netbios_answer(&m).as_deref(), Some("PC-VENTAS"));
    }

    #[test]
    fn archivo_hosts() {
        let h = "# x\n10.0.0.5 nas nas.casa # y\n";
        assert_eq!(from_hosts(h, Ipv4Addr::new(10, 0, 0, 5)).as_deref(), Some("nas"));
        assert_eq!(from_hosts(h, Ipv4Addr::new(10, 0, 0, 6)), None);
    }
}
