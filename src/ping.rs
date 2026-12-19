//! Ping ICMP sin privilegios (socket de datagramas ICMP de Linux).
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

pub fn open() -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM.cloexec(), Some(Protocol::ICMPV4))
        .map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => io::Error::new(
                e.kind(),
                "el sistema no permite hacer ping sin privilegios (net.ipv4.ping_group_range)",
            ),
            _ => e,
        })?;
    let _ = sock.set_send_buffer_size(1 << 20);
    let _ = sock.set_recv_buffer_size(1 << 20);
    // Con el búfer lleno de paquetes a la espera de ARP, no quedarse bloqueado.
    sock.set_write_timeout(Some(Duration::from_millis(200)))?;
    Ok(sock)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 =
        data.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn echo_request(seq: u16) -> [u8; 40] {
    let mut p = [0u8; 40];
    p[0] = 8;
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..].copy_from_slice(b"lnx-ip-scanner ping ------------");
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

/// Hace ping a un grupo de direcciones en paralelo. Llama a `on_reply` apenas responde cada una
/// y a `on_progress` con la fracción de tiempo transcurrida (0 a 1).
pub fn sweep(
    ips: &[Ipv4Addr],
    timeout: Duration,
    attempts: u32,
    keep_going: &dyn Fn() -> bool,
    on_reply: &mut dyn FnMut(Ipv4Addr),
    on_progress: &mut dyn FnMut(f64),
) -> io::Result<Vec<Ipv4Addr>> {
    let mut sock = open()?;
    let mut pending: HashMap<Ipv4Addr, u16> =
        ips.iter().enumerate().map(|(i, ip)| (*ip, i as u16)).collect();
    let mut buf = [0u8; 1500];
    let attempts = attempts.max(1);
    for attempt in 0..attempts {
        if pending.is_empty() || !keep_going() {
            break;
        }
        for ip in ips.iter().filter(|ip| pending.contains_key(ip)) {
            // Un destino inalcanzable no debe cortar el barrido.
            let _ = sock.send_to(&echo_request(pending[ip]), &SocketAddrV4::new(*ip, 0).into());
        }
        let deadline = Instant::now() + timeout;
        while !pending.is_empty() && keep_going() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let elapsed = 1.0 - left.as_secs_f64() / timeout.as_secs_f64();
            on_progress((f64::from(attempt) + elapsed) / f64::from(attempts));
            sock.set_read_timeout(Some(left.min(Duration::from_millis(100))))?;
            match sock.read(&mut buf) {
                // La IP de origen se toma del número de secuencia, propio de cada destino.
                Ok(n) if n >= 8 && buf[0] == 0 => {
                    let seq = u16::from_be_bytes([buf[6], buf[7]]) as usize;
                    if let Some(ip) = ips.get(seq)
                        && pending.remove(ip).is_some()
                    {
                        on_reply(*ip);
                    }
                }
                _ => {}
            }
        }
    }
    let mut rest: Vec<_> = pending.into_keys().collect();
    rest.sort_unstable();
    Ok(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suma_de_control() {
        assert_eq!(checksum(&echo_request(7)), 0);
    }

    #[test]
    fn ping_local() {
        let me = Ipv4Addr::LOCALHOST;
        let mut seen = vec![];
        let rest =
            sweep(&[me], Duration::from_millis(500), 1, &|| true, &mut |ip| seen.push(ip), &mut |_| {})
                .unwrap();
        assert_eq!((seen, rest), (vec![me], vec![]));
    }
}
