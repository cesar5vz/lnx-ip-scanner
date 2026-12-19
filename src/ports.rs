//! Comprobación de puertos TCP por conexión.
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const MAX_PORTS: usize = 1024;

/// Interpreta `80, 443, 8000-8010`.
pub fn parse(text: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in text.split([',', ';', ' ']).map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || format!("Puerto no válido: «{part}»");
        let num = |s: &str| s.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(bad);
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (num(a)?, num(b)?),
            None => (num(part)?, num(part)?),
        };
        if a > b {
            return Err(bad());
        }
        out.extend(a..=b);
    }
    out.sort_unstable();
    out.dedup();
    match out.len() {
        0 => Err("Indicá al menos un puerto".into()),
        n if n > MAX_PORTS => Err(format!("Demasiados puertos (máximo {MAX_PORTS})")),
        _ => Ok(out),
    }
}

pub fn scan(ip: Ipv4Addr, ports: &[u16], timeout: Duration, go: &(dyn Fn() -> bool + Sync)) -> Vec<u16> {
    let next = AtomicUsize::new(0);
    let open = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..ports.len().min(16) {
            s.spawn(|| {
                while go()
                    && let Some(port) = ports.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let addr = SocketAddr::new(IpAddr::V4(ip), *port);
                    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                        open.lock().unwrap().push(*port);
                    }
                }
            });
        }
    });
    let mut open = open.into_inner().unwrap();
    open.sort_unstable();
    open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listas() {
        assert_eq!(parse("443, 80,8000-8002").unwrap(), [80, 443, 8000, 8001, 8002]);
        for t in ["", "0", "x", "90-80", "70000", "1-65535"] {
            assert!(parse(t).is_err(), "{t}");
        }
    }

    #[test]
    fn detecta_abierto_y_cerrado() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = {
            let tmp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap().port()
        };
        let port = l.local_addr().unwrap().port();
        let got = scan(Ipv4Addr::LOCALHOST, &[port, closed], Duration::from_millis(300), &|| true);
        assert_eq!(got, [port]);
    }
}
