//! Interpretación de rangos de IP: `10.0.0.1-254`, `10.0.0.1-10.0.1.20`, `10.0.0.0/24`, separados por coma.
use std::net::Ipv4Addr;

pub const MAX_HOSTS: usize = 65_536;

pub fn parse(text: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut spans: Vec<(u32, u32)> = Vec::new();
    for part in text.split([',', ';']).map(str::trim).filter(|p| !p.is_empty()) {
        spans.push(parse_one(part)?);
    }
    if spans.is_empty() {
        return Err("Indicá un rango de IP, por ejemplo 192.168.1.1-254".into());
    }
    let total: u64 = spans.iter().map(|(a, b)| u64::from(b - a) + 1).sum();
    if total > MAX_HOSTS as u64 {
        return Err(format!("El rango es demasiado grande (máximo {MAX_HOSTS} direcciones)"));
    }
    let mut ips: Vec<u32> = spans.into_iter().flat_map(|(a, b)| a..=b).collect();
    ips.sort_unstable();
    ips.dedup();
    Ok(ips.into_iter().map(Ipv4Addr::from).collect())
}

fn parse_one(part: &str) -> Result<(u32, u32), String> {
    let bad = || format!("Rango no válido: «{part}»");
    let ip = |s: &str| s.trim().parse::<Ipv4Addr>().map(u32::from).map_err(|_| bad());
    if let Some((base, bits)) = part.split_once('/') {
        let bits: u8 = bits.trim().parse().map_err(|_| bad())?;
        if bits > 32 {
            return Err(bad());
        }
        return Ok(hosts_of(ip(base)?, bits));
    }
    if let Some((from, to)) = part.split_once('-') {
        let from = ip(from)?;
        let to = match to.trim().parse::<u8>() {
            Ok(last) => (from & 0xffff_ff00) | u32::from(last),
            Err(_) => ip(to)?,
        };
        return if from <= to { Ok((from, to)) } else { Err(bad()) };
    }
    let one = ip(part)?;
    Ok((one, one))
}

/// Primera y última IP utilizable de una red (sin dirección de red ni broadcast).
pub fn hosts_of(ip: u32, bits: u8) -> (u32, u32) {
    let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
    let (first, last) = (ip & mask, ip | !mask);
    if bits >= 31 { (first, last) } else { (first + 1, last - 1) }
}

pub fn format_span(first: u32, last: u32) -> String {
    let (a, b) = (Ipv4Addr::from(first), Ipv4Addr::from(last));
    if first == last {
        a.to_string()
    } else if first >> 8 == last >> 8 {
        format!("{a}-{}", b.octets()[3])
    } else {
        format!("{a}-{b}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formas_validas() {
        assert_eq!(parse("192.168.20.1-254").unwrap().len(), 254);
        assert_eq!(parse("192.168.20.77/24").unwrap().len(), 254);
        assert_eq!(parse("10.0.0.250-10.0.1.5").unwrap().len(), 12);
        assert_eq!(parse("10.0.0.1, 10.0.0.1-3").unwrap().len(), 3);
        assert_eq!(parse("10.0.0.4/31").unwrap().len(), 2);
        assert_eq!(parse("10.0.0.4/32").unwrap().len(), 1);
    }

    #[test]
    fn formas_invalidas() {
        for t in ["", "hola", "10.0.0.9-3", "10.0.0.0/33", "10.0.0.0/8", "0.0.0.0/0", "10.0.0.1-300"] {
            assert!(parse(t).is_err(), "{t}");
        }
    }

    #[test]
    fn formato() {
        let (a, b) = hosts_of(u32::from(Ipv4Addr::new(192, 168, 20, 243)), 24);
        assert_eq!(format_span(a, b), "192.168.20.1-254");
        let (a, b) = hosts_of(u32::from(Ipv4Addr::new(10, 0, 1, 9)), 23);
        assert_eq!(format_span(a, b), "10.0.0.1-10.0.1.254");
    }
}
