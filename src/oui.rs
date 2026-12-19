//! Fabricante según el prefijo de la MAC (registro público de la IEEE).
use std::collections::HashMap;
use std::sync::LazyLock;

static TABLE: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    include_str!("../data/oui.tsv").lines().filter_map(|l| l.split_once('\t')).collect()
});

pub fn vendor(mac: &[u8; 6]) -> &'static str {
    let hex: String = mac.iter().map(|b| format!("{b:02X}")).collect();
    // Las asignaciones pequeñas (9 y 7 dígitos) son más específicas que las de 6.
    for len in [9, 7, 6] {
        if let Some(name) = TABLE.get(&hex[..len]) {
            return name;
        }
    }
    // Bit "administrada localmente": teléfonos y equipos con MAC aleatoria.
    if mac[0] & 2 != 0 { "(MAC privada)" } else { "" }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.map(|b| format!("{b:02X}")).join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busca_fabricante() {
        assert_eq!(vendor(&[0, 0, 0, 1, 2, 3]), "XEROX CORPORATION");
        assert_eq!(vendor(&[0x02, 0xfe, 0xfe, 1, 2, 3]), "(MAC privada)");
        assert_eq!(format_mac(&[0, 0x1b, 2, 3, 4, 255]), "00:1B:02:03:04:FF");
    }
}
