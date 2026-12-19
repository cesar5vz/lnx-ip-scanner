//! Configuración persistente en ~/.config/lnx-ip-scanner/config.toml
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const MAX_RECENT: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub show_inactive: bool,
    pub scan_ports: bool,
    pub ports: String,
    pub timeout_ms: u32,
    pub retries: u32,
    pub window_width: i32,
    pub window_height: i32,
    /// Rangos usados, el más reciente primero.
    pub recent_ranges: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            show_inactive: false,
            scan_ports: true,
            ports: "80, 443".into(),
            timeout_ms: 1000,
            retries: 1,
            window_width: 930,
            window_height: 500,
            recent_ranges: Vec::new(),
        }
    }
}

impl Config {
    fn path() -> PathBuf {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"))
            .join("lnx-ip-scanner/config.toml")
    }

    pub fn load() -> Self {
        std::fs::read_to_string(Self::path()).map(|t| Self::from_text(&t)).unwrap_or_default()
    }

    fn from_text(text: &str) -> Self {
        let mut c: Self = toml::from_str(text).unwrap_or_else(|e| {
            eprintln!("Configuración no válida, se usan los valores por defecto: {e}");
            Self::default()
        });
        c.timeout_ms = c.timeout_ms.clamp(100, 10_000);
        c.retries = c.retries.min(5);
        c.window_width = c.window_width.clamp(500, 10_000);
        c.window_height = c.window_height.clamp(300, 10_000);
        c.recent_ranges.truncate(MAX_RECENT);
        c
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::path();
        std::fs::create_dir_all(path.parent().expect("la ruta tiene carpeta"))?;
        // Se escribe aparte y se renombra para no dejar nunca un archivo a medias.
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, toml::to_string(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }

    pub fn remember_range(&mut self, range: &str) {
        self.recent_ranges.retain(|r| r != range);
        self.recent_ranges.insert(0, range.to_string());
        self.recent_ranges.truncate(MAX_RECENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_y_vuelta() {
        let mut c = Config { show_inactive: true, ports: "22".into(), ..Config::default() };
        c.remember_range("10.0.0.1-5");
        assert_eq!(Config::from_text(&toml::to_string(&c).unwrap()), c);
    }

    #[test]
    fn archivo_parcial_o_roto() {
        assert_eq!(Config::from_text("esto no es toml"), Config::default());
        let c = Config::from_text("retries = 99\nscan_ports = false");
        assert_eq!((c.retries, c.scan_ports, c.timeout_ms), (5, false, 1000));
    }

    #[test]
    fn recientes_sin_repetir() {
        let mut c = Config::default();
        for i in 0..20 {
            c.remember_range(&format!("10.0.0.{i}"));
        }
        c.remember_range("10.0.0.15");
        assert_eq!(c.recent_ranges.len(), MAX_RECENT);
        assert_eq!(c.recent_ranges[0], "10.0.0.15");
    }
}
