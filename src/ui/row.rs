//! Una fila de la lista.
use gtk::glib;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use std::cell::{Cell, RefCell};
use std::net::Ipv4Addr;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::Row)]
    pub struct Row {
        #[property(get, set)]
        pub ip: Cell<u32>,
        #[property(get, set)]
        pub alive: Cell<bool>,
        #[property(get, set)]
        pub name: RefCell<String>,
        #[property(get, set)]
        pub vendor: RefCell<String>,
        #[property(get, set)]
        pub mac: RefCell<String>,
        #[property(get, set)]
        pub ports: RefCell<String>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Row {
        const NAME: &'static str = "LnxIpScannerRow";
        type Type = super::Row;
    }

    #[glib::derived_properties]
    impl ObjectImpl for Row {}
}

glib::wrapper! {
    pub struct Row(ObjectSubclass<imp::Row>);
}

impl Row {
    pub fn new(ip: Ipv4Addr, alive: bool) -> Self {
        glib::Object::builder().property("ip", u32::from(ip)).property("alive", alive).build()
    }

    pub fn ip_text(&self) -> String {
        Ipv4Addr::from(self.ip()).to_string()
    }

    /// Dirección web del equipo, si tiene un puerto web conocido abierto.
    pub fn web_url(&self) -> Option<String> {
        let ports = self.ports();
        let open: Vec<u16> = ports.split(", ").filter_map(|p| p.parse().ok()).collect();
        let ip = self.ip_text();
        [(80, "http", ""), (443, "https", ""), (8080, "http", ":8080"), (8443, "https", ":8443")]
            .into_iter()
            .find(|(port, ..)| open.contains(port))
            .map(|(_, scheme, suffix)| format!("{scheme}://{ip}{suffix}/"))
    }

    pub fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || [self.ip_text(), self.name(), self.vendor(), self.mac(), self.ports()]
                .iter()
                .any(|text| text.to_lowercase().contains(needle))
    }
}
