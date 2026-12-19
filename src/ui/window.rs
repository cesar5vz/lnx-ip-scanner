//! Ventana principal.
use super::{row::Row, settings, table::Table};
use gtk::prelude::*;
use gtk::{gio, glib};
use lnx_ip_scanner::scanner::{self, Event, Options, Scan};
use lnx_ip_scanner::{config::Config, net, ports, range};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::mpsc::TryRecvError;
use std::time::Duration;

/// Eventos por ciclo: mantiene fluida la ventana en redes grandes.
const EVENTS_PER_TICK: usize = 2000;

#[derive(Default)]
struct Counters {
    total: usize,
    alive: usize,
    dead: usize,
    detailed: usize,
}

struct Ui {
    win: gtk::ApplicationWindow,
    table: Table,
    range: gtk::Entry,
    recent: gio::Menu,
    scan_button: gtk::Button,
    scan_icon: gtk::Image,
    scan_label: gtk::Label,
    pause: gtk::ToggleButton,
    placeholder: gtk::Label,
    status: gtk::Label,
    progress: gtk::ProgressBar,
    config: RefCell<Config>,
    scan: RefCell<Option<Scan>>,
    counters: RefCell<Counters>,
    rows: RefCell<HashMap<Ipv4Addr, Row>>,
    stopped: Cell<bool>,
    swept: Cell<f64>,
}

pub fn build(app: &gtk::Application) {
    let config = Config::load();
    let win = gtk::ApplicationWindow::builder()
        .application(app)
        .title("LNX IP Scanner")
        .icon_name("lnx-ip-scanner")
        .default_width(config.window_width)
        .default_height(config.window_height)
        .build();

    let scan_icon = gtk::Image::from_icon_name("media-playback-start-symbolic");
    scan_icon.set_pixel_size(20);
    let scan_label = gtk::Label::builder().label("Escanear").width_chars(8).build();
    let scan_content = gtk::Box::builder().spacing(8).build();
    scan_content.append(&scan_icon);
    scan_content.append(&scan_label);
    let scan_button = gtk::Button::builder()
        .child(&scan_content)
        .action_name("win.scan")
        .tooltip_text("Iniciar o detener el escaneo (F5)")
        .css_classes(["scan-button"])
        .build();
    let pause = gtk::ToggleButton::builder()
        .icon_name("media-playback-pause-symbolic")
        .tooltip_text("Pausar")
        .sensitive(false)
        .build();
    let my_net = gtk::Button::builder()
        .label("Mi red")
        .tooltip_text("Usar el rango de la red a la que estás conectado")
        .action_name("win.my-network")
        .build();
    let inactive = gtk::CheckButton::builder()
        .label("Mostrar inactivos")
        .action_name("win.show-inactive")
        .build();
    let toolbar = gtk::Box::builder().spacing(6).css_classes(["toolbar"]).build();
    toolbar.append(&scan_button);
    toolbar.append(&pause);
    toolbar.append(&gtk::Separator::new(gtk::Orientation::Vertical));
    toolbar.append(&my_net);
    toolbar.append(&gtk::Separator::new(gtk::Orientation::Vertical));
    toolbar.append(&inactive);

    let range = gtk::Entry::builder()
        .hexpand(true)
        .placeholder_text("192.168.1.1-254, 10.0.0.0/24")
        .build();
    let recent = gio::Menu::new();
    let recent_button = gtk::MenuButton::builder()
        .icon_name("pan-down-symbolic")
        .menu_model(&recent)
        .tooltip_text("Redes conectadas y rangos recientes")
        .build();
    let range_box = gtk::Box::builder().css_classes(["linked"]).hexpand(true).build();
    range_box.append(&range);
    range_box.append(&recent_button);
    let search = gtk::SearchEntry::builder().placeholder_text("Buscar").width_chars(22).build();
    let range_bar = gtk::Box::builder().spacing(6).css_classes(["rangebar"]).build();
    range_bar.append(&range_box);
    range_bar.append(&search);

    let table = Table::new(config.show_inactive);
    let scroll = gtk::ScrolledWindow::builder().child(&table.view).vexpand(true).build();
    let placeholder = gtk::Label::builder()
        .css_classes(["dim-label"])
        .can_target(false)
        .wrap(true)
        .justify(gtk::Justification::Center)
        .build();
    let overlay = gtk::Overlay::builder().child(&scroll).build();
    overlay.add_overlay(&placeholder);

    let status = gtk::Label::builder().xalign(0.0).label("Listo").build();
    let progress = gtk::ProgressBar::builder().hexpand(true).valign(gtk::Align::Center).build();
    let status_bar = gtk::Box::builder().spacing(10).css_classes(["statusbar"]).build();
    status_bar.append(&status);
    status_bar.append(&progress);

    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    root.append(&gtk::PopoverMenuBar::from_model(Some(&menu_bar())));
    root.append(&toolbar);
    root.append(&range_bar);
    root.append(&overlay);
    root.append(&status_bar);
    win.set_child(Some(&root));

    let ui = Rc::new(Ui {
        win,
        table,
        range,
        recent,
        scan_button,
        scan_icon,
        scan_label,
        pause,
        placeholder,
        status,
        progress,
        config: RefCell::new(config),
        scan: RefCell::default(),
        counters: RefCell::default(),
        rows: RefCell::default(),
        stopped: Cell::new(false),
        swept: Cell::new(0.0),
    });
    ui.use_my_network();
    ui.refresh_recent();
    ui.add_actions(&search);
    ui.connect_signals(&search);
    ui.update_placeholder();
    ui.win.present();
    ui.scan_button.grab_focus();
}

fn menu_bar() -> gio::Menu {
    let bar = gio::Menu::new();
    for (title, items) in [
        ("_Archivo", &[("Escanear o detener", "win.scan"), ("Salir", "window.close")][..]),
        ("_Ver", &[("Mostrar inactivos", "win.show-inactive"), ("Buscar", "win.search")]),
        ("_Configuración", &[("Opciones…", "win.settings")]),
        ("A_yuda", &[("Acerca de LNX IP Scanner", "win.about")]),
    ] {
        let menu = gio::Menu::new();
        for (label, action) in items {
            menu.append(Some(label), Some(action));
        }
        bar.append_submenu(Some(title), &menu);
    }
    bar
}

impl Ui {
    fn action(self: &Rc<Self>, name: &str, run: impl Fn(&Rc<Self>) + 'static) -> gio::SimpleAction {
        let action = gio::SimpleAction::new(name, None);
        let ui = Rc::downgrade(self);
        action.connect_activate(move |_, _| {
            if let Some(ui) = ui.upgrade() {
                run(&ui);
            }
        });
        self.win.add_action(&action);
        action
    }

    fn action_with_text(self: &Rc<Self>, name: &str, run: impl Fn(&Rc<Self>, &str) + 'static) {
        let action = gio::SimpleAction::new(name, Some(glib::VariantTy::STRING));
        let ui = Rc::downgrade(self);
        action.connect_activate(move |_, value| {
            if let (Some(ui), Some(text)) = (ui.upgrade(), value.and_then(|v| v.str())) {
                run(&ui, text);
            }
        });
        self.win.add_action(&action);
    }

    fn add_actions(self: &Rc<Self>, search: &gtk::SearchEntry) {
        self.action("scan", |ui| if ui.scan.borrow().is_some() { ui.stop() } else { ui.start() });
        self.action("my-network", |ui| ui.use_my_network());
        self.action("settings", |ui| ui.open_settings());
        self.action("about", |ui| ui.about());
        let search = search.clone();
        self.action("search", move |_| {
            search.grab_focus();
        });
        self.action_with_text("use-range", |ui, text| ui.range.set_text(text));
        self.action_with_text("copy", |ui, what| {
            if let Some(row) = ui.table.selected() {
                let text = match what {
                    "ip" => row.ip_text(),
                    "mac" => row.mac(),
                    _ => row.name(),
                };
                ui.win.clipboard().set_text(&text);
            }
        });

        let web = self.action("open-web", |ui| {
            if let Some(url) = ui.table.selected().and_then(|r| r.web_url()) {
                let parent = ui.win.clone();
                gtk::UriLauncher::new(&url).launch(Some(&parent), gio::Cancellable::NONE, |result| {
                    if let Err(e) = result {
                        eprintln!("No se pudo abrir el navegador: {e}");
                    }
                });
            }
        });
        web.set_enabled(false);
        let ui = Rc::downgrade(self);
        self.table.selection.connect_selected_item_notify(move |_| {
            let row = ui.upgrade().and_then(|ui| ui.table.selected());
            web.set_enabled(row.is_some_and(|r| r.web_url().is_some()));
        });

        let show = self.config.borrow().show_inactive;
        let inactive = gio::SimpleAction::new_stateful("show-inactive", None, &show.to_variant());
        let ui = Rc::downgrade(self);
        inactive.connect_change_state(move |action, value| {
            if let (Some(ui), Some(show)) = (ui.upgrade(), value.and_then(|v| v.get::<bool>())) {
                action.set_state(&show.to_variant());
                ui.table.set_show_inactive(show);
                ui.config.borrow_mut().show_inactive = show;
                ui.save();
                ui.update_placeholder();
            }
        });
        self.win.add_action(&inactive);
    }

    fn connect_signals(self: &Rc<Self>, search: &gtk::SearchEntry) {
        let ui = Rc::downgrade(self);
        search.connect_search_changed(move |s| {
            if let Some(ui) = ui.upgrade() {
                ui.table.set_needle(&s.text());
                ui.update_placeholder();
            }
        });
        let ui = Rc::downgrade(self);
        self.range.connect_activate(move |_| {
            if let Some(ui) = ui.upgrade()
                && ui.scan.borrow().is_none()
            {
                ui.start();
            }
        });
        let ui = Rc::downgrade(self);
        self.range.connect_changed(move |_| {
            if let Some(ui) = ui.upgrade() {
                ui.range.remove_css_class("error");
            }
        });
        let ui = Rc::downgrade(self);
        self.pause.connect_toggled(move |button| {
            if let Some(ui) = ui.upgrade() {
                if let Some(scan) = ui.scan.borrow().as_ref() {
                    scan.control.set_paused(button.is_active());
                }
                button.set_tooltip_text(Some(if button.is_active() { "Continuar" } else { "Pausar" }));
                ui.update_status();
            }
        });
        let ui = Rc::downgrade(self);
        self.table.view.connect_activate(move |_, _| {
            if let Some(ui) = ui.upgrade() {
                let _ = WidgetExt::activate_action(&ui.win, "win.open-web", None);
            }
        });
        // La ventana es dueña de la interfaz: se libera cuando se cierra.
        let ui = RefCell::new(Some(self.clone()));
        self.win.connect_close_request(move |win| {
            if let Some(ui) = ui.take() {
                if let Some(scan) = ui.scan.borrow().as_ref() {
                    scan.control.stop();
                }
                if !win.is_maximized() {
                    let mut c = ui.config.borrow_mut();
                    (c.window_width, c.window_height) = win.default_size();
                }
                ui.save();
            }
            glib::Propagation::Proceed
        });
    }

    fn save(&self) {
        if let Err(e) = self.config.borrow().save() {
            eprintln!("No se pudo guardar la configuración: {e}");
        }
    }

    fn use_my_network(&self) {
        match net::networks().first() {
            Some(net) => self.range.set_text(&net.range()),
            None => self.status.set_text("No se detectó ninguna red conectada"),
        }
    }

    fn refresh_recent(&self) {
        self.recent.remove_all();
        let section = |title: &str, entries: Vec<(String, String)>| {
            if entries.is_empty() {
                return;
            }
            let menu = gio::Menu::new();
            for (label, range) in entries {
                let item = gio::MenuItem::new(Some(&label.replace('_', "__")), None);
                item.set_action_and_target_value(Some("win.use-range"), Some(&range.to_variant()));
                menu.append_item(&item);
            }
            self.recent.append_section(Some(title), &menu);
        };
        section(
            "Redes conectadas",
            net::networks().iter().map(|n| (format!("{} ({})", n.range(), n.iface), n.range())).collect(),
        );
        section(
            "Recientes",
            self.config.borrow().recent_ranges.iter().map(|r| (r.clone(), r.clone())).collect(),
        );
    }

    fn start(self: &Rc<Self>) {
        let text = self.range.text().trim().to_string();
        let ips = match range::parse(&text) {
            Ok(ips) => ips,
            Err(e) => {
                self.range.add_css_class("error");
                self.range.grab_focus();
                self.status.set_text(&e);
                return;
            }
        };
        let options = {
            let mut c = self.config.borrow_mut();
            c.remember_range(&text);
            Options {
                timeout: Duration::from_millis(c.timeout_ms.into()),
                retries: c.retries,
                ports: if c.scan_ports { ports::parse(&c.ports).unwrap_or_default() } else { vec![] },
            }
        };
        self.save();
        self.refresh_recent();

        self.rows.borrow_mut().clear();
        self.table.store.remove_all();
        self.counters.replace(Counters { total: ips.len(), ..Counters::default() });
        self.stopped.set(false);
        self.scan.replace(Some(scanner::start(ips, options)));
        self.set_scanning(true);

        let ui = Rc::downgrade(self);
        glib::timeout_add_local(Duration::from_millis(60), move || match ui.upgrade() {
            Some(ui) => ui.drain(),
            None => glib::ControlFlow::Break,
        });
    }

    fn stop(&self) {
        if let Some(scan) = self.scan.borrow().as_ref() {
            self.stopped.set(true);
            scan.control.stop();
        }
    }

    fn set_scanning(&self, on: bool) {
        self.scan_icon.set_icon_name(Some(if on {
            "media-playback-stop-symbolic"
        } else {
            "media-playback-start-symbolic"
        }));
        self.scan_label.set_text(if on { "Detener" } else { "Escanear" });
        if on {
            // Sacar el foco antes de deshabilitar el campo; si no, GTK emite un aviso.
            self.scan_button.grab_focus();
        }
        self.range.set_sensitive(!on);
        self.pause.set_active(false);
        self.pause.set_sensitive(on);
        self.update_status();
        self.update_placeholder();
    }

    fn drain(&self) -> glib::ControlFlow {
        let mut fresh = Vec::new();
        let (mut finished, mut changed, mut error) = (false, false, None);
        {
            let scan = self.scan.borrow();
            let Some(scan) = scan.as_ref() else { return glib::ControlFlow::Break };
            let mut counters = self.counters.borrow_mut();
            let mut rows = self.rows.borrow_mut();
            for _ in 0..EVENTS_PER_TICK {
                match scan.events.try_recv() {
                    Ok(Event::Alive(ip)) => {
                        counters.alive += 1;
                        let row = Row::new(ip, true);
                        rows.insert(ip, row.clone());
                        fresh.push(row);
                    }
                    Ok(Event::Dead(ip)) => {
                        counters.dead += 1;
                        fresh.push(Row::new(ip, false));
                    }
                    Ok(Event::Details(ip, d)) => {
                        counters.detailed += 1;
                        if let Some(row) = rows.get(&ip) {
                            row.set_name(d.name);
                            row.set_mac(d.mac);
                            row.set_vendor(d.vendor);
                            let open: Vec<String> = d.ports.iter().map(u16::to_string).collect();
                            row.set_ports(open.join(", "));
                            changed = true;
                        }
                    }
                    Ok(Event::Error(e)) => error = Some(e),
                    Ok(Event::Finished) | Err(TryRecvError::Disconnected) => {
                        finished = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
        }
        let added = !fresh.is_empty();
        if added {
            self.table.store.extend_from_slice(&fresh);
        }
        if changed {
            self.table.refresh();
        }
        if finished {
            self.update_status();
            self.scan.replace(None);
            self.set_scanning(false);
        } else {
            self.update_status();
            if added {
                self.update_placeholder();
            }
        }
        if let Some(e) = error {
            self.stopped.set(true);
            self.status.set_text(&e);
            gtk::AlertDialog::builder().message("Error de escaneo").detail(&e).build().show(Some(&self.win));
        }
        if finished { glib::ControlFlow::Break } else { glib::ControlFlow::Continue }
    }

    fn update_status(&self) {
        let c = self.counters.borrow();
        if c.total == 0 {
            return;
        }
        // El barrido de ping es la mayor parte del trabajo; el resto, completar los datos.
        let swept = self.scan.borrow().as_ref().map_or(self.swept.get(), |s| s.control.swept());
        self.swept.set(swept);
        let fraction = (0.7 * swept + 0.3 * (c.dead + c.detailed) as f64) / c.total as f64;
        self.progress.set_fraction(fraction);
        let note = match (self.scan.borrow().is_some(), self.pause.is_active(), self.stopped.get()) {
            (true, true, _) => " (en pausa)",
            (false, _, true) => " (detenido)",
            _ => "",
        };
        let plural = if c.alive == 1 { "activo" } else { "activos" };
        self.status.set_text(&format!(
            "{:.0}%, {} {plural}, {} sin respuesta{note}",
            (fraction * 100.0).floor(),
            c.alive,
            c.dead
        ));
    }

    fn update_placeholder(&self) {
        let empty = self.table.selection.n_items() == 0;
        self.placeholder.set_visible(empty);
        self.placeholder.set_text(if self.scan.borrow().is_some() {
            "Buscando equipos…"
        } else if self.table.store.n_items() > 0 {
            "Ningún equipo para mostrar"
        } else {
            "Presioná «Escanear» para buscar los equipos conectados a tu red"
        });
    }

    fn open_settings(self: &Rc<Self>) {
        let ui = Rc::downgrade(self);
        let current = self.config.borrow().clone();
        settings::open(&self.win, &current, move |new| {
            if let Some(ui) = ui.upgrade() {
                let show = new.show_inactive;
                {
                    // El diálogo no modifica los rangos recientes ni el tamaño.
                    let mut c = ui.config.borrow_mut();
                    c.scan_ports = new.scan_ports;
                    c.ports = new.ports;
                    c.timeout_ms = new.timeout_ms;
                    c.retries = new.retries;
                }
                // Cambia el estado, la tabla y guarda todo.
                gio::prelude::ActionGroupExt::change_action_state(&ui.win, "show-inactive", &show.to_variant());
            }
        });
    }

    fn about(&self) {
        gtk::AboutDialog::builder()
            .transient_for(&self.win)
            .modal(true)
            .program_name("LNX IP Scanner")
            .logo_icon_name("lnx-ip-scanner")
            .version(env!("CARGO_PKG_VERSION"))
            .comments("Escáner simple y rápido de equipos en la red local.")
            .build()
            .present();
    }
}
