//! Diálogo de configuración.
use gtk::prelude::*;
use lnx_ip_scanner::{config::Config, ports};

pub fn open(parent: &gtk::ApplicationWindow, current: &Config, on_save: impl Fn(Config) + 'static) {
    let show = gtk::CheckButton::builder()
        .label("Mostrar también las IP inactivas")
        .active(current.show_inactive)
        .build();
    let scan = gtk::CheckButton::builder()
        .label("Buscar puertos abiertos en los equipos activos")
        .active(current.scan_ports)
        .build();
    let list = gtk::Entry::builder().text(&current.ports).hexpand(true).build();
    scan.bind_property("active", &list, "sensitive").sync_create().build();
    let timeout = gtk::SpinButton::with_range(100.0, 10_000.0, 100.0);
    timeout.set_value(current.timeout_ms.into());
    let retries = gtk::SpinButton::with_range(0.0, 5.0, 1.0);
    retries.set_value(current.retries.into());

    let grid = gtk::Grid::builder().row_spacing(10).column_spacing(12).build();
    grid.attach(&show, 0, 0, 2, 1);
    grid.attach(&scan, 0, 1, 2, 1);
    for (i, (text, widget)) in [
        ("Puertos:", list.upcast_ref::<gtk::Widget>()),
        ("Tiempo de espera (ms):", timeout.upcast_ref()),
        ("Reintentos de ping:", retries.upcast_ref()),
    ]
    .into_iter()
    .enumerate()
    {
        let label = gtk::Label::builder().label(text).xalign(0.0).mnemonic_widget(widget).build();
        grid.attach(&label, 0, i as i32 + 2, 1, 1);
        grid.attach(widget, 1, i as i32 + 2, 1, 1);
    }
    let error = gtk::Label::builder().xalign(0.0).css_classes(["error-text"]).build();

    let cancel = gtk::Button::with_label("Cancelar");
    let save = gtk::Button::builder().label("Guardar").css_classes(["suggested-action"]).build();
    let buttons = gtk::Box::builder().spacing(8).halign(gtk::Align::End).build();
    buttons.append(&cancel);
    buttons.append(&save);

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(16)
        .margin_end(16)
        .build();
    content.append(&grid);
    content.append(&error);
    content.append(&buttons);

    let win = gtk::Window::builder()
        .title("Configuración")
        .transient_for(parent)
        .modal(true)
        .resizable(false)
        .default_width(420)
        .child(&content)
        .default_widget(&save)
        .build();
    let escape = gtk::ShortcutController::new();
    escape.add_shortcut(gtk::Shortcut::new(
        gtk::ShortcutTrigger::parse_string("Escape"),
        Some(gtk::NamedAction::new("window.close")),
    ));
    win.add_controller(escape);
    cancel.connect_clicked({
        let win = win.downgrade();
        move |_| {
            if let Some(win) = win.upgrade() {
                win.close();
            }
        }
    });
    save.connect_clicked({
        let win = win.downgrade();
        let base = current.clone();
        move |_| {
            let ports_text = list.text().trim().to_string();
            if scan.is_active()
                && let Err(e) = ports::parse(&ports_text)
            {
                error.set_text(&e);
                list.grab_focus();
                return;
            }
            on_save(Config {
                show_inactive: show.is_active(),
                scan_ports: scan.is_active(),
                ports: ports_text,
                timeout_ms: timeout.value() as u32,
                retries: retries.value() as u32,
                ..base.clone()
            });
            if let Some(win) = win.upgrade() {
                win.close();
            }
        }
    });
    win.present();
}
