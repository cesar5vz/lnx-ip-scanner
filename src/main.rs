mod ui;

use gtk::prelude::*;

pub const APP_ID: &str = "io.github.lnx_ip_scanner";

fn main() -> gtk::glib::ExitCode {
    let app = gtk::Application::builder().application_id(APP_ID).build();
    app.connect_startup(|app| {
        ui::load_css();
        for (action, keys) in [
            ("win.scan", &["F5"][..]),
            ("win.search", &["<Ctrl>f"]),
            ("win.settings", &["<Ctrl>comma"]),
            ("win.show-inactive", &["<Ctrl>i"]),
            ("window.close", &["<Ctrl>q"]),
        ] {
            app.set_accels_for_action(action, keys);
        }
    });
    app.connect_activate(|app| match app.active_window() {
        Some(win) => win.present(),
        None => ui::window::build(app),
    });
    app.run()
}
