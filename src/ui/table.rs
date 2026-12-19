//! Tabla de resultados: columnas, orden, filtro y menú contextual.
use super::row::Row;
use gtk::prelude::*;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub struct Table {
    pub view: gtk::ColumnView,
    pub store: gio::ListStore,
    pub selection: gtk::SingleSelection,
    filter: gtk::CustomFilter,
    needle: Rc<RefCell<String>>,
    show_inactive: Rc<Cell<bool>>,
    /// Criterios que dependen de datos que llegan después (todos menos estado e IP).
    sorters: Vec<gtk::CustomSorter>,
}

fn row_of(item: &gtk::ListItem) -> Option<Row> {
    item.item().and_downcast()
}

impl Table {
    pub fn new(show_inactive: bool) -> Self {
        let store = gio::ListStore::new::<Row>();
        let needle = Rc::new(RefCell::new(String::new()));
        let show_inactive = Rc::new(Cell::new(show_inactive));
        let filter = gtk::CustomFilter::new({
            let (needle, show) = (needle.clone(), show_inactive.clone());
            move |obj| {
                let row = obj.downcast_ref::<Row>().expect("fila");
                (row.alive() || show.get()) && row.matches(&needle.borrow())
            }
        });
        let view = gtk::ColumnView::builder()
            .show_column_separators(true)
            .reorderable(false)
            .hexpand(true)
            .vexpand(true)
            .build();
        let filtered = gtk::FilterListModel::new(Some(store.clone()), Some(filter.clone()));
        let sorted = gtk::SortListModel::new(Some(filtered), view.sorter());
        let selection = gtk::SingleSelection::builder()
            .model(&sorted)
            .autoselect(false)
            .can_unselect(true)
            .build();
        view.set_model(Some(&selection));

        let menu = context_menu(&view);
        let mut sorters = Vec::new();
        let mut add = |title: &str, width: i32, factory: gtk::SignalListItemFactory, sorter: gtk::CustomSorter| {
            let column = gtk::ColumnViewColumn::builder()
                .title(title)
                .resizable(true)
                .fixed_width(width)
                .factory(&factory)
                .sorter(&sorter)
                .build();
            view.append_column(&column);
            if !matches!(title, "Estado" | "IP") {
                sorters.push(sorter);
            }
            column
        };
        add("Estado", 72, status_factory(&selection, &menu), sorter(|r| r.alive()));
        let text = |prop: &'static str| text_factory(prop, &selection, &menu);
        add("Nombre", 210, text("name"), sorter(|r| (r.name().is_empty(), r.name().to_lowercase())));
        let ip = add("IP", 130, text("ip"), sorter(|r| r.ip()));
        add("Fabricante", 240, text("vendor"), sorter(|r| (r.vendor().is_empty(), r.vendor().to_lowercase())));
        add("Dirección MAC", 150, text("mac"), sorter(|r| (r.mac().is_empty(), r.mac())));
        add("Puertos", 100, text("ports"), sorter(|r| (r.ports().is_empty(), r.ports()))).set_expand(true);
        view.sort_by_column(Some(&ip), gtk::SortType::Ascending);

        Self { view, store, selection, filter, needle, show_inactive, sorters }
    }

    pub fn set_needle(&self, text: &str) {
        self.needle.replace(text.trim().to_lowercase());
        self.filter.changed(gtk::FilterChange::Different);
    }

    pub fn set_show_inactive(&self, show: bool) {
        self.show_inactive.set(show);
        self.filter.changed(gtk::FilterChange::Different);
    }

    /// Las filas cambiaron de contenido: se reevalúan filtro y orden.
    pub fn refresh(&self) {
        if !self.needle.borrow().is_empty() {
            self.filter.changed(gtk::FilterChange::Different);
        }
        for s in &self.sorters {
            s.changed(gtk::SorterChange::Different);
        }
    }

    pub fn selected(&self) -> Option<Row> {
        self.selection.selected_item().and_downcast()
    }
}

fn sorter<K: Ord>(key: impl Fn(&Row) -> K + 'static) -> gtk::CustomSorter {
    gtk::CustomSorter::new(move |a, b| {
        let (a, b) = (a.downcast_ref::<Row>().expect("fila"), b.downcast_ref::<Row>().expect("fila"));
        key(a).cmp(&key(b)).then(a.ip().cmp(&b.ip())).into()
    })
}

fn context_menu(view: &gtk::ColumnView) -> gtk::PopoverMenu {
    let model = gio::Menu::new();
    let open = gio::Menu::new();
    open.append(Some("Abrir en el navegador"), Some("win.open-web"));
    let copy = gio::Menu::new();
    copy.append(Some("Copiar IP"), Some("win.copy::ip"));
    copy.append(Some("Copiar dirección MAC"), Some("win.copy::mac"));
    copy.append(Some("Copiar nombre"), Some("win.copy::name"));
    model.append_section(None, &open);
    model.append_section(None, &copy);
    let menu = gtk::PopoverMenu::from_model(Some(&model));
    menu.set_has_arrow(false);
    menu.set_halign(gtk::Align::Start);
    menu.set_parent(view);
    view.connect_destroy({
        let menu = menu.clone();
        move |_| menu.unparent()
    });
    menu
}

/// Clic derecho sobre una celda: selecciona la fila y abre el menú.
fn attach_menu(
    cell: &impl IsA<gtk::Widget>,
    item: &gtk::ListItem,
    selection: &gtk::SingleSelection,
    menu: &gtk::PopoverMenu,
) {
    let click = gtk::GestureClick::builder().button(gtk::gdk::BUTTON_SECONDARY).build();
    let (item, selection, menu) = (item.downgrade(), selection.clone(), menu.clone());
    click.connect_pressed(move |gesture, _, x, y| {
        let (Some(item), Some(cell), Some(view)) = (item.upgrade(), gesture.widget(), menu.parent()) else {
            return;
        };
        selection.set_selected(item.position());
        let point = gtk::graphene::Point::new(x as f32, y as f32);
        if let Some(p) = cell.compute_point(&view, &point) {
            menu.set_pointing_to(Some(&gtk::gdk::Rectangle::new(p.x() as i32, p.y() as i32, 1, 1)));
            menu.popup();
        }
    });
    cell.add_controller(click);
}

fn text_factory(
    prop: &'static str,
    selection: &gtk::SingleSelection,
    menu: &gtk::PopoverMenu,
) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    let (selection, menu) = (selection.clone(), menu.clone());
    factory.connect_setup(move |_, item| {
        let item = item.downcast_ref::<gtk::ListItem>().expect("celda");
        let label = gtk::Label::builder()
            .xalign(0.0)
            .hexpand(true)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .build();
        attach_menu(&label, item, &selection, &menu);
        item.set_child(Some(&label));
        let value = item.property_expression("item").chain_property::<Row>(prop);
        if prop == "ip" {
            value
                .chain_closure::<String>(glib::closure!(|_: Option<glib::Object>, ip: u32| {
                    std::net::Ipv4Addr::from(ip).to_string()
                }))
                .bind(&label, "label", gtk::Widget::NONE);
        } else {
            value.bind(&label, "label", gtk::Widget::NONE);
        }
    });
    factory
}

fn status_factory(
    selection: &gtk::SingleSelection,
    menu: &gtk::PopoverMenu,
) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    let (selection, menu) = (selection.clone(), menu.clone());
    factory.connect_setup(move |_, item| {
        let item = item.downcast_ref::<gtk::ListItem>().expect("celda");
        let icon = gtk::Image::builder().icon_name("computer-symbolic").hexpand(true).build();
        attach_menu(&icon, item, &selection, &menu);
        item.set_child(Some(&icon));
    });
    factory.connect_bind(|_, item| {
        let item = item.downcast_ref::<gtk::ListItem>().expect("celda");
        if let (Some(row), Some(icon)) = (row_of(item), item.child()) {
            let alive = row.alive();
            icon.set_css_classes(&[if alive { "alive" } else { "dead" }]);
            icon.set_tooltip_text(Some(if alive { "Activo" } else { "Sin respuesta" }));
        }
    });
    factory
}
