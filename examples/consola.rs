//! Prueba del motor sin ventana: cargo run --release --example consola [rango]
use lnx_ip_scanner::{config::Config, net, ports, range, scanner};
use std::time::{Duration, Instant};

fn main() {
    let conf = Config::default();
    let text = std::env::args()
        .nth(1)
        .unwrap_or_else(|| net::networks().first().expect("sin red").range());
    println!("Rango: {text}");
    let options = scanner::Options {
        timeout: Duration::from_millis(conf.timeout_ms.into()),
        retries: conf.retries,
        ports: ports::parse(&conf.ports).unwrap(),
    };
    let start = Instant::now();
    let scan = scanner::start(range::parse(&text).unwrap(), options);
    let (mut alive, mut dead) = (0, 0);
    for event in scan.events {
        match event {
            scanner::Event::Alive(ip) => {
                alive += 1;
                println!("{:5} ms  {ip}", start.elapsed().as_millis());
            }
            scanner::Event::Dead(_) => dead += 1,
            scanner::Event::Details(ip, d) => {
                println!("{:5} ms  {ip} {d:?}", start.elapsed().as_millis())
            }
            other => println!("{other:?}"),
        }
    }
    println!("{alive} activos, {dead} sin respuesta en {:?}", start.elapsed());
}
