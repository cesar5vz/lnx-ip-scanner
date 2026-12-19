//! Coordina el escaneo en segundo plano y publica los resultados por un canal.
use crate::net::{self, Network, Reach};
use crate::{names::Resolver, oui, ping, ports};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Direcciones por grupo. Cuatro grupos a la vez quedan por debajo del límite
/// de 1024 entradas de la tabla ARP del núcleo.
const CHUNK: usize = 128;
const SWEEPERS: usize = 4;
const DETAILERS: usize = 64;

#[derive(Debug, Clone)]
pub struct Options {
    pub timeout: Duration,
    pub retries: u32,
    /// Vacío = no escanear puertos.
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Default)]
pub struct Details {
    pub mac: String,
    pub vendor: String,
    pub name: String,
    pub ports: Vec<u16>,
}

#[derive(Debug)]
pub enum Event {
    Alive(Ipv4Addr),
    Dead(Ipv4Addr),
    /// Datos de un equipo activo; con esto queda completo.
    Details(Ipv4Addr, Details),
    Error(String),
    Finished,
}

#[derive(Default)]
struct Gate {
    paused: bool,
    stopped: bool,
}

#[derive(Default)]
pub struct Control {
    gate: Mutex<Gate>,
    changed: Condvar,
    /// Avance del barrido de ping, en milésimas de dirección.
    swept: AtomicUsize,
}

impl Control {
    /// Direcciones ya barridas (puede ser fraccionario).
    pub fn swept(&self) -> f64 {
        self.swept.load(Ordering::Relaxed) as f64 / 1000.0
    }

    pub fn stop(&self) {
        self.gate.lock().unwrap().stopped = true;
        self.changed.notify_all();
    }

    pub fn set_paused(&self, paused: bool) {
        self.gate.lock().unwrap().paused = paused;
        self.changed.notify_all();
    }

    fn running(&self) -> bool {
        !self.gate.lock().unwrap().stopped
    }

    /// Espera mientras esté en pausa. Devuelve `false` si se detuvo.
    fn proceed(&self) -> bool {
        let gate = self.gate.lock().unwrap();
        !self.changed.wait_while(gate, |g| g.paused && !g.stopped).unwrap().stopped
    }
}

pub struct Scan {
    pub control: Arc<Control>,
    pub events: Receiver<Event>,
}

pub fn start(ips: Vec<Ipv4Addr>, options: Options) -> Scan {
    let control = Arc::new(Control::default());
    let (tx, events) = channel();
    let ctl = control.clone();
    std::thread::spawn(move || {
        run(&ips, &options, &ctl, &tx);
        let _ = tx.send(Event::Finished);
    });
    Scan { control, events }
}

/// Cola de equipos activos pendientes de completar.
#[derive(Default)]
struct Queue {
    items: Mutex<(VecDeque<Ipv4Addr>, bool)>,
    ready: Condvar,
}

impl Queue {
    fn push(&self, ip: Ipv4Addr) {
        self.items.lock().unwrap().0.push_back(ip);
        self.ready.notify_one();
    }

    fn close(&self) {
        self.items.lock().unwrap().1 = true;
        self.ready.notify_all();
    }

    fn pop(&self) -> Option<Ipv4Addr> {
        let guard = self.items.lock().unwrap();
        self.ready.wait_while(guard, |(q, closed)| q.is_empty() && !*closed).unwrap().0.pop_front()
    }
}

fn run(ips: &[Ipv4Addr], options: &Options, control: &Control, tx: &Sender<Event>) {
    if let Err(e) = ping::open() {
        let _ = tx.send(Event::Error(format!("No se puede hacer ping: {e}")));
        return;
    }
    let own = net::networks();
    let resolver = Resolver::from_system();
    let queue = Queue::default();
    let chunks: Vec<&[Ipv4Addr]> = ips.chunks(CHUNK).collect();
    let next = AtomicUsize::new(0);

    std::thread::scope(|s| {
        for _ in 0..DETAILERS.min(ips.len()) {
            let (tx, queue, own, resolver) = (tx.clone(), &queue, &own, &resolver);
            s.spawn(move || {
                while let Some(ip) = queue.pop() {
                    if control.proceed() {
                        let _ = tx.send(Event::Details(ip, details(ip, options, own, resolver, control)));
                    }
                }
            });
        }
        std::thread::scope(|sweepers| {
            for _ in 0..SWEEPERS.min(chunks.len()) {
                let (tx, queue, next, chunks) = (tx.clone(), &queue, &next, &chunks);
                sweepers.spawn(move || {
                    while let Some(chunk) = chunks.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if !control.proceed() {
                            break;
                        }
                        sweep_chunk(chunk, options, control, queue, &tx);
                    }
                });
            }
        });
        queue.close();
    });
}

fn sweep_chunk(
    chunk: &[Ipv4Addr],
    options: &Options,
    control: &Control,
    queue: &Queue,
    tx: &Sender<Event>,
) {
    let mut alive = |ip| {
        let _ = tx.send(Event::Alive(ip));
        queue.push(ip);
    };
    let go = || control.running();
    let mut reported = 0;
    let mut progress = |fraction: f64| {
        let now = (fraction * 1000.0 * chunk.len() as f64) as usize;
        control.swept.fetch_add(now.saturating_sub(reported), Ordering::Relaxed);
        reported = reported.max(now);
    };
    let result =
        ping::sweep(chunk, options.timeout, options.retries + 1, &go, &mut alive, &mut progress);
    if control.running() {
        progress(1.0);
    }
    let silent = match result {
        Ok(rest) => rest,
        Err(e) => {
            let _ = tx.send(Event::Error(format!("Error al hacer ping: {e}")));
            return;
        }
    };
    if !control.proceed() {
        return;
    }
    // No respondieron ping, pero quizás lo bloquean: si contestaron ARP, están encendidos.
    let table = net::neighbors().unwrap_or_default();
    let mut doubtful = Vec::new();
    for ip in silent {
        match table.get(&ip).map(|n| n.reach) {
            Some(Reach::Confirmed) => alive(ip),
            Some(Reach::Doubtful) => doubtful.push(ip),
            _ => {
                let _ = tx.send(Event::Dead(ip));
            }
        }
    }
    settle_doubtful(doubtful, control, &mut alive, tx);
}

/// Equipos con una MAC guardada de antes: se espera a que el núcleo confirme si siguen ahí.
fn settle_doubtful(
    mut pending: Vec<Ipv4Addr>,
    control: &Control,
    alive: &mut dyn FnMut(Ipv4Addr),
    tx: &Sender<Event>,
) {
    if pending.is_empty() {
        return;
    }
    // Un intento de conexión obliga al núcleo a revalidar; si responde, además lo confirma.
    std::thread::scope(|s| {
        for ip in &pending {
            s.spawn(move || {
                let addr = SocketAddr::new(IpAddr::V4(*ip), 80);
                let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(300));
            });
        }
    });
    let deadline = Instant::now() + Duration::from_secs(9);
    while !pending.is_empty() && Instant::now() < deadline && control.running() {
        let table = net::neighbors().unwrap_or_default();
        pending.retain(|ip| match table.get(ip).map(|n| n.reach) {
            Some(Reach::Confirmed) => {
                alive(*ip);
                false
            }
            Some(Reach::Doubtful) => true,
            _ => {
                let _ = tx.send(Event::Dead(*ip));
                false
            }
        });
        if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    if control.running() {
        for ip in pending {
            let _ = tx.send(Event::Dead(ip));
        }
    }
}

fn details(
    ip: Ipv4Addr,
    options: &Options,
    own: &[Network],
    resolver: &Resolver,
    control: &Control,
) -> Details {
    let go = || control.running();
    let me = own.iter().find(|n| n.ip == ip);
    let mac = match me {
        Some(net) => net.mac(),
        None => net::neighbors().ok().and_then(|t| t.get(&ip)?.mac),
    };
    let (name, open) = std::thread::scope(|s| {
        let open = s.spawn(|| ports::scan(ip, &options.ports, options.timeout, &go));
        let name = match me {
            Some(_) => std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|h| h.trim().to_string()),
            None => resolver.lookup(ip, Duration::from_millis(1200), &go),
        };
        (name, open.join().unwrap_or_default())
    });
    Details {
        mac: mac.as_ref().map(oui::format_mac).unwrap_or_default(),
        vendor: mac.as_ref().map(oui::vendor).unwrap_or_default().to_string(),
        name: name.unwrap_or_default(),
        ports: open,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options { timeout: Duration::from_millis(200), retries: 0, ports: vec![] }
    }

    #[test]
    fn cada_activo_recibe_detalles_y_termina() {
        let ips = crate::range::parse("127.0.0.1-200").unwrap();
        let events: Vec<_> = start(ips, options()).events.iter().collect();
        let count = |f: fn(&Event) -> bool| events.iter().filter(|e| f(e)).count();
        assert_eq!(count(|e| matches!(e, Event::Alive(_))), 200);
        assert_eq!(count(|e| matches!(e, Event::Details(..))), 200);
        assert!(matches!(events.last(), Some(Event::Finished)));
    }

    #[test]
    fn detener_en_pausa_termina() {
        let scan = start(crate::range::parse("127.0.0.0/16").unwrap(), options());
        scan.control.set_paused(true);
        scan.control.stop();
        let t = Instant::now();
        assert!(matches!(scan.events.iter().last(), Some(Event::Finished)));
        assert!(t.elapsed() < Duration::from_secs(3));
    }
}
