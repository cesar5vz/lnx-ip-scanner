# LNX IP Scanner

Una aplicación simple para Linux que te muestra qué equipos están conectados a tu red.

**Está pensada para quien no sabe mucho de redes.** La abrís, presionás **Escanear** y en unos
segundos ves la lista. No hace falta configurar nada, usar la terminal ni ser administrador.

> ### 🤖 Proyecto 100 % vibecodeado
>
> Todo el código lo escribió una inteligencia artificial (Claude) a partir de pedidos en lenguaje
> natural. Ninguna persona lo revisó línea por línea ni pasó por una auditoría de seguridad.
> Funciona y tiene pruebas automáticas, pero puede tener errores: usalo con ese criterio y no
> dependas de él para tareas críticas o de seguridad.

## Cómo se usa

1. Abrí **LNX IP Scanner**. El rango de tu red ya aparece escrito.
2. Presioná **Escanear**.
3. Mirá la lista: cada fila es un equipo encendido (computadoras, celulares, televisores, impresoras, el router…).

Con **clic derecho** sobre un equipo podés copiar sus datos o abrir su página web, si tiene.

## Qué significa cada columna

| Columna | Qué es |
|---|---|
| **Estado** | Azul: el equipo respondió. Gris: no hubo respuesta (solo se ve con *Mostrar inactivos*). |
| **Nombre** | Cómo se llama el equipo, si lo informa. |
| **IP** | Su dirección dentro de la red, como el número de una casa en la cuadra. |
| **Fabricante** | Quién hizo el equipo o su placa de red. Ayuda a reconocerlo. |
| **Dirección MAC** | El identificador de su placa de red. |
| **Puertos** | Servicios que tiene abiertos. El 80 y el 443 suelen indicar que tiene una página web. |

## Preguntas frecuentes

**¿Por qué algunos equipos no tienen nombre?**
Porque no lo informan. Es normal: probá reconocerlos por el fabricante.

**¿Qué es «(MAC privada)»?**
Un equipo que usa una dirección inventada para proteger su privacidad. Es muy común en celulares,
y por eso no se puede saber el fabricante.

**¿Por qué falta un equipo que sé que está conectado?**
Puede estar suspendido o no responder. Despertalo y escaneá de nuevo.

**¿Por qué no veo la MAC de equipos de otra red?**
La MAC solo se ve dentro de la misma red local. Le pasa a cualquier programa de este tipo.

**¿Puede dañar algo?**
No modifica ningún equipo: solo pregunta quién está y prueba si ciertos puertos responden. Aun así,
**escaneá solamente redes tuyas o donde tengas permiso**.

## Opciones

En **Configuración → Opciones** podés elegir:

- si se muestran también las IP sin respuesta;
- si se buscan puertos abiertos, y cuáles (por defecto, 80 y 443);
- cuánto esperar cada respuesta y cuántas veces reintentar.

Se guardan solas en `~/.config/lnx-ip-scanner/config.toml`.

También podés escribir otro rango: `192.168.1.1-254`, `10.0.0.0/24` o varios separados por coma.

## Instalación

### [⬇ Descargar la última versión](https://github.com/cesar5vz/lnx-ip-scanner/releases/latest)

Bajá el archivo que termina en `.deb`. Es para computadoras comunes de 64 bits (Intel o AMD) con
Debian 13; en otras distribuciones basadas en Debian con GTK 4.12 o posterior debería funcionar,
pero no se probó.

Para instalarlo, abrí una terminal en la carpeta de descargas y ejecutá:

```bash
sudo apt install ./lnx-ip-scanner_0.1.0_amd64.deb
```

Si dice que tu usuario no está en *sudoers*, usá este otro, que pide la contraseña de root:

```bash
su - -c "apt install $PWD/lnx-ip-scanner_0.1.0_amd64.deb"
```

Después buscá **LNX IP Scanner** en el menú de aplicaciones.

### Compilar desde el código

Hace falta [Rust](https://rustup.rs) 1.92 o posterior y, en Debian o derivados, los paquetes
`build-essential` y `libgtk-4-dev`.

```bash
cargo run --release       # compilar y abrir
cargo test                # correr las pruebas
packaging/build-deb.sh    # generar el .deb en target/
```

## Para curiosos

Está hecha en Rust con GTK4. Detecta los equipos con ping y con la tabla ARP del sistema, así que
también encuentra en tu red local a muchos que bloquean el ping. Busca los nombres por DNS, mDNS y
NetBIOS. No usa nmap ni necesita root, siempre que el sistema permita hacer ping a usuarios comunes.

- `src/`: motor de escaneo
- `src/ui/`: ventana
- `data/oui.tsv`: fabricantes, del registro público de la IEEE (paquete `ieee-data` de Debian)

## Licencia

[MIT](LICENSE): podés usarlo, modificarlo y compartirlo libremente, conservando el aviso de licencia.

**Se entrega tal como está, sin garantías de ningún tipo.** El autor no se responsabiliza por daños,
pérdidas ni por el uso que se le dé. Quien lo usa lo hace bajo su propia responsabilidad. El texto
legal que vale es el del archivo [LICENSE](LICENSE).
