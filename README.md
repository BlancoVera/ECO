# ECO — Control Táctil LAN

Control remoto táctil para Windows desde el navegador del celular, sin instalar apps nativas y operando directamente en tu red Wi-Fi local.

> **Advertencia de seguridad:** En `v1.0.0`, ECO transmite sobre `http://` y `ws://` sin TLS. Úsalo únicamente en redes Wi-Fi domésticas de confianza. Revisa [`SECURITY.md`](SECURITY.md) antes de usarlo en otros entornos.

## Qué incluye
- **Modo Mouse** con dos submodos seleccionables:
  - **Mouse:** touchpad completo, barra lateral de scroll, clic izquierdo/central/derecho, doble tap + deslizar y botón **Arrastrar**.
  - **Mouse + Nav:** añade campo de texto Unicode (`ñ`, tildes), borrado continuo, flechas y atajos rápidos de navegador y edición.
- **Modo Teclado:** distribuciones **Móvil** (alfabético, símbolos y emojis), **60%** y **TKL**, pulsación larga para tildes y **Mini-Pad** desplegable.
- **Modo Cine:** controles multimedia, volumen maestro de Windows, cruceta en modal y tema **Sala Oscura**.
- **Perfiles y calibración individual:** sesiones temporales de invitado (PIN de 6 dígitos con TTL de 2 h) o perfiles vinculados (1 toque o PIN personal) almacenados en Windows con DPAPI. Cada perfil guarda su DPI, velocidad de scroll, aceleración adaptativa, scroll natural y vibración háptica.
- **Panel de escritorio en Tkinter:** código QR de enlace, anuncios mDNS (`eco.local`), telemetría en vivo, gestión/revocación de perfiles y cierre proactivo de sesiones activas.

## Requisitos
- **Sistema operativo:** Windows 10 u 11 (el backend utiliza `user32.SendInput` y Windows DPAPI).
- **Python:** 3.11 o superior (probado en Python 3.13).
- **Red:** PC y celular conectados a la misma red Wi-Fi doméstica privada.

## Instalación y uso
1. Instala las dependencias:
   ```cmd
   pip install -r requirements.txt
   ```
2. Ejecuta la aplicación de escritorio:
   ```cmd
   python gui_app.py
   ```
3. Pulsa **Iniciar** y permite el acceso en el Firewall de Windows **solo en redes privadas** si el sistema lo solicita.
4. Escanea el código QR con el celular o abre `http://eco.local:8765` (alternativa: `http://<IP-LAN-del-PC>:8765`).
5. Ingresa el PIN de 6 dígitos visible en la ventana de ECO.

*Variable de entorno opcional:* si defines `REMOTE_PIN` con exactamente 6 dígitos antes de iniciar, ECO usará ese valor en lugar de generar un PIN aleatorio.

## Estructura del proyecto
| Ruta | Responsabilidad |
| :--- | :--- |
| `gui_app.py` | Interfaz de escritorio en Tkinter, QR (`segno`), telemetría y control de sesiones |
| `backend_service.py` | Servidor HTTP (`8765`), WebSocket (`8766`), mDNS (`zeroconf`), `ProfileStore` (DPAPI) y `SecurityGate` |
| `win_input.py` | Inyección de mouse, teclado Unicode, multimedia y atajos vía `user32.SendInput` |
| `web/` | Cliente web móvil (`index.html`, `styles.css`, `app.js`, `manifest.json`) |

## Limitaciones técnicas conocidas
- Sin cifrado TLS (`ws://`) en `v1.0.0`.
- `SendInput` no controla ventanas elevadas (Administrador) si ECO no se ejecuta elevado.
- Las combinaciones de teclas con `Ñ` (`0xC0`) están pensadas para distribución de teclado Español/LatAm; el texto normal funciona por Unicode independientemente del idioma.
- Si el PC no tiene una ruta IPv4 LAN activa al iniciar, la autodetección puede caer a `127.0.0.1` y dejar el servicio inaccesible desde el celular.
- La interfaz móvil enlaza fuentes desde Google Fonts (`Space Grotesk` y `JetBrains Mono`); si la LAN no tiene salida a Internet, el navegador usa fuentes locales de respaldo.

## Transparencia sobre IA
ECO fue diseñado, auditado y depurado con asistencia de inteligencia artificial. Por esa razón se publica como software libre y gratuito bajo licencia **MIT**. Revisa el código fuente y `SECURITY.md` antes de ejecutarlo en tu equipo.

## Apoyo voluntario
ECO es gratuito y no requiere pago. Si te resulta útil, puedes apoyar el mantenimiento mediante el botón de patrocinio / donaciones habilitado en el repositorio oficial (cuando esté activo). No se incluye telemetría ni funciones de pago.

## Licencia
Distribuido bajo licencia [MIT](LICENSE).