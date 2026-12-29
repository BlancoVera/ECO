# Política y límites de seguridad (v1.0.0)

## Alcance de uso seguro
ECO está diseñado **exclusivamente para redes Wi-Fi domésticas o LAN privadas de confianza**. No debe exponerse a Internet (sin *port forwarding*) ni utilizarse en redes públicas o compartidas (cafeterías, campus, hoteles, oficinas abiertas).

## Limitaciones conocidas en v1.0.0
- **Transporte sin cifrar (`http://` y `ws://`):** El servidor HTTP (`8765`) y WebSocket (`8766`) no utilizan TLS. Aunque la autenticación emplea desafío-respuesta con `HMAC-SHA256`, un atacante pasivo en la misma red Wi-Fi puede capturar `nonce` y `proof` para atacar por fuerza bruta offline un PIN de 6 dígitos (10^6 combinaciones) o derivar la clave que enmascara `maskedDeviceToken` al registrar un perfil de 1 toque.
- **Autenticación y perfiles:** Los perfiles guardados en Windows se cifran en reposo con **DPAPI** (`CryptProtectData`) bajo `%LOCALAPPDATA%\ECO\profiles.json`, pero la derivación de PIN personal en cliente (`4000` rondas de `HMAC-SHA256`) no sustituye al cifrado de transporte.
- **Restricción de interfaz:** El bind se realiza únicamente sobre la IPv4 LAN activa (`detect_local_ipv4()`), evitando escuchar en `0.0.0.0` (adaptadores virtuales WSL2/Hyper-V/VirtualBox). En entornos sin puerta de enlace predeterminada, la autodetección puede caer a `127.0.0.1`.
- **Elevación de privilegios (Windows UIPI):** Al inyectar eventos con `user32.SendInput`, ECO no puede controlar ventanas ejecutadas como Administrador si ECO corre con privilegios estándar.

## Controles incluidos
- Bind exclusivo de socket en Windows (`SO_EXCLUSIVEADDRUSE`) con rollback ante puertos ocupados o bloqueados (`WinError 10048` / `10013`).
- Validación de cabecera `Origin` en WebSocket y listas blancas estrictas para teclas, atajos, multimedia, modos y rangos numéricos (`MAX_MSG_BYTES = 2048`, `MAX_DELTA = 150.0`).
- Límite de intentos fallidos (`5` intentos → bloqueo temporal de `60 s` por IP) y expiración de sesiones de invitado a las `2` horas.
- Revocación y cierre proactivo de WebSockets activos al cerrar sesión o revocar un perfil desde el PC, además de liberación preventiva de clics retenidos (`release_all_inputs()`).
- Cabecera `X-Content-Type-Options: nosniff` y resolución segura de rutas estáticas dentro de `web/`.

## Reporte de vulnerabilidades
Para reportar fallos fuera de las limitaciones ya documentadas arriba, abre un issue de seguridad o un aviso privado en la pestaña **Security** del repositorio antes de divulgar detalles de explotación.