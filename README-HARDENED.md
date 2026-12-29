# Warp.yaml endurecido (fork de William)

Versión endurecida de [CMToolbox/Warp.yaml](https://github.com/CMToolbox/Warp.yaml)
(commit auditado `5dd4838`, 2026-12-29) tras auditoría de seguridad.
Convierte Cloudflare WARP en una suscripción para mihomo / Clash Meta y
Shadowrocket, desplegada en tu propio Cloudflare Worker.

## Qué se cambió respecto al original

1. **Registro directo contra Cloudflare.** El original registraba las
   credenciales WARP a través de servidores del autor
   (`api-cloudflareclient-com.cmliussss.*`, `*.090227.xyz`) y descargaba en
   vivo una lista de esos intermediarios desde el repo `cmliu/cmliu`.
   Esos intermediarios veían tu clave pública y el token de dispositivo.
   Ahora el único endpoint de registro es el oficial:
   `https://api.cloudflareclient.com`. Sin lista online de terceros.
2. **Panel servido desde tu fork.** El original cargaba el HTML/JS del panel
   en vivo desde el GitHub del autor (rama `main`, sin fijar). Ahora
   `ADMIN_RAW_BASE` por defecto apunta a
   `https://raw.githubusercontent.com/willljp93/Warp.yaml/refs/heads/main/admin`,
   y se eliminaron los espejos `github.cmliussss.*` / `github.090227.xyz`
   del panel: solo `raw.githubusercontent.com`. Las URLs de actualización
   (código del Worker, changelog, ZIP de Pages) apuntan a tu fork.
3. **Sin salidas por terceros.** VPN Gate y los proxies encadenados están
   desactivados por defecto (`ENABLE_VPNGATE = false`,
   `ENABLE_CHAIN_PROXIES = false` en `_worker.js`): la suscripción no
   incluye nodos VPN Gate ni de cadena, y el panel ya no descarga el pool
   externo de proxies (antes `EDT-Pages/Proxy-List`). Tu tráfico sale solo
   por WARP. No los actives: saldría por máquinas de desconocidos.
4. **Sesión con HMAC y caducidad.** La cookie ya no es
   `md5(ADMIN + host + navegador)` sin caducidad. Ahora es
   `<caducidad>.<HMAC-SHA256>` firmado con `ADMIN` como clave, válido
   30 días, verificado en tiempo constante y ligado a host y navegador.
   La contraseña se compara por su SHA-256 en tiempo constante.
5. **Token de suscripción aleatorio.** Ya no se deriva con MD5 de la
   contraseña y la hora: son 32 bytes aleatorios criptográficos (64 hex).
   Al reiniciar el token, el enlace viejo deja de funcionar al instante.
6. **Sin datos del autor.** El `id` de KV de `wrangler.toml` es un
   placeholder: debes poner el de tu propio namespace.

## Despliegue paso a paso

1. **Crea tu fork/repo** `willljp93/Warp.yaml` en GitHub y sube este código
   a la rama `main`. (El panel se sirve desde ahí; si el repo es privado,
   el Worker no podrá leer `admin/` por raw: déjalo público o sirve el
   panel de otra forma y ajusta `ADMIN_RAW_BASE`.)
2. **Despliega el Worker**, una de dos:
   - Botón *Deploy to Cloudflare* del README original, apuntando a tu fork; o
   - Con wrangler: crea el KV (`wrangler kv namespace create KV`), pega el
     `id` en `wrangler.toml`, pon la contraseña
     (`wrangler secret put ADMIN`) y `wrangler deploy`.
3. **Contraseña `ADMIN` fuerte y única**: larga (20+ caracteres), no
   reutilizada. Es la clave que firma las sesiones y protege el panel,
   donde están tus claves privadas WARP.
4. Abre tu `https://warp-yaml.<tu-subdominio>.workers.dev`, inicia sesión
   e **inicializa el registro** (WireGuard + MASQUE). Ahora ese registro
   va directo a Cloudflare.
5. Copia el **enlace de suscripción** y pégalo en mihomo/Clash o
   Shadowrocket.

## Reglas de uso (importante)

- **El enlace de suscripción ES tu clave privada**: la configuración que
  descarga contiene tus claves WireGuard/MASQUE. No lo compartas, no lo
  pegues en sitios públicos. Si se filtra, reinicia el token en el panel
  y vuelve a registrar las credenciales.
- **No actives VPN Gate ni proxies encadenados** (`ENABLE_VPNGATE`,
  `ENABLE_CHAIN_PROXIES`): tu tráfico saldría por equipos de desconocidos.
- Actualiza solo desde tu fork, revisando el diff antes de desplegar.
  No vuelvas a apuntar `ADMIN_RAW_BASE` al repo del autor.

## Límites que quedan

- Tus claves privadas WARP quedan guardadas en texto plano en tu KV de
  Cloudflare y viajan dentro de la suscripción: es el diseño del proyecto.
  Protege tu cuenta de Cloudflare con 2FA.
- El panel sigue cargándose por raw desde GitHub (tu fork): quien controle
  tu cuenta de GitHub controla el panel. Protege GitHub con 2FA/passkey.
- WARP es un servicio gratuito de Cloudflare usado fuera de su cliente
  oficial: puede dejar de funcionar o limitarse sin aviso. La salida es
  IP de Cloudflare, no residencial: algunos sitios la bloquean.
- El repo original no trae archivo de licencia; esta copia es para uso
  personal. No la redistribuyas como producto.
- Sin verificar aún en producción: falta desplegar y probar el registro
  directo contra `api.cloudflareclient.com` y la suscripción en un cliente
  real (mihomo/Shadowrocket).
