# Warp.yaml — tu WARP como suscripción

Versión endurecida y adaptada para William del proyecto
[CMToolbox/Warp.yaml](https://github.com/CMToolbox/Warp.yaml).

Convierte **Cloudflare WARP** en una suscripción para clientes tipo
mihomo / Clash Meta (FlClash, Clash Verge Rev) y Shadowrocket. Todo corre
en **tu propio Cloudflare Worker**, con un panel de administración en
español. No hay servidores de terceros en el camino.

> La auditoría de seguridad, los cambios frente al original y el
> despliegue paso a paso están en
> [README-HARDENED.md](README-HARDENED.md). Léelo antes de tocar nada.

## Cómo funciona

1. El Worker registra tus credenciales WARP **directo contra Cloudflare**
   (`api.cloudflareclient.com`) y las guarda en tu KV.
2. Desde el panel copias tu **enlace de suscripción**.
3. El cliente (FlClash, Clash Verge…) descarga ese enlace y recibe la
   configuración con los nodos WARP: AmneziaWG y MASQUE (H2 y H3),
   unos 106 nodos de entrada.
4. Al conectar, el tráfico va **directo de tu equipo a WARP**. El Worker
   no ve tu navegación: solo entrega la configuración.

Los nodos son **puertas de entrada**, no países. Cloudflare saca tu
tráfico por su punto más cercano; desde Cuba suele ser Miami, EE. UU.
Cambiar de nodo cambia velocidad y estabilidad, no el país. Para salir
por un país concreto sigue usando NordVPN.

## Uso

### Panel

Abre `https://<tu-worker>.workers.dev/admin/`, entra con tu contraseña
`ADMIN` y ahí inicializas el registro (WireGuard + MASQUE), copias el
enlace de suscripción y, si hace falta, reinicias el token.

### Teléfono: FlClash (Android)

1. Instala FlClash (arm64-v8a) desde
   <https://github.com/chen08209/FlClash/releases> o F-Droid.
2. **Perfiles → Añadir perfil → Enlace** y pega el enlace de suscripción
   completo. El campo «Clave secreta de age» se deja vacío.
3. Espera a que carguen los nodos. En **Proxies** deja
   **🚀 Selección de nodo → ⚡ Selección automática**.
4. Conecta, acepta el permiso VPN de Android y deja el modo **Regla**.
5. Para comprobar: <https://www.cloudflare.com/cdn-cgi/trace> debe
   mostrar `warp=on`.

Si un nodo va lento, elige a mano otro AmneziaWG o MASQUE_H3 en
**🚀 Selección de nodo**.

### PC: Clash Verge Rev (Windows)

1. Instala Clash Verge Rev (x64) desde
   <https://github.com/clash-verge-rev/clash-verge-rev/releases>.
2. En **Suscripciones/Perfiles → Nuevo**, pega el enlace e importa.
3. Activa **Modo TUN** (pedirá administrador) para que pase todo el
   tráfico, o el proxy del sistema si solo quieres los navegadores.

Ojo en casa: tu PC ya sale por NordVPN vía el MikroTik, así que WARP
iría encima de NordVPN y más lento. Para medir bien, prueba en el
teléfono o saca temporalmente la PC de esa ruta.

### Alternativa: AmneziaWG

La suscripción trae nodos AmneziaWG (WireGuard con ofuscación). También
puedes importar un archivo `.conf` de un solo nodo en la app AmneziaWG
(**+ → Importar desde archivo**): más simple, pero sin selección
automática de nodo. La app oficial de WireGuard ignora la ofuscación y
puede no conectar. No uses FlClash y AmneziaWG a la vez.

Usa el mismo perfil en un solo equipo a la vez: móvil y PC con la misma
identidad WARP pueden pelearse.

## Adaptación Cuba / EE. UU.

La plantilla original venía pensada para China (DNS de Alibaba/Tencent,
dominios de China directos, bloqueo de anuncios). Está adaptada a tu
uso: datos móviles de ETECSA en Cuba, o casa con salida NordVPN EE. UU.
en el router.

- **DNS cifrado de Cloudflare y Google** (`1.1.1.1`, `8.8.8.8`), viajando
  por WARP. Nada de DNS de China.
- **Lo cubano va directo:** dominios `.cu`, IP de Cuba y red local salen
  sin WARP, resueltos con el DNS de ETECSA o el de tu router, para que
  los sitios cubanos funcionen como en Cuba.
- **Sin bloqueo de anuncios:** cortaba subidas y notas de voz legítimas.
- **Llamadas y notas de voz:** STUN/TURN fuera del fake-ip.
- **Selección automática tranquila:** prueba cada 5 minutos contra
  Cloudflare, sin saltar de nodo a cada rato.
- **MTU 1280:** conservador, bueno para datos móviles y para ir encima
  del NordVPN de casa.

## Seguridad

- **El enlace de suscripción ES tu clave privada.** La configuración que
  descarga contiene tus claves WARP. No lo compartas ni lo pegues en
  sitios públicos. Si se filtra, reinicia el token en el panel y vuelve
  a registrar las credenciales.
- **No actives VPN Gate ni proxies encadenados**
  (`ENABLE_VPNGATE`, `ENABLE_CHAIN_PROXIES` en `_worker.js`): tu tráfico
  saldría por computadoras de desconocidos. Están apagados a propósito.
- Contraseña `ADMIN` larga y única; es la clave que protege el panel.
- Protege con 2FA/passkey tus cuentas de Cloudflare y GitHub: quien
  entre ahí, entra a tus claves.
- Actualiza solo desde este fork, revisando el cambio antes de
  desplegar. No vuelvas al repo del autor.

## Despliegue breve

Detalle completo en [README-HARDENED.md](README-HARDENED.md). En corto:
Worker con binding KV llamado exactamente `KV` y secreto `ADMIN`;
código en `_worker.js`; el panel se sirve desde la carpeta `admin/` de
este repo. Con wrangler: crea el KV, pon su id en `wrangler.toml`,
`wrangler secret put ADMIN` y `wrangler deploy`.

## Límites

- WARP gratuito: sin tope de GB publicado, pero velocidad sin garantía
  según conexión, nodo y congestión.
- Sin elección de país de salida; IP compartida de centro de datos, con
  posibles captchas o bloqueos, y mal soporte para desbloquear
  streaming.
- Cifra frente a la red local y ETECSA, pero Cloudflare ve metadatos de
  conexión: no es anonimato total.
- Sin reenvío de puertos, IP dedicada ni doble salto.
- El Worker gratuito tiene 100.000 peticiones/día entre todos tus
  Workers, pero eso solo afecta al panel y a descargar la suscripción,
  no a navegar.
- WARP se usa fuera de su cliente oficial: Cloudflare puede limitarlo o
  cortarlo sin aviso.
- El repo original no trae licencia; esta copia es para uso personal.
