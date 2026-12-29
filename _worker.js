const Version = '1.0', Build = '2026-12-29 03:42:23';
/* ============================================================================
 * Panel y suscripción WARP -> mihomo (Cloudflare Worker, un solo archivo)
 *
 * Qué hace:
 *   - Panel de administración con login (sesión HMAC con caducidad, cookie HttpOnly).
 *   - Registro de credenciales WARP directo contra api.cloudflareclient.com.
 *   - Suscripción /sub?token=... : YAML mihomo o enlaces Shadowrocket según el UA.
 *   - VPN Gate y proxies encadenados existen en el código pero están desactivados
 *     (ENABLE_VPNGATE / ENABLE_CHAIN_PROXIES en false): la salida es solo WARP.
 *
 * Bindings necesarios: ADMIN (contraseña del panel) y KV (namespace).
 * Opcionales: ADMIN_RAW_BASE (de dónde se sirve el panel), KV_CACHE_TTL (segundos).
 *
 * Rutas: / (login), /admin/* (panel), /api/* (login, estado, token, registro,
 * claves, proxies encadenados), /sub (suscripción con token), /stats (público).
 * ========================================================================== */

/* ------------------------------ 1. Constantes ------------------------------ */

const DEFAULT_RAW_BASE =
    "https://raw.githubusercontent.com/willljp93/Warp.yaml/refs/heads/main/admin";

// Registro WARP: directo contra la API oficial de Cloudflare, sin intermediarios.
const REG_PROXIES = [
    // Endurecido: registro directo contra la API oficial de Cloudflare, sin intermediarios.
    "https://api.cloudflareclient.com",
];

// Lista online de entradas de registro: desactivada en esta versión endurecida.
const REG_PROXIES_ONLINE_URL = ""; // Endurecido: sin lista online de terceros.
const REG_PROXIES_ONLINE_TIMEOUT_MS = 4000;
const REG_PROXIES_ONLINE_TTL_MS = 5 * 60 * 1000;
const REG_PROXIES_FAIL_COOLDOWN_MS = 60 * 1000;

// Cadena de versiones de la API de registro: path y ver deben corresponderse.
const REG_ENDPOINTS = [
    { path: "/v0a4471", ver: "a-6.35-4471", ua: "WARP for Android" },
    { path: "/v0a2158", ver: "a-6.11-2223", ua: "okhttp/3.12.1" },
    { path: "/v0a1922", ver: "a-6.10-1922", ua: "okhttp/3.12.1" },
    { path: "/v0i1909051800", ver: "a-6.5-1909", ua: "okhttp/3.12.1" },
];

// Constantes del borde MASQUE de Cloudflare.
const EDGE_SNI = "consumer-masque.cloudflareclient.com";
const EDGE_URI = "https://cloudflareaccess.com";
const WG_SERVER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
// Clave pública del borde (reserva; la respuesta PATCH trae la suya).
const EDGE_PUBLIC_KEY_FALLBACK =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";

// Claves KV: no cambiar, ya hay datos guardados con estos nombres.
const KV_WG = "warp:wg:v1";
const KV_MASQUE = "warp:masque:v1";
const KV_SUB_TOKEN = "auth:subToken";
// El token de suscripción se lee siempre directo de KV, sin caché: al reiniciarlo, el enlace viejo muere al instante.
// Inventario VPN Gate en KV (desactivado por defecto).
const KV_VPNGATE = "vpngate:pool:v2";
// Proxies encadenados en KV (desactivados por defecto); lectura directa, sin caché.
const KV_CHAIN = "chain:nodes:v1";

// Endurecido: salidas por terceros desactivadas por defecto.
const ENABLE_VPNGATE = false;
const ENABLE_CHAIN_PROXIES = false;

const COOKIE_NAME = "warp_auth";
const COOKIE_MAX_AGE = 2592000;          // 30 días
const LOGIN_FAIL_LIMIT = 5;              // fallos seguidos por IP antes de bloquear (memoria del isolate)
const LOGIN_FAIL_TTL = 600;              // ventana de conteo de fallos, en segundos
const LOGIN_FAIL_STORE_MAX = 4096;       // tope de IPs contadas, para que no llenen la memoria

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const TEXT_HEADERS = { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" };
const HTML_HEADERS = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" };
// no-store: la respuesta depende de la sesión, no debe cachearla nadie.
const LOGIN_REDIRECT_HEADERS = { location: "/admin/", "cache-control": "no-store" };

const te = new TextEncoder();

/* ------------------------------ 2. MD5 ------------------------------ */
/* Workers no trae MD5; implementación RFC 1321. Solo se usa donde no hace falta fuerza criptográfica. */

const MD5_S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

function hexLE(v) {
    let out = "";
    for (let i = 0; i < 4; i++) out += ((v >>> (i * 8)) & 0xff).toString(16).padStart(2, "0");
    return out;
}

function md5(input) {
    const bytes = te.encode(String(input === null || input === undefined ? "" : input));
    const len = bytes.length;
    const total = ((len + 8) >> 6) * 64 + 64;
    const buf = new Uint8Array(total);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    const bits = len * 8;
    view.setUint32(total - 8, bits >>> 0, true);
    view.setUint32(total - 4, Math.floor(bits / 4294967296), true);

    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    const M = new Uint32Array(16);
    for (let off = 0; off < total; off += 64) {
        for (let i = 0; i < 16; i++) M[i] = view.getUint32(off + i * 4, true);
        let A = a0, B = b0, C = c0, D = d0;
        for (let i = 0; i < 64; i++) {
            let F, g;
            if (i < 16) { F = (B & C) | (~B & D); g = i; }
            else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
            else { F = C ^ (B | ~D); g = (7 * i) % 16; }
            F = (F + A + MD5_K[i] + M[g]) >>> 0;
            A = D; D = C; C = B;
            const s = MD5_S[i];
            B = (B + (((F << s) | (F >>> (32 - s))) >>> 0)) >>> 0;
        }
        a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    return hexLE(a0) + hexLE(b0) + hexLE(c0) + hexLE(d0);
}

/* ------------------------------ 3. Utilidades ------------------------------ */

/** Bytes a Base64 estándar, por bloques para no reventar la pila con textos grandes. */
const b64 = (u8) => {
    const CHUNK = 0x8000;
    let bin = "";
    for (let i = 0; i < u8.length; i += CHUNK) {
        bin += String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK));
    }
    return btoa(bin);
};
const ub64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

function json(data, status = 200) {
    return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}
function text(body, status = 200) {
    return new Response(body, { status, headers: TEXT_HEADERS });
}
/** 404 de suscripción: sin pistas sobre el estado de las credenciales. */
function subNotFound() {
    return new Response("Not Found", { status: 404, headers: TEXT_HEADERS });
}

function rawBase(env) {
    const v = env && typeof env.ADMIN_RAW_BASE === "string" ? env.ADMIN_RAW_BASE.trim() : "";
    return (v || DEFAULT_RAW_BASE).replace(/\/+$/, "");
}

/** Comparación en tiempo constante, sin salir antes de tiempo. */
function safeEqual(a, b) {
    const x = String(a === null || a === undefined ? "" : a);
    const y = String(b === null || b === undefined ? "" : b);
    const n = Math.max(x.length, y.length);
    let diff = x.length ^ y.length;
    for (let i = 0; i < n; i++) {
        diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
    }
    return diff === 0;
}

/* ------------------------- 3.1 Caché KV en memoria -------------------------
 * Solo cachea las credenciales WARP (warp:wg:v1 y warp:masque:v1), 5 minutos,
 * para ahorrar lecturas KV. El token de suscripción, VPN Gate y los proxies
 * encadenados se leen siempre directo: reiniciar el token debe surtir efecto
 * al instante en cualquier isolate. Los fallos de lectura no se cachean. */

/** Claves KV que sí pasan por la caché en memoria: solo las credenciales WARP. */
const KV_CACHE_KEYS = new Set([KV_WG, KV_MASQUE]);
const KV_CACHE_TTL_MS = 300000;
const KV_CACHE_TTL_MAX_MS = 300000;

const KV_CACHE_STORE = new WeakMap();
const KV_CACHE_INFLIGHT = new WeakMap();

function isKvCacheHost(v) {
    return !!v && (typeof v === "object" || typeof v === "function");
}

function kvCacheTtlMs(env) {
    const raw = env ? env.KV_CACHE_TTL : undefined;
    if (typeof raw === "number") {
        if (!Number.isFinite(raw)) return KV_CACHE_TTL_MS;
        return raw > 0 ? Math.min(raw * 1000, KV_CACHE_TTL_MAX_MS) : 0;
    }
    if (typeof raw === "string") {
        const s = raw.trim();
        if (!s) return KV_CACHE_TTL_MS;
        const n = Number(s);
        if (!Number.isFinite(n)) return KV_CACHE_TTL_MS;
        return n > 0 ? Math.min(n * 1000, KV_CACHE_TTL_MAX_MS) : 0;
    }
    return KV_CACHE_TTL_MS;
}

function isKvCacheKey(key) {
    return KV_CACHE_KEYS.has(String(key));
}

function kvCacheHolder(kv) {
    let holder = KV_CACHE_STORE.get(kv);
    if (!holder) {
        holder = { map: new Map(), version: 0 };
        KV_CACHE_STORE.set(kv, holder);
    }
    return holder;
}

function kvInflightOf(kv) {
    let table = KV_CACHE_INFLIGHT.get(kv);
    if (!table) {
        table = new Map();
        KV_CACHE_INFLIGHT.set(kv, table);
    }
    return table;
}

/** Copia superficial del valor cacheado, para que nadie modifique el original. */
function cloneKvCachedValue(value) {
    if (!value || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.slice();
    const copy = { ...value };
    if (Array.isArray(copy.nodes)) copy.nodes = copy.nodes.slice();
    return copy;
}

/** Lee KV directo y parsea JSON; vacío o corrupto devuelve null. */
async function kvReadJsonDirect(env, key) {
    const raw = await env.KV.get(key);
    if (!raw) return null;
    try {
        const obj = JSON.parse(raw);
        return obj && typeof obj === "object" ? obj : null;
    } catch {
        return null;
    }
}

/** Lee KV JSON con caché y deduplicación de lecturas simultáneas. */
async function kvGetJsonCached(env, key) {
    const kv = env && env.KV;
    const ttlMs = kvCacheTtlMs(env);
    if (ttlMs <= 0 || !isKvCacheKey(key) || !isKvCacheHost(kv)) {
        return cloneKvCachedValue(await kvReadJsonDirect(env, key));
    }

    const holder = kvCacheHolder(kv);
    const hit = holder.map.get(key);
    if (hit && hit.expireAt > Date.now()) return cloneKvCachedValue(hit.value);

    const inflight = kvInflightOf(kv);
    const pending = inflight.get(key);
    if (pending) return cloneKvCachedValue(await pending);

    const versionAtStart = holder.version;
    const task = (async () => {
        const value = await kvReadJsonDirect(env, key);
        if (value !== null && holder.version === versionAtStart) {
            const ttl = kvCacheTtlMs(env);
            if (ttl > 0) holder.map.set(key, { value, expireAt: Date.now() + ttl });
        }
        return value;
    })();
    inflight.set(key, task);
    try {
        return cloneKvCachedValue(await task);
    } finally {
        if (inflight.get(key) === task) inflight.delete(key);
    }
}

/** Tras escribir en KV, refresca la caché en memoria (solo claves cacheables). */
function kvCacheWriteThrough(env, key, value) {
    const kv = env && env.KV;
    const ttlMs = kvCacheTtlMs(env);
    if (ttlMs <= 0 || !isKvCacheKey(key) || !isKvCacheHost(kv)) return;
    if (!value || typeof value !== "object") return;
    const holder = kvCacheHolder(kv);
    holder.map.set(key, { value: cloneKvCachedValue(value), expireAt: Date.now() + ttlMs });
    holder.version += 1;
}

/** Vacía la caché KV en memoria (para pruebas). */
function clearKvCache(kv, key) {
    if (!isKvCacheHost(kv)) return;
    const holder = KV_CACHE_STORE.get(kv);
    const inflight = KV_CACHE_INFLIGHT.get(kv);
    const all = key === undefined || key === null || key === "";
    if (holder) {
        if (all) holder.map.clear();
        else holder.map.delete(String(key));
        holder.version += 1;
    }
    if (inflight) {
        if (all) inflight.clear();
        else inflight.delete(String(key));
    }
}

/** Lee un JSON de KV (con caché si la clave es cacheable). */
async function kvJson(env, key) {
    try {
        return await kvGetJsonCached(env, key);
    } catch {
        return null;
    }
}

/** Escribe un JSON en KV y actualiza la caché si aplica. */
async function kvPutJson(env, key, value, options) {
    try {
        await env.KV.put(key, JSON.stringify(value), options);
    } catch {
        return false;
    }
    kvCacheWriteThrough(env, key, value);
    return true;
}

function errText(e) {
    if (!e) return "Error desconocido";
    const msg = e && e.message ? e.message : String(e);
    return msg.length > 200 ? msg.slice(0, 200) + "..." : msg;
}

/* ------------------------------ 4. Autenticación ------------------------------
 * Sesión: token HMAC-SHA256 con caducidad, firmado con ADMIN y ligado a host
 * y navegador. La contraseña se compara por su SHA-256 en tiempo constante. */

function requestHost(request) {
    try {
        return new URL(request.url).hostname;
    } catch {
        return "";
    }
}
function requestUa(request) {
    return request.headers.get("user-agent") || "";
}

/* Endurecido: sesión HMAC-SHA256 con caducidad embebida (30 días).
   Formato: <expEpochMs>.<hmacHex> firmado con ADMIN como clave. */
async function hmacHex(key, msg) {
    const enc = new TextEncoder();
    const k = await crypto.subtle.importKey("raw", enc.encode(String(key)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
    return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256Hex(msg) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(msg)));
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function makeSessionToken(env, host, ua) {
    const exp = Date.now() + COOKIE_MAX_AGE * 1000;
    const mac = await hmacHex(env.ADMIN, `warp-session-v1|${host}|${ua}|${exp}`);
    return `${exp}.${mac}`;
}
async function verifySessionToken(env, host, ua, token) {
    const m = /^([0-9]{10,})\.([0-9a-f]{64})$/.exec(String(token || "").trim());
    if (!m) return false;
    const exp = Number(m[1]);
    if (!Number.isFinite(exp) || exp <= Date.now()) return false;
    const expect = await hmacHex(env.ADMIN, `warp-session-v1|${host}|${ua}|${exp}`);
    return safeEqual(m[2], expect);
}
function readCookie(request, name) {
    const raw = request.headers.get("cookie") || "";
    if (!raw) return "";
    const parts = raw.split(";");
    for (const part of parts) {
        const item = part.trim();
        if (!item) continue;
        const eq = item.indexOf("=");
        if (eq < 0) continue;
        if (item.slice(0, eq).trim() === name) return item.slice(eq + 1).trim();
    }
    return "";
}
async function requireAuth(request, env, host, ua) {
    if (!env || !env.ADMIN) return false;
    const h = host === undefined ? requestHost(request) : host;
    const u = ua === undefined ? requestUa(request) : ua;
    const candidates = [];
    const cookie = readCookie(request, COOKIE_NAME);
    if (cookie) candidates.push(cookie);
    const header = request.headers.get("x-auth-key");
    if (header) candidates.push(header.trim());
    const authz = request.headers.get("authorization") || "";
    const m = authz.match(/^Bearer\s+(.+)$/i);
    if (m) candidates.push(m[1].trim());
    for (const c of candidates) {
        if (await verifySessionToken(env, h, u, c)) return true;
    }
    return false;
}

function sessionCookie(value, maxAge) {
    return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

/* ------------------------------ 5. Token de suscripción ------------------------------
 * Token aleatorio de 32 bytes. Se guarda en KV y se lee siempre directo, sin
 * caché, para que al reiniciarlo el enlace viejo deje de funcionar al instante. */

function randomHexToken() {
    const b = new Uint8Array(32);
    crypto.getRandomValues(b);
    return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function newSubToken(env, host, ua) {
    return randomHexToken(); // Endurecido: aleatorio criptográfico, no determinista.
}

/** Genera un token distinto del anterior, incluso reiniciando en el mismo milisegundo. */
function uniqueSubToken(env, host, ua, previous) {
    let token = randomHexToken();
    while (previous && token === previous.token) token = randomHexToken();
    return { token, ts: Date.now() };
}

/** Lee el registro del token directo de KV; si falta o está corrupto, token vacío. */
async function readSubTokenRecord(env) {
    const obj = await kvReadJsonDirect(env, KV_SUB_TOKEN);
    if (!obj) return { token: "", ts: 0 };
    const token = typeof obj.token === "string" ? obj.token : "";
    const ts = Number.isFinite(obj.ts) ? obj.ts : 0;
    return { token, ts };
}

/** Devuelve el token actual; si no existe, lo crea y lo guarda. */
async function ensureSubToken(env, host, ua) {
    const previous = await readSubTokenRecord(env);
    if (previous.token) return previous.token;
    const next = uniqueSubToken(env, host, ua, previous);
    await kvPutJson(env, KV_SUB_TOKEN, next);
    return next.token;
}

/** Token en claro para validar /sub; vacío si falta o está corrupto. */
async function readSubToken(env) {
    const obj = await kvReadJsonDirect(env, KV_SUB_TOKEN);
    if (!obj) return "";
    return typeof obj.token === "string" ? obj.token : "";
}

function maskToken(token) {
    const t = String(token || "");
    if (t.length <= 12) return t;
    return `${t.slice(0, 8)}...${t.slice(-4)}`;
}
function maskId(id) {
    const t = String(id || "");
    if (!t) return "";
    return t.length <= 8 ? t : `${t.slice(0, 8)}...`;
}

/* ============================================================================
 * 6. Claves X25519 / P-256
 * Generación de claves para WireGuard (X25519) y MASQUE (P-256).
 * ========================================================================== */

const P25519 = (2n ** 255n) - 19n;
const A24 = 121665n;
const md = (a, m = P25519) => { const r = a % m; return r < 0n ? r + m : r; };
const pw = (b, e, m = P25519) => {
    let r = 1n;
    let base = md(b, m);
    let exp = e;
    while (exp > 0n) {
        if (exp & 1n) r = md(r * base, m);
        base = md(base * base, m);
        exp >>= 1n;
    }
    return r;
};
const b2n = (b) => {
    let r = 0n;
    for (let i = b.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(b[i]);
    return r;
};
const n2b = (n, len) => {
    const o = new Uint8Array(len);
    let v = n;
    for (let i = 0; i < len; i++) { o[i] = Number(v & 0xffn); v >>= 8n; }
    return o;
};

function x25519(scalar, base = 9n) {
    const k = Uint8Array.from(scalar);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    const K = b2n(k);
    let x2 = 1n, z2 = 0n, x3 = base, z3 = 1n, swap = 0n;
    for (let t = 254; t >= 0; t--) {
        const kt = (K >> BigInt(t)) & 1n;
        swap ^= kt;
        if (swap) {
            const tx = x2; x2 = x3; x3 = tx;
            const tz = z2; z2 = z3; z3 = tz;
        }
        swap = kt;
        const A = md(x2 + z2);
        const AA = md(A * A);
        const Bv = md(x2 - z2);
        const BB = md(Bv * Bv);
        const E = md(AA - BB);
        const Cv = md(x3 + z3);
        const D = md(x3 - z3);
        const DA = md(D * A);
        const CB = md(Cv * Bv);
        x3 = md((DA + CB) * (DA + CB));
        z3 = md(base * md((DA - CB) * (DA - CB)));
        x2 = md(AA * BB);
        z2 = md(E * md(AA + A24 * E));
    }
    if (swap) {
        const tx = x2; x2 = x3; x3 = tx;
        const tz = z2; z2 = z3; z3 = tz;
    }
    return n2b(md(x2 * pw(z2, P25519 - 2n)), 32);
}

function newWgKeyPair() {
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    return { privateKey: b64(seed), publicKey: b64(x25519(seed)) };
}

// SEC1 ECPrivateKey = 30 77 | 02 01 01 | 04 20 <seed32> | a0 0a <OID> | a1 44 03 42 00 <point65>
function buildSec1(seed32, point65) {
    return new Uint8Array([
        0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, ...seed32,
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0xa1, 0x44, 0x03, 0x42, 0x00, ...point65,
    ]);
}

async function newMasqueKeyPair() {
    const kp = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]));
    const spki = new Uint8Array(/** @type {ArrayBuffer} */ (await crypto.subtle.exportKey("spki", kp.publicKey))); // 91B PKIX
    const jwk = /** @type {{ d: string }} */ (await crypto.subtle.exportKey("jwk", kp.privateKey));                  // d = 32B base64url
    const seed = b64url(jwk.d);
    const point65 = spki.slice(spki.length - 65);                                     // 04 || X || Y
    return { sec1B64: b64(buildSec1(seed, point65)), spkiB64: b64(spki) };
}

function assertWgPrivateKey(k) {
    let n = -1;
    try { n = ub64(k).length; } catch { }
    if (n !== 32) {
        throw new Error(`La clave privada WG (private-key) debe ser base64 de 32 bytes; actualmente ${n < 0 ? "no es base64 válido" : "tiene " + n + " bytes"}`
            + (n === 121 ? " (esta es la clave privada SEC1 P-256 de MASQUE; no son intercambiables)" : ""));
    }
}

function pemToB64Der(pem) {
    if (!pem) return "";
    if (!pem.includes("-----")) return pem.replace(/\s+/g, "");
    return pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
}

/* ============================================================================
 * 7. Registro de credenciales WARP
 * Directo contra api.cloudflareclient.com, probando la cadena de versiones de
 * la API. Los errores hacia fuera son neutros: no exponen rutas ni respuestas
 * del upstream; el detalle solo sirve para detectar limitación de velocidad.
 * ========================================================================== */

class RegError extends Error {
    constructor(code, message) {
        super(message);
        this.name = "RegError";
        this.code = code;
    }
}

/** Cuerpo del primer paso del registro: warp_enabled debe ir en el POST. */
const firstStepBody = (wgPub) => ({
    key: wgPub,
    install_id: "",
    fcm_token: "",
    tos: new Date().toISOString(),
    model: "PC",
    serial_number: [...crypto.getRandomValues(new Uint8Array(8))]
        .map((b) => b.toString(16).padStart(2, "0")).join(""),
    key_type: "curve25519",
    tunnel_type: "wireguard",
    locale: "en_US",
    warp_enabled: true,
});

function isRateLimited(status, bodyText) {
    return status === 429 || /error code:\s*1015/i.test(bodyText || "");
}

// Estado de la lista online de entradas (desactivada; memoria del isolate).
let regProxiesOnlineCache = null;       // { list: string[], expiresAt: number } | null
let regProxiesOnlineInflight = null;
let regProxiesOnlineRetryAfter = 0;

/** Valida una lista de entradas de registro: URLs http/https sin query ni hash. */
function normalizeRegProxyList(raw) {
    if (!Array.isArray(raw) || raw.length === 0) return [];
    const out = [];
    for (const item of raw) {
        if (typeof item !== "string") return [];
        const s = item.trim();
        if (!s) return [];
        let u = null;
        try {
            u = new URL(s);
        } catch {
            return [];
        }
        if (u.protocol !== "http:" && u.protocol !== "https:") return [];
        if (!u.hostname || u.search || u.hash || u.username || u.password) return [];
        const base = s.replace(/\/+$/, "");
        if (!base) return [];
        if (!out.includes(base)) out.push(base);
    }
    return out.length > 0 ? out : [];
}

/** Descarga la lista online de entradas; cualquier fallo devuelve null. */
async function fetchOnlineRegProxies() {
    const controller = new AbortController();
    const timer = setTimeout(() => {
        try { controller.abort(); } catch { /* ignorar */ }
    }, REG_PROXIES_ONLINE_TIMEOUT_MS);
    try {
        const res = await fetch(REG_PROXIES_ONLINE_URL, {
            method: "GET",
            headers: { Accept: "application/json" },
            signal: controller.signal,
        });
        if (!res || !res.ok) return null;
        const data = await res.json();
        const list = normalizeRegProxyList(data);
        return list.length > 0 ? list : null;
    } catch {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

/** Entradas disponibles para registrar: online si hubiera, si no las locales. */
async function loadRegProxies() {
    // Endurecido: solo el endpoint oficial de Cloudflare.
    return REG_PROXIES.slice();
}

/** Mezcla el orden de intento de las entradas (Fisher-Yates con crypto). */
function regProxyOrder(sources = REG_PROXIES) {
    const out = sources.slice();
    const rand = crypto.getRandomValues(new Uint32Array(out.length));
    for (let i = out.length - 1; i > 0; i--) {
        const j = rand[i] % (i + 1);
        const t = out[i];
        out[i] = out[j];
        out[j] = t;
    }
    return out;
}

/** Una llamada a la API de registro, probando entradas y versiones en orden. */
async function regCall(path, method, body, token, stats) {
    const sources = await loadRegProxies();
    const entries = regProxyOrder(sources);
    let attempts = 0;
    let rateLimited = false;

    for (const base of entries) {
        for (const ep of REG_ENDPOINTS) {
            const headers = {
                "Content-Type": "application/json",
                "User-Agent": ep.ua,
                "CF-Client-Version": ep.ver,
            };
            if (token) headers.Authorization = `Bearer ${token}`;
            if (stats) stats.tries += 1;
            attempts += 1;

            let res = null;
            let bodyText = "";
            try {
                res = await fetch(base + ep.path + path, {
                    method,
                    headers,
                    body: body ? JSON.stringify(body) : undefined,
                });
                bodyText = await res.text();
            } catch {
                break;
            }

            if (isRateLimited(res.status, bodyText)) {
                rateLimited = true;
                continue;
            }
            if (!res.ok) {
                continue;
            }
            try {
                const parsed = JSON.parse(bodyText);
                const data = parsed && typeof parsed === "object"
                    && parsed.result && typeof parsed.result === "object"
                    ? parsed.result
                    : parsed;
                if (!data || typeof data !== "object" || !data.id) continue;
                if (!token && !data.token) continue;
                return data;
            } catch {
            }
        }
    }

    throw new RegError(rateLimited ? "RATE_LIMITED" : "FAILED",
        rateLimited
            ? `El servicio de registro está ocupado. Inténtalo de nuevo más tarde (se hicieron ${attempts} intentos)`
            : `El servicio de registro no está disponible por el momento. Inténtalo de nuevo más tarde (se hicieron ${attempts} intentos)`);
}

/** reserved de WireGuard si el registro viejo no lo trae: [0, 0, 0]. */
const WG_RESERVED_FALLBACK = [0, 0, 0];

/** Convierte el client_id del registro en los 3 bytes reserved de WireGuard. */
function parseWgReserved(clientId) {
    if (typeof clientId !== "string") return null;
    const raw = clientId.trim();
    if (!raw) return null;
    try {
        const bytes = ub64(raw);
        if (bytes.length !== 3) return null;
        return [bytes[0], bytes[1], bytes[2]];
    } catch {
        return null;
    }
}

/** reserved válido: exactamente 3 enteros de 0 a 255. */
function normalizeWgReserved(value) {
    if (!Array.isArray(value) || value.length !== 3) return null;
    const out = [];
    for (const item of value) {
        const n = typeof item === "number" ? item : Number(item);
        if (!Number.isInteger(n) || n < 0 || n > 255) return null;
        out.push(n);
    }
    return out;
}

/** reserved de un dispositivo, compatible con registros viejos de KV. */
function wgReserved(dev) {
    if (!dev || typeof dev !== "object") return [...WG_RESERVED_FALLBACK];
    return normalizeWgReserved(dev.reserved)
        || parseWgReserved(dev.clientId)
        || [...WG_RESERVED_FALLBACK];
}

/** Registro WireGuard: un solo paso, tunnel_type=wireguard. */
async function registerWireguard(stats) {
    const kp = newWgKeyPair();
    const j = await regCall("/reg", "POST", firstStepBody(kp.publicKey), null, stats);
    const clientId = (j.config && typeof j.config.client_id === "string") ? j.config.client_id : "";
    const dev = {
        privateKey: kp.privateKey,
        publicKey: kp.publicKey,
        serverPublicKey: (j.config && j.config.peers && j.config.peers[0] && j.config.peers[0].public_key)
            || WG_SERVER_PUBLIC_KEY,
        addressV4: (j.config && j.config.interface && j.config.interface.addresses
            && j.config.interface.addresses.v4) || "172.16.0.2",
        addressV6: (j.config && j.config.interface && j.config.interface.addresses
            && j.config.interface.addresses.v6) || "",
        // reserved (3 bytes) desde el client_id; si falta, [0,0,0]
        reserved: parseWgReserved(clientId) || [...WG_RESERVED_FALLBACK],
        clientId,
        deviceId: j.id,
        token: j.token,
        warpEnabled: !!j.warp_enabled,
        source: "registered",
        ts: Date.now(),
    };
    if (!dev.warpEnabled && dev.deviceId) {
        try {
            await regCall(`/reg/${dev.deviceId}`, "PATCH", { warp_enabled: true }, dev.token, stats);
            dev.warpEnabled = true;
        } catch { }
    }
    return dev;
}

/** Registro MASQUE: primero se crea como WireGuard y luego PATCH a secp256r1/masque. */
async function registerMasque(stats) {
    const throwaway = newWgKeyPair();
    const j1 = await regCall("/reg", "POST", firstStepBody(throwaway.publicKey), null, stats);

    const kp = await newMasqueKeyPair();
    const j2 = await regCall(`/reg/${j1.id}`, "PATCH", {
        key: kp.spkiB64,
        key_type: "secp256r1",
        tunnel_type: "masque",
    }, j1.token, stats);

    const peer = (j2.config && j2.config.peers && j2.config.peers[0]) || {};
    const ep = peer.endpoint || {};
    const host = String(ep.v4 || "").split(":")[0] || "162.159.198.2";

    return {
        privateKey: kp.sec1B64,
        publicKey: pemToB64Der(peer.public_key) || EDGE_PUBLIC_KEY_FALLBACK,
        serverV4: host,
        ports: ep.ports || [443],
        addressV4: (j2.config && j2.config.interface && j2.config.interface.addresses
            && j2.config.interface.addresses.v4) || "172.16.0.2",
        addressV6: (j2.config && j2.config.interface && j2.config.interface.addresses
            && j2.config.interface.addresses.v6) || "",
        deviceId: j2.id,
        token: j1.token,
        keyType: j2.key_type,
        tunnelType: j2.tunnel_type,
        source: "registered",
        ts: Date.now(),
    };
}

// Deduplicación de registros simultáneos dentro del isolate.
const PENDING = Object.create(null);

async function dedupe(key, fn) {
    if (PENDING[key]) return PENDING[key];
    const p = (async () => fn())();
    PENDING[key] = p;
    try {
        return await p;
    } finally {
        if (PENDING[key] === p) PENDING[key] = null;
    }
}

/** Resumen de credenciales para el panel: nunca incluye clave privada ni token. */
function wgSummary(dev) {
    if (!dev) return null;
    return {
        deviceId: maskId(dev.deviceId),
        addressV4: dev.addressV4 || "",
        source: dev.source || "",
        ts: Number(dev.ts) || 0,
    };
}
function masqueSummary(dev) {
    if (!dev) return null;
    return {
        deviceId: maskId(dev.deviceId),
        serverV4: dev.serverV4 || "",
        addressV4: dev.addressV4 || "",
        ts: Number(dev.ts) || 0,
    };
}

async function handleReg(env, request) {
    let payload = {};
    try { payload = await request.json(); } catch { payload = {}; }
    if (!payload || typeof payload !== "object") payload = {};

    const stage = payload.stage === "wg" || payload.stage === "masque" ? payload.stage : "all";
    const started = Date.now();
    const stats = { tries: 0 };
    const errors = [];

    let wgDev = null;
    let masqueDev = null;

    const runWg = async () => {
        try {
            const dev = await dedupe("wg", async () => {
                const d = await registerWireguard(stats);
                await kvPutJson(env, KV_WG, d);
                return d;
            });
            wgDev = dev;
        } catch (e) {
            errors.push({ stage: "wg", code: (e && e.code) || "ERROR", message: errText(e) });
        }
    };

    const runMasque = async () => {
        try {
            const dev = await dedupe("masque", async () => {
                const d = await registerMasque(stats);
                await kvPutJson(env, KV_MASQUE, d);
                return d;
            });
            masqueDev = dev;
        } catch (e) {
            errors.push({ stage: "masque", code: (e && e.code) || "ERROR", message: errText(e) });
        }
    };

    if (stage === "wg") await runWg();
    else if (stage === "masque") await runMasque();
    else {
        await runWg();
        await runMasque();
    }

    const elapsed = Date.now() - started;
    const wantWg = stage === "wg" || stage === "all";
    const wantMasque = stage === "masque" || stage === "all";
    const gotWg = !!(wgDev || (await kvJson(env, KV_WG)));
    const gotMasque = !!(masqueDev || (await kvJson(env, KV_MASQUE)));

    const anySucceeded = (wantWg && wgDev) || (wantMasque && masqueDev);
    if (!anySucceeded) {
        const rateLimited = errors.some((e) => e.code === "RATE_LIMITED");
        return json({
            ok: false,
            stage,
            error: errors.length ? errors.map((e) => `${e.stage}: ${e.message}`).join(" / ") : "El registro falló",
            tried: stats.tries,
            tries: errors.map((e) => `${e.stage}[${e.code}] ${e.message}`),
        }, rateLimited ? 429 : 502);
    }

    const body = {
        ok: true,
        stage,
        wg: wgSummary(wgDev || (wantWg ? await kvJson(env, KV_WG) : null)),
        masque: masqueSummary(masqueDev || (wantMasque ? await kvJson(env, KV_MASQUE) : null)),
        tried: stats.tries,
        elapsed,
    };
    if (errors.length) {
        body.partial = true;
        body.errors = errors;
        body.initialized = gotWg && gotMasque;
    }
    return json(body);
}

function randomSniDomain() {
    const domainList = [
        "www.temu.com", "m.temu.com", "app.temu.com", "share.temu.com",
        "us.temu.com", "us-ds.temu.com", "uk.temu.com", "eu.temu.com",
        "de.temu.com", "fr.temu.com", "it.temu.com", "es.temu.com",
        "nl.temu.com", "pl.temu.com", "pt.temu.com", "se.temu.com",
        "at.temu.com", "ch.temu.com", "be.temu.com",
        "ca.temu.com", "mx.temu.com", "br.temu.com",
        "au.temu.com", "nz.temu.com", "jp.temu.com", "kr.temu.com",
        "sg.temu.com", "za.temu.com", "qa.temu.com",
        "global.temu.com", "locale.temu.com",
        "gslb.temu.com", "gw-gslb-us.temu.com",
        "gw-us.temu.com", "gw-eu.temu.com", "gw-euo.temu.com", "gw-usg.temu.com",
        "gw-default-us.temu.com", "gw-b-us.temu.com", "us-gw-b.temu.com",
        "gw-c-us.temu.com", "gw-c-us-ds.temu.com", "gw-c-us-isp.temu.com",
        "gw-c-eu.temu.com", "gw-c-eu-ds.temu.com", "gw-c-eu-isp.temu.com", "gw-c-euo.temu.com",
        "gw-c-jp.temu.com", "gw-c-sg.temu.com", "gw-c-br.temu.com", "gw-c-qa.temu.com",
        "gw-cp-us-isp.temu.com",
        "gw-cfile-us.temu.com", "gw-cfile-eu.temu.com",
        "api.temu.com", "api-us.temu.com", "api-usg.temu.com",
        "api-eu.temu.com", "api-euo.temu.com", "openapi.temu.com",
        "seller.temu.com", "seller-eu.temu.com",
        "agentseller.temu.com", "agentseller-us.temu.com", "agentseller-eu.temu.com",
        "agentpartner.temu.com", "supplier.temu.com",
        "partner.temu.com", "influencer-program.temu.com",
        "ads.temu.com", "us.ads.temu.com",
        "adtk-us.temu.com", "adtk-eu.temu.com",
        "matk-us-ds.temu.com", "matk-br-ds.temu.com", "us.matk.temu.com", "ca.matk.temu.com", "br.matk.temu.com",
        "pftk-us.temu.com", "pftk-eu.temu.com", "us.pftk.temu.com", "eu.pftk.temu.com",
        "thtk-us.temu.com", "thtk-eu.temu.com", "thtk-br.temu.com", "us.thtk.temu.com", "eu.thtk.temu.com", "br.thtk.temu.com",
        "gtm.temu.com", "gtm-us.temu.com", "dbm.temu.com",
        "mxmail.temu.com", "mxmail-us.temu.com", "mxmail-usg.temu.com",
        "mxmail-eu.temu.com", "mxmail-in.temu.com",
        "mxmail-market.temu.com", "mxmail-market-us.temu.com", "mxmail-market-or.temu.com",
        "mail-252-217.temu.com", "mail-78-163.temu.com",
        "o1.ptr1163.order.temu.com", "o1.ptr4103.order.temu.com",
        "o2.ptr1101.order.temu.com", "o5.ptr9479.order.temu.com",
        "logistics.temu.com",
        "pos-u.file.temu.com", "pos-eu.file.temu.com",
        "doh.temu.com", "docs.temu.com", "careers.temu.com",
        "jobs.temu.com", "research.temu.com", "tax-da.temu.com",
        "www-cf.temu.com",
        // "customer.temu.com", "file.temu.com", "order.temu.com",
        // "orders.temu.com", "user.temu.com",
        // "matk.temu.com", "pftk.temu.com", "thtk.temu.com",
        // "apissl.payssl.temu.com", "devssl.payssl.temu.com", "devsign.payssl.temu.com",
        // "finssl.payssl.temu.com", "finsign.payssl.temu.com",
        // "financessl.payssl.temu.com", "financesign.payssl.temu.com",
        // "prodssl.payssl.temu.com", "prodsign.payssl.temu.com",
        // "product.payssl.temu.com", "productsign.payssl.temu.com",
        // "testssl.payssl.temu.com", "testsign.payssl.temu.com",
        // "www.mxmail.temu.com", "www.mxmail-us.temu.com", "www.mxmail-usg.temu.com",
        // "www.mxmail-eu.temu.com", "www.mxmail-in.temu.com",
        // "www.mxmail-market.temu.com", "www.mxmail-market-us.temu.com",
        // "www.mxmail-market-or.temu.com",
        // "www.doh.temu.com", "www.gtm.temu.com", "www.gtm-us.temu.com",
        // "www.research.temu.com", "www.tax-da.temu.com", "2fwww.temu.com"
    ];

    return domainList[Math.floor(Math.random() * domainList.length)];
}

/* ============================================================================
 * 8. Suscripción mihomo: plantilla YAML + render por líneas
 * Los marcadores __PROXIES__, __NODE_NAMES__, __CHAIN_PROXIES__,
 * __VPNGATE_PROXIES__ y __LANDING_PROXIES__ se reemplazan al generar.
 * ========================================================================== */

// ipv6 global lo manda la plantilla; CFG.enableIpv6 solo afecta a cada nodo.
const CFG = {
    mtu: 1280,
    dns: ["1.1.1.1", "8.8.8.8"],
    masquePort: 443,
    enableIpv6: false,
    // Ofuscación AmneziaWG: se deriva de la clave privada + endpoint (awgObfsOption).
    // Endpoints por protocolo: cada IP se cruza con cada puerto (un nodo por cruce).
    // Una entrada con puerto propio genera un solo nodo. Las entradas pueden ser IP,
    // dominio, IPv6 o CIDR IPv4 (del CIDR se toma una IP al azar en cada suscripción).
    // La clave compartida MASQUE se mantiene por compatibilidad con ips.json viejos.
    endpoints: {
        AmneziaWG: {
            ips: [
                "8.6.112.0/24",
                "8.34.70.0/24",
                "8.34.146.0/24",
                "8.35.211.0/24",
                "8.39.125.0/24",
                "8.39.204.0/24",
                "8.39.214.0/24",
                "8.47.69.0/24",
                "162.159.192.0/24",
                "162.159.193.0/24",
                "162.159.195.0/24",
                "188.114.96.0/24",
                "188.114.97.0/24",
                "188.114.98.0/24",
                "188.114.99.0/24",
            ],

            // Endpoints IPv6 extra: solo si la suscripción se pide desde una IPv6.
            ipv6s: ["2606:4700:d0::/48", "2606:4700:d1::/48"],
            ports: [2408, 500, 1701, 4500],
        },
        // Clave compartida vieja de MASQUE: compatibilidad, no cambiar.
        MASQUE: {
            ips: ["162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"],
            ipv6s: [
                "2606:4700:103::1",
                "2606:4700:103::2",
                "2606:4700:104::1",
                "2606:4700:104::2",
            ],
            ports: [443, 500, 1701, 4500, 4443, 8443, 8095],
        },
        // MASQUE sobre HTTP/2, con su propio rango de IP.
        MASQUE_H2: {
            ips: ["162.159.198.0/24", "162.159.199.0/24"],
            ipv6s: ["2606:4700:103::/48", "2606:4700:104::/48"],
            ports: [443, 500, 1701, 4500, 4443, 8443, 8095],
        },
    },
};

/* ---- Etiquetas de protocolo y endpoints por defecto ---- */

const PROTOCOL_AWG = "AmneziaWG";
const PROTOCOL_H2 = "MASQUE_H2";
const PROTOCOL_H3 = "MASQUE_H3";
const PROTOCOL_ORDER = [PROTOCOL_AWG, PROTOCOL_H2, PROTOCOL_H3];
const PORT_MIN = 1;
const PORT_MAX = 65535;
const AWG_DEFAULT_PORT = 2408;
const MASQUE_DEFAULT_PORT = 443;
const AWG_DEFAULT_IP = "162.159.192.1";
const MASQUE_DEFAULT_IP = "162.159.198.2";
/** Clave compartida vieja de MASQUE (compatibilidad con ips.json antiguos; no cambiar). */
const MASQUE_ENDPOINT_KEY = "MASQUE";
const IPV4_OCTET_COUNT = 4;
const IPV4_OCTET_MAX = 255;
const IPV4_PREFIX_MAX = 32;
const UINT32_SPACE = 4294967296;

/* ---- Endpoints online (admin/ips.json, misma forma que CFG.endpoints) ---- */

/** Al generar la suscripción se lee ips.json; si falla, se usan los endpoints internos. */
const IPS_JSON_FILE = "ips.json";
// tiempo límite para leer ips.json
const IPS_JSON_TIMEOUT_MS = 3000;
// claves válidas de ips.json (bloquea cosas como __proto__)
const IPS_JSON_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;

// Plantilla mihomo: editar el YAML de abajo directamente.
//（__PROXIES__ / __CHAIN_PROXIES__ / __NODE_NAMES__ / __VPNGATE_PROXIES__ / __LANDING_PROXIES__
const MIHOMO_TEMPLATE = `
# ============================================================================
# Plantilla base de suscripción de mihomo (integrada en el proyecto Warp.yaml)
# ----------------------------------------------------------------------------
# Uso:
#   Este archivo es una «plantilla», no una configuración lista para usar. El generador (_worker.js) lo lee,
#   reemplaza los marcadores y produce el YAML final de suscripción. El orden de secciones = orden de campos de salida; no lo reordenes sin motivo.
#
# Convención de nodos y grupos (los endpoints integrados vienen de CFG.endpoints en _worker.js; al generar la suscripción, el bloque
#   del mismo protocolo en ips.json de ADMIN_RAW_BASE puede sobrescribirlos en vivo; si la descarga falla o la estructura no es válida, se vuelve a CFG.endpoints):
#   Los endpoints se cruzan por protocolo según IP y puerto (IP por fuera, puerto por dentro; una entrada de ips con puerto válido propio
#   genera solo 1 nodo con ese puerto y no se cruza con ports); la numeración de cada protocolo empieza en 1 y sube de uno en uno.
#   Formato del nombre del nodo: protocolo-número (sin el endpoint; el endpoint va en los campos server/port de cada nodo)
#   Ejemplo: AmneziaWG-1 / MASQUE_H2-1 / MASQUE_H3-1 (dentro de cada protocolo, la numeración empieza en 1)
#   Hay tres protocolos fijos: AmneziaWG, MASQUE_H2 y MASQUE_H3 (para cambiar las etiquetas, ver las constantes PROTOCOL_*)
#   Los grupos son «🚀 Selección de nodo» (select), «⚡ Selección automática» (url-test) y «🏠 Selección de salida» (select); ver proxy-groups más abajo.
#   El nombre del grupo empieza con un emoji para distinguir su uso de un vistazo en el cliente (lleva emoji y espacios: en YAML va siempre entre comillas dobles).
#   Los nombres de nodo llevan guiones y guiones bajos (p. ej. MASQUE_H2-1): en las listas en línea van siempre entre comillas dobles (el generador los emite con JSON.stringify).
#
# Marcadores (solo estos cinco, con nombres fijos; no agregues un sexto; se reemplazan por línea y las líneas de comentario no se reemplazan):
#   __PROXIES__     Va debajo de proxies:, solo en su línea (conserva la sangría de 2 espacios).
#                   Al generar, se reemplaza por los elementos de la lista de nodos; cada uno empieza con "- " y todo lleva sangría de 2 espacios.
#   __NODE_NAMES__  Va dentro de la lista en línea proxies: de cada grupo en proxy-groups (aparece una vez en 🚀 Selección de nodo y una en ⚡ Selección automática).
#                   Al generar, se reemplaza por una lista entre comillas separada por comas, del tipo "nodoA", "nodoB".
#   __CHAIN_PROXIES__    Va debajo de proxies: (después de la línea de __PROXIES__), solo en su línea (conserva la sangría de 2 espacios).
#                   Al generar, se reemplaza por los nodos de salida en cadena (socks5 / http / https); si no hay nodos, la línea entera se elimina.
#   __VPNGATE_PROXIES__  Va debajo de proxies: (después de la línea de __CHAIN_PROXIES__), solo en su línea (conserva la sangría de 2 espacios).
#                   Al generar, se reemplaza por los nodos de salida OpenVPN de VPN Gate; si no hay nodos disponibles, la línea entera se elimina.
#   __LANDING_PROXIES__  Va en la línea proxies: del grupo «🏠 Selección de salida» (ocupa solo la posición del valor en esa línea).
#                   Al generar, se reemplaza por ["🚀 Selección de nodo"] o por ["🚀 Selección de nodo", nodos en cadena..., "🇦🇺 Australia-residencial-1", ...].
#                   El primer elemento es siempre «🚀 Selección de nodo» = sin salida adicional (se usa el resultado de 🚀 Selección de nodo).
#                   Los nodos en cadena van antes que los de VPN Gate, en el orden del arreglo de KV (orden de agregado por defecto; se puede arrastrar en el panel de administración);
#                   los miembros de VPN Gate se ordenan antes de agregarlos: código de país en ASCII ascendente → residencial antes que centro de datos → número ascendente
#                   (así, 🇯🇵 Japón-residencial-2 va antes que 🇯🇵 Japón-residencial-10, y todos los 🇯🇵 Japón-residencial-* van antes que los 🇯🇵 Japón-centro de datos-*).
#                   El orden solo afecta a la parte de VPN Gate; el orden de definición de nodos en proxies: no cambia.
#
# Validación (obligatoria tras generar, sobre el archivo final ya reemplazado):
#   mihomo -t -f ./warp.yaml
#
# Autocomprobación (que no falte ningún reemplazo; en los comentarios es normal que aparezcan nombres de marcadores, por eso se excluyen primero):
#   grep -vE '^[[:space:]]*#' ./warp.yaml | grep -nE '__[A-Z0-9_]+__'   # no debe dar salida
#
# Compatibilidad: núcleo mihomo >= v1.19.25 (la salida OpenVPN se introdujo en esa versión y los nodos de salida la necesitan; se recomienda >= v1.19.29,
#   porque data-ciphers / ping / handshake-timeout / tls-* solo se interpretan desde esa versión); está escrito con campos comunes de Clash Verge Rev /
#   Clash Party / OpenClash, sin ningún campo privado que solo reconozca un cliente.
#   Nota: FlClash 0.9.6+ usa el núcleo Concord (Rust) y, por el certificado de cliente X.509 v1 de VPN Gate, reporta
#   UnsupportedCertVersion y deja de lado (set aside) todos los nodos de salida (los nodos WARP no se ven afectados).
#
# Ojo: si este archivo se ejecuta solo, dará error porque proxies está vacío (sigue siendo el texto del marcador); es el comportamiento esperado.
# ============================================================================

# ---------------------------------------------------------------------------
# 1. Entrada de ejecución (comportamiento global del cliente; normalmente no hay que tocarlo)
# ---------------------------------------------------------------------------
mixed-port: 7890
allow-lan: false
mode: rule
log-level: warning
ipv6: false
# Reduce el error al medir la latencia: se usa el resultado de un mismo handshake y se evita la oscilación de urltest
unified-delay: true
tcp-concurrent: true
find-process-mode: strict
# Huella TLS: el campo global global-client-fingerprint ya fue deprecado oficialmente;
# si necesitas simular la huella, configúrala dentro del nodo con client-fingerprint (esta plantilla no la inyecta)
# Escucha solo en esta máquina, para no exponer el puerto de control a la red local
external-controller: 127.0.0.1:9090
# Si necesitas un panel de administración remoto, descomenta la línea siguiente y pon tu propia contraseña larga y aleatoria
# secret: "CHANGE_ME_TO_A_LONG_RANDOM_SECRET"

profile:
  # Recuerda el último nodo elegido a mano en cada grupo
  store-selected: true
  # Recuerda la asignación fake-ip y reduce la inestabilidad de DNS tras reiniciar
  store-fake-ip: true

# ---------------------------------------------------------------------------
# 2. geodata (solo geoip: las reglas usan GEOIP,CU; sin geosite ni mmdb que descargar)
# ---------------------------------------------------------------------------
geox-url:
  geoip: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"
geo-auto-update: true
geo-update-interval: 168

# ---------------------------------------------------------------------------
# 3. DNS (adaptado a Cuba/EE. UU.: DoH de Cloudflare y Google por IP, sin DNS de China;
#    lo que va DIRECTO se resuelve con el DNS del sistema, o sea ETECSA en datos móviles
#    o el router con NordVPN en casa, para que los sitios .cu resuelvan como en Cuba)
# ---------------------------------------------------------------------------
dns:
  enable: true
  cache-algorithm: arc
  prefer-h3: false
  respect-rules: true
  ipv6: false
  # Escucha solo en esta máquina; en modo TUN lo maneja dns-hijack dentro del proceso
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: blacklist
  # Sin fake-ip: red local, NTP, STUN/TURN de llamadas y notas de voz, y la comprobación de conexión de Android
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.localhost"
    - "+.ntp.org"
    - "time.*.com"
    - "stun.*"
    - "+.stun.*"
    - "turn.*"
    - "+.turn.*"
    - "connectivitycheck.gstatic.com"
  # DNS de arranque por IP pura (resuelve los nombres de los DoH sin depender de otro DNS)
  default-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  # DNS principal cifrado, por IP para que no lo filtre el nombre; con respect-rules viaja por WARP
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  # Los nodos WARP ya vienen por IP; esto solo cubre algún endpoint con nombre
  proxy-server-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  # Lo directo (.cu, red local) se resuelve con el DNS del sistema: ETECSA o el router
  direct-nameserver:
    - system
  direct-nameserver-follow-policy: false

# ---------------------------------------------------------------------------
# 4. TUN (apagado por defecto; ponlo en true si el cliente debe tomar todo el tráfico)
# ---------------------------------------------------------------------------
tun:
  enable: false
  stack: mixed
  # Nombre de la interfaz: si se deja vacío, el núcleo lo pone según la plataforma (macOS solo acepta el prefijo utun*; otro nombre impide arrancar)
  # device: mihomo
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - "any:53"
    - "tcp://any:53"
  # Descomenta si necesitas tomar el tráfico a la fuerza (incluidas las aplicaciones del sistema)
  # strict-route: true

# ---------------------------------------------------------------------------
# 5. sniffer (recupera el dominio real desde el handshake TLS/HTTP y mejora el acierto de las reglas)
# ---------------------------------------------------------------------------
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  # El tráfico de estos dominios no se inspecciona (nube de dispositivos y notificaciones push de Apple)
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

# ---------------------------------------------------------------------------
# 6. proxies (marcador: al generar, la línea entera se reemplaza por la lista de nodos, cada uno con sangría de 2 espacios y empezando con "- ")
#    Línea __CHAIN_PROXIES__ = nodos de salida en cadena (socks5 / http / https; si no hay nodos, la línea entera se elimina)
#    Línea __VPNGATE_PROXIES__ = nodos de salida OpenVPN de VPN Gate (si no hay nodos disponibles, la línea entera se elimina)
# ---------------------------------------------------------------------------
proxies:
  __PROXIES__
  __CHAIN_PROXIES__
  __VPNGATE_PROXIES__

# ---------------------------------------------------------------------------
# 7. proxy-groups (rules y el generador citan los nombres de grupo; si renombras uno, cambia también rules)
#    🚀 Selección de nodo (manual) → ⚡ Selección automática (por velocidad); ambos citan todos los nodos WARP y el nombre ya trae protocolo / número, útil para elegir a mano y diagnosticar
#    🏠 Selección de salida (primer elemento por defecto «🚀 Selección de nodo» = sin salida adicional) → 🚀 Selección de nodo (usa su resultado) / un nodo de salida (salida en cadena)
#    El nombre del grupo empieza con un emoji para distinguir su uso de un vistazo; lleva emoji y espacios, así que va entre comillas dobles (estilo JSON.stringify).
# ---------------------------------------------------------------------------
proxy-groups:
  # Selector principal: por defecto sigue a «⚡ Selección automática», pero también puedes elegir un nodo concreto o DIRECT
  - name: "🚀 Selección de nodo"
    type: select
    proxies: ["⚡ Selección automática", __NODE_NAMES__, DIRECT]
  # Prueba automática de latencia: elige el nodo más rápido en ese momento entre todos
  - name: "⚡ Selección automática"
    type: url-test
    url: "https://cp.cloudflare.com/generate_204"
    interval: 300
    tolerance: 100
    lazy: true
    proxies: [__NODE_NAMES__]
  # Salida residencial: el primer elemento por defecto (posición 0) es siempre «🚀 Selección de nodo» = sin salida adicional (usa el resultado de 🚀 Selección de nodo y mantiene el comportamiento original);
  # el resto de miembros se ordena por «código de país ascendente → residencial antes que centro de datos → número ascendente» antes de agregarlo (evita mezclar nodos de varios países);
  # al elegir cualquier nodo de salida se forma la cadena: 🚀 Selección de nodo (transporte WARP, ver dialer-proxy en el bloque del nodo) → salida OpenVPN de VPN Gate
  # Ojo: la salida openvpn de mihomo solo admite TCP y VPN Gate solo entrega IPv4 (el udp: true del bloque del nodo es solo el anuncio outbound del núcleo)
  - name: "🏠 Selección de salida"
    type: select
    proxies: __LANDING_PROXIES__

# ---------------------------------------------------------------------------
# 8. rules (adaptadas a Cuba/EE. UU.; se aplica la primera que coincide, de arriba abajo)
#    Sin conjuntos de reglas descargados: arranca rápido y no depende de jsDelivr.
#    Directo: red local, dominios .cu e IP de Cuba (en datos móviles salen por ETECSA;
#    en casa salen por el router con NordVPN, igual que saldrían por WARP).
#    Todo lo demás sale por WARP. Sin bloqueo de anuncios: cortaba dominios legítimos
#    de subida de archivos y notas de voz.
# ---------------------------------------------------------------------------
rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - DOMAIN-SUFFIX,cu,DIRECT
  - GEOIP,CU,DIRECT,no-resolve
  - MATCH,🏠 Selección de salida

`;

const withMask = (addr, mask) => (!addr ? "" : addr.includes("/") ? addr : addr + mask);

/** Host para YAML: IPv6 normalizado a RFC 5952 y entre comillas si hace falta. */
function yamlEndpointHost(ip) {
    const host = normalizeEndpointHost(ip);
    if (!host.includes(":")) return host;
    if (host.startsWith(":") || host.endsWith(":") || /^\d+(?::\d+)+$/.test(host)) {
        return JSON.stringify(host);
    }
    return host;
}

/** Puerto válido 1..65535 o 0 si no lo es. Nunca lanza: un puerto malo no debe tumbar la suscripción. */
function normalizePort(value) {
    if (typeof value !== "number" && typeof value !== "string") return 0;
    const text = String(value).trim();
    if (!/^\d{1,5}$/.test(text)) return 0;
    const port = Number(text);
    if (port < PORT_MIN || port > PORT_MAX) return 0;
    return port;
}

/** Parsea un endpoint: "ip", "ip:puerto", "[ipv6]:puerto" o {ip, port}, con valores de reserva. */
function parseEndpoint(endpoint, defaultPort, fallback) {
    let ip = "";
    let portRaw;

    if (typeof endpoint === "string") {
        const text = endpoint.trim();
        if (text) {
            const bracketed = /^\[([^\]]+)\](?::([^:]*))?$/.exec(text);
            if (bracketed) {
                ip = bracketed[1].trim();
                portRaw = bracketed[2];
            } else {
                const first = text.indexOf(":");
                const last = text.lastIndexOf(":");
                if (first === -1) {
                    ip = text;
                } else if (first === last) {
                    ip = text.slice(0, first).trim();
                    portRaw = text.slice(first + 1).trim();
                } else {
                    ip = text;
                }
            }
        }
    } else if (endpoint && typeof endpoint === "object") {
        ip = typeof endpoint.ip === "string" ? endpoint.ip.trim() : "";
        portRaw = endpoint.port;
    }

    const port = normalizePort(portRaw) || normalizePort(defaultPort) || fallback.port;
    if (!ip || /\s/.test(ip)) return { ip: fallback.ip, port };
    return { ip, port };
}

/** Puerto explícito que trae una entrada de ips, o 0 si no trae uno válido. */
function explicitPortOf(entry) {
    if (typeof entry === "string") {
        const text = entry.trim();
        if (!text) return 0;
        const bracketed = /^\[([^\]]+)\](?::([^:]*))?$/.exec(text);
        if (bracketed) return normalizePort(bracketed[2]);
        const first = text.indexOf(":");
        const last = text.lastIndexOf(":");
        if (first === -1 || first !== last || first <= 0) return 0;
        return normalizePort(text.slice(first + 1));
    }
    if (entry && typeof entry === "object") return normalizePort(/** @type {{port?: unknown}} */ (entry).port);
    return 0;
}

/** Endpoint por defecto de cada protocolo. */
function defaultEndpoint(protocol, masque) {
    if (protocol === PROTOCOL_AWG) return { ip: AWG_DEFAULT_IP, port: AWG_DEFAULT_PORT };
    return {
        ip: (masque && masque.serverV4) || MASQUE_DEFAULT_IP,
        port: normalizePort(CFG.masquePort) || MASQUE_DEFAULT_PORT,
    };
}

/** ¿Es un objeto simple (ni null ni array)? */
function isPlainObject(value) {
    return !!value && typeof value === "object" && !Array.isArray(value);
}

/** Normaliza el campo opcional ipv6s de un bloque de endpoints. */
function normalizeIpv6s(value) {
    return Array.isArray(value) && value.length > 0 ? value.slice() : null;
}

/** Se queda con los bloques válidos de un ips.json descargado; null si no hay ninguno. */
function pickRemoteEndpoints(data) {
    if (!isPlainObject(data)) return null;
    const picked = /** @type {Record<string, {ips: unknown[], ports: unknown[], ipv6s?: unknown[]}>} */ ({});
    let count = 0;
    for (const key of Object.keys(data)) {
        if (!IPS_JSON_KEY_RE.test(key)) continue;
        const block = data[key];
        if (!isPlainObject(block)) continue;
        if (!Array.isArray(block.ips) || block.ips.length === 0) continue;
        if (!Array.isArray(block.ports) || block.ports.length === 0) continue;
        const item = /** @type {{ips: unknown[], ports: unknown[], ipv6s?: unknown[]}} */ ({ ips: block.ips.slice() });
        const ipv6s = normalizeIpv6s(block.ipv6s);
        if (ipv6s) item.ipv6s = ipv6s;
        item.ports = block.ports.slice();
        picked[key] = item;
        count += 1;
    }
    return count ? picked : null;
}

/** Descarga ips.json (3 s, solo 2xx); cualquier fallo devuelve null. */
async function fetchRemoteEndpoints(env, ua = "") {
    const headers = /** @type {Record<string, string>} */ ({});
    if (typeof ua === "string" && ua) headers["User-Agent"] = ua;
    const controller = new AbortController();
    const timer = setTimeout(() => {
        try { controller.abort(); } catch { /* ignorar */ }
    }, IPS_JSON_TIMEOUT_MS);
    try {
        const res = await fetch(`${rawBase(env)}/${IPS_JSON_FILE}`, {
            method: "GET",
            headers,
            signal: controller.signal,
        });
        if (!res || !res.ok) return null;
        const data = await res.json();
        return pickRemoteEndpoints(data);
    } catch {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

/** Endpoints efectivos: los internos, sobrescritos por los de ips.json si son válidos. */
async function resolveEndpoints(env, ua = "") {
    const base = isPlainObject(CFG.endpoints) ? CFG.endpoints : {};
    const remote = await fetchRemoteEndpoints(env, ua);
    const merged = { ...base, ...(remote || {}) };
    const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
    if (remote && hasOwn(remote, MASQUE_ENDPOINT_KEY)) {
        // Un ips.json viejo con solo MASQUE compartido no debe perder contra el MASQUE_H2 interno.
        for (const protocol of [PROTOCOL_H2, PROTOCOL_H3]) {
            if (!hasOwn(remote, protocol)) delete merged[protocol];
        }
    }
    return merged;
}

/** Bloque de endpoints de un protocolo, con caída a la clave compartida MASQUE. */
function endpointConfig(protocol, endpoints = CFG.endpoints) {
    const all = isPlainObject(endpoints) ? endpoints : {};
    const own = all[protocol];
    if (isPlainObject(own)) return own;
    if (protocol === PROTOCOL_AWG) return null;
    const shared = all[MASQUE_ENDPOINT_KEY];
    return isPlainObject(shared) ? shared : null;
}

/** IPv4 estricta a entero de 32 bits; null si no es válida. */
function parseIpv4(text) {
    if (typeof text !== "string") return null;
    const parts = text.split(".");
    if (parts.length !== IPV4_OCTET_COUNT) return null;
    let value = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const octet = Number(part);
        if (octet > IPV4_OCTET_MAX) return null;
        value = value * 256 + octet;
    }
    return value >>> 0;
}

/** Entero de 32 bits a texto IPv4. */
function formatIpv4(value) {
    const n = value >>> 0;
    return [n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff].join(".");
}

/** Entero uniforme en [0, size) con crypto y muestreo por rechazo. */
function randomUint32Below(size) {
    const span = Math.floor(Number(size));
    if (!(span > 1)) return 0;
    const limit = Math.floor(UINT32_SPACE / span) * span;
    const buf = new Uint32Array(1);
    for (; ;) {
        crypto.getRandomValues(buf);
        const r = buf[0];
        if (r < limit) return r % span;
    }
}

/** Una IP al azar dentro de un CIDR IPv4, evitando red y broadcast si se puede. */
function randomIpFromCidr(text) {
    if (typeof text !== "string") return null;
    const match = /^([^/\s]+)\/(\d{1,2})$/.exec(text.trim());
    if (!match) return null;
    const base = parseIpv4(match[1]);
    if (base === null) return null;
    const prefix = Number(match[2]);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > IPV4_PREFIX_MAX) return null;

    const hostBits = IPV4_PREFIX_MAX - prefix;
    const size = Math.pow(2, hostBits);
    const hostMask = size - 1;
    const network = ((base & ~hostMask) >>> 0);

    const usableStart = prefix <= 30 ? 1 : 0;
    const usableCount = prefix <= 30 ? size - 2 : size;
    if (usableCount <= 0) return null;
    const offset = usableStart + randomUint32Below(usableCount);
    return formatIpv4((network + offset) >>> 0);
}

/** IPv6 literal a BigInt de 128 bits; rechaza zonas % y textos inválidos. */
function parseIpv6BigInt(text) {
    if (typeof text !== "string") return null;
    let s = text.trim().toLowerCase();
    if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
    if (!s || /\s/.test(s) || s.includes("%")) return null;
    if (s.includes(".")) {
        const lastColon = s.lastIndexOf(":");
        if (lastColon < 0) return null;
        if (s.slice(0, lastColon).includes(".")) return null;
        if (!s.slice(lastColon + 1).includes(".")) return null;
    }

    const parsePart = (part) => {
        if (part === "") return [];
        const segs = part.split(":");
        const out = [];
        for (let i = 0; i < segs.length; i += 1) {
            const seg = segs[i];
            if (!seg) return null;
            if (seg.includes(".")) {
                if (i !== segs.length - 1) return null;
                const v4 = parseIpv4(seg);
                if (v4 === null) return null;
                if (seg.split(".").some((p) => p.length > 1 && p.startsWith("0"))) return null;
                out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
                out.push(parseInt(seg, 16));
            }
        }
        return out;
    };

    const halves = s.split("::");
    let groups;
    if (halves.length > 2) return null;
    if (halves.length === 2) {
        const left = parsePart(halves[0]);
        const right = parsePart(halves[1]);
        if (!left || !right) return null;
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return null;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
        const all = parsePart(s);
        if (!all || all.length !== 8) return null;
        groups = all;
    }
    let value = 0n;
    for (const g of groups) value = (value << 16n) | BigInt(g);
    return value;
}

/** BigInt a texto IPv6 comprimido estilo RFC 5952. */
function formatIpv6(value) {
    let n = BigInt(value) & ((1n << 128n) - 1n);
    const groups = new Array(8);
    for (let i = 7; i >= 0; i -= 1) {
        groups[i] = Number(n & 0xffffn);
        n >>= 16n;
    }
    let bestStart = -1;
    let bestLen = 0;
    for (let i = 0; i < 8;) {
        if (groups[i] !== 0) {
            i += 1;
            continue;
        }
        let j = i;
        while (j < 8 && groups[j] === 0) j += 1;
        if (j - i > bestLen) {
            bestStart = i;
            bestLen = j - i;
        }
        i = j;
    }
    if (bestLen < 2) return groups.map((g) => g.toString(16)).join(":");
    const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
    const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
    return `${left}::${right}`;
}

/** ¿Es un literal IPv6 válido? */
function isIpv6Address(text) {
    if (typeof text !== "string") return false;
    const s = text.trim();
    if (!s || !s.includes(":")) return false;
    return parseIpv6BigInt(s) !== null;
}

/** Normaliza un host de endpoint: IPv6 a su forma RFC 5952, lo demás tal cual. */
function normalizeEndpointHost(ip) {
    const value = isIpv6Address(ip) ? parseIpv6BigInt(ip) : null;
    return value === null ? String(ip) : formatIpv6(value);
}

/** Una IPv6 al azar dentro de un CIDR IPv6. */
function randomIpv6FromCidr(text) {
    if (typeof text !== "string") return null;
    const match = /^([^/\s]+)\/(\d{1,3})$/.exec(text.trim());
    if (!match) return null;
    const base = parseIpv6BigInt(match[1]);
    if (base === null) return null;
    const prefix = Number(match[2]);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
    const hostBits = 128 - prefix;
    if (hostBits === 0) return formatIpv6(base);
    const allOnes = (1n << 128n) - 1n;
    const hostMask = (1n << BigInt(hostBits)) - 1n;
    const network = base & (allOnes ^ hostMask);
    const byteLen = Math.ceil(hostBits / 8);
    const bytes = new Uint8Array(byteLen);
    crypto.getRandomValues(bytes);
    let rand = 0n;
    for (const b of bytes) rand = (rand << 8n) | BigInt(b);
    rand &= hostMask;
    if (rand === 0n) rand = 1n;
    return formatIpv6(network | rand);
}

/** Expande los endpoints de un protocolo: IP por fuera, puerto por dentro. */
function expandEndpoints(protocol, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const fallback = defaultEndpoint(protocol, masque);
    const config = endpointConfig(protocol, endpoints);
    const rawIps = config && Array.isArray(config.ips) ? config.ips : [];
    const rawPorts = config && Array.isArray(config.ports) ? config.ports : [];
    const list = expandEndpointEntries(rawIps, rawPorts, fallback);
    if (!includeIpv6) return list;
    const ipv6s = config ? normalizeIpv6s(config.ipv6s) : null;
    if (!ipv6s) return list;
    return list.concat(expandEndpointEntries(ipv6s, rawPorts, fallback, { ipv6: true }));
}

/** Expande una lista ips/ports (IPv4 e IPv6). CIDR inválido: reserva en IPv4, se salta en IPv6. */
function expandEndpointEntries(rawIps, rawPorts, fallback, { ipv6 = false } = {}) {
    const ips = rawIps.length ? rawIps : [fallback.ip];
    const ports = rawPorts.length ? rawPorts : [fallback.port];
    const list = [];
    for (const ip of ips) {
        const presetPort = explicitPortOf(ip);
        const ipOnly = parseEndpoint(ip, fallback.port, fallback).ip;
        let resolvedIp;
        if (ipOnly.includes("/")) {
            resolvedIp = ipv6 ? randomIpv6FromCidr(ipOnly) : randomIpFromCidr(ipOnly);
            if (!resolvedIp) {
                if (ipv6) continue;
                resolvedIp = fallback.ip;
            }
        } else {
            resolvedIp = ipOnly;
            if (ipv6 && !isIpv6Address(resolvedIp)) continue;
        }
        resolvedIp = normalizeEndpointHost(resolvedIp);
        if (presetPort > 0) {
            list.push(parseEndpoint({ ip: resolvedIp, port: presetPort }, fallback.port, fallback));
            continue;
        }
        for (const port of ports) {
            list.push(parseEndpoint({ ip: resolvedIp, port: /** @type {string|number} */ (port) }, fallback.port, fallback));
        }
    }
    return list;
}

/** Cuántos nodos genera una entrada de ips (misma regla que la expansión). */
function endpointNodeCount(entry, portCount) {
    return explicitPortOf(entry) > 0 ? 1 : portCount;
}

/** Cuenta nodos por protocolo para el endpoint público /stats. */
function countNodes(endpoints = CFG.endpoints) {
    const counts = {};
    let total = 0;
    for (const protocol of PROTOCOL_ORDER) {
        const config = endpointConfig(protocol, endpoints);
        const rawIps = config && Array.isArray(config.ips) ? config.ips : [];
        const rawPorts = config && Array.isArray(config.ports) ? config.ports : [];
        const entries = rawIps.length ? rawIps : [null];
        const portCount = rawPorts.length ? rawPorts.length : 1;
        let count = 0;
        for (const entry of entries) count += endpointNodeCount(entry, portCount);
        counts[protocol] = count;
        total += count;
    }
    return { ok: true, ...counts, total };
}

/** Nombre de nodo único: si choca, añade -2, -3... (mihomo no acepta repetidos). */
function uniqueNodeName(used, base) {
    if (!used.has(base)) {
        used.add(base);
        return base;
    }
    for (let i = 2; i <= 99; i += 1) {
        const candidate = `${base}-${i}`;
        if (!used.has(candidate)) {
            used.add(candidate);
            return candidate;
        }
    }
    throw new Error(`Hay demasiados conflictos de nombres de nodo; no se pudo asignar un nombre único para ${base}`);
}

// Dominios para la respuesta DNS falsa del I1 de AmneziaWG (alojados en Cloudflare).
const AWG_I1_PROFILES = [
    { host: "www.cloudflare.com", ips: ["104.16.123.96", "104.16.124.96"] },
    { host: "www.ifanr.com", ips: ["172.66.132.166", "172.66.140.72"] },
    { host: "www.made-in-china.com", ips: ["104.18.15.186", "104.18.14.186"] },
    { host: "www.shopify.com", ips: ["104.18.42.163", "172.64.145.93"] },
    { host: "www.canva.com", ips: ["104.16.102.112", "104.16.103.112"] },
    { host: "www.udemy.com", ips: ["104.16.142.237", "104.16.143.237"] },
    { host: "www.paypal.com", ips: ["104.18.6.168", "104.18.7.168"] },
    { host: "www.digitalocean.com", ips: ["104.19.174.68", "104.19.173.68"] },
    { host: "www.namecheap.com", ips: ["104.19.251.10", "104.19.250.10"] },
    { host: "www.gitlab.com", ips: ["172.65.251.78"] },
    { host: "www.shein.com", ips: ["104.18.0.237", "104.18.1.237"] },
];
const AWG_I1_TTL = [60, 120, 300, 600, 900, 1800, 3600];

/** Parámetros de ofuscación AmneziaWG derivados de clave + endpoint; no tocar los rangos a la ligera. */
function awgObfsFields(dev, endpoint) {
    const seed = md5(`${dev.privateKey}|${endpoint.ip}|${endpoint.port}|awg-obfs`);
    const pick = (start, span) => parseInt(seed.slice(start, start + 4), 16) % span;

    const jc = 4 + pick(0, 3);               // 4..6
    const jmin = 10 + pick(4, 41);           // 10..50
    const jmax = jmin + 20 + pick(8, 81 - jmin); // jmin+20 .. 100

    const profile = AWG_I1_PROFILES[pick(12, AWG_I1_PROFILES.length)];
    const ip = profile.ips[pick(16, profile.ips.length)].split(".").map(Number);
    const ttl = AWG_I1_TTL[pick(20, AWG_I1_TTL.length)];

    const pkt = [0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    for (const label of profile.host.split(".")) {
        pkt.push(label.length);
        for (let i = 0; i < label.length; i++) pkt.push(label.charCodeAt(i));
    }
    pkt.push(0x00, 0x00, 0x01, 0x00, 0x01);
    pkt.push(0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01);
    pkt.push((ttl >>> 24) & 255, (ttl >>> 16) & 255, (ttl >>> 8) & 255, ttl & 255, 0x00, 0x04);
    pkt.push(ip[0], ip[1], ip[2], ip[3]);
    const hex = pkt.map((b) => (b & 255).toString(16).padStart(2, "0")).join("");

    return {
        jc,
        jmin,
        jmax,
        s1: 0,
        s2: 0,
        h1: 1,
        h2: 2,
        h3: 3,
        h4: 4,
        i1: `<r 2><b 0x${hex}>`,
    };
}

/** Texto amnezia-wg-option para YAML; debe salir byte a byte estable. */
function awgObfsOption(dev, endpoint) {
    const f = awgObfsFields(dev, endpoint);
    return `{jc: ${f.jc}, jmin: ${f.jmin}, jmax: ${f.jmax}, s1: ${f.s1}, s2: ${f.s2}, `
        + `h1: ${f.h1}, h2: ${f.h2}, h3: ${f.h3}, h4: ${f.h4}, i1: "${f.i1}"}`;
}

/** Un nodo AmneziaWG (wireguard + amnezia-wg-option) en YAML. */
function GetAmneziaWG(dev, endpoint, name = PROTOCOL_AWG) {
    assertWgPrivateKey(dev.privateKey);
    const fallback = defaultEndpoint(PROTOCOL_AWG, undefined);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    const v6 = CFG.enableIpv6 && dev.addressV6 ? `\n    ipv6: ${withMask(dev.addressV6, "/128")}` : "";
    const allowed = v6 ? "['0.0.0.0/0', '::/0']" : "['0.0.0.0/0']";
    // reserved propio de cada dispositivo; registros viejos: [0,0,0]
    const reserved = wgReserved(dev).join(", ");
    return `
  - name: ${JSON.stringify(String(name))}
    type: wireguard
    private-key: "${dev.privateKey}"${v6}
    ip: 172.16.0.2
    peers:
      - server: ${yamlEndpointHost(target.ip)}
        port: ${target.port}
        public-key: "${dev.serverPublicKey || WG_SERVER_PUBLIC_KEY}"
        reserved: [${reserved}]
        allowed-ips: ${allowed}
        persistent-keepalive: 25
    amnezia-wg-option: ${awgObfsOption(dev, target)}
    mtu: ${CFG.mtu}
    udp: true
    remote-dns-resolve: true
    dns: [ ${CFG.dns.join(", ")} ]
`;
}

/** Un nodo MASQUE en YAML (network: quic = H3, h2 = H2). */
function masqueNode(dev, endpoint, name, network) {
    if (!dev || !dev.publicKey) throw new Error("Al dispositivo MASQUE le falta la clave pública del borde; no se puede aplicar el pinning");
    const protocol = network === "h2" ? PROTOCOL_H2 : PROTOCOL_H3;
    const fallback = defaultEndpoint(protocol, dev);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    // IP sin máscara: mihomo completa /32 o /128 solo
    const ip = String(dev.addressV4 || "").split("/")[0].trim() || "172.16.0.2";
    const ipv6 = CFG.enableIpv6 && dev.addressV6 ? String(dev.addressV6).split("/")[0].trim() : "";
    const v6 = ipv6 ? `\n    ipv6: ${ipv6}` : "";
    return `
  - name: ${JSON.stringify(String(name))}
    type: masque
    server: ${yamlEndpointHost(target.ip)}
    port: ${target.port}${network === "h2" ? "\n    network: h2" : ""}
    uri: ${EDGE_URI}
    sni: ${randomSniDomain()}
    private-key: "${dev.privateKey}"
    public-key: "${dev.publicKey}"${v6}
    ip: ${ip}
    congestion-controller: bbr
    ip-stack:
      mode: auto
    handshake-timeout: 5
    mtu: ${CFG.mtu}
    udp: true
    remote-dns-resolve: true
    dns: [ ${CFG.dns.join(", ")} ]
`;
}

/** Nodo MASQUE sobre HTTP/3 (QUIC). */
function GetMASQUEH3(dev, endpoint, name = PROTOCOL_H3) {
    return masqueNode(dev, endpoint, name, "quic");
}

/** Nodo MASQUE sobre HTTP/2 (TCP). */
function GetMASQUEH2(dev, endpoint, name = PROTOCOL_H2) {
    return masqueNode(dev, endpoint, name, "h2");
}

/** Genera el nodo según el protocolo. */
function renderProxy(protocol, wg, masque, endpoint, name) {
    if (protocol === PROTOCOL_AWG) return GetAmneziaWG(wg, endpoint, name);
    if (protocol === PROTOCOL_H2) return GetMASQUEH2(masque, endpoint, name);
    return GetMASQUEH3(masque, endpoint, name);
}

/** Todos los nodos WARP y la lista plana de nombres, en orden de protocolo. */
function buildProxies(wg, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const used = new Set();
    const nodeNames = [];
    const blocks = [];

    for (const protocol of PROTOCOL_ORDER) {
        // cada protocolo numera desde 1; IPv6 extra va después del IPv4 del mismo protocolo
        expandEndpoints(protocol, masque, endpoints, includeIpv6).forEach((endpoint, index) => {
            const baseName = `${protocol}-${index + 1}`;
            const name = uniqueNodeName(used, baseName);
            nodeNames.push(name);
            blocks.push(renderProxy(protocol, wg, masque, endpoint, name));
        });
    }
    return { proxies: blocks.join(""), nodeNames };
}

/** Nombres de nodo entre comillas para listas YAML en línea. */
function renderNodeNames(nodeNames) {
    const names = Array.isArray(nodeNames) ? nodeNames : [];
    return names.map((n) => JSON.stringify(String(n))).join(", ");
}

/** Código de país desde la bandera emoji inicial de un nombre de nodo. */
function vpnGateCountryCodeFromFlag(name) {
    const chars = Array.from(String(name === null || name === undefined ? "" : name));
    if (chars.length < 2) return "";
    const a = chars[0].codePointAt(0);
    const b = chars[1].codePointAt(0);
    if (a < 0x1F1E6 || a > 0x1F1FF || b < 0x1F1E6 || b > 0x1F1FF) return "";
    return String.fromCharCode(65 + (a - 0x1F1E6), 65 + (b - 0x1F1E6));
}
// Orden en «Selección de salida»: residencial antes que centro de datos.
const VPNGATE_SORT_RANK_HOME = 0;
const VPNGATE_SORT_RANK_IDC = 1;

/** Nombre como texto; null/undefined cuentan como vacío. */
function normalizeVpnGateName(name) {
    return name === null || name === undefined ? "" : String(name);
}

/** Clave de orden de un nodo de salida: país, categoría y número. Acepta etiquetas nuevas en español y las viejas en chino. */
function vpnGateSortKey(name) {
    const text = normalizeVpnGateName(name);
    if (!VPNGATE_NAME_RE.test(text)) return null;
    const suffix = /-(residencial|centro de datos)-([1-9]\d*)$/.exec(text);
    if (suffix === null) return null;
    let cc = vpnGateCountryCodeFromFlag(text);
    if (!cc) {
        if (!text.startsWith("🏳️")) return null;
        cc = "ZZZ";
    }
    return {
        cc,
        rank: suffix[1] === VPNGATE_LABEL_HOME ? VPNGATE_SORT_RANK_HOME : VPNGATE_SORT_RANK_IDC,
        index: Number(suffix[2]),
    };
}

/** Comparador de nombres de salida: país, residencial antes que centro de datos, número ascendente. */
function compareVpnGateNames(a, b) {
    const sa = normalizeVpnGateName(a);
    const sb = normalizeVpnGateName(b);
    const ka = vpnGateSortKey(sa);
    const kb = vpnGateSortKey(sb);
    if (ka === null || kb === null) {
        if (ka === null && kb === null) return sa < sb ? -1 : sa > sb ? 1 : 0;
        return ka === null ? 1 : -1;
    }
    if (ka.cc !== kb.cc) return ka.cc < kb.cc ? -1 : 1;
    if (ka.rank !== kb.rank) return ka.rank < kb.rank ? -1 : 1;
    if (ka.index !== kb.index) return ka.index < kb.index ? -1 : 1;
    return sa < sb ? -1 : sa > sb ? 1 : 0;
}

/** Miembros de «Selección de salida» ya ordenados, sin repetir y sin modificar el array original. */
function renderLandingProxies(vpnGateNames, chainNames = []) {
    const names = Array.isArray(vpnGateNames) ? vpnGateNames : [];
    const sorted = names
        .map(normalizeVpnGateName)
        .filter((text) => text !== "")
        .sort(compareVpnGateNames);
    const chain = Array.isArray(chainNames) ? chainNames : [];
    const items = [JSON.stringify("🚀 Selección de nodo")];
    const seen = new Set(["🚀 Selección de nodo"]);
    for (const raw of chain) {
        const text = normalizeVpnGateName(raw);
        if (text === "" || seen.has(text)) continue;
        seen.add(text);
        items.push(JSON.stringify(text));
    }
    for (const text of sorted) {
        if (seen.has(text)) continue;
        seen.add(text);
        items.push(JSON.stringify(text));
    }
    return `[${items.join(", ")}]`;
}

/** Normaliza un bloque de nodos para insertarlo en la plantilla. */
function normalizeProxyBlock(block) {
    return (block === null || block === undefined ? "" : String(block))
        .trimEnd()
        .replace(/^\n/, "");
}

/** Rellena la plantilla mihomo por líneas, saltando los comentarios. */
function renderMihomoConfig(template, {
    proxies,
    nodeNames,
    vpnGateProxies = "",
    vpnGateNames = [],
    chainProxies = "",
    chainNames = [],
}) {
    if (!proxies || !proxies.trim()) throw new Error("proxies block is empty");
    const names = renderNodeNames(nodeNames);
    const landing = renderLandingProxies(vpnGateNames, chainNames);
    const gateBlock = normalizeProxyBlock(vpnGateProxies);
    const chainBlock = normalizeProxyBlock(chainProxies);
    const lines = [];
    for (const line of String(template).split("\n")) {
        if (/^\s*#/.test(line)) {
            lines.push(line);
            continue;
        }
        if (line.trim() === "__PROXIES__") {
            lines.push(proxies.trimEnd().replace(/^\n/, ""));
            continue;
        }
        if (line.trim() === "__CHAIN_PROXIES__") {
            if (chainBlock) {
                lines.push("");
                lines.push(chainBlock);
            }
            continue;
        }
        if (line.trim() === "__VPNGATE_PROXIES__") {
            if (gateBlock) {
                lines.push("");
                lines.push(gateBlock);
            }
            continue;
        }
        lines.push(line.split("__NODE_NAMES__").join(names).split("__LANDING_PROXIES__").join(landing));
    }
    const out = lines.join("\n");
    const dataLines = out
        .split("\n")
        .filter((l) => !/^\s*#/.test(l))
        .join("\n");
    if (/__[A-Z0-9_]+__/.test(dataLines)) throw new Error("subscription template not fully rendered");
    return out;
}

/** Suscripción YAML final: nodos WARP + salidas VPN Gate/cadena si las hubiera. */
function buildMihomoSubscription(wg, masque, vpnGateNodes = [], endpoints = CFG.endpoints, includeIpv6 = false, chainNodes = []) {
    const { proxies, nodeNames } = buildProxies(wg, masque, endpoints, includeIpv6);
    const gate = Array.isArray(vpnGateNodes) ? vpnGateNodes : [];
    const vpnGateProxies = gate.map(renderVpnGateProxy).join("\n");
    const vpnGateNames = gate.map((node) => String(node.name));
    const chain = Array.isArray(chainNodes)
        ? chainNodes.map(normalizeChainNode).filter((node) => node !== null)
        : [];
    const chainProxies = chain.map(renderChainProxy).join("\n");
    const chainNames = chain.map((node) => String(node.name));
    return renderMihomoConfig(MIHOMO_TEMPLATE, {
        proxies,
        nodeNames,
        vpnGateProxies,
        vpnGateNames,
        chainProxies,
        chainNames,
    });
}

/* ---------------------------------------------------------------------------
 * 8.1 Suscripción Shadowrocket: enlaces wg:// y masque:// en Base64.
 * Mismos nodos y orden que el YAML. Ojo: H2 lleva h2=1 y H3 nunca.
 * ------------------------------------------------------------------------- */

const SR_TUNNEL_IP = "172.16.0.2";
const SR_KEEPALIVE = 25;
const SR_CONGESTION = "bbr";
const SR_FLAG = "CDN";
const SR_AWG_RANDOM_TRAILERS = "false";
const SR_AWG_DISABLE_COOKIES = "false";

/** Codificación de valores estilo Shadowrocket: como encodeURIComponent pero deja / , : tal cual. */
function encodeSrValue(value) {
    return encodeURIComponent(String(value === null || value === undefined ? "" : value))
        .replace(/%2F/g, "/")
        .replace(/%2C/g, ",")
        .replace(/%3A/g, ":");
}

/** Endpoint como host:puerto (IPv6 entre corchetes). */
function srHostPort(endpoint) {
    const host = normalizeEndpointHost(endpoint.ip);
    return `${host.includes(":") ? `[${host}]` : host}:${endpoint.port}`;
}

/** Enlace wg:// de un nodo AmneziaWG. */
function shadowrocketWgLink(dev, endpoint, name) {
    // misma validación de clave que en YAML: credencial mala = error
    assertWgPrivateKey(dev.privateKey);

    const fallback = defaultEndpoint(PROTOCOL_AWG, undefined);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    const fields = awgObfsFields(dev, target);

    const obfsParam = encodeSrValue(JSON.stringify({
        jc: String(fields.jc),
        jmin: String(fields.jmin),
        jmax: String(fields.jmax),
        s1: String(fields.s1),
        s2: String(fields.s2),
        h1: String(fields.h1),
        h2: String(fields.h2),
        h3: String(fields.h3),
        h4: String(fields.h4),
        i1: String(fields.i1),
        random_trailers: SR_AWG_RANDOM_TRAILERS,
        disable_cookies: SR_AWG_DISABLE_COOKIES,
    }));

    const query = [
        `publicKey=${encodeSrValue(dev.serverPublicKey || WG_SERVER_PUBLIC_KEY)}`,
        `privateKey=${encodeSrValue(dev.privateKey)}`,
        `ip=${SR_TUNNEL_IP}`,
        `mtu=${CFG.mtu}`,
        `dns=${encodeSrValue(CFG.dns.join(","))}`,
        `keepalive=${SR_KEEPALIVE}`,
        "udp=1",
        `reserved=${wgReserved(dev).join(",")}`,
        "obfs=amneziawg",
        `obfsParam=${obfsParam}`,
        `flag=${SR_FLAG}`,
    ];
    return `wg://${srHostPort(target)}?${query.join("&")}#${encodeURIComponent(String(name))}`;
}

/** Enlace masque:// de un nodo MASQUE. */
function shadowrocketMasqueLink(dev, endpoint, name, network) {
    if (!dev || !dev.publicKey) throw new Error("Al dispositivo MASQUE le falta la clave pública del borde; no se puede aplicar el pinning");
    const protocol = network === "h2" ? PROTOCOL_H2 : PROTOCOL_H3;
    const fallback = defaultEndpoint(protocol, dev);
    const target = parseEndpoint(endpoint, fallback.port, fallback);

    // solo IPv4, sin máscara
    const ipText = String(dev.addressV4 || "").split("/")[0].trim();
    const ip = ipText || SR_TUNNEL_IP;

    const query = [
        `publicKey=${encodeSrValue(pemToB64Der(dev.publicKey))}`,
        `privateKey=${encodeSrValue(pemToB64Der(dev.privateKey))}`,
        `ip=${ip}`,
        `mtu=${CFG.mtu}`,
        `dns=${encodeSrValue(CFG.dns.join(","))}`,
        "udp=1",
        `cc=${SR_CONGESTION}`,
        `sni=${encodeSrValue(randomSniDomain())}`,
        `uri=${encodeSrValue(EDGE_URI)}`,
    ];
    // H2 lleva h2=1; en H3 ese parámetro haría que conectara por TCP
    if (network === "h2") query.push("h2=1");
    query.push(`flag=${SR_FLAG}`);
    return `masque://${srHostPort(target)}?${query.join("&")}#${encodeURIComponent(String(name))}`;
}

/** Todos los enlaces Shadowrocket, en el mismo orden que los nodos YAML. */
function buildShadowrocketLink(wg, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const used = new Set();
    const links = [];

    for (const protocol of PROTOCOL_ORDER) {
        expandEndpoints(protocol, masque, endpoints, includeIpv6).forEach((endpoint, index) => {
            const name = uniqueNodeName(used, `${protocol}-${index + 1}`);
            if (protocol === PROTOCOL_AWG) {
                links.push(shadowrocketWgLink(wg, endpoint, name));
            } else {
                links.push(shadowrocketMasqueLink(
                    masque, endpoint, name, protocol === PROTOCOL_H2 ? "h2" : "quic"));
            }
        });
    }
    return links;
}

/** Cuerpo de la suscripción Shadowrocket: enlaces por línea, todo en Base64. */
function buildShadowrocketSubscription(wg, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const links = buildShadowrocketLink(wg, masque, endpoints, includeIpv6);
    if (!links.length) throw new Error("shadowrocket subscription is empty");
    return b64(te.encode(links.join("\n")));
}

/* ---------------------------------------------------------------------------
 * 8.2 VPN Gate: pool OpenVPN de salida (solo YAML, desactivado por defecto)
 * Solo nodos TCP (el openvpn de mihomo no marca UDP). Nombres visibles en
 * español: «bandera País-residencial-n» o «bandera País-centro de datos-n».
 * ------------------------------------------------------------------------- */

// API pública de VPN Gate (CSV; la columna 14 trae el .ovpn en base64)
const VPNGATE_API_URL = "https://www.vpngate.net/api/iphone/";
/** Máximo de nodos por tanda: lo que se guarda en KV y lo que se mezcla al responder. */
const VPNGATE_MAX_NODES = 24;
// tiempo límite al pedir el CSV; se aprovechan las filas ya recibidas
const VPNGATE_TIMEOUT_MS = 6000;
// grupo por el que salen estos nodos (el transporte WARP)
const VPNGATE_DIALER_PROXY = "🚀 Selección de nodo";
// Etiquetas visibles de categoría: residencial va antes que centro de datos.
const VPNGATE_LABEL_HOME = "residencial";
const VPNGATE_LABEL_IDC = "centro de datos";
/** Formato válido de nombre de salida, con etiquetas en español. */
const VPNGATE_NAME_RE = /^(?:[\u{1F1E6}-\u{1F1FF}]{2}|🏳️) .+-(?:residencial|centro de datos)-[1-9]\d*$/u;
// Alias de código de país no ISO -> ISO, para bandera y nombre correctos.
const VPNGATE_COUNTRY_CODE_ALIASES = Object.freeze({ UK: "GB" });
// filas CSV máximas a parsear
const VPNGATE_PARSE_CAP = 600;
// User-Agent al pedir la API
const VPNGATE_USER_AGENT = "Warp.yaml";
// valores por defecto del .ovpn si faltan
const VPNGATE_DEFAULT_PORT = 1194;
const VPNGATE_DEFAULT_DEV = "tun";
const VPNGATE_DEFAULT_PING = 10;
const VPNGATE_PING_RESTART_FACTOR = 6;
const VPNGATE_HANDSHAKE_TIMEOUT = 30;
// campos TLS permitidos en el YAML (lista blanca, en este orden de prioridad)
const VPNGATE_TLS_KIND_ORDER = ["tls-crypt-v2", "tls-crypt", "tls-auth"];
// etiquetas de bloque inline del .ovpn
const VPNGATE_INLINE_TAGS = ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"];

/** Parsea una línea CSV con comillas. */
function splitVpnGateCsvLine(line) {
    const fields = [];
    let cur = "";
    let quoted = false;
    for (let i = 0; i < line.length; i += 1) {
        const ch = line[i];
        if (quoted) {
            if (ch === '"') {
                if (line[i + 1] === '"') {
                    cur += '"';
                    i += 1;
                } else {
                    quoted = false;
                }
            } else {
                cur += ch;
            }
            continue;
        }
        if (ch === '"' && cur === "") {
            quoted = true;
            continue;
        }
        if (ch === ",") {
            fields.push(cur);
            cur = "";
            continue;
        }
        cur += ch;
    }
    fields.push(cur);
    return fields;
}

/** Decodifica la columna 14 del CSV a texto .ovpn. */
function decodeVpnGateProfile(field) {
    const raw = String(field === null || field === undefined ? "" : field).replace(/\s+/g, "");
    if (!raw) return "";
    try {
        const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
        return new TextDecoder("utf-8").decode(bytes);
    } catch {
        return "";
    }
}

/** Parsea el CSV de VPN Gate y se queda con las filas utilizables. */
function parseVpnGateCsv(text) {
    const rows = [];
    const lines = String(text === null || text === undefined ? "" : text).replace(/\r/g, "").split("\n");
    for (const line of lines) {
        if (rows.length >= VPNGATE_PARSE_CAP) break;
        const trimmed = line.trim();
        if (!trimmed) continue;
        if (trimmed.startsWith("*")) continue;
        if (trimmed.startsWith("#")) continue;
        const fields = splitVpnGateCsvLine(line);
        if (fields.length < 15) continue;
        const second = fields[1] === null || fields[1] === undefined ? "" : String(fields[1]).trim();
        if (second === "IP") continue;
        rows.push(fields);
    }
    return rows;
}

/** proto de OpenVPN normalizado: familia TCP/desconocido -> tcp, familia UDP -> udp. */
function normalizeOpenVpnProto(raw) {
    const v = String(raw === null || raw === undefined ? "" : raw).trim().toLowerCase();
    if (v === "udp" || v === "udp4" || v === "udp6") return "udp";
    return "tcp";
}

/** comp-lzo normalizado. */
function normalizeCompLzo(value) {
    const v = String(value === null || value === undefined ? "" : value).trim().toLowerCase();
    if (!v) return "yes";
    if (v === "no") return "";
    return v;
}

/** Entero positivo o 0 si no vale. */
function parsePositiveInt(value) {
    const text = String(value === null || value === undefined ? "" : value).trim();
    if (!/^\d{1,6}$/.test(text)) return 0;
    const n = Number(text);
    return n > 0 ? n : 0;
}

/** Elige el único bloque TLS estático según prioridad. */
function pickVpnGateTlsBlock(blocks) {
    for (const kind of VPNGATE_TLS_KIND_ORDER) {
        const value = (blocks[kind] || []).join("\n").trim();
        if (value) return { kind, value };
    }
    return { kind: "", value: "" };
}

/** Parsea un .ovpn: solo los campos que necesita el YAML de mihomo. */
function parseOpenVpnProfile(text) {
    const lines = String(text === null || text === undefined ? "" : text).replace(/\r/g, "").split("\n");
    const blocks = /** @type {Record<string, string[]>} */ ({});
    for (const tag of VPNGATE_INLINE_TAGS) blocks[tag] = [];

    let openTag = "";
    let seenRemote = false;
    let remoteHost = "";
    let remotePort = VPNGATE_DEFAULT_PORT;
    let portBad = false;
    let remoteProto = "";
    let protoDirective = "";
    let dev = "";
    let cipher = "";
    let dataCiphers = [];
    let auth = "";
    let compLzo = "";
    let keyDirection = "";
    let ping = 0;
    let pingRestart = 0;

    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (openTag) {
            if (line.toLowerCase() === `</${openTag}>`) openTag = "";
            else blocks[openTag].push(rawLine);
            continue;
        }
        if (!line) continue;
        if (line.startsWith("#") || line.startsWith(";")) continue;

        const tagMatch = /^<([A-Za-z0-9-]+)>$/.exec(line);
        if (tagMatch) {
            const tag = tagMatch[1].toLowerCase();
            if (VPNGATE_INLINE_TAGS.includes(tag)) {
                openTag = tag;
                blocks[tag] = [];
            }
            continue;
        }

        const parts = line.split(/\s+/);
        const directive = parts[0].toLowerCase();
        if (directive === "remote") {
            if (!seenRemote) {
                seenRemote = true;
                remoteHost = (parts[1] || "").trim();
                if (parts.length > 2) {
                    const port = normalizePort(parts[2]);
                    if (port) remotePort = port;
                    else portBad = true;
                }
                if (parts.length > 3) remoteProto = parts[3];
            }
            continue;
        }
        if (directive === "proto") { protoDirective = parts[1] || ""; continue; }
        if (directive === "dev") { dev = (parts[1] || "").trim(); continue; }
        if (directive === "cipher") { cipher = (parts[1] || "").trim(); continue; }
        if (directive === "data-ciphers") {
            dataCiphers = line.slice(directive.length).split(/[\s:]+/).map((s) => s.trim()).filter(Boolean);
            continue;
        }
        if (directive === "auth") { auth = (parts[1] || "").trim(); continue; }
        if (directive === "comp-lzo") { compLzo = normalizeCompLzo(parts.slice(1).join(" ")); continue; }
        if (directive === "key-direction") { keyDirection = (parts[1] || "").trim(); continue; }
        if (directive === "ping") {
            const n = parsePositiveInt(parts[1]);
            if (n) ping = n;
            continue;
        }
        if (directive === "ping-restart") {
            const n = parsePositiveInt(parts[1]);
            if (n) pingRestart = n;
            continue;
        }
    }

    if (!seenRemote || !remoteHost || portBad) return null;
    if (normalizeOpenVpnProto(remoteProto || protoDirective) !== "tcp") return null;

    const ca = blocks.ca.join("\n").trim();
    const cert = blocks.cert.join("\n").trim();
    const key = blocks.key.join("\n").trim();
    if (!ca || !cert || !key) return null;

    const tls = pickVpnGateTlsBlock(blocks);
    const pingSec = ping > 0 ? ping : VPNGATE_DEFAULT_PING;
    let restartSec = pingRestart > 0 ? pingRestart : pingSec * VPNGATE_PING_RESTART_FACTOR;
    if (restartSec <= pingSec) restartSec = pingSec * VPNGATE_PING_RESTART_FACTOR;

    return {
        host: remoteHost,
        port: remotePort,
        proto: "tcp",
        dev: dev || VPNGATE_DEFAULT_DEV,
        cipher,
        dataCiphers,
        auth,
        ca,
        cert,
        key,
        tlsKind: tls.kind,
        tlsValue: tls.value,
        keyDirection,
        compLzo,
        ping: pingSec,
        pingRestart: restartSec,
    };
}

/** Número finito desde una columna CSV; vacío o inválido = 0. */
function toFiniteNumber(value) {
    const n = Number(String(value === null || value === undefined ? "" : value).trim());
    return Number.isFinite(n) ? n : 0;
}

/** Código de país limpio para nombres: mayúsculas y [A-Z0-9], o "XX". */
function sanitizeCountryCode(raw) {
    const cleaned = String(raw === null || raw === undefined ? "" : raw)
        .trim()
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, "");
    return cleaned || "XX";
}

/** Orden de nodos VPN Gate: residencial primero, luego score, velocidad y ping. */
function compareVpnGateNodes(a, b) {
    if (a.classRank !== b.classRank) return a.classRank - b.classRank;
    if (a.score !== b.score) return b.score - a.score;
    if (a.speed !== b.speed) return b.speed - a.speed;
    const pa = a.pingMs > 0 ? a.pingMs : Infinity;
    const pb = b.pingMs > 0 ? b.pingMs : Infinity;
    if (pa < pb) return -1;
    if (pa > pb) return 1;
    if (a.host !== b.host) return a.host < b.host ? -1 : 1;
    return a.port - b.port;
}

/** Selección: primero un nodo por país y luego se rellena hasta el máximo. */
function selectVpnGateNodes(nodes, max) {
    const limit = max > 0 ? max : 0;
    if (!limit) return [];
    const picked = [];
    const pickedNodes = new Set();
    const covered = new Set();
    for (const node of nodes) {
        if (picked.length >= limit) break;
        const cc = normalizeVpnGateCountryCode(node.countryShort);
        if (covered.has(cc)) continue;
        covered.add(cc);
        picked.push(node);
        pickedNodes.add(node);
    }
    for (const node of nodes) {
        if (picked.length >= limit) break;
        if (pickedNodes.has(node)) continue;
        picked.push(node);
        pickedNodes.add(node);
    }
    return picked;
}

/** Código ISO de 2 letras a bandera emoji; si no vale, bandera blanca. */
function vpnGateFlagEmoji(countryCode) {
    const cc = String(countryCode === null || countryCode === undefined ? "" : countryCode).toUpperCase();
    if (!/^[A-Z]{2}$/.test(cc)) return "🏳️";
    return String.fromCodePoint(
        0x1F1E6 + cc.charCodeAt(0) - 65,
        0x1F1E6 + cc.charCodeAt(1) - 65,
    );
}

// Intl.DisplayNames en español, creado una sola vez (null si el entorno no lo trae).
let vpnGateRegionDisplayNames;
/** Nombres de país en español vía Intl; null si no está disponible. */
function vpnGateRegionNames() {
    if (vpnGateRegionDisplayNames !== undefined) return vpnGateRegionDisplayNames;
    try {
        vpnGateRegionDisplayNames = new Intl.DisplayNames(["es"], { type: "region" });
    } catch {
        vpnGateRegionDisplayNames = null;
    }
    return vpnGateRegionDisplayNames;
}

/** Código de país normalizado, con alias aplicados. */
function normalizeVpnGateCountryCode(raw) {
    const cc = sanitizeCountryCode(raw);
    return VPNGATE_COUNTRY_CODE_ALIASES[cc] || cc;
}

/** País para mostrar: bandera + nombre en español, con reserva al nombre del upstream. */
function resolveVpnGateCountry(cc, countryLong) {
    const longName = String(countryLong === null || countryLong === undefined ? "" : countryLong)
        .replace(/[\r\n\u2028\u2029]+/g, " ")
        .trim();
    if (/^[A-Z]{2}$/.test(cc)) {
        let localized = "";
        const display = vpnGateRegionNames();
        if (display) {
            try {
                localized = String(display.of(cc) || "").trim();
            } catch {
                localized = "";
            }
        }
        if (localized && localized !== cc && localized !== "Región desconocida") {
            return { cc, flag: vpnGateFlagEmoji(cc), name: localized };
        }
    }
    return { cc, flag: "🏳️", name: longName || cc };
}

/** Código de país de un nodo, desde su campo o deducido del nombre. */
function vpnGateNodeCountryCode(node) {
    const rawShort = node && node.countryShort;
    if (rawShort !== null && rawShort !== undefined && String(rawShort).trim() !== "") {
        return normalizeVpnGateCountryCode(rawShort);
    }
    const name = node && typeof node.name === "string" ? node.name : "";
    const fromFlag = vpnGateCountryCodeFromFlag(name);
    if (fromFlag) return normalizeVpnGateCountryCode(fromFlag);
    return "XX";
}

/** Categoría de un nodo: residencial o centro de datos, desde classRank o del nombre. */
function vpnGateNodeLabel(node) {
    if (node && node.classRank === 1) return VPNGATE_LABEL_IDC;
    if (node && node.classRank === 0) return VPNGATE_LABEL_HOME;
    const name = node && typeof node.name === "string" ? node.name : "";
    const suffix = /-(residencial|centro de datos)-[1-9]\d*$/.exec(name) || /(residencial|centro de datos)-[1-9]\d*$/.exec(name);
    return suffix && (suffix[1] === VPNGATE_LABEL_IDC) ? VPNGATE_LABEL_IDC : VPNGATE_LABEL_HOME;
}

/** Pone nombre visible a los nodos: «bandera País-etiqueta-n», contando por país y categoría. */
function nameVpnGateNodes(nodes) {
    const counters = new Map();
    return (Array.isArray(nodes) ? nodes : []).map((node) => {
        const cc = vpnGateNodeCountryCode(node);
        const country = resolveVpnGateCountry(cc, node && node.countryLong);
        const label = vpnGateNodeLabel(node);
        const prefix = `${country.flag} ${country.name}`;
        const key = `${prefix}|${label}`;
        const index = (counters.get(key) || 0) + 1;
        counters.set(key, index);
        return { ...node, name: `${prefix}-${label}-${index}` };
    });
}

/** Pool VPN Gate desde el CSV: parsear, filtrar TCP, deduplicar, ordenar, seleccionar y nombrar. */
function buildVpnGatePool(csvText) {
    const rows = parseVpnGateCsv(csvText);
    const seen = new Set();
    const nodes = [];
    for (const fields of rows) {
        const profileText = decodeVpnGateProfile(fields[14]);
        if (!profileText) continue;
        const parsed = parseOpenVpnProfile(profileText);
        if (!parsed) continue;
        const key = `${parsed.host}|${parsed.port}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const hostName = String(fields[0] === null || fields[0] === undefined ? "" : fields[0]).trim();
        nodes.push({
            ...parsed,
            hostName,
            countryShort: String(fields[6] === null || fields[6] === undefined ? "" : fields[6]).trim(),
            // nombre en inglés del upstream, solo si Intl no conoce el código
            countryLong: String(fields[5] === null || fields[5] === undefined ? "" : fields[5]).trim(),
            // public-vpn = centro de datos (va después); el resto, residencial
            classRank: /^public-vpn/i.test(hostName) ? 1 : 0,
            score: toFiniteNumber(fields[2]),
            speed: toFiniteNumber(fields[4]),
            pingMs: toFiniteNumber(fields[3]),
        });
    }
    nodes.sort(compareVpnGateNodes);
    return nameVpnGateNodes(selectVpnGateNodes(nodes, VPNGATE_MAX_NODES));
}

/** ¿Sigue siendo válido un nodo guardado en KV? Nombre en español. */
function isValidVpnGateNode(node) {
    if (!node || typeof node !== "object") return false; const rec = /** @type {Record<string, any>} */ (node);
    if (typeof rec.name !== "string" || !rec.name) return false;
    if (!VPNGATE_NAME_RE.test(rec.name)) return false;
    if (typeof rec.host !== "string" || !rec.host) return false;
    if (!Number.isInteger(rec.port) || rec.port < PORT_MIN || rec.port > PORT_MAX) return false;
    for (const field of ["ca", "cert", "key"]) {
        if (typeof rec[field] !== "string" || !rec[field]) return false;
    }
    return true;
}

/** Un nodo VPN Gate como ítem YAML de mihomo. */
function renderVpnGateProxy(node) {
    const data = node && typeof node === "object" ? node : {};
    const asText = (v) => (typeof v === "string" ? v : "");
    const name = asText(data.name);
    const host = asText(data.host);
    const port = Number.isInteger(data.port) && data.port > 0 ? data.port : VPNGATE_DEFAULT_PORT;
    const dev = asText(data.dev) || VPNGATE_DEFAULT_DEV;
    const ping = Number.isInteger(data.ping) && data.ping > 0 ? data.ping : VPNGATE_DEFAULT_PING;
    const pingRestart = Number.isInteger(data.pingRestart) && data.pingRestart > ping
        ? data.pingRestart
        : ping * VPNGATE_PING_RESTART_FACTOR;
    const ciphers = Array.isArray(data.dataCiphers)
        ? data.dataCiphers.filter((c) => typeof c === "string" && c)
        : [];
    // dev simple va tal cual; con símbolos raros, entre comillas
    const devLine = /^[A-Za-z0-9_-]+$/.test(dev) ? dev : JSON.stringify(dev);

    const lines = [
        `  - name: ${JSON.stringify(name)}`,
        "    type: openvpn",
        `    server: ${JSON.stringify(host)}`,
        `    port: ${port}`,
        "    proto: tcp",
        `    dev: ${devLine}`,
    ];
    if (asText(data.cipher)) lines.push(`    cipher: ${JSON.stringify(asText(data.cipher))}`);
    if (ciphers.length) {
        lines.push(`    data-ciphers: [${ciphers.map((c) => JSON.stringify(c)).join(", ")}]`);
    }
    if (asText(data.auth)) lines.push(`    auth: ${JSON.stringify(asText(data.auth))}`);
    lines.push(`    ca: ${JSON.stringify(asText(data.ca))}`);
    lines.push(`    cert: ${JSON.stringify(asText(data.cert))}`);
    lines.push(`    key: ${JSON.stringify(asText(data.key))}`);

    // campos TLS solo de la lista blanca: nada de inyectar claves desde KV
    const tlsKind = asText(data.tlsKind);
    const tlsValue = asText(data.tlsValue);
    if (VPNGATE_TLS_KIND_ORDER.includes(tlsKind) && tlsValue) {
        lines.push(`    ${tlsKind}: ${JSON.stringify(tlsValue)}`);
    }
    if (asText(data.keyDirection)) lines.push(`    key-direction: ${JSON.stringify(asText(data.keyDirection))}`);
    if (asText(data.compLzo)) lines.push(`    comp-lzo: ${JSON.stringify(asText(data.compLzo))}`);

    lines.push(`    ping: ${ping}`);
    lines.push(`    ping-restart: ${pingRestart}`);
    lines.push(`    handshake-timeout: ${VPNGATE_HANDSHAKE_TIMEOUT}`);
    lines.push("    udp: true");
    lines.push("    remote-dns-resolve: true");
    lines.push(`    dns: [ ${CFG.dns.join(", ")} ]`);
    lines.push(`    dialer-proxy: ${JSON.stringify(VPNGATE_DIALER_PROXY)}`);
    return `\n${lines.join("\n")}`;
}

/** Descarga el CSV de VPN Gate en streaming; si se corta, aprovecha las filas completas. */
async function fetchVpnGateCsv() {
    const controller = new AbortController();
    const timer = setTimeout(() => {
        try { controller.abort(); } catch { /* ignorar */ }
    }, VPNGATE_TIMEOUT_MS);
    try {
        const res = await fetch(VPNGATE_API_URL, {
            method: "GET",
            headers: { "User-Agent": VPNGATE_USER_AGENT },
            signal: controller.signal,
        });
        if (!res || !res.ok) return "";
        const reader = res.body && typeof res.body.getReader === "function" ? res.body.getReader() : null;
        if (!reader) return await res.text();

        const decoder = new TextDecoder();
        let text = "";
        try {
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                if (value) text += decoder.decode(value, { stream: true });
            }
            text += decoder.decode();
            return text;
        } catch {
            try { Promise.resolve(reader.cancel()).catch(() => { /* ignorar */ }); } catch { /* ignorar */ }
            const cut = text.lastIndexOf("\n");
            return cut >= 0 ? text.slice(0, cut) : "";
        }
    } catch {
        return "";
    } finally {
        clearTimeout(timer);
    }
}

/** Normaliza nodos guardados: fuera los inválidos y duplicados por host|puerto y nombre. */
function normalizeVpnGateNodes(nodes) {
    if (!Array.isArray(nodes)) return [];
    const seenEndpoint = new Set();
    const seenName = new Set();
    const out = [];
    for (const node of nodes) {
        if (!isValidVpnGateNode(node)) continue;
        const endpoint = `${node.host}|${node.port}`;
        if (seenEndpoint.has(endpoint) || seenName.has(node.name)) continue;
        seenEndpoint.add(endpoint);
        seenName.add(node.name);
        out.push(node);
    }
    return out;
}

/** Inventario VPN Gate de KV; datos corruptos se descartan sin tumbar todo el pool. */
function vpnGateStockNodes(cached) {
    if (!cached || !Array.isArray(cached.nodes)) return [];
    const stock = normalizeVpnGateNodes(cached.nodes).slice(0, VPNGATE_MAX_NODES);
    return nameVpnGateNodes(stock);
}

/** Mezcla inventario KV con la tanda nueva para responder (máx. 48); no se reescribe KV con la mezcla. */
function mergeVpnGatePools(stock, fresh) {
    const merged = [];
    const indexOf = new Map();
    for (const node of normalizeVpnGateNodes(stock)) {
        const key = `${node.host}|${node.port}`;
        if (indexOf.has(key)) continue;
        indexOf.set(key, merged.length);
        merged.push(node);
    }
    for (const node of normalizeVpnGateNodes(fresh)) {
        const key = `${node.host}|${node.port}`;
        const at = indexOf.get(key);
        if (at !== undefined) {
            merged[at] = node;
            continue;
        }
        indexOf.set(key, merged.length);
        merged.push(node);
    }
    return nameVpnGateNodes(merged);
}

// grupo de estadísticas para nodos sin país/categoría reconocibles
const VPNGATE_STATS_UNKNOWN_GROUP = "desconocido";

/** Cuenta nodos por país y categoría para el log. */
function summarizeVpnGateNodeStats(nodes) {
    const list = Array.isArray(nodes) ? nodes : [];
    const counts = new Map();
    const meta = new Map();
    for (const node of list) {
        const group = node && typeof node === "object" && !Array.isArray(node)
            ? `${vpnGateNodeCountryCode(node)}${vpnGateNodeLabel(node)}`
            : VPNGATE_STATS_UNKNOWN_GROUP;
        const parts = /^([A-Z0-9]+)(residencial|centro de datos)$/.exec(group);
        const key = parts ? group : VPNGATE_STATS_UNKNOWN_GROUP;
        if (!meta.has(key)) {
            meta.set(key, parts
                ? {
                    unknown: false,
                    cc: parts[1],
                    rank: parts[2] === VPNGATE_LABEL_HOME ? VPNGATE_SORT_RANK_HOME : VPNGATE_SORT_RANK_IDC,
                }
                : { unknown: true, cc: "", rank: VPNGATE_SORT_RANK_HOME });
        }
        counts.set(key, (counts.get(key) || 0) + 1);
    }
    const ordered = [...counts.keys()].sort((a, b) => {
        const ma = meta.get(a);
        const mb = meta.get(b);
        if (ma.unknown || mb.unknown) {
            if (ma.unknown && mb.unknown) return a < b ? -1 : a > b ? 1 : 0;
            return ma.unknown ? 1 : -1;
        }
        if (ma.cc !== mb.cc) return ma.cc < mb.cc ? -1 : 1;
        if (ma.rank !== mb.rank) return ma.rank < mb.rank ? -1 : 1;
        return a < b ? -1 : a > b ? 1 : 0;
    });
    const stats = /** @type {Record<string, number>} */ ({});
    for (const group of ordered) {
        stats[group] = counts.get(group);
    }
    return stats;
}

/** Un log [vpngate] por carga, solo con conteos: sin tokens, hosts ni credenciales. Nunca lanza. */
function logVpnGatePoolStats(kvCount, upstreamCount, mergedNodes) {
    try {
        const nodes = Array.isArray(mergedNodes) ? mergedNodes : [];
        const payload = {
            kv: Number.isFinite(kvCount) ? kvCount : 0,
            upstream: Number.isFinite(upstreamCount) ? upstreamCount : 0,
            merged: nodes.length,
            stats: summarizeVpnGateNodeStats(nodes),
        };
        console.log(`[vpngate] ${JSON.stringify(payload)}`);
    } catch {
    }
}

/** Carga el pool VPN Gate: inventario KV + upstream en paralelo; si el upstream va bien, actualiza KV. */
async function loadVPNGatePool(env) {
    if (!ENABLE_VPNGATE) return []; // Endurecido: sin nodos VPN Gate en la suscripción.
    const [cached, csv] = await Promise.all([
        kvJson(env, KV_VPNGATE),
        fetchVpnGateCsv(),
    ]);
    const stock = vpnGateStockNodes(cached);

    let fresh = [];
    if (csv) {
        try {
            fresh = normalizeVpnGateNodes(buildVpnGatePool(csv));
        } catch {
            fresh = [];
        }
    }

    if (!fresh.length) {
        logVpnGatePoolStats(stock.length, 0, stock);
        return stock;
    }

    try {
        await kvPutJson(env, KV_VPNGATE, { at: Date.now(), nodes: fresh });
    } catch {
    }
    let merged;
    try {
        merged = mergeVpnGatePools(stock, fresh);
    } catch {
        merged = stock;
    }
    logVpnGatePoolStats(stock.length, fresh.length, merged);
    return merged;
}

/* ============================================================================
 * 9. Panel de administración (proxy de archivos estáticos)
 * ========================================================================== */

const MIME = {
    html: "text/html; charset=utf-8",
    css: "text/css; charset=utf-8",
    js: "application/javascript; charset=utf-8",
    mjs: "application/javascript; charset=utf-8",
    json: "application/json; charset=utf-8",
    svg: "image/svg+xml",
    png: "image/png",
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    gif: "image/gif",
    webp: "image/webp",
    ico: "image/x-icon",
    woff: "font/woff",
    woff2: "font/woff2",
    txt: "text/plain; charset=utf-8",
    map: "application/json; charset=utf-8",
};

async function serveAdminAsset(env, url) {
    const base = rawBase(env);
    let file = url.pathname.slice("/admin/".length);
    if (file === "" || file.endsWith("/")) file += "index.html";
    if (file.includes("..")) return text("Ruta no válida", 403);

    let upstream;
    try {
        upstream = await fetch(`${base}/${file}`, { cf: { cacheEverything: true, cacheTtl: 300 } });
    } catch (e) {
        return text(`La solicitud al servidor de origen falló: ${errText(e)}`, 502);
    }
    if (!upstream.ok) return text(`El servidor de origen respondió ${upstream.status}`, upstream.status);

    const ext = file.split(".").pop().toLowerCase();
    // cabeceras nuevas: se descartan CSP y demás cabeceras del origen
    const headers = new Headers();
    headers.set("content-type", MIME[ext] || "application/octet-stream");
    headers.set("cache-control", "public, max-age=300, must-revalidate");
    return new Response(upstream.body, { status: 200, headers });
}

/* ============================================================================
 * 10. Página de login integrada (reserva si el panel no carga)
 * ========================================================================== */

function fallbackLoginHtml() {
    return `<!doctype html>
<html lang="es" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Inicio de sesión de administrador · WARP.yaml</title>
<script>
/* Tema antes de pintar, para que no parpadee: caché primero, si no el del sistema. */
(function () {
    "use strict";
    var KEY = "warp.theme";
    var root = document.documentElement;
    var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

    function isTheme(v) { return v === "light" || v === "dark"; }
    function readStored() {
        try { var v = window.localStorage.getItem(KEY); return isTheme(v) ? v : null; } catch (e) { return null; }
    }
    function writeStored(t) {
        try { window.localStorage.setItem(KEY, t); } catch (e) { /* sin caché */ }
    }
    function systemTheme() { return media && media.matches ? "dark" : "light"; }

    function syncControls(theme) {
        var next = theme === "dark" ? "light" : "dark";
        var nextLabel = next === "dark" ? "modo nocturno" : "modo diurno";
        var buttons = document.querySelectorAll("[data-theme-toggle]");
        for (var i = 0; i < buttons.length; i++) {
            var btn = buttons[i];
            btn.setAttribute("aria-label", "Cambiar a " + nextLabel);
            btn.setAttribute("title", "Cambiar a " + nextLabel);
            var label = btn.querySelector("[data-theme-label]");
            if (label) label.textContent = nextLabel;
        }
    }
    function applyTheme(theme, persist) {
        if (!isTheme(theme)) return;
        root.setAttribute("data-theme", theme);
        root.style.colorScheme = theme;
        if (persist) writeStored(theme);
        syncControls(theme);
    }
    function toggleTheme() {
        applyTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark", true);
    }

    var initial = readStored();
    if (!initial) { initial = systemTheme(); writeStored(initial); }
    applyTheme(initial, false);

    function initTheme() {
        applyTheme(readStored() || systemTheme(), false);
        var buttons = document.querySelectorAll("[data-theme-toggle]");
        for (var i = 0; i < buttons.length; i++) buttons[i].addEventListener("click", toggleTheme);
        window.addEventListener("storage", function (ev) {
            if (ev.key !== KEY) return;
            if (isTheme(ev.newValue)) applyTheme(ev.newValue, false);
        });
        if (media) {
            var onChange = function (ev) {
                if (readStored()) return;
                applyTheme(ev.matches ? "dark" : "light", false);
            };
            if (media.addEventListener) media.addEventListener("change", onChange);
            else if (media.addListener) media.addListener(onChange);
        }
    }

    function initLogin() {
        var form = document.getElementById("login-form");
        var input = document.getElementById("password");
        var shell = document.getElementById("password-shell");
        var toggle = document.getElementById("toggle-password");
        var errBox = document.getElementById("login-error");
        var errText = document.getElementById("login-error-text");
        var btn = document.getElementById("login-btn");
        var btnText = document.getElementById("login-btn-text");
        if (!form || !input || !btn) return;

        var loading = false;

        function showError(msg) {
            errText.textContent = msg;
            errBox.hidden = false;
            if (shell) shell.classList.add("is-invalid");
            input.setAttribute("aria-invalid", "true");
        }
        function clearError() {
            errBox.hidden = true;
            errText.textContent = "";
            if (shell) shell.classList.remove("is-invalid");
            input.removeAttribute("aria-invalid");
        }
        function setLoading(on) {
            loading = !!on;
            btn.disabled = !!on;
            btn.classList.toggle("is-loading", !!on);
            btnText.textContent = on ? "Verificando…" : "Iniciar sesión y entrar al panel";
            input.readOnly = !!on;
            if (toggle) toggle.disabled = !!on;
        }

        if (toggle) {
            toggle.addEventListener("click", function () {
                var show = input.type === "password";
                input.type = show ? "text" : "password";
                toggle.classList.toggle("is-visible", show);
                toggle.setAttribute("aria-pressed", show ? "true" : "false");
                var label = show ? "Ocultar contraseña" : "Mostrar contraseña";
                toggle.setAttribute("aria-label", label);
                toggle.title = label;
                try { input.focus({ preventScroll: true }); } catch (e) { input.focus(); }
                var len = input.value.length;
                try { input.setSelectionRange(len, len); } catch (e) { /* ignorar */ }
            });
        }

        input.addEventListener("input", function () {
            if (!errBox.hidden) clearError();
        });

        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            if (loading) return;
            var password = input.value;
            if (!password) {
                showError("Escribe la contraseña de administrador");
                input.focus();
                return;
            }
            clearError();
            setLoading(true);

            fetch("/api/login", {
                method: "POST",
                credentials: "same-origin",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ password: password })
            })
                .then(function (res) {
                    return res.json().catch(function () {
                        return { ok: false, error: "No se pudo interpretar la respuesta (HTTP " + res.status + ")" };
                    }).then(function (body) {
                        return { status: res.status, body: body };
                    });
                })
                .then(function (r) {
                    if (r.status === 200 && r.body && r.body.ok) {
                        location.replace("/admin/");
                        return;
                    }
                    if (r.status === 401) showError("Contraseña incorrecta");
                    else if (r.status === 429) showError((r.body && r.body.error) || "Demasiados intentos. Inténtalo de nuevo en 10 minutos.");
                    else showError((r.body && r.body.error) || ("No se pudo iniciar sesión (HTTP " + r.status + ")"));
                    setLoading(false);
                    input.select();
                })
                .catch(function (e) {
                    showError("Error de red: " + (e && e.message ? e.message : e));
                    setLoading(false);
                });
        });

        if (window.matchMedia && window.matchMedia("(min-width: 721px)").matches) {
            try { input.focus({ preventScroll: true }); } catch (e) { /* ignorar */ }
        }
    }

    /* ------------------------------ Versión en el pie ------------------------------ */

    /* Versión de reserva si /version no devuelve una válida. */
    var DEFAULT_VERSION = "v1.0.0";


    var request = (typeof window.fetch === "function") ? window.fetch.bind(window) : null;

    /** Acorta «1.0.20261227160310» a «v1.0.20261227»; si no es válida, devuelve "". */
    function shortVersion(raw) {
        if (typeof raw !== "string") return "";
        var parts = /^([0-9]+)[.]([0-9]+)[.]([0-9]+)$/.exec(raw);
        if (!parts) return "";
        var build = parts[3];
        if (build.length < 8) return "";
        return "v" + parts[1] + "." + parts[2] + "." + build.slice(0, 8);
    }

    /** Escribe la versión en el pie (solo el texto, sin tocar el icono). */
    function showVersion(text) {
        var node = document.getElementById("foot-version-text") || document.getElementById("foot-version");
        if (node) node.textContent = text || DEFAULT_VERSION;
    }

    /** Lee GET /version y actualiza el pie; ante cualquier fallo muestra la de reserva. */
    function loadVersion() {
        /* Primero la de reserva, por si la petición falla. */
        showVersion(DEFAULT_VERSION);
        if (!request) return;
        try {
            request("/version", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store"
            }).then(function (res) {
                if (!res || !res.ok) return null;
                return res.json().catch(function () { return null; });
            }).then(function (body) {
                showVersion(body ? shortVersion(body.Version) : "");
            }).catch(function () {
                /* error de red: se queda la de reserva */
                showVersion(DEFAULT_VERSION);
            });
        } catch (e) {
            /* error inesperado: no debe romper el login */
            showVersion(DEFAULT_VERSION);
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () { initTheme(); initLogin(); loadVersion(); });
    } else {
        initTheme();
        initLogin();
        loadVersion();
    }
})();
<\/script>
<style>
:root,html[data-theme="light"]{color-scheme:light;--bg:#f1ede4;--surface:#fffdf8;--surface-2:#f8f3e9;--surface-3:#eee8dc;--ink:#151a20;--ink-2:#3a454f;--muted:#535e68;--faint:#5f6a74;--line:#e4dccd;--line-strong:#cdc3b1;--accent:#bf4515;--accent-strong:#9f350c;--accent-soft:rgba(191,69,21,.10);--accent-glow:rgba(191,69,21,.28);--on-accent:#fffaf5;--danger:#b3261e;--danger-text:#9e1c15;--danger-soft:rgba(179,38,30,.09);--grid:rgba(21,26,32,.045);--glow:rgba(255,166,104,.20);--shadow:0 28px 70px -40px rgba(52,34,12,.42);--brand-bg:#151a20;--brand-fg:#fffaf5;--font:"Inter","SF Pro Text",-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;--mono:"JetBrains Mono",ui-monospace,"Cascadia Mono",Consolas,monospace}
html[data-theme="dark"]{color-scheme:dark;--bg:#0b0f14;--surface:#11171e;--surface-2:#161e27;--surface-3:#1d2732;--ink:#eef3f6;--ink-2:#c9d3db;--muted:#9aa8b5;--faint:#7f8fa0;--line:rgba(255,255,255,.085);--line-strong:rgba(255,255,255,.16);--accent:#ff7f4d;--accent-strong:#ff9a70;--accent-soft:rgba(255,127,77,.13);--accent-glow:rgba(255,127,77,.30);--on-accent:#1d0c05;--danger:#ff7b72;--danger-text:#ff9b94;--danger-soft:rgba(255,123,114,.12);--grid:rgba(255,255,255,.032);--glow:rgba(255,127,77,.10);--shadow:0 34px 80px -40px rgba(0,0,0,.82);--brand-bg:#f4efe5;--brand-fg:#151a20}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
html,body{margin:0;padding:0}
body{min-height:100vh;color:var(--ink);font-family:var(--font);font-size:14px;line-height:1.6;-webkit-font-smoothing:antialiased;background-color:var(--bg);background-image:radial-gradient(1000px 520px at 82% -12%,var(--glow),transparent 64%),linear-gradient(var(--grid) 1px,transparent 1px),linear-gradient(90deg,var(--grid) 1px,transparent 1px);background-size:auto,48px 48px,48px 48px;background-attachment:fixed}
button,input{font-family:inherit}
button{-webkit-tap-highlight-color:transparent}
:where(a,button,[tabindex]):focus-visible{outline:2px solid var(--accent);outline-offset:2px}
::selection{background:var(--accent);color:var(--on-accent)}
a{color:var(--accent)}
[hidden]{display:none!important}
.icon{width:20px;height:20px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;vertical-align:middle}
.icon-fill{fill:currentColor;stroke:none}
.skip-link{position:fixed;left:16px;top:-80px;z-index:300;padding:10px 14px;border-radius:10px;background:var(--ink);color:var(--bg);font-size:13px;font-weight:600;text-decoration:none;transition:top .16s ease}
.skip-link:focus{top:12px}
.page{display:flex;flex-direction:column;justify-content:center;gap:16px;width:100%;max-width:1120px;min-height:100vh;margin:0 auto;padding:16px 20px 26px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;width:100%;max-width:460px;min-height:44px;margin:0 auto}
.brand{display:inline-flex;align-items:center;gap:10px;color:var(--ink);text-decoration:none;min-width:0}
.brand-mark{position:relative;display:grid;place-items:center;width:34px;height:34px;flex:none;border-radius:10px;background:var(--brand-bg);color:var(--brand-fg);overflow:hidden}
.brand-mark::after{content:"";position:absolute;right:-7px;top:-7px;width:16px;height:16px;border-radius:50%;background:var(--accent);opacity:.9}
.brand-mark svg{position:relative;z-index:1;width:21px;height:21px;display:block}
.brand-word{font-family:var(--mono);font-size:16.5px;font-weight:700;letter-spacing:-.03em;line-height:1;white-space:nowrap}
.brand-word em{font-style:normal;font-weight:600;color:var(--accent)}
.top-actions{display:flex;align-items:center;gap:8px}
.icon-link{display:grid;place-items:center;width:40px;height:40px;border-radius:999px;border:1px solid var(--line);background:var(--surface);color:var(--muted);text-decoration:none;transition:background .15s ease,color .15s ease,border-color .15s ease}
.icon-link:hover{border-color:var(--line-strong);background:var(--surface-2);color:var(--ink)}
.icon-link .icon{width:17px;height:17px}
.theme-toggle{display:inline-flex;align-items:center;gap:7px;height:40px;padding:0 13px 0 11px;border:1px solid var(--line);border-radius:999px;background:var(--surface);color:var(--ink-2);font-size:12.5px;font-weight:600;line-height:1;white-space:nowrap;cursor:pointer;transition:background .15s ease,border-color .15s ease,color .15s ease}
.theme-toggle:hover{border-color:var(--line-strong);background:var(--surface-2);color:var(--ink)}
.theme-toggle .icon{width:17px;height:17px}
.theme-toggle .icon-sun{display:none}
html[data-theme="dark"] .theme-toggle .icon-sun{display:block}
html[data-theme="dark"] .theme-toggle .icon-moon{display:none}
.card{width:100%;max-width:460px;margin:0 auto;padding:34px 32px 24px;border:1px solid var(--line);border-radius:24px;background:var(--surface);box-shadow:var(--shadow)}
.eyebrow{display:flex;align-items:center;gap:8px;margin-bottom:14px;color:var(--accent);font-family:var(--mono);font-size:10.5px;font-weight:650;letter-spacing:.16em;line-height:1;text-transform:uppercase}
.eyebrow::before{content:"";width:18px;height:1.5px;border-radius:2px;background:currentColor}
.card h1{margin:0 0 8px;font-size:29px;font-weight:750;line-height:1.22;letter-spacing:-.03em;color:var(--ink)}
.lede{margin:0 0 24px;color:var(--muted);font-size:14px;line-height:1.65}
.field-label{display:block;margin-bottom:8px;color:var(--ink-2);font-size:13px;font-weight:650}
.input-shell{position:relative}
.input-shell .field-icon{position:absolute;left:15px;top:50%;width:18px;height:18px;color:var(--faint);transform:translateY(-50%);pointer-events:none;transition:color .15s ease}
.input-shell input{display:block;width:100%;height:52px;padding:0 52px 0 44px;border:1px solid var(--line-strong);border-radius:13px;background:var(--surface-2);color:var(--ink);font-size:15px;outline:none;transition:border-color .15s ease,background .15s ease,box-shadow .15s ease}
.input-shell input::placeholder{color:var(--faint)}
.input-shell input:hover{border-color:var(--muted)}
.input-shell input:focus{border-color:var(--accent);background:var(--surface);box-shadow:0 0 0 4px var(--accent-soft)}
.input-shell:focus-within .field-icon{color:var(--accent)}
.input-shell.is-invalid input{border-color:var(--danger);box-shadow:0 0 0 4px var(--danger-soft)}
.input-shell.is-invalid .field-icon{color:var(--danger-text)}
.input-action{position:absolute;right:6px;top:50%;display:grid;place-items:center;width:40px;height:40px;padding:0;border:0;border-radius:10px;background:transparent;color:var(--muted);cursor:pointer;transform:translateY(-50%);transition:background .15s ease,color .15s ease}
.input-action:hover{background:var(--surface-3);color:var(--ink)}
.input-action .icon{width:18px;height:18px}
.input-action .icon-eye-off{display:none}
.input-action.is-visible .icon-eye{display:none}
.input-action.is-visible .icon-eye-off{display:block}
.form-error{display:flex;align-items:flex-start;gap:7px;margin-top:10px;color:var(--danger-text);font-size:12.5px;line-height:1.5}
.form-error .icon{width:15px;height:15px;margin-top:1.5px}
.btn-auth{display:inline-flex;align-items:center;justify-content:center;gap:9px;width:100%;height:52px;margin-top:18px;padding:0 18px;border:0;border-radius:13px;background:var(--accent);color:var(--on-accent);font-size:15px;font-weight:650;line-height:1;cursor:pointer;box-shadow:0 12px 26px -14px var(--accent-glow);transition:background .15s ease,transform .15s ease,box-shadow .15s ease,opacity .15s ease}
.btn-auth:hover:not(:disabled){background:var(--accent-strong);transform:translateY(-1px)}
.btn-auth:active:not(:disabled){transform:translateY(0)}
.btn-auth:disabled{opacity:.78;cursor:progress}
.btn-auth .arrow{width:18px;height:18px;transition:transform .15s ease}
.btn-auth:hover:not(:disabled) .arrow{transform:translateX(3px)}
.btn-auth .spinner,.btn-auth.is-loading .arrow{display:none}
.btn-auth.is-loading .spinner{display:inline-block}
.spinner{display:inline-block;width:16px;height:16px;flex:none;border-radius:50%;border:2px solid currentColor;border-right-color:transparent;animation:spin .75s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.foot{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 12px;margin:22px 0 0;color:var(--faint);font-size:11.5px;line-height:1.5}
.foot-lock{display:inline-flex;align-items:center;gap:5px;min-height:22px}
.foot-lock .icon{width:14px;height:14px}
.foot-links{display:flex;align-items:center;flex-wrap:wrap;gap:10px 14px;min-height:22px}
.foot-tg,.foot-version{display:inline-flex;align-items:center;gap:5px;min-height:22px;color:var(--faint);text-decoration:none;transition:color .15s ease,background .15s ease}
.foot-tg{width:22px;height:22px;flex:none;justify-content:center;border-radius:6px}
.foot-tg:hover,.foot-tg:focus-visible{color:var(--ink);background:var(--surface-2)}
.foot-tg .icon{width:13px;height:13px}
.foot-version{font-weight:600}
.foot-version:hover,.foot-version:focus-visible{color:var(--ink);text-decoration:underline;text-underline-offset:3px}
.foot-version .icon{width:15px;height:15px}
.foot-version-text{font-family:var(--mono);font-variant-numeric:tabular-nums;letter-spacing:.01em;white-space:nowrap}
@media (max-width:560px){
.page{padding:12px 14px 20px;gap:12px}
.card{padding:26px 20px 20px;border-radius:20px}
.card h1{font-size:25px}
.input-shell input{height:50px;padding-left:42px;font-size:16px}
.btn-auth{height:50px;margin-top:16px}
}
@media (prefers-reduced-motion:reduce){
*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}
}
</style>
</head>
<body>

<a class="skip-link" href="#login-form">Saltar al formulario de inicio de sesión</a>

<svg xmlns="http://www.w3.org/2000/svg" style="display:none" aria-hidden="true">
    <symbol id="i-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.6 4.6 6 6M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4 6 18M18 6l1.4-1.4"/></symbol>
    <symbol id="i-moon" viewBox="0 0 24 24"><path d="M20.5 13.2A8.6 8.6 0 1 1 10.8 3.5a7 7 0 0 0 9.7 9.7z"/></symbol>
    <symbol id="i-lock" viewBox="0 0 24 24"><rect x="4" y="10.5" width="16" height="10.5" rx="2.2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><path d="M12 14.8v2.4"/></symbol>
    <symbol id="i-eye" viewBox="0 0 24 24"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></symbol>
    <symbol id="i-eye-off" viewBox="0 0 24 24"><path d="m3.5 3.5 17 17"/><path d="M10.6 5.7A10.9 10.9 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17.3 17.3 0 0 1-3.2 4.1"/><path d="M6.7 6.8C4 8.8 2.5 12 2.5 12s3.5 6.5 9.5 6.5c1.8 0 3.4-.5 4.8-1.3"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></symbol>
    <symbol id="i-arrow-right" viewBox="0 0 24 24"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></symbol>
    <symbol id="i-github" viewBox="0 0 24 24"><path d="M12 .8C5.7.8.6 5.9.6 12.2c0 5 3.3 9.3 7.8 10.8.6.1.8-.2.8-.6v-2.1c-3.2.7-3.9-1.4-3.9-1.4-.5-1.3-1.3-1.7-1.3-1.7-1-.7.1-.7.1-.7 1.1.1 1.7 1.2 1.7 1.2 1 1.7 2.7 1.2 3.3.9.1-.7.4-1.2.7-1.5-2.5-.3-5.2-1.3-5.2-5.6 0-1.2.4-2.2 1.1-3-.1-.3-.5-1.4.1-3 0 0 1-.3 3.2 1.2a11 11 0 0 1 5.8 0c2.2-1.5 3.2-1.2 3.2-1.2.6 1.6.2 2.7.1 3 .7.8 1.1 1.8 1.1 3 0 4.3-2.7 5.3-5.2 5.6.4.4.8 1.1.8 2.2v3.2c0 .3.2.7.8.6a11.4 11.4 0 0 0 7.8-10.8C23.4 5.9 18.3.8 12 .8z"/></symbol>
    <symbol id="i-arrow-up-right" viewBox="0 0 24 24"><path d="M7 17 17 7"/><path d="M8 7h9v9"/></symbol>
    <symbol id="i-alert-circle" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.2"/><path d="M12 16.3h.01"/></symbol>
    <symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 21.5s7.8-3.6 7.8-9.8V5.2L12 2.2 4.2 5.2v6.5c0 6.2 7.8 9.8 7.8 9.8z"/><path d="m8.7 11.9 2.3 2.3 4.4-4.6"/></symbol>
    <symbol id="i-telegram" viewBox="0 0 24 24"><path fill-rule="evenodd" d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></symbol>
    <symbol id="i-version" viewBox="0 0 24 24"><path d="M12.4 3.2A2 2 0 0 0 11 2.6H4.4a1.9 1.9 0 0 0-1.9 1.9v6.6a1.9 1.9 0 0 0 .55 1.34l8.05 8.05a2.2 2.2 0 0 0 3.12 0l6.28-6.28a2.2 2.2 0 0 0 0-3.12z"/><circle cx="7.6" cy="7.6" r="1.6"/></symbol>
</svg>

<div class="page">
    <header class="top">
        <a class="brand" href="/" aria-label="Página de inicio de sesión de WARP.yaml">
            <span class="brand-mark" aria-hidden="true">
                <svg viewBox="0 0 24 24"><path d="M4.5 8.5 8 16l4-7 4 7 3.5-7.5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </span>
            <span class="brand-word">WARP<em>.yaml</em></span>
        </a>
        <div class="top-actions">
            <a class="icon-link" href="https://github.com/willljp93/Warp.yaml" target="_blank" rel="noopener noreferrer" aria-label="Código fuente del proyecto (GitHub, se abre en una ventana nueva)" title="Código fuente del proyecto (GitHub)">
                <svg class="icon icon-fill" aria-hidden="true"><use href="#i-github"></use></svg>
            </a>
            <button class="theme-toggle" type="button" data-theme-toggle aria-label="Cambiar a modo nocturno" title="Cambiar a modo nocturno">
                <svg class="icon icon-moon" aria-hidden="true"><use href="#i-moon"></use></svg>
                <svg class="icon icon-sun" aria-hidden="true"><use href="#i-sun"></use></svg>
                <span class="theme-label" data-theme-label>Modo nocturno</span>
            </button>
        </div>
    </header>

    <main class="card">
        <div class="eyebrow">Acceso de administrador</div>
        <h1>Inicio de sesión de administrador</h1>
        <p class="lede">Escribe la contraseña de administrador para entrar a la consola de la suscripción.</p>

        <form id="login-form" novalidate>
            <label class="field-label" for="password">Contraseña de administrador</label>
            <div class="input-shell" id="password-shell">
                <svg class="icon field-icon" aria-hidden="true"><use href="#i-lock"></use></svg>
                <input id="password" name="password" type="password" autocomplete="current-password"
                       placeholder="Escribe la contraseña de administrador" required aria-describedby="login-error">
                <button class="input-action" id="toggle-password" type="button"
                        aria-label="Mostrar contraseña" aria-pressed="false" title="Mostrar contraseña">
                    <svg class="icon icon-eye" aria-hidden="true"><use href="#i-eye"></use></svg>
                    <svg class="icon icon-eye-off" aria-hidden="true"><use href="#i-eye-off"></use></svg>
                </button>
            </div>

            <div class="form-error" id="login-error" role="alert" hidden>
                <svg class="icon" aria-hidden="true"><use href="#i-alert-circle"></use></svg>
                <span id="login-error-text"></span>
            </div>

            <button class="btn-auth" id="login-btn" type="submit">
                <span class="spinner" aria-hidden="true"></span>
                <span id="login-btn-text">Iniciar sesión y entrar al panel</span>
                <svg class="icon arrow" aria-hidden="true"><use href="#i-arrow-right"></use></svg>
            </button>
        </form>

        <p class="foot">
            <span class="foot-lock">
                <svg class="icon" aria-hidden="true"><use href="#i-shield"></use></svg>
                Acceso solo para administradores
            </span>
            <span class="foot-links">
                <a class="foot-tg" href="https://t.me/CMLiussss" target="_blank" rel="noopener noreferrer" aria-label="Grupo de la comunidad CM" title="Grupo de la comunidad CM">
                    <svg class="icon icon-fill" aria-hidden="true"><use href="#i-telegram"></use></svg>
                </a>
                <a class="foot-version" id="foot-version" href="https://github.com/willljp93/Warp.yaml" target="_blank" rel="noopener noreferrer" title="Dirección del proyecto en GitHub">
                    <svg class="icon" aria-hidden="true"><use href="#i-version"></use></svg>
                    <span class="foot-version-text" id="foot-version-text">v1.0.0</span>
                </a>
            </span>
        </p>
    </main>
</div>

</body>
</html>`;
}

/* ============================================================================
 * 11. API
 * ========================================================================== */

/* ------------------ 11.1 Fallos de login (memoria del isolate) ------------------
 * Contador por IP en memoria, no en KV: es una defensa de mejor esfuerzo y la
 * barrera real es una contraseña ADMIN fuerte. Al superar el límite se
 * responde 429 aunque la contraseña sea correcta. */

/** Contador de fallos por IP: { fails, expireAt }. Solo vive en este isolate. */
const LOGIN_FAIL_STORE = new Map();

/** Limpia entradas caducadas cuando el contador crece demasiado. */
function sweepLoginFailures(now = Date.now()) {
    let removed = 0;
    for (const [ip, entry] of LOGIN_FAIL_STORE) {
        if (!entry || now >= entry.expireAt) {
            LOGIN_FAIL_STORE.delete(ip);
            removed += 1;
        }
    }
    return removed;
}

/** Fallos actuales de una IP; lo caducado cuenta como cero. */
function readLoginFailures(ip, now = Date.now()) {
    const entry = LOGIN_FAIL_STORE.get(ip);
    if (!entry) return 0;
    if (now >= entry.expireAt) {
        LOGIN_FAIL_STORE.delete(ip);
        return 0;
    }
    return entry.fails;
}

/** Tope de tamaño del contador: fuera caducados y luego los más viejos. */
function enforceLoginFailStoreLimit(ip) {
    if (LOGIN_FAIL_STORE.size <= LOGIN_FAIL_STORE_MAX) return;
    sweepLoginFailures();
    while (LOGIN_FAIL_STORE.size > LOGIN_FAIL_STORE_MAX) {
        const oldest = LOGIN_FAIL_STORE.keys().next().value;
        if (oldest === undefined || oldest === ip) break;
        LOGIN_FAIL_STORE.delete(oldest);
    }
}

/** Anota un fallo de login, de forma síncrona para no perder conteos concurrentes. */
function recordLoginFailure(ip) {
    const now = Date.now();
    const expireAt = now + LOGIN_FAIL_TTL * 1000;
    const entry = LOGIN_FAIL_STORE.get(ip);
    if (entry && now < entry.expireAt) {
        entry.fails += 1;
        entry.expireAt = expireAt;
        return entry.fails;
    }
    if (entry) LOGIN_FAIL_STORE.delete(ip);
    LOGIN_FAIL_STORE.set(ip, { fails: 1, expireAt });
    enforceLoginFailStoreLimit(ip);
    return 1;
}

/** Vacía el contador de fallos (para pruebas). */
function clearLoginFailures() {
    LOGIN_FAIL_STORE.clear();
}

/** POST /api/login: comprueba la contraseña y entrega la cookie de sesión. */
async function handleLogin(request, env, host, ua) {
    if (request.method !== "POST") return json({ ok: false, error: "Usa POST" }, 405);

    const ip = request.headers.get("cf-connecting-ip") || "unknown";

    if (readLoginFailures(ip) >= LOGIN_FAIL_LIMIT) {
        return json({ ok: false, error: "Demasiados intentos. Inténtalo de nuevo en 10 minutos." }, 429);
    }

    let payload = {};
    try { payload = await request.json(); } catch { payload = {}; }
    const password = payload && typeof payload.password === "string" ? payload.password : "";

    const [candidateHash, expectHash] = await Promise.all([sha256Hex(password), sha256Hex(String(env.ADMIN || ""))]);
    if (!password || !safeEqual(candidateHash, expectHash)) {
        if (readLoginFailures(ip) >= LOGIN_FAIL_LIMIT) {
            return json({ ok: false, error: "Demasiados intentos. Inténtalo de nuevo en 10 minutos." }, 429);
        }
        recordLoginFailure(ip);
        return json({ ok: false, error: "Contraseña incorrecta" }, 401);
    }

    LOGIN_FAIL_STORE.delete(ip);
    const session = await makeSessionToken(env, host, ua);
    const headers = new Headers(JSON_HEADERS);
    headers.set("set-cookie", sessionCookie(session, COOKIE_MAX_AGE));
    return new Response(JSON.stringify({ ok: true, key: session }), { status: 200, headers });
}

function handleLogout() {
    const headers = new Headers(JSON_HEADERS);
    headers.set("set-cookie", sessionCookie("", 0));
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

async function handleStatus(env, url, host, ua) {
    const token = await ensureSubToken(env, host, ua);
    const wg = await kvJson(env, KV_WG);
    const masque = await kvJson(env, KV_MASQUE);
    const masked = maskToken(token);
    return json({
        ok: true,
        initialized: !!(wg && masque),
        kv: !!(env && env.KV),
        admin: !!(env && env.ADMIN),
        rawBase: rawBase(env),
        subTokenMasked: masked,
        subUrlMasked: `${url.origin}/sub?token=${masked}`,
        wg: wgSummary(wg),
        masque: masqueSummary(masque),
    });
}

async function handleSubToken(env, url, host, ua) {
    const token = await ensureSubToken(env, host, ua);
    return json({ ok: true, token, subUrl: `${url.origin}/sub?token=${token}` });
}

async function handleSubTokenReset(env, url, host, ua) {
    // token nuevo distinto del anterior; al leerse directo de KV, el viejo muere ya
    const previous = await readSubTokenRecord(env);
    const next = uniqueSubToken(env, host, ua, previous);
    await kvPutJson(env, KV_SUB_TOKEN, next);
    const token = next.token;
    return json({ ok: true, token, subUrl: `${url.origin}/sub?token=${token}` });
}

async function handleKeys(env) {
    const wg = await kvJson(env, KV_WG);
    const masque = await kvJson(env, KV_MASQUE);
    return json({ ok: true, wg: wg || null, masque: masque || null });
}

/** ¿El UA es de Shadowrocket? */
function isShadowrocketUa(ua) {
    return String(ua === null || ua === undefined ? "" : ua).toLowerCase().includes("shadowrocket");
}

/** IP de origen del visitante (CF-Connecting-IP, con reservas locales). */
function requestClientIp(request) {
    const headers = request && request.headers;
    if (!headers) return "";
    const cf = headers.get("CF-Connecting-IP");
    if (cf && cf.trim()) return cf.trim();
    const xff = headers.get("X-Forwarded-For");
    if (xff && xff.trim()) return xff.split(",")[0].trim();
    const real = headers.get("X-Real-IP");
    return real && real.trim() ? real.trim() : "";
}

/** ¿La petición viene de una IPv6? */
function isIpv6Request(request) {
    return isIpv6Address(requestClientIp(request));
}

async function handleSub(env, url, ua, includeIpv6 = false) {
    if (!env || !env.KV) return subNotFound();
    // primero token no vacío, luego KV: que los rastreadores no gasten lecturas
    if (!url.searchParams.has("token")) return subNotFound();
    const token = url.searchParams.get("token") || "";
    if (!token) return subNotFound();
    // token leído directo de KV, sin caché: el enlace viejo da 404 al instante
    const stored = await readSubToken(env);
    if (!stored || !safeEqual(token, stored)) return subNotFound();

    const wg = await kvJson(env, KV_WG);
    const masque = await kvJson(env, KV_MASQUE);
    if (!wg || !masque) return subNotFound();

    // Por UA: Shadowrocket recibe enlaces Base64; el resto, YAML mihomo.
    const shadowrocket = isShadowrocketUa(ua);
    let body = "";
    try {
        if (shadowrocket) {
            const endpoints = await resolveEndpoints(env, ua);
            body = buildShadowrocketSubscription(wg, masque, endpoints, includeIpv6);
        } else {
            const [vpnGateNodes, endpoints, chainNodes] = await Promise.all([
                loadVPNGatePool(env),
                resolveEndpoints(env, ua),
                ENABLE_CHAIN_PROXIES ? readChainNodes(env) : Promise.resolve([]),
            ]);
            body = buildMihomoSubscription(wg, masque, vpnGateNodes, endpoints, includeIpv6, chainNodes);
        }
    } catch {
        // credencial dañada: mismo 404 sin pistas
        return subNotFound();
    }
    if (shadowrocket) {
        return new Response(body, { status: 200, headers: TEXT_HEADERS });
    }
    return new Response(body, {
        status: 200,
        headers: {
            "content-type": "application/x-yaml; charset=utf-8",
            "content-disposition": 'attachment; filename="Warp.yaml"',
            "Profile-web-page-url": url.protocol + "//" + url.host,
            "Cache-Control": "no-store",
            "profile-update-interval": "24",
        },
    });
}

/** /stats público: sin autenticación y sin tocar KV, solo cuenta nodos. */
async function handleStats(env, method = "GET", ua = "") {
    const endpoints = await resolveEndpoints(env, ua);
    const stats = countNodes(endpoints);
    if (method === "HEAD") return new Response(null, { status: 200, headers: JSON_HEADERS });
    return json(stats);
}

/* ============================================================================
 * 12. Proxies encadenados de salida (desactivados por defecto)
 * Nodos socks5/http/https que saldrían a través de WARP. Validación estricta
 * de campos y nombres; la lista vive en KV y se lee siempre directo.
 * ========================================================================== */

const CHAIN_PROTOCOLS = ["socks5", "http", "https"];
const CHAIN_SOURCE_CUSTOM = "custom";
const CHAIN_SOURCE_CM = "cm";
const CHAIN_DIALER_PROXY = "🚀 Selección de nodo";
// largo máximo del nombre de nodo
const CHAIN_NAME_MAX_LEN = 120;
// constantes de validación y conexión
const CHAIN_CHECK_TIMEOUT_MS = 12000;
const CHAIN_CONNECT_TIMEOUT_MS = 9999;
const CHAIN_READ_TIMEOUT_MS = 8000;
const CHAIN_MAX_RESPONSE_BYTES = 96 * 1024;
const CHAIN_CHECK_TARGET_HOST = "www.iplocate.io";
const CHAIN_CHECK_TARGET_PORT = 443;
// nombres reservados de mihomo: un nodo no puede llamarse así
const CHAIN_RESERVED_NAMES = new Set([
    "🚀 Selección de nodo",
    "⚡ Selección automática",
    "🏠 Selección de salida",
    "DIRECT",
    "REJECT",
    "GLOBAL",
    "PASS",
]);

/** Escapa texto para usarlo dentro de una regex. */
function escapeRegExpText(text) {
    return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// forma de nombre WARP: <protocolo>-<número>
const CHAIN_WARP_NAME_RE = new RegExp(
    "^(?:" + [PROTOCOL_AWG, PROTOCOL_H2, PROTOCOL_H3].map(escapeRegExpText).join("|") + ")(?:-\\d+)+$"
);

// forma de nombre VPN Gate: termina en -residencial-<n> o -centro de datos-<n> (o etiquetas viejas)
const CHAIN_VPNGATE_NAME_RE = /-(?:residencial|centro de datos)-\d+$/;

/** Protocolo válido: socks5, http o https. */
function parseChainProtocol(value) {
    const text = typeof value === "string" ? value.trim().toLowerCase() : "";
    return CHAIN_PROTOCOLS.includes(text) ? text : "";
}

/** Puerto válido 1..65535 o 0. */
function parseChainPort(value) {
    if (typeof value === "number") {
        return Number.isInteger(value) && value >= PORT_MIN && value <= PORT_MAX ? value : 0;
    }
    if (typeof value === "string") {
        const text = value.trim();
        if (!/^\d{1,5}$/.test(text)) return 0;
        const port = Number(text);
        return port >= PORT_MIN && port <= PORT_MAX ? port : 0;
    }
    return 0;
}

/** Host de proxy normalizado: dominio, IPv4 o IPv6; nada de símbolos raros. */
function normalizeChainHost(value) {
    if (typeof value !== "string") return "";
    let host = value.trim();
    if (!host) return "";
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1).trim();
    if (!host || host.length > 253) return "";
    if (!/^[A-Za-z0-9._:\-]+$/.test(host)) return "";
    if (host.includes(":")) {
        let canonical = "";
        try {
            const parsed = new URL(`http://[${host}]/`);
            const name = parsed.hostname;
            canonical = name.startsWith("[") && name.endsWith("]") ? name.slice(1, -1) : name;
        } catch {
            return "";
        }
        if (!canonical) return "";
        host = canonical;
    }
    return host;
}

/** Usuario y contraseña: ambos o ninguno; la contraseña no se recorta. */
function normalizeChainCredentials(usernameRaw, passwordRaw) {
    const username = typeof usernameRaw === "string" ? usernameRaw.trim() : "";
    const password = typeof passwordRaw === "string" ? passwordRaw : "";
    if ((username.length > 0) !== (password.length > 0)) {
        return { ok: false, error: "Debes completar el usuario y la contraseña, o dejar ambos vacíos" };
    }
    if (username.length > 255 || password.length > 255) {
        return { ok: false, error: "El usuario o la contraseña son demasiado largos" };
    }
    return { ok: true, username, password };
}

/** Valida los campos de proxy de un cuerpo /api/check. */
function parseChainProxyFields(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return { ok: false, error: "El cuerpo de la solicitud debe ser un objeto JSON" };
    }
    const protocol = parseChainProtocol(payload.protocol);
    if (!protocol) return { ok: false, error: "protocol debe ser socks5, http o https" };
    const host = normalizeChainHost(payload.host);
    if (!host) return { ok: false, error: "host no puede estar vacío y debe ser una IP o un dominio válido" };
    const port = parseChainPort(payload.port);
    if (!port) return { ok: false, error: "port debe ser un número entero entre 1 y 65535" };
    const creds = normalizeChainCredentials(payload.username, payload.password);
    if (!creds.ok) return { ok: false, error: creds.error || "El usuario o la contraseña no son válidos" };
    return {
        ok: true,
        proxy: { protocol, host, port, username: creds.username || "", password: creds.password || "" },
    };
}

/** Valida un alta POST /api/chain (campos + origen + nombre). */
function parseChainAddPayload(payload) {
    const base = parseChainProxyFields(payload);
    if (!base.ok) return base;
    const source = typeof payload.source === "string" ? payload.source.trim().toLowerCase() : "";
    if (source !== CHAIN_SOURCE_CUSTOM && source !== CHAIN_SOURCE_CM) {
        return { ok: false, error: "source debe ser custom o cm" };
    }
    if (source === CHAIN_SOURCE_CUSTOM) {
        const rawName = typeof payload.name === "string" ? payload.name : "";
        const name = rawName.trim();
        if (!name) return { ok: false, error: "El nombre del nodo no puede estar vacío" };
        if (name.length > CHAIN_NAME_MAX_LEN) {
            return { ok: false, error: `El nombre del nodo no puede superar los ${CHAIN_NAME_MAX_LEN} caracteres` };
        }
        if (/[\u0000-\u001f\u007f]/.test(name)) {
            return { ok: false, error: "El nombre del nodo no puede contener saltos de línea ni caracteres de control" };
        }
        return { ok: true, source, proxy: base.proxy, input: { ...base.proxy, name } };
    }
    const rawBaseName = typeof payload.baseName === "string" ? payload.baseName : "";
    const baseName = rawBaseName.trim();
    if (!baseName) return { ok: false, error: "baseName no puede estar vacío" };
    if (/[\u0000-\u001f\u007f]/.test(baseName)) {
        return { ok: false, error: "baseName no puede contener saltos de línea ni caracteres de control" };
    }
    if (baseName.length > CHAIN_NAME_MAX_LEN) {
        return { ok: false, error: `baseName no puede superar los ${CHAIN_NAME_MAX_LEN} caracteres` };
    }
    return { ok: true, source, proxy: base.proxy, input: { ...base.proxy, baseName } };
}

/** Conflicto solo por la forma del nombre: reservados, WARP y VPN Gate. */
function chainNameShapeConflict(name) {
    const text = typeof name === "string" ? name.trim() : "";
    if (!text) return "El nombre del nodo no puede estar vacío";
    if (CHAIN_RESERVED_NAMES.has(text)) return `El nombre del nodo entra en conflicto con el nombre reservado de mihomo «${text}»`;
    if (text === PROTOCOL_AWG || text === PROTOCOL_H2 || text === PROTOCOL_H3 || CHAIN_WARP_NAME_RE.test(text)) {
        return "El nombre del nodo entra en conflicto con la regla de nombres de nodos WARP (no puede tener la forma <protocolo>-<número>)";
    }
    if (CHAIN_VPNGATE_NAME_RE.test(text)) {
        return "El nombre del nodo entra en conflicto con la regla de nombres de nodos de salida de VPN Gate (no puede terminar en -residencial-<número> ni en -centro de datos-<número>)";
    }
    return "";
}

/** ¿Se puede añadir este nombre a la lista actual? Devuelve el motivo si no. */
function chainNameConflictReason(name, nodes) {
    const text = typeof name === "string" ? name.trim() : "";
    const shape = chainNameShapeConflict(text);
    if (shape) return shape;
    const list = Array.isArray(nodes) ? nodes : [];
    for (const node of list) {
        if (node && typeof node.name === "string" && node.name === text) {
            return `Ya existe un nodo llamado «${text}»`;
        }
    }
    return "";
}

/** Siguiente nombre libre tipo <base>-<n> para altas automáticas. */
function nextChainNodeName(nodes, baseName) {
    const base = typeof baseName === "string" ? baseName.trim() : "";
    if (!base) return "";
    const list = Array.isArray(nodes) ? nodes : [];
    const prefix = `${base}-`;
    let max = 0;
    for (const node of list) {
        const name = node && typeof node.name === "string" ? node.name : "";
        if (!name.startsWith(prefix)) continue;
        const rest = name.slice(prefix.length);
        if (!/^[1-9]\d*$/.test(rest)) continue;
        const num = Number(rest);
        if (Number.isFinite(num) && num > max) max = num;
    }
    let seq = max + 1;
    for (let attempt = 0; attempt < 1000; attempt += 1, seq += 1) {
        const candidate = `${base}-${seq}`;
        if (candidate.length > CHAIN_NAME_MAX_LEN) return "";
        if (!chainNameConflictReason(candidate, list)) return candidate;
    }
    return "";
}

/** Clave de deduplicación: protocolo + host + puerto + usuario. */
function chainProxyKey(proxy) {
    const protocol = String(proxy && proxy.protocol ? proxy.protocol : "").trim().toLowerCase();
    const host = String(proxy && proxy.host ? proxy.host : "").trim().toLowerCase();
    const port = Number(proxy && proxy.port ? proxy.port : 0);
    const username = String(proxy && proxy.username ? proxy.username : "");
    return `${protocol}|${host}|${port}|${username}`;
}

/** Busca un nodo igual por protocolo, host, puerto y usuario. */
function findDuplicateChainNode(nodes, proxy) {
    const list = Array.isArray(nodes) ? nodes : [];
    const key = chainProxyKey(proxy);
    for (const node of list) {
        if (chainProxyKey(node) === key) return node;
    }
    return null;
}

/** Normaliza un objeto crudo a nodo encadenado; null si no vale. */
function normalizeChainNode(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const rec = /** @type {Record<string, any>} */ (raw);
    const id = typeof rec.id === "string" ? rec.id.trim() : "";
    const name = typeof rec.name === "string" ? rec.name.trim() : "";
    const protocol = parseChainProtocol(rec.protocol);
    const host = normalizeChainHost(rec.host);
    const port = parseChainPort(rec.port);
    if (!id || !name || !protocol || !host || !port) return null;
    if (name.length > CHAIN_NAME_MAX_LEN) return null;
    const creds = normalizeChainCredentials(rec.username, rec.password);
    if (!creds.ok) return null;
    const source = rec.source === CHAIN_SOURCE_CM ? CHAIN_SOURCE_CM : CHAIN_SOURCE_CUSTOM;
    const createdAt = typeof rec.createdAt === "number" && Number.isFinite(rec.createdAt) && rec.createdAt > 0
        ? rec.createdAt
        : 0;
    return {
        id,
        name,
        protocol,
        host,
        port,
        username: creds.username || "",
        password: creds.password || "",
        source,
        createdAt,
    };
}

/** Id nuevo de nodo encadenado. */
function newChainNodeId() {
    try {
        if (typeof crypto !== "undefined" && crypto && typeof crypto.randomUUID === "function") {
            return crypto.randomUUID();
        }
    } catch {
    }
    const bytes = randomBytes(16);
    let hex = "";
    for (let i = 0; i < bytes.length; i += 1) hex += bytes[i].toString(16).padStart(2, "0");
    return `chain-${hex}`;
}

/** Lee la lista de proxies encadenados de KV; ante cualquier problema, lista vacía. */
async function readChainNodes(env) {
    if (!env || !env.KV) return [];
    let raw = null;
    try {
        raw = await env.KV.get(KV_CHAIN);
    } catch {
        return [];
    }
    if (!raw) return [];
    let parsed = null;
    try {
        parsed = JSON.parse(raw);
    } catch {
        return [];
    }
    if (!Array.isArray(parsed)) return [];
    const out = [];
    for (const item of parsed) {
        const node = normalizeChainNode(item);
        if (node) out.push(node);
    }
    return out;
}

/** Lectura estricta para escribir: distingue KV caído/corrupto de lista vacía, para no pisar datos. */
async function loadChainNodesForWrite(env) {
    if (!env || !env.KV) return { ok: false, error: "El espacio de nombres KV no está vinculado" };
    let raw = null;
    try {
        raw = await env.KV.get(KV_CHAIN);
    } catch {
        return { ok: false, error: "No se pudieron leer los nodos en cadena. Inténtalo de nuevo más tarde." };
    }
    if (raw === null || raw === undefined) return { ok: true, nodes: [] };
    let parsed = null;
    try {
        parsed = JSON.parse(raw);
    } catch {
        return { ok: false, error: "Los datos de los nodos en cadena están dañados (no se pudo interpretar el JSON); se rechazó la escritura para no sobrescribir los datos existentes" };
    }
    if (!Array.isArray(parsed)) {
        return { ok: false, error: "El formato de los datos de los nodos en cadena no es válido (no es una lista); se rechazó la escritura para no sobrescribir los datos existentes" };
    }
    const nodes = [];
    for (let i = 0; i < parsed.length; i += 1) {
        const node = normalizeChainNode(parsed[i]);
        if (!node) {
            return {
                ok: false,
                error: `Los datos de los nodos en cadena tienen una entrada dañada (la n.º ${i + 1}); se rechazó la escritura para no perder datos. Primero repara ${KV_CHAIN} en KV.`,
            };
        }
        nodes.push(node);
    }
    return { ok: true, nodes };
}

/** Escribe la lista en KV, directo y sin caché. */
async function writeChainNodes(env, nodes) {
    try {
        await env.KV.put(KV_CHAIN, JSON.stringify(Array.isArray(nodes) ? nodes : []));
        return true;
    } catch {
        return false;
    }
}

/** Serializa las escrituras dentro del isolate para no duplicar nombres ni pisarse. */
let chainWriteQueue = Promise.resolve();
function withChainLock(fn) {
    const run = chainWriteQueue.then(fn, fn);
    chainWriteQueue = run.then(() => undefined, () => undefined);
    return run;
}

/* ---------------------------------------------------------------------------
 * 12.0 Credencial de verificación (verifyToken)
 * Prueba firmada de que un proxy ya se verificó; vale 15 minutos y evita
 * repetir la comprobación al añadirlo. Sin credencial válida, se reverifica.
 * ------------------------------------------------------------------------- */

// vigencia de la credencial: 15 minutos
const CHAIN_VERIFY_TOKEN_TTL_MS = 15 * 60 * 1000;
// etiqueta de dominio para firmar (separa este uso de otros HMAC)
const CHAIN_VERIFY_SIGN_DOMAIN = "chain-verify-v1";

/** Clave HMAC derivada de ADMIN para firmar credenciales. */
async function chainVerifyKey(env) {
    if (!env || env.ADMIN === undefined || env.ADMIN === null || String(env.ADMIN) === "") return null;
    try {
        return await crypto.subtle.importKey(
            "raw",
            te.encode("chain-verify|" + String(env.ADMIN)),
            { name: "HMAC", hash: "SHA-256" },
            false,
            ["sign"],
        );
    } catch {
        return null;
    }
}

/** Texto a firmar: JSON de campos, sin ambigüedad aunque haya símbolos raros. */
function chainVerifySigningString(proxy, exp) {
    return JSON.stringify([
        CHAIN_VERIFY_SIGN_DOMAIN,
        proxy.protocol,
        proxy.host,
        proxy.port,
        proxy.username,
        proxy.password,
        exp,
    ]);
}

/** Emite una credencial para un proxy verificado; ante cualquier fallo, cadena vacía. */
async function issueChainVerifyToken(env, proxy) {
    try {
        const key = await chainVerifyKey(env);
        if (!key) return "";
        const exp = Date.now() + CHAIN_VERIFY_TOKEN_TTL_MS;
        const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, te.encode(chainVerifySigningString(proxy, exp))));
        return `${exp}.${b64(sig)}`;
    } catch {
        return "";
    }
}

/** Valida formato, vigencia y firma en tiempo constante. Nunca lanza. */
async function verifyChainVerifyToken(env, proxy, token) {
    try {
        if (typeof token !== "string") return false;
        const text = token.trim();
        if (!text) return false;
        const parts = text.split(".");
        if (parts.length !== 2) return false;
        const expRaw = parts[0];
        const sigRaw = parts[1];
        if (!/^\d{1,16}$/.test(expRaw) || !sigRaw) return false;
        const exp = Number(expRaw);
        if (!Number.isFinite(exp) || !Number.isInteger(exp) || String(exp) !== expRaw) return false;
        const now = Date.now();
        if (exp <= now) return false;
        if (exp > now + CHAIN_VERIFY_TOKEN_TTL_MS + 60000) return false;
        const key = await chainVerifyKey(env);
        if (!key) return false;
        const expected = new Uint8Array(await crypto.subtle.sign("HMAC", key, te.encode(chainVerifySigningString(proxy, exp))));
        let provided = null;
        try {
            provided = ub64(sigRaw);
        } catch {
            return false;
        }
        return constantTimeEqual(provided, expected);
    } catch {
        return false;
    }
}

/** Un proxy encadenado como ítem YAML de mihomo. */
function renderChainProxy(node) {
    const name = JSON.stringify(String(node.name));
    const protocol = node.protocol;
    const type = protocol === "socks5" ? "socks5" : "http";
    const lines = [
        `  - name: ${name}`,
        `    type: ${type}`,
        `    server: ${yamlEndpointHost(node.host)}`,
        `    port: ${node.port}`,
    ];
    if (protocol === "https") {
        lines.push("    tls: true");
        lines.push("    skip-cert-verify: true");
        // ALPN solo http/1.1: es un proxy HTTP, h2 no conectaría
        lines.push('    alpn: ["http/1.1"]');
    }
    if (node.username && node.password) {
        lines.push(`    username: ${JSON.stringify(String(node.username))}`);
        lines.push(`    password: ${JSON.stringify(String(node.password))}`);
    }
    lines.push(`    dialer-proxy: ${JSON.stringify(CHAIN_DIALER_PROXY)}`);
    return `\n${lines.join("\n")}`;
}

/* ---------------------------------------------------------------------------
 * 12.1 Comprobación de proxies (socks5 / http / https)
 * Conecta a través del proxy y consulta la IP de salida. Los errores que se
 * muestran van limpios: sin credenciales y con largo limitado.
 * ------------------------------------------------------------------------- */

// codificadores de texto compartidos
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** Cualquier forma binaria a Uint8Array. */
function toUint8Array(data) {
    if (data instanceof Uint8Array) return data;
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if (!data) return new Uint8Array(0);
    return new Uint8Array(data);
}

/** Largo en bytes; vacío = 0. */
function dataLength(data) {
    if (!data) return 0;
    if (typeof data.byteLength === "number") return data.byteLength;
    if (typeof data.length === "number") return data.length;
    return 0;
}

/** Quita los corchetes de una IPv6. */
function stripIPv6Brackets(hostname) {
    const host = String(hostname === null || hostname === undefined ? "" : hostname).trim();
    return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

/** ¿Es una IPv4 con puntos? */
function isIPv4Host(value) {
    const parts = String(value || "").split(".");
    return parts.length === 4 && parts.every((part) => {
        if (!/^\d{1,3}$/.test(part)) return false;
        const num = Number(part);
        return num >= 0 && num <= 255;
    });
}

/** ¿Es una IP literal (IPv4 o IPv6)? */
function isIPHostname(hostname) {
    const host = stripIPv6Brackets(hostname);
    if (isIPv4Host(host)) return true;
    if (!host.includes(":")) return false;
    try {
        new URL(`http://[${host}]/`);
        return true;
    } catch {
        return false;
    }
}

/** Promesa con tiempo límite. */
async function withChainTimeout(promise, timeoutMs, message) {
    let timer = null;
    try {
        return await Promise.race([
            promise,
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error(message)), timeoutMs);
            }),
        ]);
    } finally {
        if (timer !== null) clearTimeout(timer);
    }
}

/** Fin de las cabeceras HTTP en un buffer, o -1. */
function indexOfHeaderEnd(buffer) {
    for (let i = 0; i < buffer.byteLength - 3; i += 1) {
        if (buffer[i] === 0x0d && buffer[i + 1] === 0x0a && buffer[i + 2] === 0x0d && buffer[i + 3] === 0x0a) {
            return i + 4;
        }
    }
    return -1;
}

/** Base64 de texto UTF-8 sin que btoa proteste. */
function base64OfText(text) {
    const bytes = textEncoder.encode(String(text));
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}

/** Cabecera Basic de autenticación del proxy, o vacío. */
function chainBasicAuthHeader(proxy) {
    if (!proxy.username || !proxy.password) return "";
    return `Proxy-Authorization: Basic ${base64OfText(`${proxy.username}:${proxy.password}`)}\r\n`;
}

/** Túnel SOCKS5 hasta el destino (RFC 1928, con o sin usuario/contraseña). */
async function chainSocks5Connect(proxy, targetHost, targetPort) {
    const socket = connect({ hostname: stripIPv6Brackets(proxy.host), port: proxy.port });
    const writer = socket.writable.getWriter();
    const reader = socket.readable.getReader();
    let buffered = new Uint8Array(0);
    const readExact = async (count, timeoutMessage, closedMessage) => {
        while (buffered.byteLength < count) {
            const { done, value } = await withChainTimeout(reader.read(), CHAIN_CONNECT_TIMEOUT_MS, timeoutMessage);
            if (done || !value) throw new Error(closedMessage || timeoutMessage);
            buffered = concatBytes(buffered, value);
        }
        const out = buffered.slice(0, count);
        buffered = buffered.slice(count);
        return out;
    };
    try {
        await withChainTimeout(socket.opened, CHAIN_CONNECT_TIMEOUT_MS, "Se agotó el tiempo de espera al conectar con el proxy SOCKS5");
        const hasAuth = Boolean(proxy.username) && Boolean(proxy.password);
        const authMethods = hasAuth
            ? new Uint8Array([0x05, 0x02, 0x00, 0x02])
            : new Uint8Array([0x05, 0x01, 0x00]);
        await writer.write(authMethods);

        const methodReply = await readExact(
            2,
            "Se agotó el tiempo de espera en la negociación de autenticación SOCKS5",
            "Falló la selección del método SOCKS5",
        );
        if (methodReply[0] !== 0x05) throw new Error("Falló la selección del método SOCKS5");
        const selectedMethod = methodReply[1];

        if (selectedMethod === 0x02) {
            if (!hasAuth) throw new Error("El proxy SOCKS5 requiere autenticación");
            const userBytes = textEncoder.encode(proxy.username);
            const passBytes = textEncoder.encode(proxy.password);
            if (userBytes.byteLength > 255 || passBytes.byteLength > 255) {
                throw new Error("El usuario o la contraseña de SOCKS5 son demasiado largos");
            }
            await writer.write(new Uint8Array([0x01, userBytes.length, ...userBytes, passBytes.length, ...passBytes]));
            const authReply = await readExact(
                2,
                "Se agotó el tiempo de espera en la autenticación SOCKS5 con usuario y contraseña",
                "La autenticación SOCKS5 falló",
            );
            if (authReply[1] !== 0x00) throw new Error("La autenticación SOCKS5 falló");
        } else if (selectedMethod !== 0x00) {
            throw new Error(`Método de autenticación SOCKS5 no compatible: ${selectedMethod}`);
        }

        const hostBytes = textEncoder.encode(targetHost);
        if (hostBytes.byteLength > 255) throw new Error("El nombre de host de destino es demasiado largo para SOCKS5");
        const connectPacket = new Uint8Array([
            0x05, 0x01, 0x00, 0x03, hostBytes.length, ...hostBytes, targetPort >> 8, targetPort & 0xff,
        ]);
        await writer.write(connectPacket);

        const connectHead = await readExact(
            4,
            "Se agotó el tiempo de espera del CONNECT de SOCKS5",
            "La conexión SOCKS5 falló: se cerró",
        );
        if (connectHead[0] !== 0x05) throw new Error("La conexión SOCKS5 falló: versión de respuesta no válida");
        if (connectHead[1] !== 0x00) throw new Error(`La conexión SOCKS5 falló: ${connectHead[1]}`);
        const addressType = connectHead[3];
        let remainder = 0;
        if (addressType === 0x01) {
            remainder = 4 + 2;                     // IPv4 + PORT
        } else if (addressType === 0x04) {
            remainder = 16 + 2;                    // IPv6 + PORT
        } else if (addressType === 0x03) {
            const lengthByte = await readExact(
                1,
                "Se agotó el tiempo de espera del CONNECT de SOCKS5",
                "La conexión SOCKS5 falló: se cerró",
            );
            remainder = lengthByte[0] + 2;         // DOMAIN + PORT
        } else {
            throw new Error(`La conexión SOCKS5 falló: tipo de dirección no compatible ${addressType}`);
        }
        if (remainder > 0) {
            await readExact(remainder, "Se agotó el tiempo de espera del CONNECT de SOCKS5", "La conexión SOCKS5 falló: se cerró");
        }

        writer.releaseLock();
        reader.releaseLock();
        if (buffered.byteLength > 0) {
            const leftover = buffered;
            const readable = new ReadableStream({
                async start(controller) {
                    try {
                        controller.enqueue(leftover);
                        const tailReader = socket.readable.getReader();
                        try {
                            while (true) {
                                const { done, value } = await tailReader.read();
                                if (done) break;
                                if (value && value.byteLength) controller.enqueue(value);
                            }
                            controller.close();
                        } finally {
                            try { tailReader.releaseLock(); } catch { /* ignorar */ }
                        }
                    } catch (error) {
                        try { controller.error(error); } catch { /* ignorar */ }
                    }
                },
                cancel() {
                    try { socket.close(); } catch { /* ignorar */ }
                },
            });
            return {
                readable,
                writable: socket.writable,
                close: () => socket.close(),
            };
        }
        return socket;
    } catch (error) {
        try { writer.releaseLock(); } catch { /* ignorar */ }
        try { reader.releaseLock(); } catch { /* ignorar */ }
        try { socket.close(); } catch { /* ignorar */ }
        throw error;
    }
}

/** Túnel CONNECT por proxy HTTP/HTTPS. */
async function chainHttpConnect(proxy, targetHost, targetPort, secureProxy = false) {
    const label = secureProxy ? "HTTPS" : "HTTP";
    const socket = secureProxy
        ? connect({ hostname: stripIPv6Brackets(proxy.host), port: proxy.port }, { secureTransport: "on", allowHalfOpen: false })
        : connect({ hostname: stripIPv6Brackets(proxy.host), port: proxy.port });
    const writer = socket.writable.getWriter();
    const reader = socket.readable.getReader();
    try {
        await withChainTimeout(socket.opened, CHAIN_CONNECT_TIMEOUT_MS, `Se agotó el tiempo de espera al conectar con el proxy ${label}`);
        const auth = chainBasicAuthHeader(proxy);
        const request = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth}User-Agent: Mozilla/5.0\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n`;
        await writer.write(textEncoder.encode(request));
        writer.releaseLock();

        let responseBuffer = new Uint8Array(0);
        let headerEndIndex = -1;
        while (headerEndIndex === -1 && responseBuffer.byteLength < 8192) {
            const { done, value } = await withChainTimeout(
                reader.read(),
                CHAIN_CONNECT_TIMEOUT_MS,
                `Se agotó el tiempo de espera de la respuesta CONNECT del proxy ${label}`,
            );
            if (done || !value) throw new Error(`El proxy ${label} se cerró antes de devolver la respuesta CONNECT`);
            responseBuffer = concatBytes(responseBuffer, value);
            headerEndIndex = indexOfHeaderEnd(responseBuffer);
        }

        if (headerEndIndex === -1) throw new Error("Los encabezados de la respuesta CONNECT del proxy son demasiado grandes o no son válidos");
        const statusLine = textDecoder.decode(responseBuffer.slice(0, headerEndIndex)).split("\r\n")[0] || "";
        const statusMatch = statusLine.match(/HTTP\/\d(?:\.\d)?\s+(\d+)/i);
        const statusCode = statusMatch ? Number(statusMatch[1]) : NaN;
        if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) {
            throw new Error(`El CONNECT falló: ${statusLine || statusCode}`);
        }

        reader.releaseLock();
        // algunos proxies responden 200 antes de conectar: pequeña espera para no perder el primer paquete
        await new Promise((resolve) => setTimeout(resolve, 80));
        if (responseBuffer.byteLength > headerEndIndex) {
            const bufferedData = responseBuffer.slice(headerEndIndex);
            const readable = new ReadableStream({
                async start(controller) {
                    try {
                        controller.enqueue(bufferedData);
                        const bufferedReader = socket.readable.getReader();
                        try {
                            while (true) {
                                const { done, value } = await bufferedReader.read();
                                if (done) break;
                                if (value && value.byteLength) controller.enqueue(value);
                            }
                            controller.close();
                        } finally {
                            try { bufferedReader.releaseLock(); } catch { /* ignorar */ }
                        }
                    } catch (error) {
                        controller.error(error);
                    }
                },
                cancel() {
                    try { socket.close(); } catch { /* ignorar */ }
                },
            });
            return {
                readable,
                writable: socket.writable,
                close: () => socket.close(),
            };
        }
        return socket;
    } catch (error) {
        try { writer.releaseLock(); } catch { /* ignorar */ }
        try { reader.releaseLock(); } catch { /* ignorar */ }
        try { socket.close(); } catch { /* ignorar */ }
        throw error;
    }
}

/** Túnel CONNECT dentro de TLS hacia el proxy HTTPS. */
async function chainHttpsConnect(proxy, targetHost, targetPort) {
    let tlsSocket = null;
    const proxyHost = stripIPv6Brackets(proxy.host);
    const tlsServerName = isIPHostname(proxy.host) ? "" : proxyHost;
    const openProxyTls = async (allowChacha) => {
        const proxySocket = connect({ hostname: proxyHost, port: proxy.port });
        try {
            await withChainTimeout(proxySocket.opened, CHAIN_CONNECT_TIMEOUT_MS, "Se agotó el tiempo de espera de la conexión TCP con el proxy HTTPS");
            const socket = new TlsClient(proxySocket, {
                serverName: tlsServerName,
                timeout: CHAIN_READ_TIMEOUT_MS,
                allowChacha,
                insecure: true,
            });
            await withChainTimeout(socket.handshake(), CHAIN_CHECK_TIMEOUT_MS, "Se agotó el tiempo de espera del handshake TLS con el proxy HTTPS");
            return socket;
        } catch (error) {
            try { proxySocket.close(); } catch { /* ignorar */ }
            throw error;
        }
    };

    try {
        try {
            tlsSocket = await openProxyTls(false);
        } catch (error) {
            const message = error && error.message ? error.message : String(error);
            if (!/cipher|handshake|TLS Alert|ServerHello|Finished|Unsupported|Missing TLS/i.test(message)) throw error;
            tlsSocket = await openProxyTls(true);
        }

        const auth = chainBasicAuthHeader(proxy);
        const request = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth}User-Agent: Mozilla/5.0\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n`;
        await tlsSocket.write(textEncoder.encode(request));

        let responseBuffer = new Uint8Array(0);
        let headerEndIndex = -1;
        while (headerEndIndex === -1 && responseBuffer.byteLength < 8192) {
            const value = await withChainTimeout(tlsSocket.read(), CHAIN_CONNECT_TIMEOUT_MS, "Se agotó el tiempo de espera de la respuesta CONNECT del proxy HTTPS");
            if (!value) throw new Error("El proxy HTTPS se cerró antes de devolver la respuesta CONNECT");
            responseBuffer = concatBytes(responseBuffer, value);
            headerEndIndex = indexOfHeaderEnd(responseBuffer);
        }

        if (headerEndIndex === -1) throw new Error("Los encabezados de la respuesta CONNECT del proxy son demasiado grandes o no son válidos");
        const statusLine = textDecoder.decode(responseBuffer.slice(0, headerEndIndex)).split("\r\n")[0] || "";
        const statusMatch = statusLine.match(/HTTP\/\d(?:\.\d)?\s+(\d+)/i);
        const statusCode = statusMatch ? Number(statusMatch[1]) : NaN;
        if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) {
            throw new Error(`El CONNECT falló: ${statusLine || statusCode}`);
        }

        const bufferedData = responseBuffer.byteLength > headerEndIndex
            ? responseBuffer.slice(headerEndIndex)
            : new Uint8Array(0);
        const close = () => {
            try { tlsSocket.close(); } catch { /* ignorar */ }
        };
        const readable = new ReadableStream({
            async start(controller) {
                try {
                    if (dataLength(bufferedData) > 0) controller.enqueue(toUint8Array(bufferedData));
                    while (true) {
                        const data = await tlsSocket.read();
                        if (!data) break;
                        if (data.byteLength > 0) controller.enqueue(data);
                    }
                    controller.close();
                } catch (error) {
                    try { controller.error(error); } catch { /* ignorar */ }
                }
            },
            cancel() {
                close();
            },
        });
        const writable = new WritableStream({
            async write(chunk) {
                await tlsSocket.write(toUint8Array(chunk));
            },
            close() {
                close();
            },
            abort() {
                close();
            },
        });
        return { readable, writable, close };
    } catch (error) {
        try { tlsSocket?.close?.(); } catch { /* ignorar */ }
        throw error;
    }
}

/** Primer texto no vacío de un JSON de iplocate. */
function chainFirstText() {
    for (let i = 0; i < arguments.length; i += 1) {
        const value = arguments[i];
        if (value === undefined || value === null) continue;
        if (typeof value === "object") continue;
        const text = String(value).trim();
        if (text) return text;
    }
    return "";
}

/** IP y datos de salida desde la respuesta de iplocate. */
function chainExitSummary(exit) {
    const obj = exit && typeof exit === "object" ? exit : {};
    const location = obj.location && typeof obj.location === "object" ? obj.location : {};
    const ip = chainFirstText(obj.ip);
    const country = chainFirstText(obj.country, obj.countryName, obj.country_name, location.country);
    let countryCode = chainFirstText(obj.country_code, obj.countryCode, location.country_code, location.countryCode);
    if (countryCode && /^[a-z]{2}$/i.test(countryCode)) countryCode = countryCode.toUpperCase();
    const city = chainFirstText(obj.city, location.city);
    return {
        ip: ip || null,
        country: country || null,
        countryCode: countryCode || null,
        city: city || null,
    };
}

/** Error de comprobación legible, sin credenciales y recortado. */
function chainCheckErrorText(error) {
    let text = "";
    if (error && typeof error.message === "string") text = error.message;
    else if (error !== undefined && error !== null) text = String(error);
    text = text.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    if (!text) text = "La verificación del proxy falló";
    return text.length > 180 ? `${text.slice(0, 180)}...` : text;
}

/** Verifica un proxy de punta a punta y devuelve su salida. Nunca lanza. */
async function checkChainProxy(proxy) {
    const startedAt = Date.now();
    let tunnel = null;
    try {
        let tunnelPromise;
        if (proxy.protocol === "socks5") tunnelPromise = chainSocks5Connect(proxy, CHAIN_CHECK_TARGET_HOST, CHAIN_CHECK_TARGET_PORT);
        else if (proxy.protocol === "http") tunnelPromise = chainHttpConnect(proxy, CHAIN_CHECK_TARGET_HOST, CHAIN_CHECK_TARGET_PORT, false);
        else tunnelPromise = chainHttpsConnect(proxy, CHAIN_CHECK_TARGET_HOST, CHAIN_CHECK_TARGET_PORT);

        tunnel = await withChainTimeout(tunnelPromise, CHAIN_CHECK_TIMEOUT_MS, "Se agotó el tiempo de espera al conectar con el proxy");
        const tlsSocket = new TlsClient(tunnel, {
            serverName: CHAIN_CHECK_TARGET_HOST,
            timeout: CHAIN_READ_TIMEOUT_MS,
            allowChacha: true,
        });
        let summary = null;
        try {
            await withChainTimeout(tlsSocket.handshake(), CHAIN_CHECK_TIMEOUT_MS, "Se agotó el tiempo de espera del handshake TLS con el destino");
            await tlsSocket.write(textEncoder.encode([
                "GET /api/lookup HTTP/1.1",
                `Host: ${CHAIN_CHECK_TARGET_HOST}`,
                "User-Agent: Mozilla/5.0 WarpYaml-ChainCheck/1.0",
                "Accept: application/json",
                "Connection: close",
                "",
                "",
            ].join("\r\n")));

            let responseBuffer = new Uint8Array(0);
            while (responseBuffer.byteLength < CHAIN_MAX_RESPONSE_BYTES) {
                const value = await withChainTimeout(tlsSocket.read(), CHAIN_READ_TIMEOUT_MS, "Se agotó el tiempo de espera al leer la respuesta del destino");
                if (!value) break;
                if (!value.byteLength) continue;
                responseBuffer = concatBytes(responseBuffer, value);

                const currentHeaderEndIndex = indexOfHeaderEnd(responseBuffer);
                if (currentHeaderEndIndex === -1) continue;
                const currentHeaderText = textDecoder.decode(responseBuffer.slice(0, currentHeaderEndIndex));
                const currentLengthMatch = currentHeaderText.match(/\r\ncontent-length:\s*(\d+)/i);
                if (currentLengthMatch) {
                    if (responseBuffer.byteLength >= currentHeaderEndIndex + Number(currentLengthMatch[1])) break;
                } else if (/\r\ntransfer-encoding:\s*chunked/i.test(currentHeaderText)
                    && textDecoder.decode(responseBuffer).includes("\r\n0\r\n\r\n")) {
                    break;
                }
            }
            if (!responseBuffer.byteLength) throw new Error("El destino no devolvió datos");

            const headerEndIndex = indexOfHeaderEnd(responseBuffer);
            if (headerEndIndex === -1) throw new Error("Los encabezados de respuesta del destino no son válidos");
            const headerText = textDecoder.decode(responseBuffer.slice(0, headerEndIndex));
            const statusLine = headerText.split("\r\n")[0] || "";
            const statusMatch = statusLine.match(/HTTP\/\d(?:\.\d)?\s+(\d+)/i);
            const statusCode = statusMatch ? Number(statusMatch[1]) : NaN;
            if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) {
                throw new Error(`La solicitud a /api/lookup del destino falló: ${statusLine || "estado no válido"}`);
            }

            let bodyBytes = responseBuffer.slice(headerEndIndex);
            const lengthMatch = headerText.match(/\r\ncontent-length:\s*(\d+)/i);
            if (lengthMatch) bodyBytes = bodyBytes.slice(0, Number(lengthMatch[1]));

            let bodyText = textDecoder.decode(bodyBytes);
            if (/\r\ntransfer-encoding:\s*chunked/i.test(headerText)) {
                let cursor = 0;
                let output = "";
                while (cursor < bodyText.length) {
                    const lineEnd = bodyText.indexOf("\r\n", cursor);
                    if (lineEnd === -1) break;
                    const sizeText = bodyText.slice(cursor, lineEnd).split(";")[0].trim();
                    const size = parseInt(sizeText, 16);
                    if (!Number.isFinite(size)) break;
                    cursor = lineEnd + 2;
                    if (size === 0) break;
                    output += bodyText.slice(cursor, cursor + size);
                    cursor += size + 2;
                }
                bodyText = output || bodyText;
            }

            let exit;
            try {
                exit = JSON.parse(bodyText.trim());
            } catch {
                throw new Error("El /api/lookup del destino no devolvió un JSON válido");
            }
            summary = chainExitSummary(exit);
            if (!summary.ip) throw new Error("El /api/lookup del destino no devolvió ninguna dirección IP");
        } finally {
            try { tlsSocket.close(); } catch { /* ignorar */ }
        }

        return {
            success: true,
            ip: summary.ip,
            country: summary.country,
            countryCode: summary.countryCode,
            city: summary.city,
            responseTime: Date.now() - startedAt,
            error: null,
        };
    } catch (error) {
        return {
            success: false,
            ip: null,
            country: null,
            countryCode: null,
            city: null,
            responseTime: Date.now() - startedAt,
            error: chainCheckErrorText(error),
        };
    } finally {
        try { tunnel?.close?.(); } catch { /* ignorar */ }
    }
}

/* ---------------------------------------------------------------------------
 * 12.2 API de proxies encadenados (tras la autenticación de /api/*)
 * ------------------------------------------------------------------------- */

/** POST /api/check: verifica un proxy y devuelve su salida. */
async function handleChainCheck(env, request) {
    let payload;
    try {
        payload = await request.json();
    } catch {
        return json({ ok: false, error: "El cuerpo de la solicitud debe ser JSON" }, 400);
    }
    const parsed = parseChainProxyFields(payload);
    if (!parsed.ok) return json({ ok: false, error: parsed.error }, 400);
    const result = await checkChainProxy(parsed.proxy);
    if (result && result.success === true) {
        const verifyToken = await issueChainVerifyToken(env, parsed.proxy);
        return json({ ...result, verifyToken });
    }
    return json(result);
}

/** GET /api/chain: lista los proxies (solo admin; la contraseña no se muestra). */
async function handleChainList(env) {
    const nodes = await readChainNodes(env);
    return json({ ok: true, nodes });
}

/** POST /api/chain: validar, deduplicar, verificar y guardar, en ese orden. */
async function handleChainAdd(env, request) {
    let payload;
    try {
        payload = await request.json();
    } catch {
        return json({ ok: false, error: "El cuerpo de la solicitud debe ser JSON" }, 400);
    }
    const parsed = parseChainAddPayload(payload);
    if (!parsed.ok) return json({ ok: false, error: parsed.error }, 400);
    const proxy = parsed.proxy;
    const input = parsed.input;
    const isCustom = parsed.source === CHAIN_SOURCE_CUSTOM;

    const snapshotLoad = await loadChainNodesForWrite(env);
    if (!snapshotLoad.ok) return json({ ok: false, error: snapshotLoad.error || "No se pudieron leer los nodos en cadena" }, 500);
    const snapshot = snapshotLoad.nodes;
    if (findDuplicateChainNode(snapshot, proxy)) {
        return json({ ok: false, code: "DUPLICATE_PROXY", error: "Ese proxy ya existe (mismo protocolo, dirección, puerto y usuario)" }, 409);
    }
    if (isCustom) {
        const conflict = chainNameConflictReason(input.name, snapshot);
        if (conflict) return json({ ok: false, code: "NAME_CONFLICT", error: conflict }, 409);
    } else if (chainNameShapeConflict(`${input.baseName}-1`)) {
        return json({ ok: false, code: "NAME_CONFLICT", error: "El nombre generado a partir de baseName entra en conflicto con una regla de nombres reservados" }, 409);
    }

    const rawToken = typeof payload.verifyToken === "string" ? payload.verifyToken.trim() : "";
    let verified = false;
    if (rawToken && rawToken.length <= 512) {
        verified = await verifyChainVerifyToken(env, proxy, rawToken);
    }
    if (!verified) {
        const check = await checkChainProxy(proxy);
        if (!check.success) {
            return json({
                ok: false,
                code: "CHECK_FAILED",
                error: `La verificación del proxy no pasó: ${check.error || "motivo desconocido"}`,
            }, 400);
        }
    }

    return await withChainLock(async () => {
        const loaded = await loadChainNodesForWrite(env);
        if (!loaded.ok) return json({ ok: false, error: loaded.error || "No se pudieron leer los nodos en cadena" }, 500);
        const nodes = loaded.nodes;
        if (findDuplicateChainNode(nodes, proxy)) {
            return json({ ok: false, code: "DUPLICATE_PROXY", error: "Ese proxy ya existe (mismo protocolo, dirección, puerto y usuario)" }, 409);
        }
        let name = "";
        if (isCustom) {
            const conflict = chainNameConflictReason(input.name, nodes);
            if (conflict) return json({ ok: false, code: "NAME_CONFLICT", error: conflict }, 409);
            name = input.name;
        } else {
            if (chainNameShapeConflict(`${input.baseName}-1`)) {
                return json({ ok: false, code: "NAME_CONFLICT", error: "El nombre generado a partir de baseName entra en conflicto con una regla de nombres reservados" }, 409);
            }
            name = nextChainNodeName(nodes, input.baseName);
            if (!name) {
                return json({ ok: false, code: "NAME_CONFLICT", error: "No se pudo asignar un nombre único al nodo (nombre demasiado largo o conflicto con un nombre reservado)" }, 409);
            }
        }
        const node = {
            id: newChainNodeId(),
            name,
            protocol: proxy.protocol,
            host: proxy.host,
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            source: parsed.source,
            createdAt: Date.now(),
        };
        nodes.push(node);
        const saved = await writeChainNodes(env, nodes);
        if (!saved) return json({ ok: false, error: "No se pudo escribir en KV" }, 500);
        return json({ ok: true, node }, 200);
    });
}

/** DELETE /api/chain?id=...: borra un proxy. */
async function handleChainDelete(env, url) {
    const id = String(url.searchParams.get("id") || "").trim();
    if (!id) return json({ ok: false, error: "Falta el parámetro id" }, 400);
    return await withChainLock(async () => {
        const loaded = await loadChainNodesForWrite(env);
        if (!loaded.ok) return json({ ok: false, error: loaded.error || "No se pudieron leer los nodos en cadena" }, 500);
        const nodes = loaded.nodes;
        const index = nodes.findIndex((node) => node.id === id);
        if (index < 0) return json({ ok: false, error: "El nodo no existe" }, 404);
        nodes.splice(index, 1);
        const saved = await writeChainNodes(env, nodes);
        if (!saved) return json({ ok: false, error: "No se pudo escribir en KV" }, 500);
        return json({ ok: true });
    });
}

/** PATCH /api/chain: reordena la lista completa por ids. */
async function handleChainReorder(env, request) {
    let payload;
    try {
        payload = await request.json();
    } catch {
        return json({ ok: false, code: "INVALID_ORDER", error: "El cuerpo de la solicitud debe ser JSON" }, 400);
    }
    if (!payload || typeof payload !== "object" || !Array.isArray(payload.order)) {
        return json({ ok: false, code: "INVALID_ORDER", error: "order debe ser una lista de id de nodos" }, 400);
    }
    const order = payload.order;
    for (const rawId of order) {
        if (typeof rawId !== "string" || rawId.trim() === "") {
            return json({ ok: false, code: "INVALID_ORDER", error: "order solo puede contener id de nodos como textos no vacíos" }, 400);
        }
    }
    return await withChainLock(async () => {
        const loaded = await loadChainNodesForWrite(env);
        if (!loaded.ok) return json({ ok: false, error: loaded.error || "No se pudieron leer los nodos en cadena" }, 500);
        const nodes = loaded.nodes;
        const byId = new Map();
        for (const node of nodes) {
            if (byId.has(node.id)) {
                // ids duplicados en KV: no reordenar, se perdería algún nodo
                return json({ ok: false, code: "ORDER_MISMATCH", error: "Los datos de los nodos en cadena tienen id duplicados; se rechazó el reordenamiento" }, 500);
            }
            byId.set(node.id, node);
        }
        if (order.length !== nodes.length) {
            return json({
                ok: false,
                code: "ORDER_MISMATCH",
                error: `order debe incluir todos los id actuales de los nodos en cadena (se esperaban ${nodes.length} y llegaron ${order.length})`,
            }, 409);
        }
        const seen = new Set();
        const next = [];
        for (const id of order) {
            if (seen.has(id)) {
                return json({ ok: false, code: "ORDER_MISMATCH", error: "order contiene id duplicados" }, 409);
            }
            const node = byId.get(id);
            if (!node) {
                return json({ ok: false, code: "ORDER_MISMATCH", error: "order contiene un id de nodo desconocido" }, 409);
            }
            seen.add(id);
            next.push(node);
        }
        if (next.length !== nodes.length) {
            return json({ ok: false, code: "ORDER_MISMATCH", error: "order no coincide con el conjunto actual de nodos" }, 409);
        }
        const saved = await writeChainNodes(env, next);
        if (!saved) return json({ ok: false, error: "No se pudo escribir en KV" }, 500);
        return json({ ok: true, nodes: next }, 200);
    });
}

/* ---------------------------------------------------------------------------
 * 12.3 Cliente TLS mínimo (para proxies https)
 * TLS 1.3 y 1.2 con X25519/P-256. OJO: no verifica la cadena de certificados;
 * solo comprueba que el servidor presente uno. Sirve para comprobar proxies,
 * no como cliente TLS general seguro.
 * ------------------------------------------------------------------------- */

const TLS_VERSION_10 = 769;
const TLS_VERSION_12 = 771;
const TLS_VERSION_13 = 772;
const CONTENT_TYPE_CHANGE_CIPHER_SPEC = 20;
const CONTENT_TYPE_ALERT = 21;
const CONTENT_TYPE_HANDSHAKE = 22;
const CONTENT_TYPE_APPLICATION_DATA = 23;
const HANDSHAKE_TYPE_CLIENT_HELLO = 1;
const HANDSHAKE_TYPE_SERVER_HELLO = 2;
const HANDSHAKE_TYPE_NEW_SESSION_TICKET = 4;
const HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS = 8;
const HANDSHAKE_TYPE_CERTIFICATE = 11;
const HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE = 12;
const HANDSHAKE_TYPE_CERTIFICATE_REQUEST = 13;
const HANDSHAKE_TYPE_SERVER_HELLO_DONE = 14;
const HANDSHAKE_TYPE_CERTIFICATE_VERIFY = 15;
const HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE = 16;
const HANDSHAKE_TYPE_FINISHED = 20;
const HANDSHAKE_TYPE_KEY_UPDATE = 24;
const EXT_SERVER_NAME = 0;
const EXT_SUPPORTED_GROUPS = 10;
const EXT_EC_POINT_FORMATS = 11;
const EXT_SIGNATURE_ALGORITHMS = 13;
const EXT_APPLICATION_LAYER_PROTOCOL_NEGOTIATION = 16;
const EXT_SUPPORTED_VERSIONS = 43;
const EXT_PSK_KEY_EXCHANGE_MODES = 45;
const EXT_KEY_SHARE = 51;
const ALERT_CLOSE_NOTIFY = 0;
const ALERT_LEVEL_WARNING = 1;
const ALERT_UNRECOGNIZED_NAME = 112;
const shouldIgnoreTlsAlert = (fragment) => fragment?.[0] === ALERT_LEVEL_WARNING && fragment?.[1] === ALERT_UNRECOGNIZED_NAME;
const EMPTY_BYTES = new Uint8Array(0);
const TLS_MAX_PLAINTEXT_FRAGMENT = 16 * 1024;

const CIPHER_SUITES_BY_ID = new Map([
    [4865, { id: 4865, keyLen: 16, ivLen: 12, hash: "SHA-256", tls13: true }],
    [4866, { id: 4866, keyLen: 32, ivLen: 12, hash: "SHA-384", tls13: true }],
    [4867, { id: 4867, keyLen: 32, ivLen: 12, hash: "SHA-256", tls13: true, chacha: true }],
    [49199, { id: 49199, keyLen: 16, ivLen: 4, hash: "SHA-256", kex: "ECDHE" }],
    [49200, { id: 49200, keyLen: 32, ivLen: 4, hash: "SHA-384", kex: "ECDHE" }],
    [52392, { id: 52392, keyLen: 32, ivLen: 12, hash: "SHA-256", kex: "ECDHE", chacha: true }],
    [49195, { id: 49195, keyLen: 16, ivLen: 4, hash: "SHA-256", kex: "ECDHE" }],
    [49196, { id: 49196, keyLen: 32, ivLen: 4, hash: "SHA-384", kex: "ECDHE" }],
    [52393, { id: 52393, keyLen: 32, ivLen: 12, hash: "SHA-256", kex: "ECDHE", chacha: true }],
]);
const GROUPS_BY_ID = new Map([[29, "X25519"], [23, "P-256"]]);
const SUPPORTED_SIGNATURE_ALGORITHMS = [2052, 2053, 2054, 1025, 1281, 1537, 1027, 1283, 1539];

/** Junta arrays y Uint8Array anidados en un Uint8Array. */
function tlsBytes() {
    const flatten = (values) => Array.from(values).flatMap((value) => {
        if (value instanceof Uint8Array) return Array.from(value);
        if (Array.isArray(value)) return flatten(value);
        return typeof value === "number" ? [value] : [];
    });
    return new Uint8Array(flatten(arguments));
}
const uint16be = (value) => [(value >> 8) & 255, value & 255];
const readUint16 = (buffer, offset) => (buffer[offset] << 8) | buffer[offset + 1];
const readUint24 = (buffer, offset) => (buffer[offset] << 16) | (buffer[offset + 1] << 8) | buffer[offset + 2];

/** Concatena varios Uint8Array. */
function concatBytes() {
    const list = Array.from(arguments).filter((chunk) => chunk && chunk.length > 0);
    const total = list.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of list) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

/** Bytes aleatorios seguros. */
function randomBytes(length) {
    return crypto.getRandomValues(new Uint8Array(length));
}

/** Comparación en tiempo constante. */
function constantTimeEqual(left, right) {
    if (!left || !right || left.length !== right.length) return false;
    let diff = 0;
    for (let i = 0; i < left.length; i += 1) diff |= left[i] ^ right[i];
    return diff === 0;
}

/** Largo de salida de un hash. */
function hashByteLength(hash) {
    if (hash === "SHA-512") return 64;
    if (hash === "SHA-384") return 48;
    return 32;
}

/** HMAC。 */
async function hmac(hash, key, data) {
    const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

/** Digest con WebCrypto. */
async function digestBytes(hash, data) {
    return new Uint8Array(await crypto.subtle.digest(hash, data));
}

/** TLS 1.2 PRF。 */
async function tls12Prf(secret, label, seed, length, hash = "SHA-256") {
    const labelSeed = concatBytes(textEncoder.encode(label), seed);
    let output = new Uint8Array(0);
    let currentA = labelSeed;
    while (output.length < length) {
        currentA = await hmac(hash, secret, currentA);
        const block = await hmac(hash, secret, concatBytes(currentA, labelSeed));
        output = concatBytes(output, block);
    }
    return output.slice(0, length);
}

/** HKDF-Extract。 */
async function hkdfExtract(hash, salt, inputKeyMaterial) {
    let realSalt = salt;
    if (!realSalt || !realSalt.length) realSalt = new Uint8Array(hashByteLength(hash));
    return hmac(hash, realSalt, inputKeyMaterial);
}

/** HKDF-Expand-Label de TLS 1.3. */
async function hkdfExpandLabel(hash, secret, label, context, length) {
    const fullLabel = textEncoder.encode(`tls13 ${label}`);
    const info = tlsBytes(
        uint16be(length),
        fullLabel.length,
        fullLabel,
        context.length,
        context,
    );
    const hashLen = hashByteLength(hash);
    const roundCount = Math.ceil(length / hashLen);
    let output = new Uint8Array(0);
    let previousBlock = new Uint8Array(0);
    for (let round = 1; round <= roundCount; round += 1) {
        previousBlock = await hmac(hash, secret, concatBytes(previousBlock, info, [round]));
        output = concatBytes(output, previousBlock);
    }
    return output.slice(0, length);
}

/** Par de claves ECDH y clave pública cruda. */
async function generateKeyShare(group = "P-256") {
    const algorithm = group === "X25519" ? { name: "X25519" } : { name: "ECDH", namedCurve: group };
    const keyPair = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey(algorithm, true, ["deriveBits"]));
    const publicKeyRaw = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey("raw", keyPair.publicKey));
    return { keyPair, publicKeyRaw: new Uint8Array(publicKeyRaw) };
}

/** Secreto compartido ECDH. */
async function deriveSharedSecret(privateKey, peerPublicKey, group = "P-256") {
    const algorithm = group === "X25519" ? { name: "X25519" } : { name: "ECDH", namedCurve: group };
    const peerKey = await crypto.subtle.importKey("raw", peerPublicKey, algorithm, false, []);
    const bits = group === "P-384" ? 384 : group === "P-521" ? 528 : 256;
    return new Uint8Array(await crypto.subtle.deriveBits(
        /** @type {any} */ ({ name: algorithm.name, public: peerKey }),
        privateKey,
        bits,
    ));
}

/** Importa una clave AES-GCM. */
async function importAesGcmKey(key, usages) {
    return crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, usages);
}

/** Cifra con AES-GCM. */
async function aesGcmEncryptWithKey(cryptoKey, initializationVector, plaintext, additionalData) {
    return new Uint8Array(await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: initializationVector, additionalData, tagLength: 128 },
        cryptoKey,
        plaintext,
    ));
}

/** Descifra con AES-GCM. */
async function aesGcmDecryptWithKey(cryptoKey, initializationVector, ciphertext, additionalData) {
    return new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: initializationVector, additionalData, tagLength: 128 },
        cryptoKey,
        ciphertext,
    ));
}

/** Rotación de 32 bits a la izquierda. */
function rotateLeft32(value, bits) {
    return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

/** Cuarto de ronda ChaCha20. */
function chachaQuarterRound(state, indexA, indexB, indexC, indexD) {
    state[indexA] = (state[indexA] + state[indexB]) >>> 0;
    state[indexD] = rotateLeft32(state[indexD] ^ state[indexA], 16);
    state[indexC] = (state[indexC] + state[indexD]) >>> 0;
    state[indexB] = rotateLeft32(state[indexB] ^ state[indexC], 12);
    state[indexA] = (state[indexA] + state[indexB]) >>> 0;
    state[indexD] = rotateLeft32(state[indexD] ^ state[indexA], 8);
    state[indexC] = (state[indexC] + state[indexD]) >>> 0;
    state[indexB] = rotateLeft32(state[indexB] ^ state[indexC], 7);
}

/** Bloque ChaCha20 de 64 bytes. */
function chacha20Block(key, counter, nonce) {
    const state = new Uint32Array(16);
    state[0] = 1634760805;
    state[1] = 857760878;
    state[2] = 2036477234;
    state[3] = 1797285236;
    const keyView = new DataView(key.buffer, key.byteOffset, key.byteLength);
    for (let wordIndex = 0; wordIndex < 8; wordIndex += 1) {
        state[4 + wordIndex] = keyView.getUint32(4 * wordIndex, true);
    }
    state[12] = counter;
    const nonceView = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
    state[13] = nonceView.getUint32(0, true);
    state[14] = nonceView.getUint32(4, true);
    state[15] = nonceView.getUint32(8, true);
    const workingState = new Uint32Array(state);
    for (let round = 0; round < 10; round += 1) {
        chachaQuarterRound(workingState, 0, 4, 8, 12);
        chachaQuarterRound(workingState, 1, 5, 9, 13);
        chachaQuarterRound(workingState, 2, 6, 10, 14);
        chachaQuarterRound(workingState, 3, 7, 11, 15);
        chachaQuarterRound(workingState, 0, 5, 10, 15);
        chachaQuarterRound(workingState, 1, 6, 11, 12);
        chachaQuarterRound(workingState, 2, 7, 8, 13);
        chachaQuarterRound(workingState, 3, 4, 9, 14);
    }
    for (let wordIndex = 0; wordIndex < 16; wordIndex += 1) {
        workingState[wordIndex] = (workingState[wordIndex] + state[wordIndex]) >>> 0;
    }
    return new Uint8Array(workingState.buffer.slice(0));
}

/** ChaCha20 cifrar/descifrar (es la misma operación). */
function chacha20Xor(key, nonce, data) {
    const output = new Uint8Array(data.length);
    let counter = 1;
    for (let offset = 0; offset < data.length; offset += 64) {
        const block = chacha20Block(key, counter, nonce);
        counter += 1;
        const blockLength = Math.min(64, data.length - offset);
        for (let index = 0; index < blockLength; index += 1) {
            output[offset + index] = data[offset + index] ^ block[index];
        }
    }
    return output;
}

/** Poly1305 MAC。 */
function poly1305Mac(key, message) {
    const clamped = new Uint8Array(key.slice(0, 16));
    clamped[3] &= 15;
    clamped[7] &= 15;
    clamped[11] &= 15;
    clamped[15] &= 15;
    clamped[4] &= 252;
    clamped[8] &= 252;
    clamped[12] &= 252;
    const sKey = key.slice(16, 32);
    const rKey = clamped;
    let accumulator = [0n, 0n, 0n, 0n, 0n];
    const rLimbs = [
        0x3ffffffn & BigInt((rKey[0] | (rKey[1] << 8) | (rKey[2] << 16) | (rKey[3] << 24)) >>> 0),
        0x3ffffffn & BigInt(((rKey[3] >> 2) | (rKey[4] << 6) | (rKey[5] << 14) | (rKey[6] << 22)) >>> 0),
        0x3ffffffn & BigInt(((rKey[6] >> 4) | (rKey[7] << 4) | (rKey[8] << 12) | (rKey[9] << 20)) >>> 0),
        0x3ffffffn & BigInt(((rKey[9] >> 6) | (rKey[10] << 2) | (rKey[11] << 10) | (rKey[12] << 18)) >>> 0),
        0x3ffffffn & BigInt((rKey[13] | (rKey[14] << 8) | (rKey[15] << 16)) >>> 0),
    ];
    for (let offset = 0; offset < message.length; offset += 16) {
        const chunk = message.slice(offset, offset + 16);
        const paddedChunk = new Uint8Array(17);
        paddedChunk.set(chunk);
        paddedChunk[chunk.length] = 1;
        accumulator[0] += BigInt((paddedChunk[0] | (paddedChunk[1] << 8) | (paddedChunk[2] << 16) | ((3 & paddedChunk[3]) << 24)) >>> 0);
        accumulator[1] += BigInt(((paddedChunk[3] >> 2) | (paddedChunk[4] << 6) | (paddedChunk[5] << 14) | ((15 & paddedChunk[6]) << 22)) >>> 0);
        accumulator[2] += BigInt(((paddedChunk[6] >> 4) | (paddedChunk[7] << 4) | (paddedChunk[8] << 12) | ((63 & paddedChunk[9]) << 20)) >>> 0);
        accumulator[3] += BigInt(((paddedChunk[9] >> 6) | (paddedChunk[10] << 2) | (paddedChunk[11] << 10) | (paddedChunk[12] << 18)) >>> 0);
        accumulator[4] += BigInt((paddedChunk[13] | (paddedChunk[14] << 8) | (paddedChunk[15] << 16) | (paddedChunk[16] << 24)) >>> 0);
        const product = [0n, 0n, 0n, 0n, 0n];
        for (let accIndex = 0; accIndex < 5; accIndex += 1) {
            for (let rIndex = 0; rIndex < 5; rIndex += 1) {
                const limbIndex = accIndex + rIndex;
                if (limbIndex < 5) product[limbIndex] += accumulator[accIndex] * rLimbs[rIndex];
                else product[limbIndex - 5] += accumulator[accIndex] * rLimbs[rIndex] * 5n;
            }
        }
        let carry = 0n;
        for (let index = 0; index < 5; index += 1) {
            product[index] += carry;
            accumulator[index] = 0x3ffffffn & product[index];
            carry = product[index] >> 26n;
        }
        accumulator[0] += 5n * carry;
        carry = accumulator[0] >> 26n;
        accumulator[0] &= 0x3ffffffn;
        accumulator[1] += carry;
    }
    let tagValue = accumulator[0]
        | (accumulator[1] << 26n)
        | (accumulator[2] << 52n)
        | (accumulator[3] << 78n)
        | (accumulator[4] << 104n);
    const sInt = sKey.reduce((total, byte, index) => total + (BigInt(byte) << BigInt(8 * index)), 0n);
    tagValue = (tagValue + sInt) & ((1n << 128n) - 1n);
    const tag = new Uint8Array(16);
    for (let index = 0; index < 16; index += 1) tag[index] = Number((tagValue >> BigInt(8 * index)) & 0xffn);
    return tag;
}

/** ChaCha20-Poly1305: devuelve texto cifrado + tag. */
function chacha20Poly1305Encrypt(key, nonce, plaintext, additionalData) {
    const polyKey = chacha20Block(key, 0, nonce).slice(0, 32);
    const ciphertext = chacha20Xor(key, nonce, plaintext);
    const aadPadding = (16 - (additionalData.length % 16)) % 16;
    const ciphertextPadding = (16 - (ciphertext.length % 16)) % 16;
    const macData = new Uint8Array(additionalData.length + aadPadding + ciphertext.length + ciphertextPadding + 16);
    macData.set(additionalData, 0);
    macData.set(ciphertext, additionalData.length + aadPadding);
    const lengthView = new DataView(macData.buffer, additionalData.length + aadPadding + ciphertext.length + ciphertextPadding);
    lengthView.setBigUint64(0, BigInt(additionalData.length), true);
    lengthView.setBigUint64(8, BigInt(ciphertext.length), true);
    const tag = poly1305Mac(polyKey, macData);
    return concatBytes(ciphertext, tag);
}

/** ChaCha20-Poly1305: verifica el tag y descifra. */
function chacha20Poly1305Decrypt(key, nonce, ciphertext, additionalData) {
    if (ciphertext.length < 16) throw new Error("Ciphertext too short");
    const tag = ciphertext.slice(-16);
    const encryptedData = ciphertext.slice(0, -16);
    const polyKey = chacha20Block(key, 0, nonce).slice(0, 32);
    const aadPadding = (16 - (additionalData.length % 16)) % 16;
    const ciphertextPadding = (16 - (encryptedData.length % 16)) % 16;
    const macData = new Uint8Array(additionalData.length + aadPadding + encryptedData.length + ciphertextPadding + 16);
    macData.set(additionalData, 0);
    macData.set(encryptedData, additionalData.length + aadPadding);
    const lengthView = new DataView(macData.buffer, additionalData.length + aadPadding + encryptedData.length + ciphertextPadding);
    lengthView.setBigUint64(0, BigInt(additionalData.length), true);
    lengthView.setBigUint64(8, BigInt(encryptedData.length), true);
    const expectedTag = poly1305Mac(polyKey, macData);
    let diff = 0;
    for (let index = 0; index < 16; index += 1) diff |= tag[index] ^ expectedTag[index];
    if (diff !== 0) throw new Error("ChaCha20-Poly1305 authentication failed");
    return chacha20Xor(key, nonce, encryptedData);
}

/** Construye un registro TLS. */
function buildTlsRecord(contentType, fragment, version = TLS_VERSION_12) {
    const data = toUint8Array(fragment);
    const record = new Uint8Array(5 + data.byteLength);
    record[0] = contentType;
    record[1] = (version >> 8) & 255;
    record[2] = version & 255;
    record[3] = (data.byteLength >> 8) & 255;
    record[4] = data.byteLength & 255;
    record.set(data, 5);
    return record;
}

/** Construye un mensaje de handshake. */
function buildHandshakeMessage(handshakeType, body) {
    const length = body.length;
    return tlsBytes(handshakeType, [length >> 16 & 255, (length >> 8) & 255, length & 255], body);
}

/** Parser de registros TLS. */
class TlsRecordParser {
    constructor() {
        this.buffer = new Uint8Array(0);
    }

    feed(chunk) {
        const bytes = toUint8Array(chunk);
        this.buffer = this.buffer.length ? concatBytes(this.buffer, bytes) : bytes;
    }

    next() {
        if (this.buffer.length < 5) return null;
        const contentType = this.buffer[0];
        const version = readUint16(this.buffer, 1);
        const length = readUint16(this.buffer, 3);
        if (this.buffer.length < 5 + length) return null;
        const fragment = this.buffer.subarray(5, 5 + length);
        this.buffer = this.buffer.subarray(5 + length);
        return { type: contentType, version, length, fragment };
    }
}

/** Parser de mensajes handshake. */
class TlsHandshakeParser {
    constructor() {
        this.buffer = new Uint8Array(0);
    }

    feed(chunk) {
        const bytes = toUint8Array(chunk);
        this.buffer = this.buffer.length ? concatBytes(this.buffer, bytes) : bytes;
    }

    next() {
        if (this.buffer.length < 4) return null;
        const handshakeType = this.buffer[0];
        const length = readUint24(this.buffer, 1);
        if (this.buffer.length < 4 + length) return null;
        const body = this.buffer.subarray(4, 4 + length);
        const raw = this.buffer.subarray(0, 4 + length);
        this.buffer = this.buffer.subarray(4 + length);
        return { type: handshakeType, length, body, raw };
    }
}

/** Parsea ServerHello y sus extensiones. */
function parseServerHello(body) {
    let offset = 0;
    const legacyVersion = readUint16(body, offset);
    offset += 2;
    const serverRandom = body.slice(offset, offset + 32);
    offset += 32;
    const sessionIdLength = body[offset];
    offset += 1;
    const sessionId = body.slice(offset, offset + sessionIdLength);
    offset += sessionIdLength;
    const cipherSuite = readUint16(body, offset);
    offset += 2;
    const compression = body[offset];
    offset += 1;
    let selectedVersion = legacyVersion;
    let keyShare = null;
    let alpn = null;
    if (offset < body.length) {
        const extensionsLength = readUint16(body, offset);
        offset += 2;
        const extensionsEnd = offset + extensionsLength;
        while (offset + 4 <= extensionsEnd) {
            const extensionType = readUint16(body, offset);
            offset += 2;
            const extensionLength = readUint16(body, offset);
            offset += 2;
            const extensionData = body.slice(offset, offset + extensionLength);
            offset += extensionLength;
            if (extensionType === EXT_SUPPORTED_VERSIONS && extensionLength >= 2) {
                selectedVersion = readUint16(extensionData, 0);
            } else if (extensionType === EXT_KEY_SHARE && extensionLength >= 4) {
                const group = readUint16(extensionData, 0);
                const keyLength = readUint16(extensionData, 2);
                keyShare = { group, key: extensionData.slice(4, 4 + keyLength) };
            } else if (extensionType === EXT_APPLICATION_LAYER_PROTOCOL_NEGOTIATION && extensionLength >= 3) {
                alpn = textDecoder.decode(extensionData.slice(3, 3 + extensionData[2]));
            }
        }
    }
    const helloRetryRequestRandom = new Uint8Array([
        207, 33, 173, 116, 229, 154, 97, 17, 190, 29, 140, 2, 30, 101, 184, 145,
        194, 162, 17, 22, 122, 187, 140, 94, 7, 158, 9, 226, 200, 168, 51, 156,
    ]);
    return {
        version: legacyVersion,
        serverRandom,
        sessionId,
        cipherSuite,
        compression,
        selectedVersion,
        keyShare,
        alpn,
        isHRR: constantTimeEqual(serverRandom, helloRetryRequestRandom),
        isTls13: selectedVersion === TLS_VERSION_13,
    };
}

/** Parsea ServerKeyExchange de TLS 1.2. */
function parseServerKeyExchange(body) {
    let offset = 1;
    const namedCurve = readUint16(body, offset);
    offset += 2;
    const keyLength = body[offset];
    offset += 1;
    return { namedCurve, serverPublicKey: body.slice(offset, offset + keyLength) };
}

/** Certificado hoja desde el mensaje Certificate. */
function extractLeafCertificate(body, hasContext = 0) {
    let offset = 0;
    if (hasContext) {
        const contextLength = body[offset];
        offset += 1 + contextLength;
    }
    if (offset + 3 > body.length) return null;
    const certificateListLength = readUint24(body, offset);
    offset += 3;
    if (!certificateListLength || offset + 3 > body.length) return null;
    const certificateLength = readUint24(body, offset);
    offset += 3;
    return certificateLength ? body.slice(offset, offset + certificateLength) : null;
}

/** Parsea EncryptedExtensions (solo ALPN). */
function parseEncryptedExtensions(body) {
    const parsed = { alpn: null };
    let offset = 2;
    const extensionsEnd = 2 + readUint16(body, 0);
    while (offset + 4 <= extensionsEnd) {
        const extensionType = readUint16(body, offset);
        offset += 2;
        const extensionLength = readUint16(body, offset);
        offset += 2;
        if (extensionType === EXT_APPLICATION_LAYER_PROTOCOL_NEGOTIATION && extensionLength >= 3) {
            const protocolLength = body[offset + 2];
            if (protocolLength > 0 && offset + 3 + protocolLength <= offset + extensionLength) {
                parsed.alpn = textDecoder.decode(body.slice(offset + 3, offset + 3 + protocolLength));
            }
        }
        offset += extensionLength;
    }
    return parsed;
}

/** Construye el ClientHello. */
function buildClientHello(clientRandom, serverName, keyShares, {
    tls13: enableTls13 = true,
    tls12: enableTls12 = true,
    alpn = null,
    chacha = true,
} = {}) {
    const cipherIds = [];
    if (enableTls13) cipherIds.push(4865, 4866, ...(chacha ? [4867] : []));
    if (enableTls12) cipherIds.push(49199, 49200, 49195, 49196, ...(chacha ? [52392, 52393] : []));
    const cipherBytes = tlsBytes(...cipherIds.flatMap(uint16be));
    const extensions = [tlsBytes(255, 1, 0, 1, 0)];
    if (serverName) {
        const serverNameBytes = textEncoder.encode(serverName);
        const serverNameList = tlsBytes(0, uint16be(serverNameBytes.length), serverNameBytes);
        extensions.push(tlsBytes(uint16be(EXT_SERVER_NAME), uint16be(serverNameList.length + 2), uint16be(serverNameList.length), serverNameList));
    }
    extensions.push(tlsBytes(uint16be(EXT_EC_POINT_FORMATS), 0, 2, 1, 0));
    extensions.push(tlsBytes(uint16be(EXT_SUPPORTED_GROUPS), 0, 6, 0, 4, 0, 29, 0, 23));
    const signatureBytes = tlsBytes(...SUPPORTED_SIGNATURE_ALGORITHMS.flatMap(uint16be));
    extensions.push(tlsBytes(uint16be(EXT_SIGNATURE_ALGORITHMS), uint16be(signatureBytes.length + 2), uint16be(signatureBytes.length), signatureBytes));
    const protocols = Array.isArray(alpn) ? alpn.filter(Boolean) : alpn ? [alpn] : [];
    if (protocols.length) {
        const alpnBytes = concatBytes(...protocols.map((protocol) => {
            const protocolBytes = textEncoder.encode(protocol);
            return tlsBytes(protocolBytes.length, protocolBytes);
        }));
        extensions.push(tlsBytes(uint16be(EXT_APPLICATION_LAYER_PROTOCOL_NEGOTIATION), uint16be(alpnBytes.length + 2), uint16be(alpnBytes.length), alpnBytes));
    }
    if (enableTls13 && keyShares) {
        let keyShareBytes;
        extensions.push(enableTls12
            ? tlsBytes(uint16be(EXT_SUPPORTED_VERSIONS), 0, 5, 4, 3, 4, 3, 3)
            : tlsBytes(uint16be(EXT_SUPPORTED_VERSIONS), 0, 3, 2, 3, 4));
        extensions.push(tlsBytes(uint16be(EXT_PSK_KEY_EXCHANGE_MODES), 0, 2, 1, 1));
        if (keyShares.x25519 && keyShares.p256) {
            keyShareBytes = concatBytes(
                tlsBytes(0, 29, uint16be(keyShares.x25519.length), keyShares.x25519),
                tlsBytes(0, 23, uint16be(keyShares.p256.length), keyShares.p256),
            );
        } else if (keyShares.x25519) {
            keyShareBytes = tlsBytes(0, 29, uint16be(keyShares.x25519.length), keyShares.x25519);
        } else if (keyShares.p256) {
            keyShareBytes = tlsBytes(0, 23, uint16be(keyShares.p256.length), keyShares.p256);
        } else {
            if (!(keyShares instanceof Uint8Array)) throw new Error("Invalid keyShares");
            keyShareBytes = tlsBytes(0, 23, uint16be(keyShares.length), keyShares);
        }
        extensions.push(tlsBytes(uint16be(EXT_KEY_SHARE), uint16be(keyShareBytes.length + 2), uint16be(keyShareBytes.length), keyShareBytes));
    }
    const extensionsBytes = concatBytes(...extensions);
    return buildHandshakeMessage(
        HANDSHAKE_TYPE_CLIENT_HELLO,
        tlsBytes(
            uint16be(TLS_VERSION_12),
            clientRandom,
            0,
            uint16be(cipherBytes.length),
            cipherBytes,
            1,
            0,
            uint16be(extensionsBytes.length),
            extensionsBytes,
        ),
    );
}

const uint64be = (sequenceNumber) => {
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setBigUint64(0, sequenceNumber, false);
    return bytes;
};

const xorSequenceIntoIv = (initializationVector, sequenceNumber) => {
    const nonce = initializationVector.slice();
    const sequenceBytes = uint64be(sequenceNumber);
    for (let index = 0; index < 8; index += 1) {
        nonce[nonce.length - 8 + index] ^= sequenceBytes[index];
    }
    return nonce;
};

const deriveTrafficKeys = (hash, secret, keyLen, ivLen) => Promise.all([
    hkdfExpandLabel(hash, secret, "key", EMPTY_BYTES, keyLen),
    hkdfExpandLabel(hash, secret, "iv", EMPTY_BYTES, ivLen),
]);

/** Cliente TLS mínimo 1.3/1.2 sobre un socket con readable/writable/close. */
class TlsClient {
    constructor(socket, options = {}) {
        this.socket = socket;
        this.serverName = options.serverName || "";
        this.supportTls13 = options.tls13 !== false;
        this.supportTls12 = options.tls12 !== false;
        if (!this.supportTls13 && !this.supportTls12) throw new Error("At least one TLS version must be enabled");
        this.alpnProtocols = Array.isArray(options.alpn) ? options.alpn : options.alpn ? [options.alpn] : null;
        this.allowChacha = options.allowChacha !== false;
        this.timeout = options.timeout ?? 30000;
        this.insecure = options.insecure === true;
        this.clientRandom = randomBytes(32);
        this.serverRandom = null;
        this.handshakeChunks = [];
        this.handshakeComplete = false;
        this.negotiatedAlpn = null;
        this.cipherSuite = null;
        this.cipherConfig = null;
        this.isTls13 = false;
        this.masterSecret = null;
        this.handshakeSecret = null;
        this.clientWriteKey = null;
        this.serverWriteKey = null;
        this.clientWriteIv = null;
        this.serverWriteIv = null;
        this.clientHandshakeKey = null;
        this.serverHandshakeKey = null;
        this.clientHandshakeIv = null;
        this.serverHandshakeIv = null;
        this.clientAppKey = null;
        this.serverAppKey = null;
        this.clientAppIv = null;
        this.serverAppIv = null;
        this.clientWriteCryptoKey = null;
        this.serverWriteCryptoKey = null;
        this.clientHandshakeCryptoKey = null;
        this.serverHandshakeCryptoKey = null;
        this.clientAppCryptoKey = null;
        this.serverAppCryptoKey = null;
        this.clientSeqNum = 0n;
        this.serverSeqNum = 0n;
        this.recordParser = new TlsRecordParser();
        this.handshakeParser = new TlsHandshakeParser();
        this.keyPairs = new Map();
        this.ecdhKeyPair = null;
        this.sawCert = false;
    }

    recordHandshake(chunk) {
        this.handshakeChunks.push(chunk);
    }

    transcript() {
        return this.handshakeChunks.length === 1 ? this.handshakeChunks[0] : concatBytes(...this.handshakeChunks);
    }

    getCipherConfig(cipherSuite) {
        return CIPHER_SUITES_BY_ID.get(cipherSuite) || null;
    }

    async readChunk(reader) {
        if (!this.timeout) return reader.read();
        let timer = null;
        try {
            return await Promise.race([
                reader.read(),
                new Promise((_, reject) => {
                    timer = setTimeout(() => reject(new Error("TLS read timeout")), this.timeout);
                }),
            ]);
        } finally {
            if (timer !== null) clearTimeout(timer);
        }
    }

    async readRecordsUntil(reader, predicate, closedError) {
        while (true) {
            let record;
            while ((record = this.recordParser.next())) {
                if (await predicate(record)) return;
            }
            const { value, done } = await this.readChunk(reader);
            if (done) throw new Error(closedError);
            this.recordParser.feed(value);
        }
    }

    async readHandshakeUntil(reader, predicate, closedError) {
        let message;
        while ((message = this.handshakeParser.next())) {
            if (await predicate(message)) return;
        }
        return this.readRecordsUntil(reader, async (record) => {
            if (record.type === CONTENT_TYPE_ALERT) {
                if (shouldIgnoreTlsAlert(record.fragment)) return;
                throw new Error(`TLS Alert: ${record.fragment[1]}`);
            }
            if (record.type === CONTENT_TYPE_HANDSHAKE) {
                this.handshakeParser.feed(record.fragment);
                let inner;
                while ((inner = this.handshakeParser.next())) {
                    if (await predicate(inner)) return 1;
                }
            }
        }, closedError);
    }

    /** Acepta el certificado sin verificar la cadena (ver aviso de la sección 12.3). */
    async acceptCertificate(certificate) {
        if (!certificate || !certificate.length) throw new Error("Empty certificate");
        this.sawCert = true;
    }

    async handshake() {
        const [p256Share, x25519Share] = await Promise.all([
            generateKeyShare("P-256"),
            generateKeyShare("X25519"),
        ]);
        this.keyPairs = new Map([[23, p256Share], [29, x25519Share]]);
        this.ecdhKeyPair = p256Share.keyPair;
        const reader = this.socket.readable.getReader();
        const writer = this.socket.writable.getWriter();
        try {
            const clientHello = buildClientHello(
                this.clientRandom,
                this.serverName,
                { x25519: x25519Share.publicKeyRaw, p256: p256Share.publicKeyRaw },
                {
                    tls13: this.supportTls13,
                    tls12: this.supportTls12,
                    alpn: this.alpnProtocols,
                    chacha: this.allowChacha,
                },
            );
            this.recordHandshake(clientHello);
            await writer.write(buildTlsRecord(CONTENT_TYPE_HANDSHAKE, clientHello, TLS_VERSION_10));
            const serverHello = await this.receiveServerHello(reader);
            if (serverHello.isHRR) throw new Error("HelloRetryRequest is not supported by TLSClientMini");
            if (serverHello.keyShare?.group && this.keyPairs.has(serverHello.keyShare.group)) {
                const selectedKeyPair = this.keyPairs.get(serverHello.keyShare.group);
                this.ecdhKeyPair = selectedKeyPair.keyPair;
            }
            if (serverHello.isTls13) await this.handshakeTls13(reader, writer, serverHello);
            else await this.handshakeTls12(reader, writer);
            this.handshakeComplete = true;
        } finally {
            reader.releaseLock();
            writer.releaseLock();
        }
    }

    async receiveServerHello(reader) {
        while (true) {
            const { value, done } = await this.readChunk(reader);
            if (done) throw new Error("Connection closed waiting for ServerHello");
            this.recordParser.feed(value);
            let record;
            while ((record = this.recordParser.next())) {
                if (record.type === CONTENT_TYPE_ALERT) {
                    if (shouldIgnoreTlsAlert(record.fragment)) continue;
                    throw new Error(`TLS Alert: level=${record.fragment[0]}, desc=${record.fragment[1]}`);
                }
                if (record.type !== CONTENT_TYPE_HANDSHAKE) continue;
                this.handshakeParser.feed(record.fragment);
                let message;
                while ((message = this.handshakeParser.next())) {
                    if (message.type !== HANDSHAKE_TYPE_SERVER_HELLO) continue;
                    this.recordHandshake(message.raw);
                    const serverHello = parseServerHello(message.body);
                    this.serverRandom = serverHello.serverRandom;
                    this.cipherSuite = serverHello.cipherSuite;
                    this.cipherConfig = this.getCipherConfig(serverHello.cipherSuite);
                    this.isTls13 = serverHello.isTls13;
                    this.negotiatedAlpn = serverHello.alpn || null;
                    if (!this.cipherConfig) throw new Error(`Unsupported cipher suite: 0x${serverHello.cipherSuite.toString(16)}`);
                    return serverHello;
                }
            }
        }
    }

    async handshakeTls12(reader, writer) {
        /** @type {{ namedCurve: number, serverPublicKey: Uint8Array } | null} */
        let serverKeyExchange = null;
        let clientCertRequested = false;
        await this.readHandshakeUntil(reader, async (message) => {
            switch (message.type) {
                case HANDSHAKE_TYPE_CERTIFICATE: {
                    this.recordHandshake(message.raw);
                    const certificate = extractLeafCertificate(message.body, 1);
                    if (!certificate) throw new Error("Missing TLS 1.2 certificate");
                    await this.acceptCertificate(certificate);
                    break;
                }
                case HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE:
                    this.recordHandshake(message.raw);
                    serverKeyExchange = parseServerKeyExchange(message.body);
                    break;
                case HANDSHAKE_TYPE_SERVER_HELLO_DONE:
                    this.recordHandshake(message.raw);
                    return 1;
                case HANDSHAKE_TYPE_CERTIFICATE_REQUEST:
                    this.recordHandshake(message.raw);
                    clientCertRequested = true;
                    break;
                default:
                    this.recordHandshake(message.raw);
            }
            return undefined;
        }, "Connection closed during TLS 1.2 handshake");
        if (!this.sawCert) throw new Error("Missing TLS 1.2 leaf certificate");
        const serverKeyExchangeData = /** @type {{ namedCurve: number, serverPublicKey: Uint8Array } | null} */ (serverKeyExchange);
        if (!serverKeyExchangeData) throw new Error("Missing TLS 1.2 ServerKeyExchange");
        const curveName = GROUPS_BY_ID.get(serverKeyExchangeData.namedCurve);
        if (!curveName) throw new Error(`Unsupported named curve: 0x${serverKeyExchangeData.namedCurve.toString(16)}`);
        const keyShare = this.keyPairs.get(serverKeyExchangeData.namedCurve);
        if (!keyShare) throw new Error(`Missing key pair for curve: 0x${serverKeyExchangeData.namedCurve.toString(16)}`);
        const preMasterSecret = await deriveSharedSecret(keyShare.keyPair.privateKey, serverKeyExchangeData.serverPublicKey, curveName);
        const clientKeyExchange = buildHandshakeMessage(
            HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE,
            tlsBytes(keyShare.publicKeyRaw.length, keyShare.publicKeyRaw),
        );
        if (clientCertRequested) {
            const emptyCertificate = buildHandshakeMessage(HANDSHAKE_TYPE_CERTIFICATE, tlsBytes(0, 0, 0));
            this.recordHandshake(emptyCertificate);
            await writer.write(buildTlsRecord(CONTENT_TYPE_HANDSHAKE, emptyCertificate));
        }
        this.recordHandshake(clientKeyExchange);
        const hashName = this.cipherConfig.hash;
        this.masterSecret = await tls12Prf(preMasterSecret, "master secret", concatBytes(this.clientRandom, this.serverRandom), 48, hashName);
        const keyLen = this.cipherConfig.keyLen;
        const ivLen = this.cipherConfig.ivLen;
        const keyBlock = await tls12Prf(
            this.masterSecret,
            "key expansion",
            concatBytes(this.serverRandom, this.clientRandom),
            2 * keyLen + 2 * ivLen,
            hashName,
        );
        this.clientWriteKey = keyBlock.slice(0, keyLen);
        this.serverWriteKey = keyBlock.slice(keyLen, 2 * keyLen);
        this.clientWriteIv = keyBlock.slice(2 * keyLen, 2 * keyLen + ivLen);
        this.serverWriteIv = keyBlock.slice(2 * keyLen + ivLen, 2 * keyLen + 2 * ivLen);
        if (!this.cipherConfig.chacha) {
            [this.clientWriteCryptoKey, this.serverWriteCryptoKey] = await Promise.all([
                importAesGcmKey(this.clientWriteKey, ["encrypt"]),
                importAesGcmKey(this.serverWriteKey, ["decrypt"]),
            ]);
        }
        await writer.write(buildTlsRecord(CONTENT_TYPE_HANDSHAKE, clientKeyExchange));
        await writer.write(buildTlsRecord(CONTENT_TYPE_CHANGE_CIPHER_SPEC, tlsBytes(1)));
        const clientVerifyData = await tls12Prf(this.masterSecret, "client finished", await digestBytes(hashName, this.transcript()), 12, hashName);
        const finishedMessage = buildHandshakeMessage(HANDSHAKE_TYPE_FINISHED, clientVerifyData);
        this.recordHandshake(finishedMessage);
        await writer.write(buildTlsRecord(CONTENT_TYPE_HANDSHAKE, await this.encryptTls12(finishedMessage, CONTENT_TYPE_HANDSHAKE)));
        let sawChangeCipherSpec = false;
        await this.readRecordsUntil(reader, async (record) => {
            if (record.type === CONTENT_TYPE_ALERT) {
                if (shouldIgnoreTlsAlert(record.fragment)) return;
                throw new Error(`TLS Alert: ${record.fragment[1]}`);
            }
            if (record.type === CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
                sawChangeCipherSpec = true;
                return;
            }
            if (record.type !== CONTENT_TYPE_HANDSHAKE || !sawChangeCipherSpec) return;
            const decrypted = await this.decryptTls12(record.fragment, CONTENT_TYPE_HANDSHAKE);
            if (decrypted[0] !== HANDSHAKE_TYPE_FINISHED) return;
            const verifyLength = readUint24(decrypted, 1);
            const verifyData = decrypted.slice(4, 4 + verifyLength);
            const expectedVerifyData = await tls12Prf(this.masterSecret, "server finished", await digestBytes(hashName, this.transcript()), 12, hashName);
            if (!constantTimeEqual(verifyData, expectedVerifyData)) throw new Error("TLS 1.2 server Finished verify failed");
            return 1;
        }, "Connection closed waiting for TLS 1.2 Finished");
    }

    async handshakeTls13(reader, writer, serverHello) {
        const groupName = GROUPS_BY_ID.get(serverHello.keyShare?.group);
        if (!groupName || !serverHello.keyShare?.key?.length) throw new Error("Missing TLS 1.3 key_share");
        const hashName = this.cipherConfig.hash;
        const hashLen = hashByteLength(hashName);
        const keyLen = this.cipherConfig.keyLen;
        const ivLen = this.cipherConfig.ivLen;
        const sharedSecret = await deriveSharedSecret(this.ecdhKeyPair.privateKey, serverHello.keyShare.key, groupName);
        const earlySecret = await hkdfExtract(hashName, null, new Uint8Array(hashLen));
        const derivedSecret = await hkdfExpandLabel(hashName, earlySecret, "derived", await digestBytes(hashName, EMPTY_BYTES), hashLen);
        this.handshakeSecret = await hkdfExtract(hashName, derivedSecret, sharedSecret);
        const transcriptHash = await digestBytes(hashName, this.transcript());
        const clientHandshakeTrafficSecret = await hkdfExpandLabel(hashName, this.handshakeSecret, "c hs traffic", transcriptHash, hashLen);
        const serverHandshakeTrafficSecret = await hkdfExpandLabel(hashName, this.handshakeSecret, "s hs traffic", transcriptHash, hashLen);
        [this.clientHandshakeKey, this.clientHandshakeIv] = await deriveTrafficKeys(hashName, clientHandshakeTrafficSecret, keyLen, ivLen);
        [this.serverHandshakeKey, this.serverHandshakeIv] = await deriveTrafficKeys(hashName, serverHandshakeTrafficSecret, keyLen, ivLen);
        if (!this.cipherConfig.chacha) {
            [this.clientHandshakeCryptoKey, this.serverHandshakeCryptoKey] = await Promise.all([
                importAesGcmKey(this.clientHandshakeKey, ["encrypt"]),
                importAesGcmKey(this.serverHandshakeKey, ["decrypt"]),
            ]);
        }
        const serverFinishedKey = await hkdfExpandLabel(hashName, serverHandshakeTrafficSecret, "finished", EMPTY_BYTES, hashLen);
        let serverFinishedReceived = false;
        let clientCertRequested = false;
        const handleHandshakeMessage = async (message) => {
            switch (message.type) {
                case HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS: {
                    const encryptedExtensions = parseEncryptedExtensions(message.body);
                    if (encryptedExtensions.alpn) this.negotiatedAlpn = encryptedExtensions.alpn;
                    this.recordHandshake(message.raw);
                    break;
                }
                case HANDSHAKE_TYPE_CERTIFICATE: {
                    const certificate = extractLeafCertificate(message.body);
                    if (!certificate) throw new Error("Missing TLS 1.3 certificate");
                    await this.acceptCertificate(certificate);
                    this.recordHandshake(message.raw);
                    break;
                }
                case HANDSHAKE_TYPE_CERTIFICATE_REQUEST:
                    this.recordHandshake(message.raw);
                    clientCertRequested = true;
                    break;
                case HANDSHAKE_TYPE_CERTIFICATE_VERIFY:
                    this.recordHandshake(message.raw);
                    break;
                case HANDSHAKE_TYPE_FINISHED: {
                    const expectedVerifyData = await hmac(hashName, serverFinishedKey, await digestBytes(hashName, this.transcript()));
                    if (!constantTimeEqual(expectedVerifyData, message.body)) throw new Error("TLS 1.3 server Finished verify failed");
                    this.recordHandshake(message.raw);
                    serverFinishedReceived = true;
                    break;
                }
                default:
                    this.recordHandshake(message.raw);
            }
        };
        await this.readRecordsUntil(reader, async (record) => {
            if (record.type === CONTENT_TYPE_CHANGE_CIPHER_SPEC || record.type === CONTENT_TYPE_HANDSHAKE) return;
            if (record.type === CONTENT_TYPE_ALERT) {
                if (shouldIgnoreTlsAlert(record.fragment)) return;
                throw new Error(`TLS Alert: ${record.fragment[1]}`);
            }
            if (record.type !== CONTENT_TYPE_APPLICATION_DATA) return;
            const decrypted = await this.decryptTls13Handshake(record.fragment);
            const innerType = decrypted[decrypted.length - 1];
            const plaintext = decrypted.slice(0, -1);
            if (innerType === CONTENT_TYPE_HANDSHAKE) {
                this.handshakeParser.feed(plaintext);
                let message;
                while ((message = this.handshakeParser.next())) {
                    await handleHandshakeMessage(message);
                    if (serverFinishedReceived) return 1;
                }
            }
        }, "Connection closed during TLS 1.3 handshake");
        const applicationTranscriptHash = await digestBytes(hashName, this.transcript());
        const masterDerivedSecret = await hkdfExpandLabel(hashName, this.handshakeSecret, "derived", await digestBytes(hashName, EMPTY_BYTES), hashLen);
        const masterSecret = await hkdfExtract(hashName, masterDerivedSecret, new Uint8Array(hashLen));
        const clientAppTrafficSecret = await hkdfExpandLabel(hashName, masterSecret, "c ap traffic", applicationTranscriptHash, hashLen);
        const serverAppTrafficSecret = await hkdfExpandLabel(hashName, masterSecret, "s ap traffic", applicationTranscriptHash, hashLen);
        [this.clientAppKey, this.clientAppIv] = await deriveTrafficKeys(hashName, clientAppTrafficSecret, keyLen, ivLen);
        [this.serverAppKey, this.serverAppIv] = await deriveTrafficKeys(hashName, serverAppTrafficSecret, keyLen, ivLen);
        if (!this.cipherConfig.chacha) {
            [this.clientAppCryptoKey, this.serverAppCryptoKey] = await Promise.all([
                importAesGcmKey(this.clientAppKey, ["encrypt"]),
                importAesGcmKey(this.serverAppKey, ["decrypt"]),
            ]);
        }
        let clientFlightHandshake = EMPTY_BYTES;
        if (clientCertRequested) {
            clientFlightHandshake = buildHandshakeMessage(HANDSHAKE_TYPE_CERTIFICATE, tlsBytes(0, 0, 0, 0));
            this.recordHandshake(clientFlightHandshake);
        }
        const clientFinishedKey = await hkdfExpandLabel(hashName, clientHandshakeTrafficSecret, "finished", EMPTY_BYTES, hashLen);
        const clientFinishedVerifyData = await hmac(hashName, clientFinishedKey, await digestBytes(hashName, this.transcript()));
        const clientFinishedMessage = buildHandshakeMessage(HANDSHAKE_TYPE_FINISHED, clientFinishedVerifyData);
        this.recordHandshake(clientFinishedMessage);
        const encryptedFlight = await this.encryptTls13Handshake(concatBytes(clientFlightHandshake, clientFinishedMessage, [CONTENT_TYPE_HANDSHAKE]));
        await writer.write(buildTlsRecord(CONTENT_TYPE_APPLICATION_DATA, encryptedFlight));
        this.clientSeqNum = 0n;
        this.serverSeqNum = 0n;
    }

    async encryptTls12(plaintext, contentType) {
        const sequenceNumber = this.clientSeqNum;
        this.clientSeqNum += 1n;
        const sequenceBytes = uint64be(sequenceNumber);
        const additionalData = concatBytes(sequenceBytes, [contentType], uint16be(TLS_VERSION_12), uint16be(plaintext.length));
        if (this.cipherConfig.chacha) {
            const nonce = xorSequenceIntoIv(this.clientWriteIv, sequenceNumber);
            return chacha20Poly1305Encrypt(this.clientWriteKey, nonce, plaintext, additionalData);
        }
        const explicitNonce = randomBytes(8);
        if (!this.clientWriteCryptoKey) this.clientWriteCryptoKey = await importAesGcmKey(this.clientWriteKey, ["encrypt"]);
        return concatBytes(
            explicitNonce,
            await aesGcmEncryptWithKey(this.clientWriteCryptoKey, concatBytes(this.clientWriteIv, explicitNonce), plaintext, additionalData),
        );
    }

    async decryptTls12(ciphertext, contentType) {
        const sequenceNumber = this.serverSeqNum;
        this.serverSeqNum += 1n;
        const sequenceBytes = uint64be(sequenceNumber);
        if (this.cipherConfig.chacha) {
            const nonce = xorSequenceIntoIv(this.serverWriteIv, sequenceNumber);
            return chacha20Poly1305Decrypt(
                this.serverWriteKey,
                nonce,
                ciphertext,
                concatBytes(sequenceBytes, [contentType], uint16be(TLS_VERSION_12), uint16be(ciphertext.length - 16)),
            );
        }
        const explicitNonce = ciphertext.subarray(0, 8);
        const encryptedData = ciphertext.subarray(8);
        if (!this.serverWriteCryptoKey) this.serverWriteCryptoKey = await importAesGcmKey(this.serverWriteKey, ["decrypt"]);
        return aesGcmDecryptWithKey(
            this.serverWriteCryptoKey,
            concatBytes(this.serverWriteIv, explicitNonce),
            encryptedData,
            concatBytes(sequenceBytes, [contentType], uint16be(TLS_VERSION_12), uint16be(encryptedData.length - 16)),
        );
    }

    async encryptTls13Handshake(plaintext) {
        const sequenceNumber = this.clientSeqNum;
        this.clientSeqNum += 1n;
        const nonce = xorSequenceIntoIv(this.clientHandshakeIv, sequenceNumber);
        const additionalData = tlsBytes(CONTENT_TYPE_APPLICATION_DATA, 3, 3, uint16be(plaintext.length + 16));
        if (this.cipherConfig.chacha) return chacha20Poly1305Encrypt(this.clientHandshakeKey, nonce, plaintext, additionalData);
        if (!this.clientHandshakeCryptoKey) this.clientHandshakeCryptoKey = await importAesGcmKey(this.clientHandshakeKey, ["encrypt"]);
        return aesGcmEncryptWithKey(this.clientHandshakeCryptoKey, nonce, plaintext, additionalData);
    }

    async decryptTls13Handshake(ciphertext) {
        const sequenceNumber = this.serverSeqNum;
        this.serverSeqNum += 1n;
        const nonce = xorSequenceIntoIv(this.serverHandshakeIv, sequenceNumber);
        const additionalData = tlsBytes(CONTENT_TYPE_APPLICATION_DATA, 3, 3, uint16be(ciphertext.length));
        let decrypted;
        if (this.cipherConfig.chacha) {
            decrypted = await chacha20Poly1305Decrypt(this.serverHandshakeKey, nonce, ciphertext, additionalData);
        } else {
            if (!this.serverHandshakeCryptoKey) {
                this.serverHandshakeCryptoKey = await importAesGcmKey(this.serverHandshakeKey, ["decrypt"]);
            }
            decrypted = await aesGcmDecryptWithKey(this.serverHandshakeCryptoKey, nonce, ciphertext, additionalData);
        }
        let innerTypeIndex = decrypted.length - 1;
        while (innerTypeIndex >= 0 && !decrypted[innerTypeIndex]) innerTypeIndex -= 1;
        return innerTypeIndex < 0 ? EMPTY_BYTES : decrypted.slice(0, innerTypeIndex + 1);
    }

    async encryptTls13(data) {
        const plaintext = concatBytes(data, [CONTENT_TYPE_APPLICATION_DATA]);
        const sequenceNumber = this.clientSeqNum;
        this.clientSeqNum += 1n;
        const nonce = xorSequenceIntoIv(this.clientAppIv, sequenceNumber);
        const additionalData = tlsBytes(CONTENT_TYPE_APPLICATION_DATA, 3, 3, uint16be(plaintext.length + 16));
        if (this.cipherConfig.chacha) return chacha20Poly1305Encrypt(this.clientAppKey, nonce, plaintext, additionalData);
        if (!this.clientAppCryptoKey) this.clientAppCryptoKey = await importAesGcmKey(this.clientAppKey, ["encrypt"]);
        return aesGcmEncryptWithKey(this.clientAppCryptoKey, nonce, plaintext, additionalData);
    }

    async decryptTls13(ciphertext) {
        const sequenceNumber = this.serverSeqNum;
        this.serverSeqNum += 1n;
        const nonce = xorSequenceIntoIv(this.serverAppIv, sequenceNumber);
        const additionalData = tlsBytes(CONTENT_TYPE_APPLICATION_DATA, 3, 3, uint16be(ciphertext.length));
        let plaintext;
        if (this.cipherConfig.chacha) {
            plaintext = await chacha20Poly1305Decrypt(this.serverAppKey, nonce, ciphertext, additionalData);
        } else {
            if (!this.serverAppCryptoKey) this.serverAppCryptoKey = await importAesGcmKey(this.serverAppKey, ["decrypt"]);
            plaintext = await aesGcmDecryptWithKey(this.serverAppCryptoKey, nonce, ciphertext, additionalData);
        }
        let innerTypeIndex = plaintext.length - 1;
        while (innerTypeIndex >= 0 && !plaintext[innerTypeIndex]) innerTypeIndex -= 1;
        if (innerTypeIndex < 0) return { data: EMPTY_BYTES, type: 0 };
        return { data: plaintext.slice(0, innerTypeIndex), type: plaintext[innerTypeIndex] };
    }

    async write(data) {
        if (!this.handshakeComplete) throw new Error("Handshake not complete");
        const plaintext = toUint8Array(data);
        if (!plaintext.byteLength) return;
        const writer = this.socket.writable.getWriter();
        try {
            const records = [];
            for (let offset = 0; offset < plaintext.byteLength; offset += TLS_MAX_PLAINTEXT_FRAGMENT) {
                const chunk = plaintext.subarray(offset, Math.min(offset + TLS_MAX_PLAINTEXT_FRAGMENT, plaintext.byteLength));
                const encrypted = this.isTls13
                    ? await this.encryptTls13(chunk)
                    : await this.encryptTls12(chunk, CONTENT_TYPE_APPLICATION_DATA);
                records.push(buildTlsRecord(CONTENT_TYPE_APPLICATION_DATA, encrypted));
            }
            await writer.write(records.length === 1 ? records[0] : concatBytes(...records));
        } finally {
            writer.releaseLock();
        }
    }

    async read() {
        while (true) {
            let record;
            while ((record = this.recordParser.next())) {
                if (record.type === CONTENT_TYPE_ALERT) {
                    if (record.fragment[1] === ALERT_CLOSE_NOTIFY) return null;
                    throw new Error(`TLS Alert: ${record.fragment[1]}`);
                }
                if (record.type !== CONTENT_TYPE_APPLICATION_DATA) continue;
                if (!this.isTls13) return this.decryptTls12(record.fragment, CONTENT_TYPE_APPLICATION_DATA);
                const { data, type } = await this.decryptTls13(record.fragment);
                if (type === CONTENT_TYPE_APPLICATION_DATA) return data;
                if (type === CONTENT_TYPE_ALERT) {
                    if (data[1] === ALERT_CLOSE_NOTIFY) return null;
                    throw new Error(`TLS Alert: ${data[1]}`);
                }
                if (type !== CONTENT_TYPE_HANDSHAKE) continue;
                this.handshakeParser.feed(data);
                let message;
                while ((message = this.handshakeParser.next())) {
                    if (message.type !== HANDSHAKE_TYPE_NEW_SESSION_TICKET && message.type === HANDSHAKE_TYPE_KEY_UPDATE) {
                        throw new Error("TLS 1.3 KeyUpdate is not supported by TLSClientMini");
                    }
                }
            }
            const reader = this.socket.readable.getReader();
            try {
                const { value, done } = await this.readChunk(reader);
                if (done) return null;
                this.recordParser.feed(value);
            } finally {
                reader.releaseLock();
            }
        }
    }

    close() {
        this.socket.close();
    }
}

/* ============================================================================
 * 13. Entrada principal: rutas
 * ========================================================================== */

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const pathname = url.pathname;
        const host = url.hostname;
        const ua = requestUa(request);
        const method = request.method.toUpperCase();

        try {
            if (pathname === "/version") {
                if (method !== "GET") return json({ ok: false, error: "Usa GET" }, 405);
                return new Response(JSON.stringify({ Version: Version + "." + Number(String(Build).replace(/\D+/g, '')) }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
            }

            /* ---- Suscripción: sin login, pero con token ---- */
            if (pathname === "/sub") {
                if (method !== "GET" && method !== "HEAD") return subNotFound();
                return await handleSub(env, url, ua, isIpv6Request(request));
            }

            /* ---- Estadísticas públicas: sin login y sin KV (antes que el bloque /api) ---- */
            if (pathname === "/stats" || pathname === "/api/stats") {
                if (method !== "GET" && method !== "HEAD") return text("Usa GET", 405);
                return await handleStats(env, method, ua);
            }

            /* ---- Página de login ---- */
            if (pathname === "/" || pathname === "/index.html") {
                if (method !== "GET" && method !== "HEAD") return text("Usa GET", 405);
                // con sesión válida se entra directo al panel
                if (env && env.ADMIN && await requireAuth(request, env, host, ua)) {
                    return new Response(null, { status: 302, headers: LOGIN_REDIRECT_HEADERS });
                }
                const base = rawBase(env);
                // no-store: la respuesta depende de la sesión
                try {
                    const r = await fetch(`${base}/login.html`, { cf: { cacheEverything: true, cacheTtl: 300 } });
                    if (r.ok) {
                        const body = await r.text();
                        return new Response(method === "HEAD" ? null : body, {
                            status: 200,
                            headers: HTML_HEADERS,
                        });
                    }
                } catch { /* si el panel no carga, página integrada de reserva */ }
                const fallback = fallbackLoginHtml();
                return new Response(method === "HEAD" ? null : fallback, { status: 200, headers: HTML_HEADERS });
            }

            /* ---- /admin: primero autenticar, luego redirigir a /admin/ ---- */
            if (pathname === "/admin" || pathname.startsWith("/admin/")) {
                if (!env || !env.ADMIN) return text("ADMIN no está configurado", 503);
                if (!await requireAuth(request, env, host, ua)) {
                    const accept = request.headers.get("accept") || "";
                    if (accept.includes("text/html")) {
                        return new Response(null, { status: 302, headers: { location: "/" } });
                    }
                    return text("No autorizado", 401);
                }
                if (pathname === "/admin") {
                    return new Response(null, { status: 301, headers: { location: "/admin/" } });
                }
                return await serveAdminAsset(env, url);
            }

            /* ---- /api: todo con autenticación ---- */
            if (pathname === "/api" || pathname.startsWith("/api/")) {
                if (!env || !env.ADMIN) return json({ ok: false, error: "ADMIN no está configurado" }, 503);
                if (!env.KV) return json({ ok: false, error: "El espacio de nombres KV no está vinculado" }, 500);

                if (pathname === "/api/login") {
                    return await handleLogin(request, env, host, ua);
                }

                if (!await requireAuth(request, env, host, ua)) {
                    return json({ ok: false, error: "No autorizado" }, 401);
                }

                if (pathname === "/api/logout") {
                    if (method !== "POST") return json({ ok: false, error: "Usa POST" }, 405);
                    return handleLogout();
                }
                if (pathname === "/api/status") {
                    if (method !== "GET") return json({ ok: false, error: "Usa GET" }, 405);
                    return await handleStatus(env, url, host, ua);
                }
                if (pathname === "/api/subtoken") {
                    if (method !== "GET") return json({ ok: false, error: "Usa GET" }, 405);
                    return await handleSubToken(env, url, host, ua);
                }
                if (pathname === "/api/subtoken/reset") {
                    if (method !== "POST") return json({ ok: false, error: "Usa POST" }, 405);
                    return await handleSubTokenReset(env, url, host, ua);
                }
                if (pathname === "/api/reg") {
                    if (method !== "POST") return json({ ok: false, error: "Usa POST" }, 405);
                    return await handleReg(env, request);
                }
                if (pathname === "/api/keys") {
                    if (method !== "GET") return json({ ok: false, error: "Usa GET" }, 405);
                    return await handleKeys(env);
                }
                if (pathname === "/api/check") {
                    if (method !== "POST") return json({ ok: false, error: "Usa POST" }, 405);
                    return await handleChainCheck(env, request);
                }
                if (pathname === "/api/chain") {
                    if (method === "GET") return await handleChainList(env);
                    if (method === "POST") return await handleChainAdd(env, request);
                    if (method === "PATCH") return await handleChainReorder(env, request);
                    if (method === "DELETE") return await handleChainDelete(env, url);
                    return json({ ok: false, error: "Usa GET / POST / PATCH / DELETE" }, 405);
                }
                return json({ ok: false, error: "Ruta de API desconocida" }, 404);
            }

            /* ---- Resto: 404 ---- */
            return text("Not Found", 404);
        } catch (e) {
            if (e && e.code === "RATE_LIMITED") {
                return json({ ok: false, error: errText(e) }, 429);
            }
            return json({ ok: false, error: `Error interno: ${errText(e)}` }, 500);
        }
    },
};

import { connect } from "cloudflare:sockets";

// Exports para las pruebas locales; no forman parte de las rutas.
export {
    md5,
    buildMihomoSubscription,
    renderMihomoConfig,
    safeEqual,
    buildShadowrocketSubscription,
    buildShadowrocketLink,
    GetAmneziaWG,
    GetMASQUEH3,
    GetMASQUEH2,
    parseEndpoint,
    clearKvCache,
    clearLoginFailures,
    parseChainProxyFields,
    parseChainAddPayload,
    normalizeChainNode,
    chainNameShapeConflict,
    chainNameConflictReason,
    nextChainNodeName,
    findDuplicateChainNode,
    chainProxyKey,
    renderChainProxy,
    renderLandingProxies,
    normalizeProxyBlock,
    issueChainVerifyToken,
    verifyChainVerifyToken,
};
