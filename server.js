// GAMESET server — o'yin + xonalar + akkaunt + CL/Premium/baraban/buyurtma/admin
const http = require("http");
const fs = require("fs");
const path = require("path");
const nodeCrypto = require("crypto");
const { WebSocketServer } = require("ws");

const SB_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SB_KEY = process.env.SUPABASE_KEY || "";
const HAS_DB = !!(SB_URL && SB_KEY);

const PORT = process.env.PORT || 3000;
const MAX_PER_ROOM = 20;
const INDEX = path.join(__dirname, "index.html");

const rooms = new Map(); // xona kodi -> Set(ws)
let nextId = 1;


// ---------- Baza (Supabase) ----------
async function sb(pathq, opts = {}) {
  const r = await fetch(SB_URL + "/rest/v1/" + pathq, {
    ...opts,
    headers: { apikey: SB_KEY, ...(SB_KEY.startsWith("eyJ") ? { Authorization: "Bearer " + SB_KEY } : {}), "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  const txt = await r.text();
  if (!r.ok) throw new Error("db " + r.status + " " + txt.slice(0, 200));
  return txt ? JSON.parse(txt) : null;
}
const enc = encodeURIComponent;
const sha = (x) => nodeCrypto.createHash("sha256").update(String(x)).digest("hex");
const TOP_FIELDS = new Set(["best", "count", "rb", "best2", "count2"]);

function readRaw(req, max = 20000) {
  return new Promise((resolve, reject) => {
    let n = 0, chunks = [];
    req.on("data", (c) => { n += c.length; if (n > max) { reject(new Error("katta")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks).toString()));
    req.on("error", reject);
  });
}
function readJson(req, max = 400000) {
  return new Promise((resolve, reject) => {
    let n = 0, chunks = [];
    req.on("data", (c) => { n += c.length; if (n > max) { reject(new Error("katta")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || "{}")); } catch (e) { reject(new Error("json")); } });
    req.on("error", reject);
  });
}

// o'yinchi ma'lumotini tozalash: raqamli maydonlar haqiqiy raqam bo'lishi shart
function cleanDoc(d) {
  if (!d || typeof d !== "object" || Array.isArray(d)) throw new Error("data");
  const ALLOW = ["name","g","best","last","count","lv","xp","rb","tr","trTot","pets","ep","eq","eggs","auto","e3f","spk","spa","tails","tail","maxCp","rs","upd","w2","best2","count2"];
  const o = {};
  for (const k of ALLOW) if (k in d) o[k] = d[k];
  for (const k of ["best", "count", "rb", "best2", "count2"]) {
    if (k in o && !(typeof o[k] === "number" && Number.isFinite(o[k]) && o[k] >= 0 && o[k] < 1e12)) delete o[k];
  }
  if ("w2" in o) {
    const w = o.w2, num = (v) => (typeof v === "number" && Number.isFinite(v) && v >= 0 && v < 1e12 ? v : 0);
    const nums = (x) => { const r = {}; if (x && typeof x === "object" && !Array.isArray(x)) for (const k of Object.keys(x).slice(0, 80)) { const t = x[k]; if (typeof t === "number" && Number.isFinite(t) && t >= 0 && t < 1e12) r[k] = t; } return r; };
    if (w && typeof w === "object" && !Array.isArray(w)) o.w2 = { best: num(w.best), last: num(w.last), count: num(w.count), maxCp: num(w.maxCp), rs: w.rs && typeof w.rs === "object" ? w.rs : null, tr: num(w.tr), trTot: num(w.trTot), pets: nums(w.pets), eggs: nums(w.eggs), eq: Array.isArray(w.eq) ? w.eq.slice(0, 3).map((q) => String(q || "").slice(0, 20)) : ["", "", ""] };
    else delete o.w2;
  }
  if (typeof o.name === "string") o.name = o.name.slice(0, 16);
  if (JSON.stringify(o).length > 20000) throw new Error("katta");
  return o;
}

const same = (x, y) => { const p = Buffer.from(String(x || "")), q = Buffer.from(String(y || "")); return p.length === q.length && nodeCrypto.timingSafeEqual(p, q); };

async function checkAuth(uid, secret) {
  if (!/^u[a-f0-9]{16}$/.test(uid) || !/^[a-f0-9]{32}$/.test(secret)) return false;
  const h = sha(secret);
  const rows = await sb("docs?collection=eq.auth&id=eq." + enc(uid) + "&select=data");
  if (rows.length === 0) {
    await sb("docs?on_conflict=collection,id", {
      method: "POST",
      headers: { Prefer: "resolution=ignore-duplicates" },
      body: JSON.stringify({ collection: "auth", id: uid, data: { h } }),
    });
    const again = await sb("docs?collection=eq.auth&id=eq." + enc(uid) + "&select=data");
    return again.length === 1 && same(again[0].data.h, h);
  }
  const d = rows[0].data || {};
  return same(d.h, h) || (Array.isArray(d.hs) && d.hs.some((x) => same(x, h)));
}

// ---------- login: nom + parol (parol scrypt bilan xeshlanadi, ochiq saqlanmaydi) ----------
const scrypt = (pw, salt) => new Promise((res, rej) => nodeCrypto.scrypt(pw, salt, 32, (e, k) => (e ? rej(e) : res(k))));
const tries = new Map(); // kalit -> [vaqtlar]
function blocked(key, max) {
  const now = Date.now();
  const a = (tries.get(key) || []).filter((t) => now - t < 600000);
  tries.set(key, a);
  return a.length >= max;
}
const addTry = (key) => tries.set(key, [...(tries.get(key) || []), Date.now()]);
const UCACHE_COLS = new Set(["users", "uset", "aur", "pass", "pass_fs", "jp", "rank"]); // uInfo() keshiga kiradigan hujjatlar (id = uid)
const putDoc = (collection, id, data, prefer) => {
  const p = sb("docs?on_conflict=collection,id", {
    method: "POST",
    headers: { Prefer: prefer || "resolution=merge-duplicates" },
    body: JSON.stringify({ collection, id, data, updated_at: new Date().toISOString() }),
  });
  if (!UCACHE_COLS.has(collection)) return p; // boshqa kolleksiyalar: avvalgidek
  // muvaffaqiyat, xato va noaniq natijada (yozuv bo'ldi, javob yo'qoldi) ham kesh tozalanadi; xato chaqiruvchiga o'zgarishsiz uzatiladi
  return p.finally(() => ucacheDrop(id));
};
const getDoc = async (collection, id) => {
  const r = await sb("docs?collection=eq." + collection + "&id=eq." + enc(id) + "&select=data");
  return r[0] ? r[0].data : null;
};

async function register(body) {
  const uid = String(body.uid || "");
  if (!(await checkAuth(uid, String(body.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  const un = String(body.username || ""), pw = String(body.password || "");
  if (!/^[A-Za-z0-9_]{3,16}$/.test(un)) return [400, { error: "Nom 3-16 ta lotin harf, raqam yoki _ bo'lsin" }];
  if (pw.length < 6 || pw.length > 64) return [400, { error: "Parol 6-64 belgi bo'lsin" }];
  if (await getDoc("uname", uid)) return [409, { error: "Bu akkaunt allaqachon ro'yxatdan o'tgan" }];
  const salt = nodeCrypto.randomBytes(16).toString("hex");
  const ph = (await scrypt(pw, salt)).toString("hex");
  await putDoc("login", un.toLowerCase(), { uid, salt, ph }, "resolution=ignore-duplicates");
  const mine = await getDoc("login", un.toLowerCase());
  if (!mine || mine.uid !== uid || mine.ph !== ph) return [409, { error: "Bu nom band, boshqasini tanlang" }];
  await putDoc("uname", uid, { un });
  return [200, { ok: true }];
}

async function login(body, ip) {
  const un = String(body.username || "").toLowerCase(), pw = String(body.password || "");
  if (!/^[a-z0-9_]{3,16}$/.test(un) || pw.length < 1 || pw.length > 64) return [403, { error: "Nom yoki parol noto'g'ri" }];
  const k1 = "u|" + un + "|" + ip, k2 = "i|" + ip;
  if (blocked(k1, 6) || blocked(k2, 30)) return [429, { error: "Juda ko'p urinish. 10 daqiqadan keyin qayta urinib ko'ring" }];
  const rec = await getDoc("login", un);
  const salt = rec ? rec.salt : "00".repeat(16);
  const ph = (await scrypt(pw, salt)).toString("hex");
  if (!rec || !same(rec.ph, ph)) { addTry(k1); addTry(k2); return [403, { error: "Nom yoki parol noto'g'ri" }]; }
  tries.delete(k1);
  if (BANS.has(rec.uid)) return [403, { error: "Akkauntingiz bloklangan", banned: true }];
  const secret = nodeCrypto.randomBytes(16).toString("hex"); // shu qurilma uchun yangi kalit
  const cur = (await getDoc("auth", rec.uid)) || {};
  const hs = [...(Array.isArray(cur.hs) ? cur.hs : []), sha(secret)].slice(-5);
  await putDoc("auth", rec.uid, { h: cur.h || "", hs });
  return [200, { uid: rec.uid, secret }];
}


// ---------- 3-qadam: CL, Premium, baraban, buyurtmalar, admin (hamma qoida SERVERDA tekshiriladi) ----------
const ADMIN_USER = (process.env.ADMIN_USER || "jahongir").toLowerCase(); // shu nom bilan ro'yxatdan o'tgan akkaunt = admin
const ADMIN_NICK = process.env.ADMIN_NICK || "JAHONGIR";
const PACKS = [[40, 5000], [80, 10000], [200, 25000], [400, 50000], [800, 95000], [1500, 175000], [3000, 340000], [5000, 550000], [8000, 860000], [12000, 1250000]]; // [CL, so'm]
const PLANS = { m1: [1, 40000], m3: [3, 100000], y1: [12, 350000] }; // [oy, so'm]
const DAY = 864e5;
const WHEEL_CD = 36e5; // baraban har 1 soatda ochiladi
const DB_COLS = new Set(["config", "users", "ledger", "orders", "omsgs", "wheel", "wlog", "alog"]);
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const ORDER_ST = new Set(["new", "awaiting", "receipt", "confirmed", "rejected"]);

let chain = Promise.resolve(); // yozuvlar ketma-ket bajariladi (balans bo'yicha poyga bo'lmasin)
const serial = (fn) => { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; };

let adminCache = { t: 0, uid: "" };
async function adminUid() {
  if (Date.now() - adminCache.t < 20000) return adminCache.uid;
  const rec = await getDoc("login", ADMIN_USER);
  adminCache = { t: Date.now(), uid: rec ? String(rec.uid) : "" };
  return adminCache.uid;
}

// Vaqtincha adminlar (CREATOR beradi): ban bera olmaydi, admin tayinlay olmaydi
const STAFFC = new Map();
async function isStaff(uid) {
  if (!uid) return false;
  if ((await adminUid()) === uid) return true;
  const c = STAFFC.get(uid);
  if (c && Date.now() - c.t < 10000) return c.ok;
  const r = await getDoc("staff", uid);
  const ok = !!(r && +r.until > Date.now());
  STAFFC.set(uid, { t: Date.now(), ok });
  return ok;
}
async function rowsBy(col, field, val, limit) {
  const r = await sb("docs?collection=eq." + col + "&data->>" + field + "=eq." + enc(val) + "&select=id,data&limit=" + limit);
  return r.map((x) => ({ id: x.id, data: x.data }));
}
const calcBal = (rows) => { let cl = 0; for (const r of rows) if (r.cur === "cl") cl += (r.type === "grant" ? 1 : -1) * (+r.amt || 0); return Math.max(0, Math.round(cl)); };
const int = (v, a, b) => Number.isInteger(v) && v >= a && v <= b;
const str = (v, n) => String(v == null ? "" : v).slice(0, n);
const bad = (m) => [400, { error: m || "noto'g'ri so'rov" }];

async function configData() {
  const c = (await getDoc("config", "app")) || {};
  return { ...c, adminUid: await adminUid(), adminNick: c.adminNick || ADMIN_NICK, firstPlayerId: "100001" };
}

async function playerApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  return serial(async () => {
    const admin = (await adminUid()) === uid;
    const cfg = (await getDoc("config", "app")) || {};
    const u = (await getDoc("users", uid)) || {};
    const nick = u.nl && u.nick ? str(u.nick, 16) : str(b.nick || "Player", 16), g = str(b.g, 8);
    let playerId = String(u.playerId || "");
    let next = Math.max(100002, Number(cfg.nextId) || 100002); // faqat raqamli ID: admin 100001, qolganlar 100002 dan
    if (admin) playerId = "100001";
    else if (u.idVersion !== 3 || !/^\d{6,9}$/.test(playerId) || playerId === "100001") { playerId = String(next); next++; }
    const old = Array.isArray(u.old) ? u.old.slice(0, 8) : [];
    if (u.nick && u.nick !== nick && !old.includes(u.nick)) old.unshift(u.nick);
    await putDoc("config", "app", { ...cfg, nextId: next, firstPlayerId: "100001", updatedAt: Date.now() });
    await putDoc("users", uid, { nick, g, playerId, idVersion: 3, role: admin ? "admin" : "player", old: old.slice(0, 8), upd: Date.now(), nl: u.nl ? 1 : 0 });
    return [200, { adminUid: await adminUid(), adminNick: cfg.adminNick || ADMIN_NICK, playerId, firstPlayerId: "100001", nick }];
  });
}

async function dbApi(b) {
  const col = String(b.collection || ""), op = String(b.op || "");
  if (!DB_COLS.has(col)) return [403, { error: "ruxsat yo'q" }];
  const id = b.id == null ? "" : String(b.id);
  if (op === "get" && col === "config" && id === "app") return [200, { data: await configData() }];
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  const creator = uid !== "" && (await adminUid()) === uid;
  const admin = creator || (await isStaff(uid));
  if (op !== "get" && op !== "query" && blocked("db|" + uid, 400)) return [429, { error: "juda ko'p so'rov" }];

  if (op === "get") {
    if (!ID_RE.test(id)) return bad("id");
    const d = await getDoc(col, id);
    if (!d) return [200, { data: null }];
    const own = col === "config" ? false : col === "users" || col === "wheel" ? id === uid : d.uid === uid;
    if (col === "omsgs" || col === "wlog" || col === "alog") { if (!admin) return [403, { error: "ruxsat yo'q" }]; }
    else if (!admin && !own) return [403, { error: "ruxsat yo'q" }];
    return [200, { data: d }];
  }

  if (op === "query") {
    const lim = Math.max(1, Math.min(1000, parseInt(b.limit) || 100));
    const w = Array.isArray(b.where) ? b.where.filter((x) => Array.isArray(x) && x[1] === "==") : [];
    if (w.length) {
      const [f, , v] = w[0];
      if (f === "uid" && ["ledger", "orders", "wheel"].includes(col)) {
        if (!admin && String(v) !== uid) return [403, { error: "ruxsat yo'q" }];
        return [200, { rows: await rowsBy(col, "uid", String(v), lim) }];
      }
      if (f === "playerId" && col === "users") {
        if (!admin) return [403, { error: "ruxsat yo'q" }];
        if (!/^\d{6,9}$/.test(String(v))) return bad("ID");
        return [200, { rows: await rowsBy("users", "playerId", String(v), 5) }];
      }
      if (f === "oid" && col === "omsgs") {
        const o = await getDoc("orders", String(v));
        if (!o || (!admin && o.uid !== uid)) return [403, { error: "ruxsat yo'q" }];
        return [200, { rows: await rowsBy("omsgs", "oid", String(v), lim) }];
      }
      return bad("filtr");
    }
    if (!admin) return [403, { error: "ruxsat yo'q" }];
    const r = await sb("docs?collection=eq." + col + "&select=id,data&order=updated_at.desc&limit=" + Math.min(lim, 500));
    return [200, { rows: r.map((x) => ({ id: x.id, data: x.data })) }];
  }

  if (op !== "set" && op !== "update") return bad("op");
  if (!ID_RE.test(id)) return bad("id");
  const d = b.data;
  if (!d || typeof d !== "object" || Array.isArray(d) || JSON.stringify(d).length > 320000) return bad("data");

  return serial(async () => {
    const cur = await getDoc(col, id);
    const now = Date.now();

    if (col === "config") {
      if (!creator || op !== "update" || typeof d.adminNick !== "string" || !d.adminNick.trim()) return [403, { error: "ruxsat yo'q" }];
      await putDoc("config", "app", { ...(cur || {}), adminNick: str(d.adminNick.trim(), 16), updatedAt: now });
      return [200, { ok: true }];
    }
    if (col === "users") return [403, { error: "ruxsat yo'q" }];

    if (col === "ledger") {
      if (op !== "set") return [403, { error: "ruxsat yo'q" }];
      if (cur) return [200, { ok: true, dup: true }]; // bir xil id ikki marta yozilmaydi
      if (d.type === "spend") {
        if (d.uid !== uid || d.cur !== "cl" || !int(d.amt, 0, 1e6)) return bad("ledger");
        const bal = calcBal((await rowsBy("ledger", "uid", uid, 1000)).map((r) => r.data));
        if (bal < d.amt) return [409, { error: "CL yetarli emas" }];
        await putDoc("ledger", id, { uid, type: "spend", cur: "cl", amt: d.amt, ref: str(d.ref, 60), by: uid, t: now });
        return [200, { ok: true }];
      }
      if (d.type === "grant") {
        if (!admin) return [403, { error: "ruxsat yo'q" }];
        if (!ID_RE.test(String(d.uid || ""))) return bad("uid");
        const row = { uid: String(d.uid), type: "grant", by: await adminUid(), sub: uid, ref: str(d.ref, 60), t: now };
        if (d.cur === "cl" && int(d.amt, 1, 1e6)) { row.cur = "cl"; row.amt = d.amt; }
        else if (d.cur === "prem" && int(d.months, 1, 24)) { row.cur = "prem"; row.months = d.months; }
        else return bad("grant");
        await putDoc("ledger", id, row);
        return [200, { ok: true }];
      }
      return bad("ledger");
    }

    if (col === "orders") {
      if (op === "set") {
        if (cur || d.uid !== uid) return [403, { error: "ruxsat yo'q" }];
        return [410, { error: "Buyurtma bo'limi o'chirilgan: to'lov avtomatik (Muzpin orqali)" }];
      }
      if (!cur) return [404, { error: "topilmadi" }];
      const keys = Object.keys(d);
      if (admin) {
        if (!keys.every((k) => ["status", "upd", "cBy", "cAt"].includes(k)) || (d.status !== undefined && !ORDER_ST.has(d.status))) return bad("order");
        if (cur.kind === "wallet" && d.status === "confirmed") return bad("hamyon buyurtmasi faqat hamyon API orqali tasdiqlanadi");
        const nx = { ...cur }; if (d.status) nx.status = d.status; nx.upd = now;
        if (d.status === "confirmed") { nx.cBy = uid; nx.cAt = now; }
        await putDoc("orders", id, nx);
        return [200, { ok: true }];
      }
      if (cur.uid !== uid || !keys.every((k) => ["status", "upd"].includes(k)) || !((d.status === "receipt" && ["new", "awaiting", "receipt"].includes(cur.status)) || (d.status === "awaiting" && cur.status === "new"))) return [403, { error: "ruxsat yo'q" }];
      await putDoc("orders", id, { ...cur, status: d.status, upd: now });
      return [200, { ok: true }];
    }

    if (col === "omsgs") {
      if (op !== "set" || cur) return [403, { error: "ruxsat yo'q" }];
      const o = await getDoc("orders", String(d.oid || ""));
      if (!o || (!admin && o.uid !== uid)) return [403, { error: "ruxsat yo'q" }];
      const from = admin ? (d.from === "s" ? "s" : "a") : d.from === "s" ? "s" : "u";
      const img = typeof d.img === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(d.img) && d.img.length <= 300000 ? d.img : "";
      await putDoc("omsgs", id, { oid: String(d.oid), from, fromUid: uid, text: str(d.text, 2000), img, t: now });
      return [200, { ok: true }];
    }

    if (col === "wheel") {
      return [410, { error: "Tez orada" }];
      if (id !== uid) return [403, { error: "ruxsat yo'q" }];
      if (op === "set") {
        if (cur && cur.last && now - cur.last < WHEEL_CD) return [409, { error: "baraban hali tayyor emas" }];
        await putDoc("wheel", uid, { last: now, prize: str(d.prize, 20), pend: 1, n: ((cur && +cur.n) || 0) + 1, nick: str(d.nick, 16), carpetUntil: (cur && cur.carpetUntil) || 0, carpetReady: !!(cur && cur.carpetReady) });
        return [200, { ok: true }];
      }
      if (!cur) return [404, { error: "topilmadi" }];
      const nx = { ...cur };
      for (const k of Object.keys(d)) {
        if (k === "pend") { if (d.pend !== 0 || !cur.pend) return [409, { error: "sovrin allaqachon olingan" }]; nx.pend = 0; }
        else if (k === "claimedAt") nx.claimedAt = now;
        else if (k === "carpetReady") nx.carpetReady = !!d.carpetReady;
        else if (k === "carpetUntil") { if (!(typeof d.carpetUntil === "number" && d.carpetUntil >= 0 && d.carpetUntil <= now + 120000)) return bad("carpet"); nx.carpetUntil = d.carpetUntil; }
        else return bad("maydon");
      }
      await putDoc("wheel", uid, nx);
      return [200, { ok: true }];
    }

    if (col === "wlog") {
      if (op !== "set" || cur || d.uid !== uid) return [403, { error: "ruxsat yo'q" }];
      await putDoc("wlog", id, { uid, nick: str(d.nick, 16), prize: str(d.prize, 20), t: now });
      return [200, { ok: true }];
    }
    if (col === "alog") {
      if (!admin || op !== "set" || cur) return [403, { error: "ruxsat yo'q" }];
      await putDoc("alog", id, { t: now, by: uid, byNick: str(d.byNick, 16), act: str(d.act, 30), to: str(d.to, 40), toNick: str(d.toNick, 16), detail: str(d.detail, 200) });
      return [200, { ok: true }];
    }
    return [403, { error: "ruxsat yo'q" }];
  });
}


// ---------- SOCIAL: do'stlar, shaxsiy chat, online ----------
const UID_RE = /^u[a-f0-9]{16}$/;
const getF = async (uid) => { const d = (await getDoc("friends", uid)) || {}; return { f: d.f || [], in: d.in || [], out: d.out || [] }; };
const putF = (uid, d) => putDoc("friends", uid, d);
async function profiles(uids) {
  uids = [...new Set(uids)].filter((x) => UID_RE.test(x));
  const out = {};
  if (!uids.length) return out;
  const list = "(" + uids.join(",") + ")";
  const [us, ns] = await Promise.all([
    sb("docs?collection=eq.users&id=in." + list + "&select=id,data"),
    sb("docs?collection=eq.uname&id=in." + list + "&select=id,data"),
  ]);
  for (const id of uids) out[id] = { uid: id, un: "", nick: "", g: "boy" };
  for (const r of ns) out[r.id].un = str(r.data && r.data.un, 16);
  for (const r of us) { out[r.id].nick = str(r.data && r.data.nick, 16); out[r.id].g = str(r.data && r.data.g, 8) || "boy"; }
  for (const id of uids) if (!out[id].nick) out[id].nick = out[id].un || "Player";
  const tiers = await passTiers(uids);
  for (const id of uids) out[id].pp = tiers[id] > 0 ? 1 : 0;
  return out;
}

async function social(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || "");
  const to = String(b.to || "");
  const needTo = ["add", "accept", "decline", "remove", "send"].includes(op);
  if (needTo && (!UID_RE.test(to) || to === uid)) return bad("foydalanuvchi");
  if ((op === "add" || op === "send") && blocked("so|" + uid, 150)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];

  if (op === "sync") {
    const now = Date.now();
    await putDoc("pres", uid, { t: now });
    const F = await getF(uid);
    const [pres, recent, msgs] = await Promise.all([
      F.f.length ? sb("docs?collection=eq.pres&id=in.(" + F.f.join(",") + ")&select=id,data") : [],
      sb("docs?collection=eq.pres&order=updated_at.desc&limit=30&select=id,data"),
      sb("docs?collection=eq.dm&or=(data->>a.eq." + uid + ",data->>b.eq." + uid + ")&order=updated_at.desc&limit=200&select=id,data"),
    ]);
    const live = (r) => now - (+(r.data && r.data.t) || 0) < 45000;
    const onSet = new Set(pres.filter(live).map((r) => r.id));
    const onlineIds = recent.filter(live).map((r) => r.id).filter((id) => id !== uid).slice(0, 20);
    const prof = await profiles([...F.f, ...F.in, ...onlineIds]);
    return [200, {
      friends: F.f.map((id) => ({ ...prof[id], on: onSet.has(id), ls: (() => { const r = pres.find((x) => x.id === id); return +(r && r.data && r.data.t) || 0; })() })),
      req: F.in.map((id) => prof[id]),
      out: F.out,
      online: onlineIds.map((id) => ({ ...prof[id], on: true, fr: F.f.includes(id) })),
      msgs: msgs.map((r) => ({ id: r.id, ...r.data })).sort((x, y) => x.t - y.t),
    }];
  }

  if (op === "search") {
    const q = String(b.q || "").toLowerCase();
    if (!/^[a-z0-9_]{2,16}$/.test(q)) return bad("qidiruv");
    const rows = await sb("docs?collection=eq.login&id=like." + q + "*&select=id,data&limit=10");
    const ids = rows.map((r) => r.data && r.data.uid).filter((x) => UID_RE.test(x) && x !== uid);
    const F = await getF(uid);
    const prof = await profiles(ids);
    return [200, { users: ids.map((id) => ({ ...prof[id], st: F.f.includes(id) ? "friend" : F.out.includes(id) ? "sent" : F.in.includes(id) ? "got" : "none" })) }];
  }

  if (!needTo) return bad("op");

  return serial(async () => {
    if (!(await getDoc("uname", to))) return [404, { error: "Foydalanuvchi topilmadi" }];
    const A = await getF(uid), B = await getF(to);
    const rm = (arr, x) => arr.filter((y) => y !== x);
    const add = (arr, x) => (arr.includes(x) ? arr : [...arr, x]);
    if (op === "add") {
      if (A.f.includes(to)) return [200, { ok: true }];
      if (A.in.includes(to)) { // u allaqachon so'rov yuborgan, shu bilan do'st bo'lamiz
        A.in = rm(A.in, to); B.out = rm(B.out, uid); A.f = add(A.f, to); B.f = add(B.f, uid);
      } else {
        if (A.out.length >= 100 || B.in.length >= 100) return [409, { error: "So'rovlar limiti to'ldi" }];
        A.out = add(A.out, to); B.in = add(B.in, uid);
      }
    } else if (op === "accept") {
      if (!A.in.includes(to)) return [404, { error: "So'rov topilmadi" }];
      if (A.f.length >= 200 || B.f.length >= 200) return [409, { error: "Do'stlar limiti to'ldi" }];
      A.in = rm(A.in, to); B.out = rm(B.out, uid); A.f = add(A.f, to); B.f = add(B.f, uid);
    } else if (op === "decline") {
      A.in = rm(A.in, to); B.out = rm(B.out, uid);
    } else if (op === "remove") {
      A.f = rm(A.f, to); B.f = rm(B.f, uid);
    } else if (op === "send") {
      if (!A.f.includes(to)) return [403, { error: "Faqat do'stlarga yozish mumkin" }];
      const text = str(b.text, 500).trim();
      if (!text) return bad("xabar bo'sh");
      addTry("so|" + uid);
      const now = Date.now();
      const id = "m" + now + nodeCrypto.randomBytes(3).toString("hex");
      await putDoc("dm", id, { a: uid, b: to, pair: [uid, to].sort().join("_"), text, t: now });
      return [200, { ok: true }];
    }
    await putF(uid, A); await putF(to, B);
    return [200, { ok: true }];
  });
}


// ---------- foydalanuvchi o'yinlari: e'lon qilish / ro'yxat / o'ynash / o'chirish ----------
// E'lon qilish: faqat Premium faol akkauntlar (ledger'dagi admin bergan Premium), admin yoki CREATORS ro'yxatidagilar
const CREATORS = (process.env.CREATORS || "jahongir,johongir").toLowerCase().split(",").map((x) => x.trim()).filter(Boolean);
const gameKinds = new Set(["Parkour", "Yig'ish", "Poyga", "Boshqa"]);
const pubTimes = new Map();
const addMonths = (t, m) => { const d = new Date(t); d.setMonth(d.getMonth() + m); return d.getTime(); };
async function isPremium(uid) {
  const admin = await adminUid();
  const rows = (await rowsBy("ledger", "uid", uid, 1000)).map((r) => r.data).filter((r) => r.type === "grant" && r.cur === "prem" && admin && r.by === admin).sort((a, b) => (a.t || 0) - (b.t || 0));
  let pe = 0;
  for (const r of rows) pe = addMonths(Math.max(pe, r.t || 0), +r.months || 0);
  return pe > Date.now();
}
async function publishGame(body) {
  const uid = String(body.uid || "");
  if (!(await checkAuth(uid, String(body.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  const un = await getDoc("uname", uid);
  if (!un) return [403, { error: "Avval akkaunt yarating" }];
  const okUser = CREATORS.includes(String(un.un).toLowerCase()) || (await adminUid()) === uid || (await isPremium(uid));
  if (!okUser) return [403, { error: "O'yin e'lon qilish faqat Premium a'zolar uchun" }];
  const g = body.game || {};
  const name = String(g.n || "").trim().slice(0, 30);
  const html = String(g.html || "");
  const img = String(g.img || "");
  if (name.length < 2) return [400, { error: "O'yin nomi kamida 2 belgi bo'lsin" }];
  if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(img) || img.length > 60000) return [400, { error: "Rasm noto'g'ri yoki juda katta" }];
  if (html.length < 50 || html.length > 450000) return [400, { error: "O'yin fayli 450 KB dan kichik bo'lishi kerak" }];
  const kind = gameKinds.has(g.c) ? g.c : "Boshqa";
  const now = Date.now();
  const arr = (pubTimes.get(uid) || []).filter((t) => now - t < 600000);
  if (arr.length >= 5) return [429, { error: "Juda tez-tez e'lon qilyapsiz, biroz kuting" }];
  const mine = (await sb("docs?collection=eq.games&select=id,data&limit=3000")).filter((r) => r.data && r.data.uid === uid);
  if (mine.length >= 20) return [400, { error: "Eng ko'pi bilan 20 ta o'yin e'lon qilish mumkin" }];
  pubTimes.set(uid, [...arr, now]);
  const id = nodeCrypto.randomBytes(5).toString("hex");
  await putDoc("gamehtml", id, { html });
  await putDoc("games", id, { n: name, c: kind, by: un.un, uid, img, at: now });
  return [200, { ok: true, id }];
}
async function gamesList() {
  const rows = (await sb("docs?collection=eq.games&select=id,data&limit=3000")).filter((r) => r.data && r.data.n);
  rows.sort((a, b) => (b.data.at || 0) - (a.data.at || 0));
  return [200, { games: rows.slice(0, 40).map((r) => ({ id: r.id, n: r.data.n, c: r.data.c, by: r.data.by, img: r.data.img, uid: r.data.uid, at: r.data.at })) }];
}
async function gameGet(body) {
  const id = String(body.id || "");
  if (!/^[a-f0-9]{10}$/.test(id)) return [400, { error: "id" }];
  const d = await getDoc("gamehtml", id);
  return d ? [200, { html: d.html }] : [404, { error: "O'yin topilmadi" }];
}
async function unpublishGame(body) {
  const uid = String(body.uid || ""), id = String(body.id || "");
  if (!(await checkAuth(uid, String(body.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!/^[a-f0-9]{10}$/.test(id)) return [400, { error: "id" }];
  const g = await getDoc("games", id);
  const admin = (await adminUid()) === uid;
  if (!g || (g.uid !== uid && !admin)) return [403, { error: "Bu sizning o'yiningiz emas" }];
  await sb("docs?collection=eq.games&id=eq." + enc(id), { method: "DELETE", headers: { Prefer: "return=minimal" } });
  await sb("docs?collection=eq.gamehtml&id=eq." + enc(id), { method: "DELETE", headers: { Prefer: "return=minimal" } });
  return [200, { ok: true }];
}


// ---------- DO'KON: server narxni tekshiradi, profil sozlamalari, CL yuborish, shikoyat ----------
const CATALOG = {"boy":0,"dgirl":0,"dboy":600,"girl":600,"evil":1600,"ice":2200,"rainbow":3000,"s_fire":549,"s_ice":549,"s_rainbow":714,"s_torn":384,"s_gset":494,"s_hood":824,"p_classic":274,"p_shorts":329,"p_bb":549,"p_rainbow":659,"p_green":714,"f_black":274,"f_white":439,"f_rainbow":604,"f_smoke":934,"f_ice":1154,"h_gojo":152,"h_pink":384,"h_trash":329,"h_half":494,"h_rainbow":549,"h_blue":824,"m_gojo":64,"m_green":384,"m_mouth":439,"m_obanai":549,"m_rainbow":604,"m_blue":879,"m_shadow":1044,"hd_phones":329,"hd_horns":604,"hd_halo":1099,"hd_crown":1539,"bk_neon":1374,"bk_fire":1924,"bk_ice":1924,"bk_rainbow":2419,"au_bolt":1759,"au_fire":2034,"au_ice":2034,"au_shadow":2254,"au_rainbow":2745,"ob_orbs":824,"ob_stars":1154,"ob_crystal":1484,"sd_cat":1044,"sd_robot":1374,"sd_dragon":2529,"ft_ice":714,"ft_fire":879,"ft_rainbow":1099,"ft_bolt":1264,"bg_dark":99,"bg_ice":352,"bg_fire":396,"bg_rainbow":633,"bg_forest":726,"bg_neon":814,"bg_crystal":1078,"bg_galaxy":1293,"em_wave":0,"em_laugh":0,"em_dance":0,"em_clap":0,"em_victory":0,"em_crazy":350,"em_cry":350,"em_salute":175,"em_shrug":175,"em_flex":300,"em_spin":450,"em_sit":550,"em_flip":650,"pe_sky":2309,"pe_hero":2969,"pe_throne":2639};
const CARPETS = { cp_1: { min: 1, price: 32 }, cp_3: { min: 3, price: 65 }, cp_5: { min: 5, price: 109 } };
const AVATARS = ["boy", "dgirl", "dboy", "girl", "evil", "ice", "rainbow"];
const EQ_PREFIX = ["s_", "p_", "f_", "h_", "m_", "hd_", "bk_", "au_", "ob_", "sd_", "ft_"];
const ledgerOf = async (uid) => (await rowsBy("ledger", "uid", uid, 5000)).map((r) => ({ id: r.id, ...r.data }));
const ownedOf = (rows) => { const o = new Set(); for (const r of rows) if (r.type === "spend" && /^av:/.test(r.ref || "")) o.add(String(r.ref).slice(3)); return o; };
const canUse = (id, owned) => CATALOG[id] !== undefined && (CATALOG[id] === 0 || owned.has(id));
async function nickOf(uid) { const u = (await getDoc("users", uid)) || {}, n = (await getDoc("uname", uid)) || {}; return str(u.nick || n.un || "Player", 16); }

const SHOP_ITEMS = { nc: { price: 119 }, at: { price: 39 } }; // Name Change Card 119 CL, Aurora Ticket 39 CL
/* ---- AURORA KOLLAB JEKPOTI (1-yanvargacha) ---- */
const AUR_END = Date.parse("2027-01-01T23:59:59+05:00");
const AUR_PRICE = { out: 500, m4: 350, em: 200 };           // Aurora token bilan sotib olish narxlari
const AUR_DUP = { out: 250, m4: 175, em: 100 };             // takror tushsa: shuncha token qaytariladi
const AUR_PR = [                                            // tushish foizlari (jami 99 ga normallanadi)
  { id: "t1", w: 50, tk: 1 }, { id: "t2", w: 27, tk: 2 }, { id: "t3", w: 4.7, tk: 3 }, { id: "t5", w: 4.3, tk: 5 },
  { id: "t10", w: 4, tk: 10 }, { id: "t12", w: 3, tk: 12 }, { id: "tl", w: 3, tk: 20 },
  { id: "em", w: 1, k: "em" }, { id: "out", w: 0.6, k: "out" }, { id: "m4", w: 1.4, k: "m4" },
];
function aurNorm(d) {
  d = d || {};
  const o = d.own || {}, e = d.eq || {};
  return { tk: d.tk | 0, own: { out: o.out ? 1 : 0, m4: o.m4 ? 1 : 0, em: o.em ? 1 : 0 }, eq: { out: e.out ? 1 : 0, m4: e.m4 ? 1 : 0 }, ap: Number.isInteger(d.ap) ? d.ap & 63 : 63, n: d.n | 0 }; // ap: kiyilgan Aurora kiyim bo'laklari (bitlar), 63 = hammasi
}
async function aurGet(uid) { return aurNorm(await getDoc("aur", uid)); }
async function aurOutOn(uid) { const a = await aurGet(uid); return a.own.out && a.eq.out && a.ap ? (a.ap === 63 ? 1 : 64 + a.ap) : 0; } // 0 = kiymagan, 1 = to'liq, 64+bitlar = qisman
/* ---- AK47 YASHIK (do'kon): ichidan 1..100 AK47 token chiqadi; katta son = past ehtimol ---- */
const CRATE_PRICE = 40;                 // 1 ta = 40 CL, 10 ta = 400 CL (istalgancha olsa bo'ladi)
const CRATE_MAX_BUY = 500;              // bir marta sotib olish chegarasi
const CRATE_MAX_OPEN = 100;             // bir marta ochish chegarasi
const AKJ_END = Date.parse("2027-01-01T23:59:59+05:00"); // AK47 UPG jekpoti 1-yanvargacha (Toshkent vaqti)
const CRATE_DROP = [                    // [token soni, vazn] (jami 100): kichik son ko'p chiqadi, 100 token juda kam
  [1, 30], [2, 22], [5, 16], [10, 11], [20, 7.5], [30, 5], [40, 3.2], [50, 2.2], [60, 1.2], [70, 0.7], [80, 0.5], [90, 0.3], [100, 0.4],
];
const itemsOut = (d) => ({ nc: (d && d.nc) | 0, at: (d && d.at) | 0, cr: (d && d.cr) | 0 });
function crateRoll() {
  const tot = CRATE_DROP.reduce((a, x) => a + x[1], 0);
  let r = (nodeCrypto.randomInt(0, 1000000) / 1000000) * tot;
  for (const [tk, w] of CRATE_DROP) { if (r < w) return tk; r -= w; }
  return CRATE_DROP[0][0];
}
async function shopApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || "");

  if (op === "cust_get") {
    const t = String(b.target || uid);
    if (!UID_RE.test(t)) return bad("foydalanuvchi");
    const c = await getDoc("cust", t);
    if (!c) return [200, { cust: null }];
    const o = { eq: c.eq || "", bg: c.bg || "", pem: c.pem || "", g: c.g || "boy", t: c.t || 0 };
    if (t === uid) o.gem = c.gem || null;
    return [200, { cust: o }];
  }

  if (op === "cust_set") {
    const rows = await ledgerOf(uid), owned = ownedOf(rows), out = {};
    const codes = String(b.eq || "").split(",").slice(0, 11);
    out.eq = EQ_PREFIX.map((pre, i) => { const id = (codes[i] || "").replace(/[^a-z0-9_]/g, ""); return id && id.startsWith(pre) && canUse(id, owned) ? id : ""; }).join(",");
    const g = String(b.g || "boy"); out.g = AVATARS.includes(g) && canUse(g, owned) ? g : "boy";
    const bg = String(b.bg || ""); out.bg = bg.startsWith("bg_") && canUse(bg, owned) ? bg : "";
    const pem = String(b.pem || ""); out.pem = pem.startsWith("pe_") && canUse(pem, owned) ? pem : "";
    const gem = Array.isArray(b.gem) ? b.gem.slice(0, 5).map((x) => String(x)) : [];
    const free = ["em_wave", "em_laugh", "em_dance", "em_clap", "em_victory"], seen = new Set();
    out.gem = [0, 1, 2, 3, 4].map((i) => { let id = gem[i]; if (!id || !id.startsWith("em_") || !canUse(id, owned) || seen.has(id)) id = free.find((f) => !seen.has(f) && !gem.includes(f)) || free.find((f) => !seen.has(f)); seen.add(id); return id; });
    out.eq = EQ_PREFIX.map(() => "").join(",");
    out.g = ["boy", "dgirl"].includes(out.g) ? out.g : "boy";
    out.bg = ""; out.pem = ""; out.gem = ["", "", "", "", ""];
    out.t = Date.now();
    await putDoc("cust", uid, out);
    const u = (await getDoc("users", uid)) || {};
    if (u.g !== out.g) await putDoc("users", uid, { ...u, g: out.g });
    return [200, { ok: true, cust: out }];
  }

  if (op === "buy") return [410, { error: "Do'kon hozircha yopiq" }];
  if (op === "buy_old") {
    const id = String(b.id || "");
    if (!/^[a-z0-9_]{2,24}$/.test(id) || CATALOG[id] === undefined) return bad("buyum topilmadi");
    if (blocked("buy|" + uid, 60)) return [429, { error: "Juda ko'p so'rov" }];
    addTry("buy|" + uid);
    return serial(async () => {
      const rows = await ledgerOf(uid), lid = "buy_" + uid + "_" + id, price = CATALOG[id];
      if (ownedOf(rows).has(id)) return [200, { ok: true, already: true, lid, price }];
      if (price === 0) return [200, { ok: true, free: true, lid, price }];
      if (calcBal(rows) < price) return [409, { error: "CL yetarli emas" }];
      await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "av:" + id, by: uid, t: Date.now() });
      return [200, { ok: true, lid, price }];
    });
  }

  if (op === "send_cl") {
    const to = String(b.to || ""), amt = Math.floor(+b.amt), key = String(b.key || "");
    if (!UID_RE.test(to) || to === uid) return bad("qabul qiluvchi noto'g'ri");
    if (!(amt >= 1 && amt <= 1000000)) return bad("miqdor noto'g'ri");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (blocked("tx|" + uid, 20)) return [429, { error: "Juda ko'p transfer, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      if (!(await getDoc("uname", to))) return [404, { error: "Qabul qiluvchi topilmadi" }];
      const sid = "xs_" + uid + "_" + key, rid2 = "xr_" + uid + "_" + key, xid = "x_" + uid + "_" + key;
      const had = await getDoc("ledger", sid);
      if (!had) {
        const rows = await ledgerOf(uid);
        if (calcBal(rows) < amt) return [409, { error: "CL yetarli emas" }];
        addTry("tx|" + uid);
        await putDoc("ledger", sid, { uid, type: "spend", cur: "cl", amt, ref: "send:" + to, by: uid, t: Date.now() });
      }
      const fn = await nickOf(uid), tn = await nickOf(to), now = Date.now();
      if (!(await getDoc("ledger", rid2))) await putDoc("ledger", rid2, { uid: to, type: "grant", cur: "cl", amt, ref: "recv:" + uid, by: "sys", sys: 1, nk: fn, t: now });
      if (!(await getDoc("xfer", xid))) await putDoc("xfer", xid, { from: uid, to, amt, fn, tn, t: now });
      return [200, { ok: true, dup: !!had }];
    });
  }

  if (op === "xfer_list") {
    const r = await sb("docs?collection=eq.xfer&or=(data->>from.eq." + uid + ",data->>to.eq." + uid + ")&order=updated_at.desc&limit=30&select=id,data");
    return [200, { list: r.map((x) => x.data).sort((p, q) => q.t - p.t) }];
  }

  if (op === "report") {
    if (blocked("rep|" + uid, 10)) return [429, { error: "Juda ko'p shikoyat" }];
    addTry("rep|" + uid);
    const id = "r" + Date.now() + nodeCrypto.randomBytes(3).toString("hex");
    await putDoc("rep", id, { from: uid, target: UID_RE.test(String(b.target || "")) ? String(b.target) : "", text: str(b.text, 120), room: str(b.room, 12), t: Date.now() });
    return [200, { ok: true }];
  }

  /* ---- DO'KON BUYUMLARI: Name Change Card (sotib olish / sovg'a qilish / ishlatish) ---- */
  if (op === "item_get") {
    const d = (await getDoc("itm", uid)) || {};
    return [200, { items: itemsOut(d) }];
  }
  if (op === "item_buy") {
    const id = String(b.id || ""), key = String(b.key || ""), it = SHOP_ITEMS[id], to = b.to ? String(b.to) : "";
    if (!it) return bad("buyum topilmadi");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (to && (!UID_RE.test(to) || to === uid)) return bad("qabul qiluvchi noto'g'ri");
    if (blocked("ib|" + uid, 40)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      if (to && !(await getDoc("uname", to))) return [404, { error: "Qabul qiluvchi topilmadi" }];
      const lid = "ib_" + uid + "_" + key, had = await getDoc("ledger", lid);
      if (!had) {
        const rows = await ledgerOf(uid);
        if (calcBal(rows) < it.price) return [409, { error: "CL yetarli emas" }];
        addTry("ib|" + uid);
        await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: it.price, ref: to ? "gift:" + id + ":" + to : "it:" + id, by: uid, t: Date.now() });
        const tgt = to || uid, cur = (await getDoc("itm", tgt)) || {};
        cur[id] = (cur[id] | 0) + 1;
        await putDoc("itm", tgt, cur);
        if (to) await putDoc("gift", "g_" + lid, { from: uid, to, id, msg: str(b.msg, 60), fn: await nickOf(uid), t: Date.now(), seen: 0 });
      }
      const mine = (await getDoc("itm", uid)) || {};
      return [200, { ok: true, dup: !!had, items: itemsOut(mine) }];
    });
  }
  /* ---- AK47 YASHIK: sotib olish va ochish ---- */
  if (op === "crate_buy") {
    const n = b.n | 0, key = String(b.key || "");
    if (n < 1 || n > CRATE_MAX_BUY) return bad("miqdor noto'g'ri (1-" + CRATE_MAX_BUY + ")");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (Date.now() > AKJ_END) return [409, { error: "AK47 UPG jekpoti yakunlandi, yashik sotilmaydi" }];
    if (blocked("cb|" + uid, 40)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      const lid = "cb_" + uid + "_" + key, had = await getDoc("ledger", lid), price = CRATE_PRICE * n;
      if (!had) {
        if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
        addTry("cb|" + uid);
        await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "crate:" + n, by: uid, t: Date.now() });
        const cur = (await getDoc("itm", uid)) || {};
        cur.cr = (cur.cr | 0) + n;
        await putDoc("itm", uid, cur);
      }
      return [200, { ok: true, dup: !!had, n, price, items: itemsOut((await getDoc("itm", uid)) || {}) }];
    });
  }
  if (op === "crate_open") {
    const n = b.n | 0, key = String(b.key || "");
    if (n < 1 || n > CRATE_MAX_OPEN) return bad("miqdor noto'g'ri (1-" + CRATE_MAX_OPEN + ")");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (blocked("co|" + uid, 60)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      const lid = "co_" + uid + "_" + key, had = await getDoc("cro", lid), cur = (await getDoc("itm", uid)) || {}, s = await akjGet(uid);
      if (had) return [200, { ok: true, dup: true, res: had.res, total: had.total, tk: s.tk, items: itemsOut(cur) }];
      if ((cur.cr | 0) < n) return [409, { error: "Yashik yetarli emas" }];
      addTry("co|" + uid);
      const res = [];
      let total = 0;
      for (let i = 0; i < n; i++) { const t = crateRoll(); res.push(t); total += t; }
      cur.cr = (cur.cr | 0) - n;
      s.tk += total;
      await putDoc("itm", uid, cur);
      await putDoc("akj", uid, s);
      await putDoc("cro", lid, { uid, res, total, t: Date.now() });
      return [200, { ok: true, res, total, tk: s.tk, items: itemsOut(cur) }];
    });
  }
  if (op === "gift_pull") {
    const r = await sb("docs?collection=eq.gift&data->>to=eq." + uid + "&data->>seen=eq.0&limit=10&select=id,data"), out = [];
    for (const x of r) { out.push({ fn: str(x.data.fn, 16), id: str(x.data.id, 12), msg: str(x.data.msg, 60), t: x.data.t || 0 }); await putDoc("gift", x.id, { ...x.data, seen: 1 }); }
    return [200, { gifts: out }];
  }
  if (op === "name_change") {
    const key = String(b.key || ""), nick = String(b.nick || "").trim();
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (nick.length < 1 || nick.length > 16 || /\s/.test(nick) || /[\u0000-\u001f\u007f]/.test(nick)) return [400, { error: "Nik 1-16 belgi bo'lsin, probelsiz (probel o'rniga ㅤ ishlating)" }];
    if (blocked("nc|" + uid, 20)) return [429, { error: "Juda ko'p urinish, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      const lid = "nc_" + uid + "_" + key, u = (await getDoc("users", uid)) || {}, cur = (await getDoc("itm", uid)) || {};
      if (await getDoc("ncl", lid)) return [200, { ok: true, dup: true, nick: str(u.nick, 16), items: itemsOut(cur) }];
      if ((cur.nc | 0) < 1) return [409, { error: "Name Change Card yo'q" }];
      addTry("nc|" + uid);
      cur.nc = (cur.nc | 0) - 1;
      await putDoc("itm", uid, cur);
      const old = Array.isArray(u.old) ? u.old.slice(0, 8) : [];
      if (u.nick && u.nick !== nick && !old.includes(u.nick)) old.unshift(u.nick);
      await putDoc("users", uid, { ...u, nick, nl: 1, old: old.slice(0, 8), upd: Date.now() });
      UCACHE.delete(uid);
      await putDoc("ncl", lid, { uid, nick, t: Date.now() });
      return [200, { ok: true, nick, items: itemsOut(cur) }];
    });
  }

  /* ---- AURORA JEKPOT ---- */
  if (op === "aur_get") {
    const a = await aurGet(uid), it = (await getDoc("itm", uid)) || {};
    return [200, { aur: a, at: it.at | 0, end: AUR_END }];
  }
  if (op === "aur_spin") {
    const n = b.n === 10 ? 10 : b.n === 1 ? 1 : 0, key = String(b.key || "");
    if (!n) return bad("miqdor noto'g'ri");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (Date.now() > AUR_END) return [409, { error: "Aurora jekpoti yakunlandi" }];
    if (blocked("as|" + uid, 60)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      const lid = "as_" + uid + "_" + key, had = await getDoc("asp", lid), it = (await getDoc("itm", uid)) || {};
      if (had) return [200, { ok: true, dup: true, res: had.res, aur: await aurGet(uid), at: it.at | 0 }];
      const cost = n === 1 ? 39 : 299, useT = (it.at | 0) >= n;
      if (!useT) { const rows = await ledgerOf(uid); if (calcBal(rows) < cost) return [409, { error: "CL yetarli emas" }]; }
      addTry("as|" + uid);
      if (useT) { it.at = (it.at | 0) - n; await putDoc("itm", uid, it); }
      else await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: cost, ref: "aur:" + n, by: uid, t: Date.now() });
      const a = await aurGet(uid), res = [], tot = AUR_PR.reduce((s, p) => s + p.w, 0);
      for (let i = 0; i < n; i++) {
        let r = (nodeCrypto.randomInt(0, 1000000) / 1000000) * tot, pick = AUR_PR[AUR_PR.length - 1];
        for (const p of AUR_PR) { if (r < p.w) { pick = p; break; } r -= p.w; }
        let tk = pick.tk | 0, dup = 0;
        if (pick.k) { if (a.own[pick.k]) { dup = 1; tk = AUR_DUP[pick.k]; } else a.own[pick.k] = 1; }
        a.tk += tk; res.push({ id: pick.id, tk, dup });
      }
      a.n += n;
      await putDoc("aur", uid, a);
      await putDoc("asp", lid, { uid, res, t: Date.now() });
      return [200, { ok: true, res, aur: a, at: it.at | 0 }];
    });
  }
  if (op === "aur_buy") {
    const k = String(b.k || ""), price = AUR_PRICE[k];
    if (!price) return bad("buyum topilmadi");
    if (Date.now() > AUR_END) return [409, { error: "Aurora jekpoti yakunlandi" }];
    return serial(async () => {
      const a = await aurGet(uid);
      if (a.own[k]) return [409, { error: "Bu buyum sizda bor" }];
      if (a.tk < price) return [409, { error: "Aurora token yetarli emas" }];
      a.tk -= price; a.own[k] = 1;
      await putDoc("aur", uid, a);
      return [200, { ok: true, aur: a }];
    });
  }
  if (op === "aur_equip") {
    const k = String(b.k || ""), on = b.on ? 1 : 0;
    if (k !== "out" && k !== "m4") return bad("noto'g'ri");
    return serial(async () => {
      const a = await aurGet(uid);
      if (!a.own[k]) return [409, { error: "Bu buyum sizda yo'q" }];
      a.eq[k] = on;
      if (k === "out" && Number.isInteger(b.ap)) a.ap = b.ap & 63; // klient kiygan bo'laklarni yuboradi (jamoa/profil ham xuddi shuni ko'rsin)
      await putDoc("aur", uid, a);
      return [200, { ok: true, aur: a }];
    });
  }

  if (op === "carp_get") {
    const d = (await getDoc("cpt", uid)) || {};
    return [200, { cpn: { cp_1: d.cp_1 | 0, cp_3: d.cp_3 | 0, cp_5: d.cp_5 | 0 } }];
  }
  if (op === "carp_buy" || op === "carp_use") return [410, { error: "Bu bo'lim o'chirilgan" }];
  if (op === "carp_buy") {
    const id = String(b.id || ""), key = String(b.key || ""), P = CARPETS[id];
    if (!P) return bad("gilam topilmadi");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (blocked("cb|" + uid, 40)) return [429, { error: "Juda ko'p so'rov" }];
    return serial(async () => {
      const lid = "cb_" + uid + "_" + key, cur = (await getDoc("cpt", uid)) || {};
      const cpn = () => ({ cp_1: cur.cp_1 | 0, cp_3: cur.cp_3 | 0, cp_5: cur.cp_5 | 0 });
      if (await getDoc("ledger", lid)) return [200, { ok: true, dup: true, lid, price: P.price, cpn: cpn() }];
      const rows = await ledgerOf(uid);
      if (calcBal(rows) < P.price) return [409, { error: "CL yetarli emas" }];
      addTry("cb|" + uid);
      await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: P.price, ref: "cp:" + id, by: uid, t: Date.now() });
      cur[id] = (cur[id] | 0) + 1;
      await putDoc("cpt", uid, { cp_1: cur.cp_1 | 0, cp_3: cur.cp_3 | 0, cp_5: cur.cp_5 | 0 });
      return [200, { ok: true, lid, price: P.price, cpn: cpn() }];
    });
  }
  if (op === "carp_use") {
    const id = String(b.id || ""), P = CARPETS[id];
    if (!P) return bad("gilam topilmadi");
    return serial(async () => {
      const cur = (await getDoc("cpt", uid)) || {};
      if ((cur[id] | 0) < 1) return [409, { error: "Bu gilam inventarda yo'q, qayta sotib oling" }];
      cur[id] = (cur[id] | 0) - 1;
      const out = { cp_1: cur.cp_1 | 0, cp_3: cur.cp_3 | 0, cp_5: cur.cp_5 | 0 };
      await putDoc("cpt", uid, out);
      return [200, { ok: true, min: P.min, cpn: out }];
    });
  }
  return bad("op");
}


// ---------- HAMYON (so'm): server hisoblaydi, har amal audit yoziladi ----------
// ---------- avtomatik to'lov: Muzpin (Telegram bot) orqali ----------
// Oqim: o'yinchi paketni tanlaydi -> server buyurtma kodi yaratadi -> Muzpin botida tasdiqlanadi ->
// Muzpin imzolangan signal yuboradi (/pay/webhook) -> CL (yoki Premium) avtomatik qo'shiladi.
const MUZPIN_BOT = (process.env.MUZPIN_BOT || "Muzpin_bot").replace(/^@/, "");
const PAY_TTL = 36e5; // buyurtma kodi 1 soat amal qiladi
const WAL_RATE = 40 / 5000; // eski hamyon (so'm) -> CL: 5 000 so'm = 40 CL
const safeId = (x) => String(x || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40);
const fmtSum = (n) => String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
const walRows = async (uid) => (await rowsBy("wal", "uid", uid, 5000)).map((r) => ({ id: r.id, ...r.data }));
const walBal = (rows) => rows.reduce((s, r) => s + (r.status === "ok" ? r.amt : 0), 0);
function paySigOk(raw, sig) {
  const secret = process.env.PAY_WEBHOOK_SECRET || "";
  if (!secret) return false;
  const calc = nodeCrypto.createHmac("sha256", secret).update(raw).digest("hex");
  const a = Buffer.from(calc), b2 = Buffer.from(String(sig || ""));
  return a.length === b2.length && nodeCrypto.timingSafeEqual(a, b2);
}
const PLAN_NAME = { m1: "1 oy", m3: "3 oy", y1: "1 yil" };

async function payApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || ""), admin = (await adminUid()) === uid;

  if (op === "start") {
    if (!process.env.PAY_WEBHOOK_SECRET) return [503, { error: "To'lov tizimi hali ulanmagan" }];
    let o;
    if (b.kind === "prem") {
      const pl = PLANS[String(b.plan || "")];
      if (!pl) return bad("tarif topilmadi");
      o = { kind: "prem", plan: String(b.plan), months: pl[0], cl: 0, sum: pl[1], item: "Premium · " + PLAN_NAME[b.plan] };
    } else {
      const P = PACKS[Math.floor(+b.pack)];
      if (!P) return bad("paket topilmadi");
      o = { kind: "cl", cl: P[0], sum: P[1], item: fmtSum(P[0]) + " CL" };
    }
    if (blocked("pstart|" + uid, 30)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
    addTry("pstart|" + uid);
    const code = "gs" + nodeCrypto.randomBytes(8).toString("hex");
    await putDoc("payord", code, { uid, ...o, st: "pending", t: Date.now() });
    return [200, { code, link: "https://t.me/" + MUZPIN_BOT + "?start=gs_" + code, item: o.item, sum: o.sum }];
  }

  if (op === "status") {
    const code = safeId(b.code), o = code ? await getDoc("payord", code) : null;
    if (!o || o.uid !== uid) return [404, { error: "topilmadi" }];
    return [200, { st: o.st, item: o.item }];
  }

  if (!admin) return [403, { error: "faqat admin" }];

  if (op === "list") {
    const rows = await sb("docs?collection=eq.payord&order=updated_at.desc&limit=100&select=id,data");
    const cache = {}, out = [];
    for (const r of rows) {
      const d = r.data || {};
      if (!cache[d.uid]) { const u = (await getDoc("users", d.uid)) || {}; cache[d.uid] = { nick: str(u.nick || "?", 16), pid: str(u.playerId || "", 12) }; }
      out.push({ code: r.id, item: d.item, sum: d.sum, st: d.st === "pending" && Date.now() - d.t > PAY_TTL ? "expired" : d.st, t: d.paidAt || d.t, nick: cache[d.uid].nick, pid: cache[d.uid].pid });
    }
    return [200, { list: out }];
  }

  if (op === "stats") {
    const users = await sb("docs?collection=eq.users&select=id&limit=20000");
    const rows = await sb("docs?collection=eq.payord&select=data&limit=20000");
    const t0 = Math.floor((Date.now() + 5 * 36e5) / 864e5) * 864e5 - 5 * 36e5; // bugun 00:00 (Toshkent, UTC+5)
    let paid = 0, sum = 0, tCnt = 0, tSum = 0, pend = 0;
    for (const r of rows) {
      const d = r.data || {};
      if (d.st === "paid") { paid++; sum += d.sum || 0; if ((d.paidAt || 0) >= t0) { tCnt++; tSum += d.sum || 0; } }
      else if (d.st === "pending" && Date.now() - d.t <= PAY_TTL) pend++;
    }
    return [200, { users: users.length, paid, sum, dayCnt: tCnt, daySum: tSum, pending: pend }];
  }

  // eski hamyon qoldiqlarini CL ga o'tkazish (bir martalik, takrorlansa ikki marta yozilmaydi)
  if (op === "wal_migrate") {
    const dry = b.dry !== false;
    const all = await sb("docs?collection=eq.wal&select=id,data&limit=20000");
    const by = {};
    for (const r of all) { const d = r.data || {}; if (d.uid && d.status === "ok") by[d.uid] = (by[d.uid] || 0) + (+d.amt || 0); }
    const todo = [];
    for (const [u, bal] of Object.entries(by)) { const cl = Math.floor(bal * WAL_RATE); if (bal > 0 && cl >= 1) todo.push({ uid: u, bal, cl }); }
    const tot = { users: todo.length, som: todo.reduce((s, x) => s + x.bal, 0), cl: todo.reduce((s, x) => s + x.cl, 0) };
    if (dry) return [200, { dry: true, ...tot }];
    return serial(async () => {
      let done = 0;
      for (const x of todo) {
        const lid = "wm_" + x.uid;
        if (await getDoc("ledger", lid)) continue;
        await putDoc("ledger", lid, { uid: x.uid, type: "grant", cur: "cl", amt: x.cl, by: "sys", sys: 1, ref: "walmig", t: Date.now() });
        await putDoc("wal", "wz_" + x.uid, { uid: x.uid, amt: -x.bal, type: "migrate", status: "ok", ref: lid, t: Date.now() });
        done++;
      }
      return [200, { dry: false, done, ...tot }];
    });
  }
  return bad("op");
}


// ---------- AK47 UPG JEKPOTI (Aurora): token yig'ish + 7 daraja (hamma narsa SERVERDA) ----------
/* ===== SHADOW SAMURAI KOLLAB: 3 ta jekpot (kiyim / emotsa / AWM UPG), Toshkent vaqti ===== */
const SHD_WIN = {
  out: [Date.parse("2026-12-14T15:00:00+05:00"), Date.parse("2027-01-10T23:59:59+05:00")],
  emo: [Date.parse("2026-12-14T15:00:00+05:00"), Date.parse("2027-01-07T23:59:59+05:00")],
  awm: [Date.parse("2026-12-14T15:00:00+05:00"), Date.parse("2027-01-05T23:59:59+05:00")],
};
const shdOn = (k) => { const n = Date.now(), w = SHD_WIN[k]; return !!w && n >= w[0] && n <= w[1]; };
const SHD_COST = { out: { 1: 50, 10: 470 }, emo: { 1: 25, 10: 225 }, awm: { 1: 40, 10: 360 } };
const SHD_DROP = {                                    // [nima, foiz] (har biri jami 100)
  out: [["boy", 0.6], ["girl", 1.4], [1, 70], [2, 10], [5, 8], [7, 5], [12, 2], [10, 3]],
  emo: [["emo", 1], [1, 38], [2, 22], [3, 13], [4, 8], [5, 6], [6, 4.5], [7, 3.5], [8, 2.5], [9, 1], [10, 0.5]],
  awm: [["skin", 0.5], [1, 30.5], [2, 20], [3, 12], [5, 10], [7, 7], [10, 6], [15, 4], [20, 3], [30, 2.5], [50, 2], [75, 1.5], [100, 1]],
};
const SHD_PRICE = { boy: 700, girl: 500 };            // Shadow token bilan sotib olish
const SHD_UP = [0, 0, 150, 350, 500, 700, 850, 1000]; // AWM UPG: d-darajaga o'tish narxi (AWM token)
const SHD_DUP = { boy: 350, girl: 250, emo: 60, skin: 100 }; // takror tushsa qaytariladigan token
const SHD_WCRATE = 40;                                // AWM yashik (do'kon): 1 ta = 40 CL
function shdNorm(d) {
  d = d || {}; const o = d.own || {};
  return { tk: Math.max(0, d.tk | 0), at: Math.max(0, d.at | 0), wc: Math.max(0, d.wc | 0), own: { b: o.b ? 1 : 0, g: o.g ? 1 : 0, em: o.em ? 1 : 0 }, lv: Math.min(7, Math.max(0, d.lv | 0)), pb: Number.isInteger(d.pb) ? d.pb & 63 : 63, pg: Number.isInteger(d.pg) ? d.pg & 63 : 63, last: d.last || null };
}
const shdGet = async (uid) => shdNorm(await getDoc("shd", uid));
const shdView = (s) => ({ tk: s.tk, at: s.at, wc: s.wc, own: s.own, lv: s.lv, pb: s.pb, pg: s.pg, up: SHD_UP, cost: SHD_COST, win: SHD_WIN, price: SHD_PRICE, wcrate: SHD_WCRATE, now: Date.now() });
function shdRoll(k) {
  const L = SHD_DROP[k], tot = L.reduce((a, x) => a + x[1], 0);
  let r = (nodeCrypto.randomInt(0, 1000000) / 1000000) * tot;
  for (const [t, w] of L) { if (r < w) return t; r -= w; }
  return L[0][0];
}
async function shdApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || "");
  if (op === "get") return [200, { view: shdView(await shdGet(uid)) }];
  if (blocked("shd|" + uid, 80)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
  addTry("shd|" + uid);
  const keyOk = (key) => /^[A-Za-z0-9_]{6,60}$/.test(key);
  if (op === "spin") {
    const k = String(b.k || ""), n = b.n === 10 ? 10 : b.n === 1 ? 1 : 0;
    if (!SHD_DROP[k] || !n) return bad("noto'g'ri so'rov");
    if (!shdOn(k)) return [409, { error: "Bu jekpot hozir ochiq emas" }];
    const key = String(b.key || ""); if (!keyOk(key)) return bad("kalit noto'g'ri");
    return serial(async () => {
      const s = await shdGet(uid), now = Date.now();
      if (s.last && s.last.key === key) return [200, { ok: true, dup: true, res: s.last.res, price: s.last.price, view: shdView(s) }];
      let price = SHD_COST[k][n];
      if (await RANK.takeCoupons(uid, n)) price = 0; // rank mukofoti: kupon bor bo'lsa CL ketmaydi (1 kupon = 1 aylantirish)
      else if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
      if (price > 0) await putDoc("ledger", "shd_" + uid + "_" + key, { uid, type: "spend", cur: "cl", amt: price, ref: "shd:" + k + ":" + n, by: uid, t: now });
      const res = [];
      for (let i = 0; i < n; i++) {
        const p = shdRoll(k);
        if (p === "boy" || p === "girl") {
          const f = p === "boy" ? "b" : "g";
          if (s.own[f]) { s.tk += SHD_DUP[p]; res.push({ t: p, dup: 1, tk: SHD_DUP[p] }); } else { s.own[f] = 1; if (f === "b") s.pb = 63; else s.pg = 63; res.push({ t: p }); }
        } else if (p === "emo") {
          if (s.own.em) { s.tk += SHD_DUP.emo; res.push({ t: "emo", dup: 1, tk: SHD_DUP.emo }); } else { s.own.em = 1; res.push({ t: "emo" }); }
        } else if (p === "skin") {
          if (s.lv >= 1) { s.at += SHD_DUP.skin; res.push({ t: "skin", dup: 1, at: SHD_DUP.skin }); } else { s.lv = 1; res.push({ t: "skin" }); }
        } else { if (k === "awm") s.at += p; else s.tk += p; res.push({ t: p }); }
      }
      s.last = { key, res, price };
      await putDoc("shd", uid, s);
      return [200, { ok: true, res, price, view: shdView(s) }];
    });
  }
  if (op === "buy") { // kiyimni Shadow token bilan sotib olish (faqat 1-jekpot ochiq paytida)
    const c = String(b.c || ""), price = SHD_PRICE[c];
    if (!price) return bad("noto'g'ri so'rov");
    if (!shdOn("out")) return [409, { error: "Kiyim jekpoti hozir ochiq emas" }];
    return serial(async () => {
      const s = await shdGet(uid), f = c === "boy" ? "b" : "g";
      if (s.own[f]) return [409, { error: "Bu kiyim sizda bor" }];
      if (s.tk < price) return [409, { error: "Shadow token yetarli emas" }];
      s.tk -= price; s.own[f] = 1; if (f === "b") s.pb = 63; else s.pg = 63;
      await putDoc("shd", uid, s);
      return [200, { ok: true, view: shdView(s) }];
    });
  }
  if (op === "upg") {
    const to = b.to | 0;
    return serial(async () => {
      const s = await shdGet(uid);
      if (s.lv < 1) return [409, { error: "Avval AWM UPG skinini yuting" }];
      if (s.lv >= 7) return [409, { error: "Maksimal daraja" }];
      if (to !== s.lv + 1) return [409, { error: "Darajalar ketma-ket olinadi" }];
      const cost = SHD_UP[to];
      if (s.at < cost) return [409, { error: "AWM token yetarli emas" }];
      s.at -= cost; s.lv = to;
      await putDoc("shd", uid, s);
      return [200, { ok: true, view: shdView(s) }];
    });
  }
  if (op === "sell") { // tokenlarni sotish: 1 token = 1 CL (tokenni sotib olib bo'lmaydi)
    const f = b.k === "at" ? "at" : b.k === "tk" ? "tk" : "", n = b.n | 0, key = String(b.key || "");
    if (!f || n < 1 || n > 100000 || !keyOk(key)) return bad("noto'g'ri so'rov");
    return serial(async () => {
      const lid = "shs_" + uid + "_" + key, had = await getDoc("ledger", lid), s = await shdGet(uid);
      if (!had) {
        if (s[f] < n) return [409, { error: "Token yetarli emas" }];
        s[f] -= n;
        await putDoc("shd", uid, s);
        await putDoc("ledger", lid, { uid, type: "grant", cur: "cl", amt: n, by: "sys", sys: 1, ref: "sell:" + f, t: Date.now() });
      }
      return [200, { ok: true, dup: !!had, view: shdView(s) }];
    });
  }
  if (op === "parts") { // kiyim bo'laklarini kiyish/yechish
    const f = b.g === "g" ? "g" : "b", bits = b.bits | 0;
    return serial(async () => {
      const s = await shdGet(uid);
      if (!s.own[f]) return [409, { error: "Bu kiyim sizda yo'q" }];
      if (f === "b") s.pb = bits & 63; else s.pg = bits & 63;
      await putDoc("shd", uid, s);
      return [200, { ok: true, view: shdView(s) }];
    });
  }
  if (op === "wc_buy") {
    const n = b.n | 0, key = String(b.key || "");
    if (n < 1 || n > 500 || !keyOk(key)) return bad("noto'g'ri so'rov");
    if (!shdOn("awm")) return [409, { error: "AWM yashik hozir sotilmaydi" }];
    return serial(async () => {
      const lid = "wb_" + uid + "_" + key, had = await getDoc("ledger", lid), price = SHD_WCRATE * n;
      const s = await shdGet(uid);
      if (!had) {
        if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
        await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "wcrate:" + n, by: uid, t: Date.now() });
        s.wc += n; await putDoc("shd", uid, s);
      }
      return [200, { ok: true, dup: !!had, n, price, view: shdView(s) }];
    });
  }
  if (op === "wc_open") {
    const n = b.n | 0, key = String(b.key || "");
    if (n < 1 || n > 100 || !keyOk(key)) return bad("noto'g'ri so'rov");
    return serial(async () => {
      const lid = "wo_" + uid + "_" + key, had = await getDoc("cro", lid), s = await shdGet(uid);
      if (had) return [200, { ok: true, dup: true, res: had.res, total: had.total, view: shdView(s) }];
      if (s.wc < n) return [409, { error: "Yashik yetarli emas" }];
      const res = []; let total = 0;
      for (let i = 0; i < n; i++) { const t = crateRoll(); res.push(t); total += t; }
      s.wc -= n; s.at += total;
      await putDoc("shd", uid, s);
      await putDoc("cro", lid, { uid, res, total, t: Date.now() });
      return [200, { ok: true, res, total, view: shdView(s) }];
    });
  }
  return bad("op");
}

const AKJ_COST = { 1: 40, 10: 360 };                       // CL narxi
const AKJ_UP = [0, 0, 150, 350, 500, 700, 850, 1000];      // AKJ_UP[d] = d-darajaga o'tish narxi (token)
const AKJ_DROP = [[1, 5500], [2, 2500], [3, 1000], [5, 500], [7, 400], [10, 80], ["skin", 20]]; // 10000 dan (55%, 25%, 10%, 5%, 4%, 0.8%, 0.2%)
const AKJ_DUP = 100;                                        // skin takror tushsa: shuncha token qaytadi
async function akjGet(uid) {
  const d = (await getDoc("akj", uid)) || {};
  return { tk: Math.max(0, d.tk | 0), lv: Math.min(7, Math.max(0, d.lv | 0)), last: d.last || null };
}
const akjView = (s) => ({ tk: s.tk, lv: s.lv, up: AKJ_UP, cost: AKJ_COST, end: AKJ_END });
async function akjApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || "");
  if (op === "get") return [200, { view: akjView(await akjGet(uid)) }];
  if (blocked("akj|" + uid, 80)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
  addTry("akj|" + uid);
  if (op === "spin") {
    const n = b.n === 10 ? 10 : b.n === 1 ? 1 : 0;
    if (!n) return bad("n noto'g'ri");
    if (Date.now() > AKJ_END) return [409, { error: "AK47 UPG jekpoti yakunlandi" }];
    const key = String(b.key || "");
    if (!/^[A-Za-z0-9_]{6,60}$/.test(key)) return bad("kalit noto'g'ri");
    return serial(async () => {
      const s = await akjGet(uid), now = Date.now();
      if (s.last && s.last.key === key) return [200, { ok: true, dup: true, res: s.last.res, price: s.last.price, lid: s.last.lid, view: akjView(s) }];
      const price = AKJ_COST[n];
      if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
      const lid = "akj_" + uid + "_" + key;
      await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "akj:" + n, by: uid, t: now });
      const res = [];
      for (let i = 0; i < n; i++) {
        let r = nodeCrypto.randomInt(10000), pick = AKJ_DROP[0];
        for (const d of AKJ_DROP) { if (r < d[1]) { pick = d; break; } r -= d[1]; }
        if (pick[0] === "skin") {
          if (s.lv < 1) { s.lv = 1; res.push({ t: "skin" }); }
          else { s.tk += AKJ_DUP; res.push({ t: "skin", dup: 1, tk: AKJ_DUP }); }
        } else { s.tk += pick[0]; res.push({ t: pick[0] }); }
      }
      s.last = { key, res, price, lid };
      await putDoc("akj", uid, s);
      return [200, { ok: true, res, price, lid, view: akjView(s) }];
    });
  }
  if (op === "upg") {
    const to = b.to | 0;
    return serial(async () => {
      const s = await akjGet(uid);
      if (s.lv < 1) return [409, { error: "Avval AK47 UPG skinini yuting" }];
      if (s.lv >= 7) return [409, { error: "Maksimal daraja" }];
      if (to !== s.lv + 1) return [409, { error: "Darajalar ketma-ket olinadi" }];
      const cost = AKJ_UP[to];
      if (s.tk < cost) return [409, { error: "AK47 token yetarli emas" }];
      s.tk -= cost; s.lv = to;
      await putDoc("akj", uid, s);
      return [200, { ok: true, view: akjView(s) }];
    });
  }
  return bad("op");
}

// ---------- JEKPOT: 10 katakli taxta, har ochish qimmatroq, sovg'alar takrorlanmaydi (hamma narsa SERVERDA) ----------
const JP_COST = [9, 29, 49, 69, 119, 159, 229, 499, 549, 699];
const JP_CELLS = [ // k: skin (Gold Snake) | hat (Black Beanie) | xp (2x XP); life = umrbod, h = soat; w = tushish vazni (10000 dan)
  { k: "skin", life: 1, w: 190 }, { k: "xp", h: 24, w: 1700 }, { k: "skin", h: 24, w: 1300 }, { k: "xp", h: 72, w: 1300 }, { k: "hat", h: 24, w: 1200 },
  { k: "skin", h: 48, w: 900 }, { k: "xp", h: 168, w: 900 }, { k: "hat", h: 48, w: 600 }, { k: "xp", h: 24, w: 1700 }, { k: "hat", life: 1, w: 210 },
];
const HOUR = 36e5;
const JP_END = Date.parse("2026-12-25T23:59:59+05:00"); // jekpot 25-dekabrda tugaydi (Toshkent vaqti)
async function jpGet(uid) {
  const d = (await getDoc("jp", uid)) || {};
  const it = (x) => ({ life: x && x.life ? 1 : 0, until: Math.max(0, +(x && x.until) || 0) });
  return {
    n: Math.max(0, d.n | 0), taken: (Array.isArray(d.taken) ? d.taken : []).filter((i) => Number.isInteger(i) && i >= 0 && i < JP_CELLS.length),
    skin: it(d.skin), hat: it(d.hat), boost: { until: Math.max(0, +(d.boost && d.boost.until) || 0) },
    eq: { skin: d.eq && d.eq.skin === 0 ? 0 : 1, hat: d.eq && d.eq.hat === 0 ? 0 : 1 }, last: d.last || null,
  };
}
function jpView(s) {
  const now = Date.now(), left = JP_CELLS.map((_, i) => i).filter((i) => !s.taken.includes(i));
  const one = (x, e) => ({ has: !!(x.life || x.until > now), life: !!x.life, until: x.until, eq: !!e });
  return { n: s.n, taken: s.taken, done: !left.length, cost: left.length ? JP_COST[Math.min(s.n, JP_COST.length - 1)] : 0,
    skin: one(s.skin, s.eq.skin), hat: one(s.hat, s.eq.hat), boost: { until: s.boost.until > now ? s.boost.until : 0 }, now, end: JP_END, ended: now > JP_END };
}
async function jpApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || "");
  if (op === "get") return [200, { view: jpView(await jpGet(uid)) }];
  if (blocked("jp|" + uid, 80)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
  addTry("jp|" + uid);

  if (op === "equip") {
    const what = b.what === "hat" ? "hat" : b.what === "skin" ? "skin" : "";
    if (!what) return bad("equip");
    return serial(async () => {
      const s = await jpGet(uid);
      s.eq[what] = b.on ? 1 : 0;
      await putDoc("jp", uid, s);
      return [200, { ok: true, view: jpView(s) }];
    });
  }

  if ((op === "reset" || op === "spin") && Date.now() > JP_END) return [409, { error: "Jekpot 25-dekabrda yakunlandi" }];
  if (op === "reset") {
    return serial(async () => {
      const s = await jpGet(uid), v = jpView(s);
      if (!v.done) return [409, { error: "Davr hali tugamagan" }];
      s.n = 0; s.last = null;
      s.taken = [];
      if (s.skin.life) s.taken.push(0);
      if (s.hat.life) s.taken.push(9);
      await putDoc("jp", uid, s);
      return [200, { ok: true, view: jpView(s) }];
    });
  }

  if (op === "spin") {
    const key = String(b.key || "");
    if (!/^[A-Za-z0-9_]{6,60}$/.test(key)) return bad("kalit noto'g'ri");
    return serial(async () => {
      const s = await jpGet(uid), now = Date.now();
      if (s.last && s.last.key === key) return [200, { ok: true, dup: true, cell: s.last.cell, price: s.last.price, lid: s.last.lid, view: jpView(s) }];
      const left = JP_CELLS.map((_, i) => i).filter((i) => !s.taken.includes(i));
      if (!left.length) return [409, { error: "Davr tugadi, yangi davrni boshlang" }];
      const price = JP_COST[Math.min(s.n, JP_COST.length - 1)];
      if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
      const lid = "jp_" + uid + "_" + key;
      await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "jp:" + (s.n + 1), by: uid, t: now });
      const tot = left.reduce((a, i) => a + JP_CELLS[i].w, 0);
      let r = nodeCrypto.randomInt(tot), cell = left[left.length - 1];
      for (const i of left) { if (r < JP_CELLS[i].w) { cell = i; break; } r -= JP_CELLS[i].w; }
      const c = JP_CELLS[cell];
      if (c.k === "xp") s.boost.until = Math.max(now, s.boost.until) + c.h * HOUR;
      else { const t = s[c.k]; if (c.life) t.life = 1; else t.until = Math.max(now, t.until) + c.h * HOUR; }
      s.taken.push(cell); s.n++; s.last = { key, cell, price, lid };
      await putDoc("jp", uid, s);
      return [200, { ok: true, cell, price, lid, view: jpView(s) }];
    });
  }
  return bad("op");
}

// ---------- UZBEK PASS · SCHOOL PARTY (hamma qoida SERVERDA: narx, XP, mukofot, missiya) ----------
const PASS_END = Date.parse("2027-02-01T23:59:59+05:00"); // pass keyingi oyning 1-yanvarida tugaydi (Toshkent vaqti)
const UZ_GOAL = 20; // Aksiya: O'zbekiston futbolkasi uchun kerakli kill soni
const PASS_PRICE = { 1: 349, 2: 869 };                    // oddiy pass 349 CL, PREMIUM PASS 869 CL
const PASS_XPL = 100, PASS_MAX = 100, PASS_PREM_LV = 50;  // 1 daraja = 100 pass XP; PREMIUM olgan 50-darajadan boshlaydi
const PASS_LVPRICE = 10; // 1 pass darajasi = 10 CL; 100-darajagacha ixtiyoriy sondagi daraja sotib olish mumkin
// mukofot turlari: cl | chest (1-100 CL) | tk (Aurora token) | at (Aurora Ticket) | akt (AK47 token) | xp2 (2x XP, h soat) | nc (Name Change Card)
//   part (o: "b" bolaga bo'lak, bit; h = vaqtinchalik soat, h=0 umrbod) | outfit (o: g|b to'liq kiyim) | cap | hood | emo | skin (d kun, 0 = umrbod)
const PS_FREE = {};
const PS_PREM = {};
(function () {
  const F = {
    2: { k: "xp2", h: 2 }, 3: { k: "part", o: "b", bit: 2, h: 24 }, 5: { k: "part", o: "b", bit: 8, h: 24 }, 6: { k: "xp2", h: 3 },
    8: { k: "part", o: "b", bit: 32, h: 24 }, 10: { k: "tk", n: 5 }, 12: { k: "cl", n: 5 }, 14: { k: "part", o: "b", bit: 16, h: 24 },
    16: { k: "xp2", h: 4 }, 18: { k: "part", o: "b", bit: 1, h: 24 }, 20: { k: "skin", d: 14 }, 25: { k: "tk", n: 5 }, 28: { k: "xp2", h: 6 },
    30: { k: "cl", n: 5 }, 40: { k: "part", o: "b", bit: 4, h: 0 }, 45: { k: "cl", n: 5 }, 50: { k: "tk", n: 10 }, 55: { k: "xp2", h: 12 },
    70: { k: "cl", n: 5 }, 80: { k: "xp2", h: 24 }, 90: { k: "cl", n: 5 }, 100: { k: "xp2", h: 48 },
  };
  const M = {
    1: { k: "outfit", o: "g" }, 10: { k: "skin", d: 7 }, 20: { k: "chest" }, 30: { k: "cap" }, 40: { k: "emo" }, 50: { k: "hood" },
    60: { k: "skin", d: 0 }, 70: { k: "tk", n: 50 }, 80: { k: "nc" }, 90: { k: "cl", n: 60 }, 100: { k: "outfit", o: "b" },
  };
  // FROZEN SOUL: eski School Party buyumlari passda berilmaydi
  for (const l of Object.keys(F)) if (F[l].k === "part" || F[l].k === "skin") F[l] = { k: "cl", n: 5 };
  Object.assign(F, { 1: { k: "cl", n: 10 }, 50: { k: "cl", n: 30 } }); delete F[10]; delete F[20]; delete F[30];
  Object.assign(M, { 1: { k: "outfit", o: "fg" }, 10: { k: "cl", n: 30 }, 70: { k: "chest", min: 10, max: 200 }, 80: { k: "xp2", h: 720 }, 90: { k: "fem" }, 100: { k: "outfit", o: "fb" } });
  for (const l of [30, 40, 50, 60]) delete M[l];
  Object.assign(PS_FREE, F);
  for (let l = 1; l <= PASS_MAX; l++) {
    if (M[l]) PS_PREM[l] = M[l];
    else if ([30, 40, 50, 60].includes(l)) continue;
    else if (l % 5 === 0) PS_PREM[l] = { k: "xp2", h: l < 50 ? 6 : 12 };
    else if (l % 3 === 0) PS_PREM[l] = { k: "tk", n: 2 + (l % 4) };
    else if (l % 7 === 0) PS_PREM[l] = { k: "akt", n: 10 };
    else if (l % 4 === 0) PS_PREM[l] = { k: "at", n: 1 };
  }
})();
const PS_MIS = [ // per: d = har kuni yangilanadi, o = pass davomida bir marta; f = hisoblagich
  { id: "d_kill10", per: "d", f: "kill", goal: 10, xp: 100 },
  { id: "d_party5", per: "d", f: "party", goal: 5, xp: 150 },
  { id: "d_dmg1000", per: "d", f: "dmg", goal: 1000, xp: 100 },
  { id: "d_match3", per: "d", f: "match", goal: 3, xp: 80 },
  { id: "d_kill25", per: "d", f: "kill", goal: 25, xp: 200 },
  { id: "o_kill100", per: "o", f: "kill", goal: 100, xp: 400 },
  { id: "o_match25", per: "o", f: "match", goal: 25, xp: 400 },
  { id: "o_dmg10000", per: "o", f: "dmg", goal: 10000, xp: 500 },
  { id: "o_party25", per: "o", f: "party", goal: 25, xp: 600 },
];
const PMATCH = new Map(); // uid -> { mid, party, t }: match boshlanganda server yozadi (do'st bilan o'ynash serverda tekshiriladi)
const PASSC = new Map();
const psDay = () => new Date(Date.now() + 5 * 36e5).toISOString().slice(0, 10);
const tierOf = (d) => (d && d.tier === 2 ? 2 : d && d.tier === 1 ? 1 : 0);
async function passTier(uid) {
  const c = PASSC.get(uid);
  if (c && Date.now() - c.t < 60000) return c.v;
  let v = 0;
  try { v = tierOf(await getDoc("pass_fs", uid)); } catch (e) { /* 0 */ }
  PASSC.set(uid, { t: Date.now(), v });
  return v;
}
async function passTiers(uids) {
  const out = {}, need = [];
  for (const u of uids) { const c = PASSC.get(u); if (c && Date.now() - c.t < 60000) out[u] = c.v; else need.push(u); }
  if (need.length) {
    try {
      const rows = await sb("docs?collection=eq.pass&id=in.(" + need.join(",") + ")&select=id,data"), m = {};
      rows.forEach((r) => { m[r.id] = tierOf(r.data); });
      for (const u of need) { out[u] = m[u] | 0; PASSC.set(u, { t: Date.now(), v: out[u] }); }
    } catch (e) { for (const u of need) out[u] = 0; }
  }
  return out;
}
const ni = (v) => v | 0;
async function psGet(uid) {
  const old = (await getDoc("pass", uid)) || {}, n_ = await getDoc("pass_fs", uid), d = n_ || { own: old.own, pb: old.pb, tmp: old.tmp, skin: old.skin, eq: old.eq, uz: old.uz }, day = psDay(), m = d.ms || {}, same = m.day === day;
  const cnt = (x) => ({ kill: Math.max(0, ni(x && x.kill)), dmg: Math.max(0, ni(x && x.dmg)), match: Math.max(0, ni(x && x.match)), party: Math.max(0, ni(x && x.party)) });
  const arr = (x) => (Array.isArray(x) ? x.filter((v) => Number.isInteger(v) && v >= 1 && v <= PASS_MAX) : []);
  const sarr = (x) => (Array.isArray(x) ? x.filter((v) => typeof v === "string").slice(0, 40) : []);
  const o = d.own || {}, e = d.eq || {}, tmp = {};
  if (d.tmp && typeof d.tmp === "object") for (const k of ["1", "2", "4", "8", "16", "32"]) { const u = +d.tmp[k]; if (u > 0) tmp[k] = u; }
  return {
    tier: tierOf(d), xp: Math.min(PASS_XPL * PASS_MAX, Math.max(0, ni(d.xp))), cf: arr(d.cf), cp: arr(d.cp),
    own: { g: o.g ? 1 : 0, b: o.b ? 1 : 0, cap: o.cap ? 1 : 0, hood: o.hood ? 1 : 0, emo: o.emo ? 1 : 0, uzs: o.uzs ? 1 : 0, fg: o.fg ? 1 : 0, fb: o.fb ? 1 : 0, fem: o.fem ? 1 : 0 },
    uz: { k: Math.max(0, Math.min(1e6, ni(d.uz && d.uz.k))) },
    pb: ni(d.pb) & 63, tmp, skin: { life: d.skin && d.skin.life ? 1 : 0, until: Math.max(0, +(d.skin && d.skin.until) || 0) },
    eq: { g: ni(e.g) & 63, b: ni(e.b) & 63, x: ni(e.x) & 63, f: e.f == null ? (ni(e.x) & 32 ? 63 : 0) : ni(e.f) & 63, skin: e.skin === 0 ? 0 : 1 },
    day, md: same ? cnt(m.d) : cnt(null), mt: cnt(m.t), mcd: same ? sarr(m.cd) : [], mco: sarr(m.co),
  };
}
const psPut = (uid, s) => putDoc("pass_fs", uid, {
  tier: s.tier, xp: s.xp, cf: s.cf, cp: s.cp, own: s.own, pb: s.pb, tmp: s.tmp, skin: s.skin, eq: s.eq, uz: s.uz,
  ms: { day: s.day, d: s.md, t: s.mt, cd: s.mcd, co: s.mco },
});
const psLv = (s) => Math.min(PASS_MAX, Math.floor(s.xp / PASS_XPL) + 1);
function psBits(s, now) { // hozir qaysi bo'laklar sizniki: g = qiz kiyimi, b = bola kiyimi, x = kepka (1) va xoodie (4)
  let tb = 0;
  for (const k of Object.keys(s.tmp)) if (s.tmp[k] > now) tb |= +k;
  return { g: s.own.g ? 63 : 0, b: s.own.b ? 63 : (s.pb | tb) & 63, x: (s.own.cap ? 1 : 0) | (s.own.hood ? 4 : 0) | (s.own.uzs ? 2 : 0) | (s.own.fg || s.own.fb ? 32 : 0) };
}
function psEq(s, now) { // kiyilgan bo'laklar: egalik tekshiriladi, bitta joyga faqat bitta narsa
  const o = psBits(s, now || Date.now()), r = { g: 0, b: 0, x: 0 };
  let used = 0;
  for (const k of ["g", "b"]) { const m = s.eq[k] & o[k] & ~used; r[k] = m; used |= m; }
  // x: 1 = kepka, 4 = xoodie, 2 = O'zbekiston futbolkasi (tana kiyimi; niqob bilan to'qnashmaydi, lekin kurtka/xoodie bilan almashadi)
  r.x = s.eq.x & o.x & ~(used | 32);
  r.f = o.x & 32 ? s.eq.f & 63 : 0; // FROZEN SOUL bo'laklari
  if ((r.x & 2) && ((r.g | r.b | r.x) & 4)) r.x &= ~2;
  return r;
}
// Qiz kiyimi (g) faqat qiz personajda, bola kiyimi (b) faqat o'g'il bolada
const psGen = (e, g) => (g === "dgirl" ? { g: e.g, b: 0, x: e.x, f: e.f } : { g: 0, b: e.b, x: e.x, f: e.f });
async function psGenOf(uid) { try { const u = (await getDoc("users", uid)) || {}; return u.g === "dgirl" ? "dgirl" : "boy"; } catch (e) { return "boy"; } }
const psCode = (e) => e.g | (e.b << 6) | (e.x << 12) | ((e.f || 0) << 18);
const psSkinOn = (s, now) => !!(s.skin.life || s.skin.until > (now || Date.now()));
async function psLook(uid, g) {
  try { const s = await psGet(uid); return { pp: s.tier > 0 ? 1 : 0, so: psCode(psGen(psEq(s), g || (await psGenOf(uid)))) }; } catch (e) { return { pp: 0, so: 0 }; }
}
function psView(s) {
  const now = Date.now(), tmp = {};
  for (const k of Object.keys(s.tmp)) if (s.tmp[k] > now) tmp[k] = s.tmp[k];
  const prog = (M) => (M.per === "d" ? s.md[M.f] : s.mt[M.f]);
  return {
    tier: s.tier, xp: s.xp, lv: psLv(s), cf: s.cf, cp: s.cp, own: s.own, pb: s.pb, tmp, eq: s.eq, uz: { k: Math.min(UZ_GOAL, s.uz.k), goal: UZ_GOAL }, now, end: PASS_END, ended: now > PASS_END,
    skin: { has: psSkinOn(s, now), life: !!s.skin.life, until: s.skin.until }, price: PASS_PRICE, prem: PASS_PREM_LV, xpl: PASS_XPL, lvp: PASS_LVPRICE,
    rw: { f: PS_FREE, p: PS_PREM },
    mis: PS_MIS.map((M) => ({ id: M.id, per: M.per, f: M.f, goal: M.goal, xp: M.xp, prog: Math.min(M.goal, prog(M)),
      claimed: (M.per === "d" ? s.mcd : s.mco).includes(M.id) })),
  };
}
async function psApply(uid, rw, s, lid, now) { // bitta mukofotni beradi; qaytaradi: haqiqiy miqdor (chest uchun)
  const k = rw.k;
  if (k === "cl" || k === "chest") {
    const n = k === "chest" ? (rw.min || 1) + nodeCrypto.randomInt((rw.max || 100) - (rw.min || 1) + 1) : rw.n;
    if (!(await getDoc("ledger", lid))) await putDoc("ledger", lid, { uid, type: "grant", cur: "cl", amt: n, by: "sys", sys: 1, ref: "pass", t: now });
    return n;
  }
  if (k === "tk") { const a = await aurGet(uid); a.tk += rw.n; await putDoc("aur", uid, a); return rw.n; }
  if (k === "akt") { const a = await akjGet(uid); a.tk += rw.n; await putDoc("akj", uid, a); return rw.n; }
  if (k === "at" || k === "nc") { const it = (await getDoc("itm", uid)) || {}, f = k === "at" ? "at" : "nc", n = k === "at" ? rw.n : 1; it[f] = (it[f] | 0) + n; await putDoc("itm", uid, it); return n; }
  if (k === "xp2") { const j = await jpGet(uid); j.boost.until = Math.max(now, j.boost.until) + rw.h * HOUR; await putDoc("jp", uid, j); return rw.h; }
  if (k === "outfit") { s.own[rw.o] = 1; return 1; }
  if (k === "cap") { s.own.cap = 1; return 1; }
  if (k === "hood") { s.own.hood = 1; return 1; }
  if (k === "emo") { s.own.emo = 1; return 1; }
  if (k === "fem") { s.own.fem = 1; return 1; }
  if (k === "part") {
    if (rw.h) { const key = String(rw.bit); s.tmp[key] = Math.max(now, s.tmp[key] || 0) + rw.h * HOUR; }
    else s.pb |= rw.bit;
    return 1;
  }
  if (k === "skin") {
    if (!rw.d) s.skin.life = 1; else s.skin.until = Math.max(now, s.skin.until) + rw.d * DAY;
    return 1;
  }
  return 0;
}
async function passApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (!(await getDoc("uname", uid))) return [403, { error: "Avval akkaunt yarating" }];
  const op = String(b.op || ""), now = Date.now(), ended = now > PASS_END;
  if (op === "get") return [200, { view: psView(await psGet(uid)) }];
  if (blocked("ps|" + uid, 120)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
  addTry("ps|" + uid);

  if (op === "equip") { // g / b / x bo'laklari va M4A7 pass skini
    return serial(async () => {
      const s = await psGet(uid);
      s.eq = { g: ni(b.g) & 63, b: ni(b.b) & 63, x: ni(b.x) & 63, f: b.f == null ? s.eq.f & 63 : ni(b.f) & 63, skin: b.skin ? 1 : 0 };
      const e = psGen(psEq(s, now), await psGenOf(uid)); s.eq.g = e.g; s.eq.b = e.b; s.eq.x = e.x; s.eq.f = e.f;
      await psPut(uid, s);
      return [200, { ok: true, view: psView(s) }];
    });
  }
  if (op === "uzclaim") { // Aksiya: 20 ta kill bajarilgach O'zbekiston futbolkasini olish
    return serial(async () => {
      const s = await psGet(uid);
      if (s.own.uzs) return [200, { ok: true, dup: true, view: psView(s) }];
      if (s.uz.k < UZ_GOAL) return [409, { error: UZ_GOAL + " ta kill hali bajarilmagan" }];
      s.own.uzs = 1;
      await psPut(uid, s);
      return [200, { ok: true, view: psView(s) }];
    });
  }
  if (ended) return [409, { error: "School Party passi yakunlandi" }];

  if (op === "buy") {
    const tier = b.tier === 2 ? 2 : 1, key = String(b.key || "");
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    return serial(async () => {
      const lid = "pb_" + uid + "_" + key, s = await psGet(uid);
      if (await getDoc("ledger", lid)) return [200, { ok: true, dup: true, view: psView(s) }];
      if (s.tier >= tier) return [409, { error: s.tier === 2 ? "Sizda PREMIUM PASS bor" : "Sizda pass bor" }];
      const price = tier === 2 && s.tier === 1 ? PASS_PRICE[2] - PASS_PRICE[1] : PASS_PRICE[tier];
      if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
      await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "pass:" + tier, by: uid, t: now });
      s.tier = tier;
      if (tier === 2) s.xp = Math.max(s.xp, (PASS_PREM_LV - 1) * PASS_XPL); // PREMIUM: 50-darajadan boshlanadi
      await psPut(uid, s); PASSC.delete(uid);
      return [200, { ok: true, price, lid, view: psView(s) }];
    });
  }

  if (op === "lvbuy") { // pass darajalarini CL ga sotib olish: 1 daraja = PASS_LVPRICE CL, eng ko'pi 100-darajagacha
    const n = ni(b.n), key = String(b.key || "");
    if (ended) return [409, { error: "Pass yakunlangan" }];
    if (!/^[A-Za-z0-9_]{6,40}$/.test(key)) return bad("kalit noto'g'ri");
    if (!(n >= 1 && n <= PASS_MAX)) return bad("daraja soni noto'g'ri");
    return serial(async () => {
      const lid = "pl_" + uid + "_" + key, s = await psGet(uid);
      if (await getDoc("ledger", lid)) return [200, { ok: true, dup: true, view: psView(s) }];
      const room = PASS_MAX - psLv(s);
      if (room <= 0) return [409, { error: "Siz allaqachon eng yuqori darajadasiz" }];
      if (n > room) return [409, { error: "Eng ko'pi bilan " + room + " daraja sotib olish mumkin" }];
      const price = n * PASS_LVPRICE;
      if (calcBal(await ledgerOf(uid)) < price) return [409, { error: "CL yetarli emas" }];
      await putDoc("ledger", lid, { uid, type: "spend", cur: "cl", amt: price, ref: "passlv:" + n, by: uid, t: now });
      s.xp = Math.min(PASS_XPL * PASS_MAX, s.xp + n * PASS_XPL);
      await psPut(uid, s); PASSC.delete(uid);
      return [200, { ok: true, price, n, lid, view: psView(s) }];
    });
  }

  if (op === "claim") { // track: f | p; lv = daraja; lv = 0 -> hammasini olish
    const track = b.track === "p" ? "p" : b.track === "f" ? "f" : "all", lv = ni(b.lv);
    return serial(async () => {
      const s = await psGet(uid), cur = psLv(s), got = [];
      const want = [];
      for (let l = 1; l <= cur; l++) {
        if ((track !== "p") && PS_FREE[l] && !s.cf.includes(l) && (lv === 0 || lv === l)) want.push(["f", l]);
        if ((track !== "f") && s.tier >= 1 && PS_PREM[l] && !s.cp.includes(l) && (lv === 0 || lv === l)) want.push(["p", l]);
      }
      if (!want.length) return [409, { error: "Olinadigan mukofot yo'q" }];
      for (const [t, l] of want) {
        const rw = t === "f" ? PS_FREE[l] : PS_PREM[l], n = await psApply(uid, rw, s, "ps_" + uid + "_" + t + l, now);
        (t === "f" ? s.cf : s.cp).push(l);
        got.push({ t, lv: l, rw, n });
      }
      await psPut(uid, s);
      return [200, { ok: true, got, view: psView(s) }];
    });
  }

  if (op === "report") { // o'yin tugaganda: kill va uron (match raqami serverda tekshiriladi)
    const mid = str(b.mid, 16), kills = Math.max(0, Math.min(60, ni(b.kills))), dmg = Math.max(0, Math.min(30000, Math.round(+b.dmg || 0)));
    const pm = PMATCH.get(uid);
    if (!mid || !pm || pm.mid !== mid || now - pm.t > 2 * HOUR) return [200, { ok: false }];
    return serial(async () => {
      const kid = "pk_" + uid + "_" + mid;
      if (await getDoc("pmk", kid)) return [200, { ok: true, dup: true }];
      await putDoc("pmk", kid, { t: now });
      const s = await psGet(uid);
      for (const o of [s.md, s.mt]) { o.kill += kills; o.dmg += dmg; o.match += 1; if (pm.party) o.party += 1; }
      s.uz.k = Math.min(1e6, s.uz.k + kills);
      await psPut(uid, s);
      return [200, { ok: true, view: psView(s) }];
    });
  }

  if (op === "mclaim") { // missiya XP sini olish
    const M = PS_MIS.find((x) => x.id === String(b.id || ""));
    if (!M) return bad("missiya topilmadi");
    return serial(async () => {
      const s = await psGet(uid), prog = M.per === "d" ? s.md[M.f] : s.mt[M.f], list = M.per === "d" ? s.mcd : s.mco;
      if (prog < M.goal) return [409, { error: "Missiya hali bajarilmagan" }];
      if (list.includes(M.id)) return [409, { error: "Allaqachon olingan" }];
      list.push(M.id);
      const was = psLv(s);
      s.xp = Math.min(PASS_XPL * PASS_MAX, s.xp + M.xp);
      await psPut(uid, s);
      return [200, { ok: true, add: M.xp, up: psLv(s) - was, view: psView(s) }];
    });
  }
  return bad("op");
}

// ---------- ilova: sozlamalar, parol, ban, statistika ----------
const BANS = new Set();
async function loadBans() {
  try { const r = await sb("docs?collection=eq.ban&select=id&limit=20000"); BANS.clear(); r.forEach((x) => BANS.add(x.id)); } catch (e) { /* keyingi safar */ }
}
const HUD_KEYS = ["jump", "crouch", "prone", "run", "fire", "swap"];
const numIn = (v, lo, hi, d) => { v = +v; return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d; };
const BN_IDS = ["b1"]; // yangi bannerlar chiqqanda shu yerga qo'shiladi
const HOLD_KINDS = ["m4g", "m4a", "m4p", "m4", "ak", "awm"]; // lobbida qo'lda ushlanadigan qurollar (klientdagi lHold() bilan bir xil ro'yxat)
async function holdFix(uid, h) { // lobbida qo'lda ushlanadigan qurol: faqat umrbod skin (Gold Snake) yoki oddiy
  h = HOLD_KINDS.includes(h) ? h : "";
  if (h === "m4p") { try { if (!psSkinOn(await psGet(uid))) h = "m4"; } catch (e) { h = "m4"; } }
  if (h === "m4a") { const a = await aurGet(uid); if (!a.own.m4) h = "m4"; }
  if (h === "m4g") { const s = await jpGet(uid); if (!s.skin.life) h = "m4"; }
  return h;
}
function cleanSettings(x) {
  x = x && typeof x === "object" ? x : {};
  const out = {
    vol: numIn(x.vol, 0, 1, 0.7), sfx: x.sfx !== false, vib: x.vib !== false,
    lang: ["uz", "en", "ru"].includes(x.lang) ? x.lang : "uz", bn: BN_IDS.includes(x.bn) ? x.bn : "b1", hold: HOLD_KINDS.includes(x.hold) ? x.hold : "",
    gfx: ["low", "std", "high"].includes(x.gfx) ? x.gfx : "std", fps: +x.fps === 30 ? 30 : 60, shadow: x.shadow !== false,
    camS: numIn(x.camS, 0.4, 2.5, 1), joyS: numIn(x.joyS, 0.4, 2.5, 1), hud: +x.hud === 2 ? 2 : 1, hudl: {},
  };
  if (x.hudl && typeof x.hudl === "object") for (const k of HUD_KEYS) { const h = x.hudl[k]; if (h && typeof h === "object") out.hudl[k] = { x: numIn(h.x, 0, 100, 50), y: numIn(h.y, 0, 100, 50), s: numIn(h.s, 0.6, 1.6, 1), o: numIn(h.o, 0.2, 1, 1) }; }
  return out;
}

async function appApi(b, ip) {
  const op = String(b.op || "");
  if (op === "install") { // autentifikatsiyasiz: o'rnatilgan qurilmani sanash
    const d = String(b.dev || "").replace(/[^A-Za-z0-9]/g, "").slice(0, 40);
    if (d.length < 8 || blocked("inst|" + ip, 20)) return [200, { ok: true }];
    addTry("inst|" + ip);
    if (!(await getDoc("inst", d))) await putDoc("inst", d, { t: Date.now() });
    return [200, { ok: true }];
  }
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  if (BANS.has(uid)) return [403, { error: "Akkauntingiz bloklangan", banned: true }];
  const creator = (await adminUid()) === uid;
  const admin = creator || (await isStaff(uid));

  if (op === "me") {
    const [xp, us, au] = await Promise.all([getDoc("xp", uid), getDoc("uset", uid), getDoc("auth", uid)]);
    const dev = au ? Math.max(1, (au.h ? 1 : 0) + (Array.isArray(au.hs) ? au.hs.length : 0)) : 1;
    return [200, { xp: Math.max(0, Math.floor(+(xp && xp.v) || 0)), set: us || null, dev, admin, creator, jp: jpView(await jpGet(uid)) }];
  }
  if (op === "set_save") { const cs = cleanSettings(b.set); cs.hold = await holdFix(uid, cs.hold); await putDoc("uset", uid, cs); return [200, { ok: true }]; }

  if (op === "xp_add") { // shooter o'yini tugaganda XP qo'shish (bir match = bir marta)
    const amt = Math.floor(+b.amt), key = String(b.key || "");
    if (!(amt >= 1 && amt <= 20000)) return bad("xp noto'g'ri");
    if (!/^[A-Za-z0-9_]{4,60}$/.test(key)) return bad("kalit noto'g'ri");
    if (blocked("xp|" + uid, 15)) return [429, { error: "Juda ko'p so'rov, birozdan keyin urinib ko'ring" }];
    return serial(async () => {
      const kid = "xk_" + uid + "_" + key, cur = (await getDoc("xp", uid)) || {}, v0 = Math.max(0, Math.floor(+cur.v || 0));
      if (await getDoc("xpk", kid)) return [200, { ok: true, dup: true, xp: v0, add: 0, mult: 1 }];
      addTry("xp|" + uid);
      const mult = (await jpGet(uid)).boost.until > Date.now() ? 2 : 1, add = amt * mult; // jekpotdan yutilgan 2x XP
      const v = Math.min(1e9, v0 + add);
      await putDoc("xpk", kid, { amt: add, t: Date.now() });
      await putDoc("xp", uid, { v });
      return [200, { ok: true, xp: v, add, mult }];
    });
  }

  if (op === "peek") { // boshqa o'yinchining ochiq profili: nik, ID, XP, personaj
    const t = String(b.target || "");
    if (!/^u[a-f0-9]{16}$/.test(t)) return bad("noto'g'ri akkaunt");
    const [pu, px] = await Promise.all([getDoc("users", t), getDoc("xp", t)]);
    if (!pu) return [404, { error: "topilmadi" }];
    return [200, { rk: RANK.view(await RANK.load(t)), nick: str(pu.nick || "?", 16), pid: str(pu.playerId || "", 12), xp: Math.max(0, Math.floor(+(px && px.v) || 0)), g: ["boy", "dgirl"].includes(pu.g) ? pu.g : "boy", bn: await (async () => { try { const us = await getDoc("uset", t); return us && BN_IDS.includes(us.bn) ? us.bn : "b1"; } catch (e) { return "b1"; } })(), hold: await holdFix(t, ((await getDoc("uset", t)) || {}).hold), ao: await aurOutOn(t), ...(await psLook(t)) }];
  }

  if (op === "pw_change") {
    const old = String(b.old || ""), nw = String(b.new || "");
    if (nw.length < 6 || nw.length > 64) return bad("Yangi parol 6-64 belgi bo'lsin");
    if (blocked("pw|" + uid, 6)) return [429, { error: "Juda ko'p urinish. 10 daqiqadan keyin qayta urinib ko'ring" }];
    const un = await getDoc("uname", uid), key = un ? String(un.un).toLowerCase() : "", rec = key ? await getDoc("login", key) : null;
    if (!rec || rec.uid !== uid) return bad("Akkaunt topilmadi");
    if (!same(rec.ph, (await scrypt(old, rec.salt)).toString("hex"))) { addTry("pw|" + uid); return [403, { error: "Eski parol noto'g'ri" }]; }
    const salt = nodeCrypto.randomBytes(16).toString("hex");
    await putDoc("login", key, { uid, salt, ph: (await scrypt(nw, salt)).toString("hex") });
    const cur = (await getDoc("auth", uid)) || {}, mine = sha(String(b.secret)); // boshqa qurilmalar chiqib ketadi
    await putDoc("auth", uid, { h: cur.h === mine ? mine : "", hs: [mine] });
    return [200, { ok: true }];
  }

  if (!admin) return [403, { error: "faqat admin" }];

  if (["ban", "unban", "ban_list", "staff_grant", "staff_revoke", "staff_list", "purge_prem_log"].includes(op) && !creator) return [403, { error: "Bu amal faqat CREATOR uchun" }];

  if (op === "online_ids") {
    const nowT = Date.now();
    const pr = await sb("docs?collection=eq.pres&select=id,data&limit=50000");
    return [200, { ids: pr.filter((r) => nowT - (+(r.data && r.data.t) || 0) < 45000).map((r) => r.id) }];
  }
  if (op === "staff_grant") {
    const t = String(b.target || ""), hrs = Math.floor(+b.hours);
    if (!/^u[a-f0-9]{16}$/.test(t) || t === uid) return bad("noto'g'ri akkaunt");
    if (!(hrs >= 1 && hrs <= 720)) return bad("muddat 1 soat – 30 kun");
    if (!(await getDoc("users", t))) return bad("akkaunt topilmadi");
    const until = Date.now() + hrs * 36e5;
    await putDoc("staff", t, { until, by: uid, t: Date.now() });
    STAFFC.delete(t);
    return [200, { ok: true, until }];
  }
  if (op === "staff_revoke") {
    const t = String(b.target || "");
    if (!/^u[a-f0-9]{16}$/.test(t)) return bad("noto'g'ri akkaunt");
    await sb("docs?collection=eq.staff&id=eq." + enc(t), { method: "DELETE", headers: { Prefer: "return=minimal" } });
    STAFFC.delete(t);
    return [200, { ok: true }];
  }
  if (op === "staff_list") {
    const rows = await sb("docs?collection=eq.staff&select=id,data&limit=200");
    const out = [];
    for (const r of rows) { const d = r.data || {}; if (+d.until <= Date.now()) continue; const u = (await getDoc("users", r.id)) || {}; out.push({ uid: r.id, nick: str(u.nick || "?", 16), pid: str(u.playerId || "", 12), until: +d.until }); }
    return [200, { list: out }];
  }
  if (op === "purge_prem_log") { // eski o'yindan qolgan "Premium berildi" yozuvlari bir marta o'chiriladi
    if (await getDoc("config", "prem_purged")) return [200, { ok: true, already: true }];
    await sb("docs?collection=eq.alog&data-%3E%3Eact=eq.grant_prem", { method: "DELETE", headers: { Prefer: "return=minimal" } });
    await putDoc("config", "prem_purged", { t: Date.now() });
    return [200, { ok: true }];
  }

  if (op === "ban") {
    const t = String(b.target || "");
    if (!/^u[a-f0-9]{16}$/.test(t) || t === uid || t === (await adminUid())) return bad("noto'g'ri akkaunt");
    await putDoc("ban", t, { by: uid, why: str(b.why, 80), t: Date.now() });
    BANS.add(t);
    return [200, { ok: true }];
  }
  if (op === "unban") {
    const t = String(b.target || "");
    if (!/^u[a-f0-9]{16}$/.test(t)) return bad("noto'g'ri akkaunt");
    await sb("docs?collection=eq.ban&id=eq." + enc(t), { method: "DELETE", headers: { Prefer: "return=minimal" } });
    BANS.delete(t);
    return [200, { ok: true }];
  }
  if (op === "ban_list") {
    const rows = await sb("docs?collection=eq.ban&order=updated_at.desc&limit=200&select=id,data");
    const out = [];
    for (const r of rows) { const u = (await getDoc("users", r.id)) || {}; out.push({ uid: r.id, nick: str(u.nick || "?", 16), pid: str(u.playerId || "", 12), why: str((r.data || {}).why, 80), t: (r.data || {}).t || 0 }); }
    return [200, { list: out }];
  }
  if (op === "panel_stats") {
    const nowT = Date.now(), live = (r) => nowT - (+(r.data && r.data.t) || 0) < 45000; // 45 soniya ichida signal bergan = online
    const t0 = Math.floor((Date.now() + 5 * 36e5) / 864e5) * 864e5 - 5 * 36e5; // bugun 00:00 (Toshkent)
    const [un, pr, ins] = await Promise.all([
      sb("docs?collection=eq.uname&select=id,updated_at&limit=50000"),
      sb("docs?collection=eq.pres&select=id,data&limit=50000"),
      sb("docs?collection=eq.inst&select=id&limit=50000"),
    ]);
    return [200, { accounts: un.length, newToday: un.filter((r) => Date.parse(r.updated_at) >= t0).length, online: pr.filter(live).length, today: pr.filter((r) => ((r.data || {}).t || 0) >= t0).length, installs: ins.length, banned: BANS.size }];
  }
  return bad("op");
}

// ---------- komanda (squad): xotirada saqlanadi, server qayta ishga tushsa tozalanadi ----------
const PARTIES = new Map(), PARTY_OF = new Map(), PINV = new Map(), UCACHE = new Map(), FCACHE = new Map(), UVER = new Map();
function ucacheDrop(uid) { // uInfo keshini tozalaydi va versiyani oshiradi (poyga: yozuv paytida hisoblanayotgan eski natija keshga tushmasin)
  try { UVER.set(uid, (UVER.get(uid) | 0) + 1); UCACHE.delete(uid); } catch (e) { /* kesh hali yaratilmagan (yuklanish vaqti) */ }
}
const PARTY_MAX = 5, INV_TTL = 60000, OFF_MS = 90000;
const gOk = (g) => (g === "dgirl" ? "dgirl" : "boy");
async function uInfo(uid) {
  const c = UCACHE.get(uid);
  if (c && Date.now() - c.t < 60000) return c.v;
  const ver = UVER.get(uid) | 0;
  const u = (await getDoc("users", uid)) || {};
  const v = { uid, nick: str(u.nick || "Player", 16), g: gOk(u.g), pid: str(u.playerId || "", 12), rk: await RANK.brief(uid), hold: await holdFix(uid, ((await getDoc("uset", uid)) || {}).hold), ao: await aurOutOn(uid), ...(await psLook(uid, gOk(u.g))) };
  if ((UVER.get(uid) | 0) === ver) UCACHE.set(uid, { t: Date.now(), v }); // hisoblash paytida yozuv bo'lgan bo'lsa keshlamaymiz
  return v;
}
async function friendSet(uid) {
  const c = FCACHE.get(uid);
  if (c && Date.now() - c.t < 15000) return c.s;
  const s = new Set((await getF(uid)).f);
  FCACHE.set(uid, { t: Date.now(), s });
  return s;
}
const presT = async (uid) => { const p = await getDoc("pres", uid); return p ? +p.t || 0 : 0; };
function partyLeave(uid) {
  const id = PARTY_OF.get(uid);
  if (!id) return;
  PARTY_OF.delete(uid);
  const P = PARTIES.get(id);
  if (!P) return;
  P.members = P.members.filter((m) => m !== uid);
  if (P.members.length <= 1) { P.members.forEach((m) => PARTY_OF.delete(m)); PARTIES.delete(id); return; }
  if (P.leader === uid) P.leader = P.members[0];
}
function partyJoin(uid, P) {
  if (PARTY_OF.get(uid) === P.id) return true;
  if (P.members.length >= PARTY_MAX) return false;
  partyLeave(uid);
  P.members.push(uid); PARTY_OF.set(uid, P.id);
  if (P.mode < P.members.length) P.mode = P.members.length;
  return true;
}
function partyEnsure(uid) {
  let P = PARTIES.get(PARTY_OF.get(uid));
  if (!P) { P = { id: "p" + nodeCrypto.randomBytes(5).toString("hex"), leader: uid, members: [uid], mode: 2, t: Date.now() }; PARTIES.set(P.id, P); PARTY_OF.set(uid, P.id); }
  return P;
}
async function partyApi(b) {
  const uid = String(b.uid || "");
  if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
  const op = String(b.op || ""), now = Date.now();
  for (const [k, arr] of PINV) { const a = arr.filter((i) => now - i.t < INV_TTL); if (a.length) PINV.set(k, a); else PINV.delete(k); }

  if (op === "invite") {
    const t = String(b.target || "");
    if (!/^u[a-f0-9]{16}$/.test(t) || t === uid) return bad("noto'g'ri o'yinchi");
    if (blocked("pinv|" + uid, 40)) return [429, { error: "Juda tez-tez. Birozdan keyin urinib ko‘ring" }];
    addTry("pinv|" + uid);
    if (!(await friendSet(uid)).has(t)) return [403, { error: "Faqat do‘stlarni taklif qilish mumkin" }];
    if (now - (await presT(t)) > 45000) return [409, { error: "Do‘st hozir onlayn emas" }];
    const mine = PARTY_OF.get(uid), theirs = PARTY_OF.get(t);
    if (theirs && theirs === mine) return [200, { ok: true, action: "already" }];
    if (theirs) { // do'st boshqa komandada: uning komandasiga qo'shilamiz
      const P = PARTIES.get(theirs);
      if (!P || !partyJoin(uid, P)) return [409, { error: "Komanda to‘lgan" }];
      return [200, { ok: true, action: "joined" }];
    }
    const P0 = mine ? PARTIES.get(mine) : null;
    if (P0 && P0.members.length >= PARTY_MAX) return [409, { error: "Komanda to‘lgan" }];
    const arr = (PINV.get(t) || []).filter((i) => i.from !== uid); arr.push({ from: uid, t: now }); PINV.set(t, arr);
    return [200, { ok: true, action: "invited" }];
  }
  if (op === "accept") {
    const from = String(b.from || ""), arr = PINV.get(uid) || [], inv = arr.find((i) => i.from === from);
    if (!inv) return [410, { error: "Taklif muddati tugagan" }];
    if (now - (await presT(from)) > 45000) { PINV.set(uid, arr.filter((i) => i.from !== from)); return [409, { error: "Taklif yuborgan o‘yinchi onlayn emas" }]; }
    const P = partyEnsure(from);
    if (!partyJoin(uid, P)) return [409, { error: "Komanda to‘lgan" }];
    PINV.delete(uid);
    return [200, { ok: true }];
  }
  if (op === "decline") {
    const from = String(b.from || ""), arr = (PINV.get(uid) || []).filter((i) => i.from !== from);
    if (arr.length) PINV.set(uid, arr); else PINV.delete(uid);
    return [200, { ok: true }];
  }
  if (op === "br") {
    const P = PARTIES.get(PARTY_OF.get(uid));
    if (!P || P.leader !== uid) return [403, { error: "Faqat lider boshlaydi" }];
    P.br = now;
    return [200, { ok: true }];
  }
  if (op === "leave") { partyLeave(uid); return [200, { ok: true }]; }
  if (op === "mode") {
    const P = PARTIES.get(PARTY_OF.get(uid));
    if (!P) return bad("komanda yo'q");
    if (P.leader !== uid) return [403, { error: "Faqat lider tanlay oladi" }];
    const n = Math.floor(+b.n);
    if (!(n >= 2 && n <= 5) || n < P.members.length) return bad("noto'g'ri tur");
    P.mode = n;
    return [200, { ok: true }];
  }
  if (op === "get") {
    let P = PARTIES.get(PARTY_OF.get(uid));
    if (P) { // oflayn a'zolarni olib tashlaymiz
      for (const m of [...P.members]) if (m !== uid && now - (await presT(m)) > OFF_MS) partyLeave(m);
      P = PARTIES.get(PARTY_OF.get(uid));
    }
    let party = null;
    if (P) party = { id: P.id, br: now - P.br < 20000 ? P.br : 0, leader: P.leader, mode: Math.max(P.mode, P.members.length), members: await Promise.all(P.members.map(async (m) => ({ ...(await uInfo(m)), on: now - (await presT(m)) < 45000 }))) };
    const invites = await Promise.all((PINV.get(uid) || []).map(async (i) => ({ ...(await uInfo(i.from)), left: Math.max(0, INV_TTL - (now - i.t)) })));
    const fp = {}, fr = Array.isArray(b.fr) ? b.fr.slice(0, 60) : [];
    if (fr.length) {
      const fs = await friendSet(uid);
      for (const f of fr) { const id = String(f), pid = PARTY_OF.get(id), PP = pid && PARTIES.get(pid); if (fs.has(id) && PP) fp[id] = { size: PP.members.length, full: PP.members.length >= PARTY_MAX, mine: pid === PARTY_OF.get(uid) }; }
    }
    return [200, { party, invites, fp }];
  }
  return bad("op");
}

// Muzpin -> GameSet: buyurtma ma'lumotini so'rash (imzolangan)
async function payOrderInfo(raw, sig) {
  if (!paySigOk(raw, sig)) return [401, { error: "imzo noto'g'ri" }];
  let b; try { b = JSON.parse(raw); } catch { return bad("json"); }
  const code = safeId(b.code), o = code ? await getDoc("payord", code) : null;
  if (!o) return [404, { ok: false, error: "topilmadi" }];
  const u = (await getDoc("users", o.uid)) || {}, n = (await getDoc("uname", o.uid)) || {};
  const st = o.st === "pending" && Date.now() - o.t > PAY_TTL ? "expired" : o.st;
  return [200, { ok: true, code, st, item: o.item, cl: o.cl, sum: o.sum, nick: str(u.nick || n.un || "Player", 16), pid: str(u.playerId || "", 12) }];
}

// Muzpin -> GameSet: to'landi signali. Faqat imzo to'g'ri bo'lsa va summa mos kelsa CL qo'shiladi.
async function payWebhook(raw, sig) {
  if (!process.env.PAY_WEBHOOK_SECRET) return [503, { error: "To'lov tizimi ulanmagan" }];
  if (!paySigOk(raw, sig)) return [401, { error: "imzo noto'g'ri" }];
  let b; try { b = JSON.parse(raw); } catch { return bad("json"); }
  const code = safeId(b.code);
  if (!code) return bad("kod");
  return serial(async () => {
    const o = await getDoc("payord", code);
    if (!o) return [404, { error: "buyurtma topilmadi" }];
    if (o.st === "paid") return [200, { ok: true, dup: true }];
    if (b.status !== "success") return [200, { ok: true, ignored: true }];
    if (Math.floor(+b.amount) !== o.sum) {
      await putDoc("wfin", "f_" + code, { kind: "mismatch", uid: o.uid, code, got: Math.floor(+b.amount) || 0, need: o.sum, t: Date.now() });
      return bad("summa mos emas");
    }
    const now = Date.now();
    const g = o.kind === "prem"
      ? { uid: o.uid, type: "grant", cur: "prem", months: o.months, by: "sys", sys: 1, ref: "muzpin:" + code, t: now }
      : { uid: o.uid, type: "grant", cur: "cl", amt: o.cl, by: "sys", sys: 1, ref: "muzpin:" + code, t: now };
    await putDoc("ledger", "pay_" + code, g);
    await putDoc("payord", code, { ...o, st: "paid", paidAt: now, mpid: str(b.payment_id, 40) });
    return [200, { ok: true }];
  });
}

// ---------- chat: filtr va tezlik cheklovi ----------
const BADW = ["fuck", "fucking", "shit", "bitch", "cunt", "dick", "pussy", "asshole", "nigga", "nigger", "porn", "sik", "siktir", "skay", "qotaq", "jalab", "blyat", "blya", "suka", "pidor", "xuy", "huy", "ebat"];
const BADRE = new RegExp("(^|[^\\p{L}])(" + BADW.join("|") + ")(?=[^\\p{L}]|$)", "giu");
function chatClean(t) {
  t = String(t == null ? "" : t).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
  if (!t) return "";
  t = t.replace(/https?:\/\/\S+|www\.\S+|\S+\.(com|net|org|uz|ru|me|io|ly|gg)\b\S*/gi, "***");
  return t.replace(BADRE, (m, p) => p + "***");
}

const RANK = require("./rank-server")({ getDoc, putDoc, serial, checkAuth, str, bad });

async function api(name, body, ip) {
  if (!HAS_DB) return [503, { error: "baza ulanmagan" }];
  if (name === "register") return register(body);
  if (name === "login") return login(body, ip);
  if (name === "app") return appApi(body, ip);
  if (body && body.uid && BANS.has(String(body.uid))) return [403, { error: "Akkauntingiz bloklangan", banned: true }];
  if (name === "player") return playerApi(body);
  if (name === "db") return dbApi(body);
  if (name === "social") return social(body);
  if (name === "shop") return shopApi(body);
  if (name === "pay") return payApi(body);
  if (name === "party") return partyApi(body);
  if (name === "rank") return RANK.api(body);
  if (name === "jp") return jpApi(body);
  if (name === "akj") return akjApi(body);
  if (name === "shd") return shdApi(body);
  if (name === "pass") return passApi(body);
  if (name === "publish") return publishGame(body);
  if (name === "games_list") return gamesList();
  if (name === "game") return gameGet(body);
  if (name === "unpublish") return unpublishGame(body);
  if (body.collection !== "parkour") return [403, { error: "ruxsat yo'q" }];
  if (name === "get") {
    const id = String(body.id || "");
    if (!/^[A-Za-z0-9_-]{1,40}$/.test(id)) return [400, { error: "id" }];
    const rows = await sb("docs?collection=eq.parkour&id=eq." + enc(id) + "&select=data");
    return [200, { data: rows[0] ? rows[0].data : null }];
  }
  if (name === "set") {
    const uid = String(body.uid || "");
    if (!(await checkAuth(uid, String(body.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
    const data = cleanDoc(body.data);
    await sb("docs?on_conflict=collection,id", {
      method: "POST",
      headers: { Prefer: "resolution=merge-duplicates" },
      body: JSON.stringify({ collection: "parkour", id: uid, data, updated_at: new Date().toISOString() }),
    });
    return [200, { ok: true }];
  }
  if (name === "top") {
    const f = String(body.field);
    if (!TOP_FIELDS.has(f)) return [400, { error: "field" }];
    const dir = body.dir === "desc" ? -1 : 1;
    const n = Math.max(1, Math.min(100, parseInt(body.n) || 20));
    let rows = await sb("docs?collection=eq.parkour&select=id,data&limit=3000");
    rows = rows.filter((r) => r.data && typeof r.data[f] === "number" && r.data[f] > 0);
    rows.sort((x, y) => (x.data[f] - y.data[f]) * dir);
    return [200, { rows: rows.slice(0, n) }];
  }
  return [404, { error: "topilmadi" }];
}

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Allow-Methods": "POST, GET, OPTIONS" };

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  if (req.method === "OPTIONS") { res.writeHead(204, CORS); return res.end(); }
  if (req.method === "POST" && (url === "/pay/webhook" || url === "/pay/order")) {
    try {
      const [code, out] = await (url === "/pay/order" ? payOrderInfo : payWebhook)(await readRaw(req), req.headers["x-signature"]);
      res.writeHead(code, { "Content-Type": "application/json", ...CORS });
      return res.end(JSON.stringify(out));
    } catch (e) { res.writeHead(500, { "Content-Type": "application/json", ...CORS }); return res.end(JSON.stringify({ error: "server xatosi" })); }
  }
  if (req.method === "POST" && url.startsWith("/api/")) {
    try {
      const [code, out] = await api(url.slice(5), await readJson(req, url === "/api/publish" ? 700000 : 400000), String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim());
      res.writeHead(code, { "Content-Type": "application/json", ...CORS });
      return res.end(JSON.stringify(out));
    } catch (e) {
      console.log("api xato:", e.message);
      res.writeHead(500, { "Content-Type": "application/json", ...CORS });
      return res.end(JSON.stringify({ error: "server xatosi" }));
    }
  }
  if (url === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ ok: true, db: HAS_DB, rooms: rooms.size, players: wss.clients.size }));
  }
  if (String(req.url).split("?")[0] === "/.well-known/assetlinks.json") { // APK (TWA) brauzer paneli siz ochilishi uchun
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify([{ relation: ["delegate_permission/common.handle_all_urls"], target: { namespace: "android_app", package_name: "com.onrender.gameset_server.twa", sha256_cert_fingerprints: ["62:8C:59:E1:D3:95:2A:C0:AB:D7:A8:82:00:2B:08:33:FC:61:0C:FB:09:BD:CA:77:FC:6B:18:B7:5F:2B:2C:FD"] } }]));
  }
  const STATIC = { "/model.html": ["model.html", "text/html; charset=utf-8"], "/br.html": ["br.html", "text/html; charset=utf-8"], "/br.jpg": ["br.jpg", "image/jpeg"], "/manifest.json": ["manifest.json", "application/manifest+json"], "/sw.js": ["sw.js", "text/javascript"], "/icon-192.png": ["icon-192.png", "image/png"], "/icon-512.png": ["icon-512.png", "image/png"], "/.well-known/assetlinks.json": ["assetlinks.json", "application/json"] };
  if (url === "/intro.mp4") {
    const f = path.join(__dirname, "intro.mp4");
    return fs.stat(f, (err, st) => {
      if (err) { res.writeHead(404); return res.end("Topilmadi"); }
      const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || ""), h = { "Content-Type": "video/mp4", "Accept-Ranges": "bytes", "Cache-Control": "public, max-age=86400" };
      if (m && (m[1] || m[2])) {
        let a = m[1] ? +m[1] : Math.max(0, st.size - +m[2]), z = m[1] && m[2] ? Math.min(+m[2], st.size - 1) : st.size - 1;
        if (a > z || a >= st.size) { res.writeHead(416, { "Content-Range": "bytes */" + st.size }); return res.end(); }
        res.writeHead(206, { ...h, "Content-Range": "bytes " + a + "-" + z + "/" + st.size, "Content-Length": z - a + 1 });
        return fs.createReadStream(f, { start: a, end: z }).pipe(res);
      }
      res.writeHead(200, { ...h, "Content-Length": st.size });
      fs.createReadStream(f).pipe(res);
    });
  }
  if (STATIC[url]) {
    return fs.readFile(path.join(__dirname, STATIC[url][0]), (err, data) => {
      if (err) { res.writeHead(404); return res.end("Topilmadi"); }
      if (url === "/manifest.json") { try { const mj = JSON.parse(data.toString("utf8")); mj.orientation = "landscape"; data = Buffer.from(JSON.stringify(mj)); } catch (e) { /* o'zgarishsiz */ } }
      res.writeHead(200, { "Content-Type": STATIC[url][1], "Cache-Control": "no-cache" });
      res.end(data);
    });
  }
  if (url === "/" || url === "/index.html") {
    return fs.readFile(INDEX, (err, data) => {
      if (err) {
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end("GAMESET server ishlayapti (index.html hali yuklanmagan)");
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(data);
    });
  }
  res.writeHead(404);
  res.end("Topilmadi");
});

const wss = new WebSocketServer({ noServer: true });
RANK.pass = (uid, kills, dmg, party) => serial(async () => { // Battle Royale o'yini Pass missiyalariga hisoblanadi
  const s = await psGet(uid);
  for (const o of [s.md, s.mt]) { o.kill += kills; o.dmg += dmg; o.match += 1; if (party) o.party += 1; }
  await psPut(uid, s);
});
require("./br-server")(server, wss, RANK);

const num = (v) => (Number.isFinite(+v) ? Math.max(-5000, Math.min(5000, +v)) : 0);
const send = (ws, obj) => ws.readyState === 1 && ws.send(JSON.stringify(obj));

// faqat ruxsat etilgan maydonlar qabul qilinadi
function clean(p) {
  const o = {};
  if (!p || typeof p !== "object") return o;
  if ("n" in p) o.n = String(p.n).slice(0, 16);
  if ("g" in p) o.g = String(p.g).slice(0, 12);
  if ("pk" in p) o.pk = 1;
  if ("e" in p) o.e = String(p.e).replace(/[^a-z0-9_,]/g, "").slice(0, 150);
  if ("em" in p) o.em = /^em_[a-z]{1,12}\.\d{1,5}$/.test(String(p.em)) ? String(p.em) : "";
  for (const k of ["x", "y", "z", "r"]) if (k in p) o[k] = num(p[k]);
  for (const k of ["m", "j"]) if (k in p) o[k] = p[k] ? 1 : 0;
  return o;
}

function broadcast(from, obj) {
  const r = rooms.get(from.room);
  if (!r) return;
  for (const c of r) if (c !== from) send(c, obj);
}

function leave(ws) {
  if (!ws.room) return;
  const r = rooms.get(ws.room);
  if (r) {
    r.delete(ws);
    broadcast(ws, { t: "left", id: ws.id });
    if (r.size === 0) rooms.delete(ws.room);
  }
  ws.room = null;
}

// ===== SHOOTER MATCHMAKING (haqiqiy odamlar bilan; 30 soniyada odam topilmasa botlar qo'shiladi) =====
const MMQ = {}; // jamoa kattaligi -> navbat [{n, ws:[...], t0}]
const MATCHES = new Map();
const MM_BOT_MS = 30000;
const wsByUid = (uid) => { for (const c of wss.clients) if (c.sh && c.uid === uid && c.readyState === 1) return c; };
function mmRemove(en, why) {
  if (!en) return;
  const q = MMQ[en.k];
  if (q) { const i = q.indexOf(en); if (i >= 0) q.splice(i, 1); }
  for (const w of en.ws) { if (w.mm === en) { w.mm = null; send(w, { t: "mmx", r: why || "" }); } }
}
function mmStart(ws, bn, map) {
  if (ws.match || ws.mm) return;
  ws.bn = String(bn || "b1").replace(/[^a-z0-9]/g, "").slice(0, 6) || "b1";
  let team = [ws];
  if (ws.uid) {
    const P = PARTIES.get(PARTY_OF.get(ws.uid));
    if (P && P.members.length > 1) {
      if (P.leader !== ws.uid) return send(ws, { t: "mmx", r: "Faqat komanda boshlig‘i START bosadi" });
      team = [];
      for (const u of P.members) {
        const w = wsByUid(u);
        if (!w || w.match || w.mm) return send(ws, { t: "mmx", r: "Hamma komandadosh onlayn bo‘lishi kerak" });
        team.push(w);
      }
    }
  }
  if (team.length > 5) return send(ws, { t: "mmx", r: "Komanda juda katta" });
  const mp = map === "lab" ? "lab" : "desert", en = { n: team.length, map: mp, k: mp + ":" + team.length, ws: team, t0: Date.now() };
  (MMQ[en.k] = MMQ[en.k] || []).push(en);
  for (const w of team) { w.mm = en; if (!w.bn) w.bn = "b1"; send(w, { t: "mmq", n: en.n }); }
  mmTry(en.k);
}
function mmTry(n) {
  const q = MMQ[n];
  while (q && q.length >= 2) mmMatch(q.shift(), q.shift());
}
async function cosOf(w) { // o'yinchining match'dagi kiyimi (Aurora) va qurol skini
  const o = { ao: 0, gs: "", ak: 0, so: 0, pp: 0, sw: 0, aw: 0 };
  if (!w.uid) return o;
  let ps = null;
  try { ps = await psGet(w.uid); o.pp = ps.tier > 0 ? 1 : 0; o.so = psCode(psGen(psEq(ps), await psGenOf(w.uid))); } catch (e0) { ps = null; }
  try {
    const a = await aurGet(w.uid);
    if (a.own.out && a.eq.out) { const ap = Number.isInteger(w.ap) ? (w.ap & 63) : 63; o.ao = ap === 63 ? 1 : (ap ? 64 + ap : 0); }
    try { o.ak = (await akjGet(w.uid)).lv | 0; } catch (e2) {}
    try { const sh = await shdGet(w.uid), gg = String((w.p && w.p.g) || "boy"); o.aw = sh.lv | 0; o.sw = gg === "dgirl" ? (sh.own.g && sh.pg ? 64 + sh.pg : 0) : (sh.own.b && sh.pb ? 64 + sh.pb : 0); } catch (e3) {}
    if (a.own.m4 && a.eq.m4) o.gs = "a";
    else if (ps && psSkinOn(ps) && ps.eq.skin) o.gs = "p";
    else { const s = await jpGet(w.uid), sk = s.skin; if (sk && (sk.life || sk.until > Date.now()) && s.eq.skin) o.gs = "g"; }
  } catch (e) {}
  return o;
}
async function mmMatch(a, b) {
  const n = a.n, mid = "m" + nodeCrypto.randomBytes(4).toString("hex"), pl = [];
  const cos = new Map();
  await Promise.all([...a.ws, ...(b ? b.ws : [])].map(async (w) => { cos.set(w.id, await cosOf(w)); }));
  if ([a, b].some((en) => en && en.ws.some((w) => w.mm !== en))) { [a, b].forEach((en) => en && mmRemove(en, "")); return; }
  const add = (w, team) => pl.push({ id: w.id, team, n: String((w.p && w.p.n) || "Player").slice(0, 16), g: String((w.p && w.p.g) || "boy").slice(0, 12), bn: w.bn || "b1", ao: (cos.get(w.id) || {}).ao | 0, gs: (cos.get(w.id) || {}).gs || "", ak: (cos.get(w.id) || {}).ak | 0, so: (cos.get(w.id) || {}).so | 0, pp: (cos.get(w.id) || {}).pp | 0, sw: (cos.get(w.id) || {}).sw | 0, aw: (cos.get(w.id) || {}).aw | 0 });
  a.ws.forEach((w) => add(w, 0));
  if (b) b.ws.forEach((w) => add(w, 1)); else for (let i = 0; i < n; i++) pl.push({ id: "b" + i, team: 1, bot: 1 });
  const hum = [...a.ws, ...(b ? b.ws : [])];
  const M = { mid, ws: new Set(hum), host: hum[0].id };
  MATCHES.set(mid, M);
  for (const en of [a, b]) if (en) for (const w of en.ws) { w.mm = null; w.match = M; if (w.uid) PMATCH.set(w.uid, { mid, party: en.ws.length > 1, t: Date.now() }); }
  for (const w of hum) send(w, { t: "mf", mid, you: w.id, host: M.host, n, pl, map: a.map || "desert" });
}
function matchLeave(ws) {
  const M = ws.match;
  if (!M) return;
  ws.match = null; M.ws.delete(ws);
  for (const c of M.ws) send(c, { t: "sh", f: ws.id, d: { k: "left" } });
  if (M.host === ws.id) { const nh = [...M.ws][0]; if (nh) { M.host = nh.id; for (const c of M.ws) send(c, { t: "shhost", id: nh.id }); } }
  if (M.ws.size === 0) MATCHES.delete(M.mid);
}
setInterval(() => {
  const now = Date.now();
  for (const n in MMQ) for (const en of [...MMQ[n]]) if (now - en.t0 >= MM_BOT_MS) { MMQ[n].splice(MMQ[n].indexOf(en), 1); mmMatch(en, null); }
}, 1000);

wss.on("connection", (ws) => {
  ws.id = nextId++;
  ws.room = null;
  ws.p = {};
  ws.msgCount = 0;
  const timer = setInterval(() => (ws.msgCount = 0), 1000); // soniyasiga 40 tadan ko'p xabar e'tiborsiz

  ws.on("message", (raw) => {
    if (++ws.msgCount > (ws.match ? 90 : 40)) return;
    let m;
    try { m = JSON.parse(raw); } catch { return; }

    if (m.t === "join") {
      leave(ws);
      const code = String(m.room || "LOBBY").slice(0, 24);
      const r = rooms.get(code) || new Set();
      if (r.size >= MAX_PER_ROOM) return send(ws, { t: "full" });
      ws.p = clean(m.p);
      ws.uid = "";
      if (m.uid && m.secret && /^u[a-f0-9]{16}$/.test(String(m.uid))) checkAuth(String(m.uid), String(m.secret)).then((ok) => { if (ok) { ws.uid = String(m.uid); ws.p.u = ws.uid; passTier(ws.uid).then((v) => { ws.pp = v > 0 ? 1 : 0; }).catch(() => {}); } }).catch(() => {});
      ws.room = code;
      rooms.set(code, r);
      send(ws, { t: "joined", id: ws.id, peers: [...r].map((c) => ({ id: c.id, p: c.p })) });
      r.add(ws);
      broadcast(ws, { t: "pres", id: ws.id, p: ws.p });
    } else if (m.t === "pres" && ws.room) {
      const u0 = ws.p.u;
      ws.p = Object.assign(ws.p, clean(m.p));
      if (u0) ws.p.u = u0;
      broadcast(ws, { t: "pres", id: ws.id, p: ws.p });
    } else if (m.t === "chat" && ws.room) {
      if (!ws.uid) return send(ws, { t: "chat", id: 0, n: "GAMESET", text: "Chat uchun akkauntga kiring" });
      const now = Date.now(), text = chatClean(m.text);
      ws.ch = ws.ch || { last: 0, hist: [], txt: "", tt: 0 };
      ws.ch.hist = ws.ch.hist.filter((x) => now - x < 30000);
      if (!text || now - ws.ch.last < 900 || ws.ch.hist.length >= 12 || (text === ws.ch.txt && now - ws.ch.tt < 8000)) return;
      ws.ch.last = now; ws.ch.hist.push(now); ws.ch.txt = text; ws.ch.tt = now;
      const r = rooms.get(ws.room);
      if (r) for (const c of r) send(c, { t: "chat", id: ws.id, u: ws.uid, n: ws.p.n, g: ws.p.g, pp: ws.pp ? 1 : 0, text, ts: now });
    } else if (m.t === "hello") {
      ws.sh = 1;
      ws.p = Object.assign(ws.p || {}, clean(m.p));
      ws.uid = "";
      if (m.uid && m.secret && /^u[a-f0-9]{16}$/.test(String(m.uid))) checkAuth(String(m.uid), String(m.secret)).then((ok) => { if (ok) { ws.uid = String(m.uid); passTier(ws.uid).then((v) => { ws.pp = v > 0 ? 1 : 0; }).catch(() => {}); } }).catch(() => {});
    } else if (m.t === "mm") {
      if (m.p) ws.p = Object.assign(ws.p || {}, clean(m.p));
      if (!ws.sh) ws.sh = 1;
      ws.ap = Number.isInteger(m.ap) ? (m.ap & 63) : 63;
      mmStart(ws, m.bn, m.map);
    } else if (m.t === "mmc") {
      if (ws.mm) mmRemove(ws.mm, "");
    } else if (m.t === "ml") {
      matchLeave(ws);
    } else if (m.t === "sh" && ws.match && m.d && typeof m.d === "object") {
      if (JSON.stringify(m.d).length > 900) return;
      for (const c of ws.match.ws) if (c !== ws) send(c, { t: "sh", f: ws.id, d: m.d });
    }
  });

  ws.on("close", () => { clearInterval(timer); if (ws.mm) mmRemove(ws.mm, "Aloqa uzildi"); matchLeave(ws); leave(ws); });
  ws.on("error", () => {});
});

server.listen(PORT, () => console.log("GAMESET server port " + PORT));
if (HAS_DB) { loadBans(); setInterval(loadBans, 120000); }
