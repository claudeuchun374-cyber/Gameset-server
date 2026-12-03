// GAMESET · Shooter matchmaking (alohida modul). server.js ga faqat 1 qator qo'shiladi:
//   require("./shooter-mm")({ wss, PARTIES, PARTY_OF, checkAuth, send, nodeCrypto });
// Haqiqiy odamlar bilan o'ynash: navbat -> juftlash; 30 soniyada odam topilmasa raqib jamoa botlardan to'ldiriladi.
module.exports = function ({ wss, PARTIES, PARTY_OF, checkAuth, send, nodeCrypto }) {
  const MMQ = {};            // jamoa kattaligi -> navbat [{ n, ws:[...], t0 }]
  const MATCHES = new Map(); // match id -> { mid, ws:Set, host }
  const MM_BOT_MS = 30000;
  const str = (v, n) => String(v == null ? "" : v).slice(0, n);

  const wsByUid = (uid) => { for (const c of wss.clients) if (c.sh && c.uid === uid && c.readyState === 1) return c; };

  function mmRemove(en, why) {
    if (!en) return;
    const q = MMQ[en.n];
    if (q) { const i = q.indexOf(en); if (i >= 0) q.splice(i, 1); }
    for (const w of en.ws) if (w.mm === en) { w.mm = null; send(w, { t: "mmx", r: why || "" }); }
  }

  function mmStart(ws, bn) {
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
    const en = { n: team.length, ws: team, t0: Date.now() };
    (MMQ[en.n] = MMQ[en.n] || []).push(en);
    for (const w of team) { w.mm = en; if (!w.bn) w.bn = "b1"; send(w, { t: "mmq", n: en.n }); }
    mmTry(en.n);
  }

  function mmTry(n) {
    const q = MMQ[n];
    while (q && q.length >= 2) mmMatch(q.shift(), q.shift());
  }

  function mmMatch(a, b) {
    const n = a.n, mid = "m" + nodeCrypto.randomBytes(4).toString("hex"), pl = [];
    const add = (w, team) => pl.push({ id: w.id, team, n: (w.shp && w.shp.n) || "Player", g: (w.shp && w.shp.g) || "boy", bn: w.bn || "b1" });
    a.ws.forEach((w) => add(w, 0));
    if (b) b.ws.forEach((w) => add(w, 1)); else for (let i = 0; i < n; i++) pl.push({ id: "b" + i, team: 1, bot: 1 });
    const hum = [...a.ws, ...(b ? b.ws : [])];
    const M = { mid, ws: new Set(hum), host: hum[0].id };
    MATCHES.set(mid, M);
    for (const en of [a, b]) if (en) for (const w of en.ws) { w.mm = null; w.match = M; }
    for (const w of hum) send(w, { t: "mf", mid, you: w.id, host: M.host, n, pl });
  }

  function matchLeave(ws) {
    const M = ws.match;
    if (!M) return;
    ws.match = null; M.ws.delete(ws);
    for (const c of M.ws) send(c, { t: "sh", f: ws.id, d: { k: "left" } });
    if (M.host === ws.id) {
      const nh = [...M.ws][0];
      if (nh) { M.host = nh.id; for (const c of M.ws) send(c, { t: "shhost", id: nh.id }); }
    }
    if (M.ws.size === 0) MATCHES.delete(M.mid);
  }

  setInterval(() => {
    const now = Date.now();
    for (const n in MMQ) for (const en of [...MMQ[n]]) {
      if (now - en.t0 >= MM_BOT_MS) { MMQ[n].splice(MMQ[n].indexOf(en), 1); mmMatch(en, null); }
    }
  }, 1000);

  wss.on("connection", (ws) => {
    let cnt = 0;
    const tm = setInterval(() => (cnt = 0), 1000);
    ws.on("message", (raw) => {
      if (++cnt > 90) return;
      let m;
      try { m = JSON.parse(raw); } catch { return; }
      if (!m || typeof m.t !== "string") return;
      if (m.t === "hello") {
        ws.sh = 1; ws.uid = "";
        ws.shp = { n: str(m.p && m.p.n, 16), g: str(m.p && m.p.g, 12) };
        if (m.uid && m.secret && /^u[a-f0-9]{16}$/.test(String(m.uid))) {
          checkAuth(String(m.uid), String(m.secret)).then((ok) => { if (ok) ws.uid = String(m.uid); }).catch(() => {});
        }
      } else if (m.t === "mm") {
        ws.sh = 1;
        if (m.p) ws.shp = { n: str(m.p.n, 16) || (ws.shp && ws.shp.n) || "Player", g: str(m.p.g, 12) || (ws.shp && ws.shp.g) || "boy" };
        mmStart(ws, m.bn);
      } else if (m.t === "mmc") {
        if (ws.mm) mmRemove(ws.mm, "");
      } else if (m.t === "ml") {
        matchLeave(ws);
      } else if (m.t === "sh" && ws.match && m.d && typeof m.d === "object") {
        if (JSON.stringify(m.d).length > 900) return;
        for (const c of ws.match.ws) if (c !== ws) send(c, { t: "sh", f: ws.id, d: m.d });
      }
    });
    ws.on("close", () => { clearInterval(tm); if (ws.mm) mmRemove(ws.mm, "Aloqa uzildi"); matchLeave(ws); });
  });
};
                               
