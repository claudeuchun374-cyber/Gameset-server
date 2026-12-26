const { WebSocketServer } = require("ws");
function teams(list, mode) {
  const groups = {}, tm = [], size = [];
  list.forEach((w, i) => (groups[mode > 1 && w.code ? "c" + w.code : "s" + i] ||= []).push(i));
  Object.values(groups).sort((a, b) => b.length - a.length).forEach((g) => {
    for (let j = 0; j < g.length; j += mode) { const part = g.slice(j, j + mode); let k = 0; while ((size[k] || 0) + part.length > mode) k++; size[k] = (size[k] || 0) + part.length; part.forEach((i) => (tm[i] = k)); }
  });
  return tm;
}
module.exports = (server, wss, RANK) => {
  const br = new WebSocketServer({ noServer: true, maxPayload: 65536 }), queue = {};
  server.on("upgrade", (req, sock, head) => { const s = req.url.startsWith("/br-ws") ? br : wss; s.handleUpgrade(req, sock, head, (ws) => s.emit("connection", ws, req)); });
  const send = (w, o) => w && w.readyState === 1 && w.send(JSON.stringify(o));
  const start = (mode) => { const q = queue[mode]; if (!q) return; delete queue[mode]; clearTimeout(q.timer);
    const tm = teams(q.list, mode), room = { list: q.list, all: q.list.slice(), host: q.list[0], paid: new Set() }, seed = 1 + Math.floor(Math.random() * 1e6), cos = q.list.map((w) => w.cos);
    q.list.forEach((w, i) => { w.room = room; w.i = i; send(w, { t: "start", i, n: room.list.length, seed, cos, tm }); }); };
  br.on("connection", (ws) => {
    ws.on("message", (raw) => { let m; try { m = JSON.parse(raw); } catch (e) { return; } if (!m) return;
      if (m.t === "find" && !ws.room && ws.mode === undefined) { const mode = [1, 2, 3, 4, 5].includes(m.mode) ? m.mode : 1; ws.mode = mode; ws.cos = { bag: (m.cos && m.cos.bag) | 0, par: (m.cos && m.cos.par) | 0, box: (m.cos && m.cos.box) | 0, ms: m.cos && ["aur", "sp", "g"].includes(m.cos.ms) ? m.cos.ms : "", ak: Math.min(7, Math.max(0, (m.cos && m.cos.ak) | 0)), aw: Math.min(7, Math.max(0, (m.cos && m.cos.aw) | 0)), n: String((m.cos && m.cos.n) || "").slice(0, 20), g: String((m.cos && m.cos.g) || "").slice(0, 20), eq: m.cos && JSON.stringify(m.cos.eq || {}).length < 8000 ? m.cos.eq || {} : {} }; ws.code = String(m.code || "").slice(0, 40);
        const enter = () => { if (ws.readyState !== 1 || ws.room) return; const q = queue[mode] || (queue[mode] = { list: [], timer: setTimeout(() => start(mode), 60000) }); q.list.push(ws); q.list.forEach((w) => send(w, { t: "wait", n: q.list.length })); if (q.list.length >= 20) start(mode); };
        // reyting uchun akkauntni tekshiramiz; tasdiqlanmasa ham o'ynaydi, lekin ochko olmaydi
        const uid = String(m.uid || ""), sec = String(m.sec || "");
        if (RANK && uid && sec) RANK.checkAuth(uid, sec).then((ok) => { if (ok) ws.uid = uid; }).catch(() => {}).then(enter); else enter();
        return; }
      if (m.t === "now" && !ws.room) return start(ws.mode);
      const r = ws.room; if (!r) return;
      if (m.t === "res") { // host o'yin natijasini yuboradi -> har bir akkauntli o'yinchiga reyting ochkosi
        if (r.host === ws && RANK && Array.isArray(m.rows) && !r.rated) { r.rated = true;
          m.rows.slice(0, 20).forEach((row) => { const w = r.all[row && row.i | 0]; if (!w || !w.uid || r.paid.has(w.uid)) return; r.paid.add(w.uid);
            if (RANK.pass) RANK.pass(w.uid, Math.max(0, Math.min(19, row.k | 0)), Math.max(0, Math.min(30000, row.d | 0)), !!row.f).catch((e) => console.log("pass xato:", e.message));
            RANK.award(w.uid, { k: row.k, t: row.t, pl: row.pl, w: row.w }).then((o) => send(w, { t: "rk", ...o })).catch((e) => console.log("rank xato:", e.message)); }); }
        return; }
      if (r.host === ws) r.list.forEach((w) => w !== ws && send(w, m)); else send(r.host, { ...m, from: ws.i }); });
    ws.on("close", () => { const r = ws.room;
      if (!r) { const q = queue[ws.mode]; if (q) { q.list = q.list.filter((w) => w !== ws); if (!q.list.length) { clearTimeout(q.timer); delete queue[ws.mode]; } } return; }
      r.list = r.list.filter((w) => w !== ws); if (r.host === ws) { r.host = r.list[0]; send(r.host, { t: "host" }); } send(r.host, { t: "left", from: ws.i }); });
  });
};
module.exports.teams = teams;
