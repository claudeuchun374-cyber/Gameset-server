// GAMESET rank tizimi (Battle Royale reytingli rejim). Hamma sozlamalar shu faylning tepasida.
const SEASON = 1;                       // joriy sezon raqami (keyingi sezonda 2 qilinadi, eski sezon tarixda qoladi)
const NAMES = ["bronze", "silver", "gold", "platinum", "diamond", "master", "grandmaster", "champion", "immortal", "conqueror"];
const LABEL = ["Bronze", "Silver", "Gold", "Platinum", "Diamond", "Master", "Grandmaster", "Champion", "Immortal", "Conqueror"];
// Birinchi 5 ta chegara o'yinchi aytgan sonlar (jami ochko). SILVER2 ni 12000 deb yozgandingiz - men 1200 deb oldim, noto'g'ri bo'lsa shu yerdan o'zgartiring.
const FIXED = [0, 100, 300, 500, 1200];
const TOP = 150000;                     // Conqueror 1 yulduz
// Ochko qoidalari
const PTS = { kill: 30, top3: 70, win: 100, perMin: 36, earlyDeath: -28, earlySec: 90, lateMin: 5, lateMax: 25, winStacksTop3: false };
// Daraja uchun mukofot: har yangi darajaga birinchi marta yetganda XP (CL va skinlar keyin qo'shiladi)
const rewardXp = (i) => 50 + 25 * i;

// Daraja mukofotlari. k: sh=qalqon, it=kiyim/skin/logo/kepka (id, d=kun, 0=umrbod), cl=CL, xp2=2x XP (kun), nc=Name Change, cp=jekpot kuponi
const DAYS = [3, 3, 7, 7, 0]; // 5 yulduzli darajalar: 5*,4* = 3 kun, 3*,2* = 7 kun, 1* = umrbod
const CLI = [500, 1000, 2000, 3500, 5000], CLC = [1000, 3250, 5500, 7750, 10000];
function rewardsOf(i) {
  if (i < 3) return [{ k: "sh", n: [2, 2, 1][i] }];                                            // Bronze III/II/I
  if (i < 6) return [{ k: "it", id: "sb", d: [3, 5, 7][i - 3] }];                              // Silver: orqasida silver belgili kiyim
  if (i < 9) return [{ k: "it", id: "ak", d: [3, 7, 0][i - 6] }];                              // Gold: oltin AK47 skin
  if (i < 12) return [[{ k: "nc", n: 1 }], [{ k: "xp2", d: 1 }], [{ k: "cl", n: 30 }]][i - 9]; // Platinum
  if (i < 15) return [{ k: "cp", n: [10, 15, 25][i - 12] }];                                   // Diamond: jekpot kuponlari (jami 50)
  if (i < 20) return [{ k: "it", id: "lg", d: DAYS[i - 15] }];                                 // Master: profil logosi
  if (i < 25) return [{ k: "it", id: "cap", d: DAYS[i - 20] }];                                // Grandmaster: S1 kepka
  if (i < 30) return [];                                                                       // Champion: hozircha faqat XP
  if (i < 35) return [{ k: "cl", n: CLI[i - 30] }];                                            // Immortal 500..5000 CL
  return [{ k: "cl", n: CLC[i - 35] }];                                                        // Conqueror 1000..10000 CL
}

// 40 ta daraja: Bronze..Diamond (har biri III-II-I = 15 ta), keyin Master..Conqueror (har biri 5 yulduz -> 1 yulduz = 25 ta)
const TH = (() => {
  const t = FIXED.slice(), n = 40, L = t.length, a = t[L - 1];
  const r = Math.pow(TOP / a, 1 / (n - L));
  for (let i = L; i < n; i++) t.push(Math.round((a * Math.pow(r, i - L + 1)) / 50) * 50);
  t[n - 1] = TOP;
  for (let i = 1; i < n; i++) if (t[i] <= t[i - 1]) t[i] = t[i - 1] + 50;
  return t;
})();
const tierRank = (i) => (i < 15 ? Math.floor(i / 3) : 5 + Math.floor((i - 15) / 5));
const tierSub = (i) => (i < 15 ? 3 - (i % 3) : 5 - ((i - 15) % 5)); // 3,2,1 yoki 5,4,3,2,1
const tierOf = (p) => { let i = 0; while (i < TH.length - 1 && p >= TH[i + 1]) i++; return i; };

module.exports = (ctx) => {
  const { getDoc, putDoc, serial, checkAuth, str, bad } = ctx;
  const clampN = (v, a, b) => Math.max(a, Math.min(b, Math.floor(+v) || 0));

  const newDoc = () => ({ s: SEASON, p: 0, b: 0, g: 0, mx: -1, hist: {}, t: 0 });
  const load = async (uid) => {
    const d = (await getDoc("rank", uid)) || newDoc();
    d.hist = d.hist && typeof d.hist === "object" ? d.hist : {};
    d.p = Math.max(0, Math.floor(+d.p) || 0); d.b = Math.max(0, Math.floor(+d.b) || 0); d.mx = d.mx == null ? -1 : Math.max(-1, Math.floor(+d.mx) || 0); d.g = Math.max(0, Math.floor(+d.g) || 0);
    d.sh = Math.max(0, d.sh | 0); d.cp = Math.max(0, d.cp | 0); d.own = d.own && typeof d.own === "object" ? d.own : {};
    return d;
  };
  const view = (d) => {
    const t = tierOf(d.p), hist = { ...d.hist, [d.s || SEASON]: { t, b: Math.max(d.b, t), p: d.p } };
    return { s: d.s || SEASON, p: d.p, t, b: Math.max(d.b, t), g: d.g, cur: TH[t], next: t >= TH.length - 1 ? TH[t] : TH[t + 1], hist };
  };

  // bitta o'yin natijasidan ochko: k = kill, sec = tirik turgan soniya, pl = jamoa o'rni (1 = g'alaba), w = g'alaba
  function calc(k, sec, pl, w) {
    let d = 0;
    const top3 = pl <= 3;
    if (!w && k < 1 && !top3 && sec < PTS.earlySec) return PTS.earlyDeath; // tushishi bilan kill qilmay o'ldi
    d += k * PTS.kill;
    if (w) d += PTS.win + (PTS.winStacksTop3 ? PTS.top3 : 0);
    else if (top3) d += PTS.top3;
    d += Math.round((PTS.perMin * sec) / 60);
    if (!w && !top3 && k < 1) d -= Math.round(PTS.lateMax - (PTS.lateMax - PTS.lateMin) * Math.min(1, sec / 600)); // uzoq tirik tursa jarima kamroq (25 -> 5)
    return d;
  }

  // bitta mukofotni berish (d = rank hujjati, u o'zgartiriladi va chaqiruvchi saqlaydi)
  async function give(uid, d, r, tier) {
    const now = Date.now();
    if (r.k === "sh") d.sh += r.n;
    else if (r.k === "cp") d.cp += r.n;
    else if (r.k === "it") {
      const cur = d.own[r.id];
      if (r.d === 0 || (cur && cur.u === 0)) d.own[r.id] = { u: 0 };
      else d.own[r.id] = { u: Math.max(now, cur && cur.u > now ? cur.u : 0) + r.d * 86400000 };
    } else if (r.k === "cl") await putDoc("ledger", "rk_" + uid + "_" + tier, { uid, type: "grant", cur: "cl", amt: r.n, by: "sys", sys: 1, ref: "rank:" + tier, t: now });
    else if (r.k === "xp2") { const jp = (await getDoc("jp", uid)) || {}, u0 = Math.max(0, +(jp.boost && jp.boost.until) || 0); await putDoc("jp", uid, { ...jp, boost: { until: Math.max(now, u0) + r.d * 86400000 } }); }
    else if (r.k === "nc") { const it = (await getDoc("itm", uid)) || {}; it.nc = (it.nc | 0) + r.n; await putDoc("itm", uid, it); }
  }
  // Samurai jekpoti: kupon 1 ta aylantirish o'rniga ketadi (chaqiruvchi serial ichida; bu yerda serial ishlatilmaydi)
  async function takeCoupons(uid, n) { const d = await load(uid); if (d.cp < n) return false; d.cp -= n; await putDoc("rank", uid, d); return true; }

  // o'yin tugagach chaqiriladi (br-server). Qaytaradi: {d, p, t0, t1, xp}
  async function award(uid, st) {
    const k = clampN(st.k, 0, 25), sec = clampN(st.t, 0, 1800), pl = clampN(st.pl, 1, 20) || 20, w = st.w ? 1 : 0;
    return serial(async () => {
      const d = await load(uid), t0 = tierOf(d.p); let delta = calc(k, sec, pl, w), shield = 0;
      if (delta < 0 && d.sh > 0) { d.sh--; delta = 0; shield = 1; } // qalqon: ochko yo'qotishdan saqlaydi (ochko ko'p bo'lsa ham)
      d.p = Math.max(0, Math.min(TOP + 5000, d.p + delta)); d.g++;
      const t1 = tierOf(d.p); d.b = Math.max(d.b, t1); d.s = d.s || SEASON; d.t = Date.now();
      d.hist[d.s] = { t: t1, b: d.b, p: d.p };
      let xp = 0; const got = [];
      for (let i = d.mx + 1; i <= t1; i++) { xp += rewardXp(i); for (const r of rewardsOf(i)) { await give(uid, d, r, i); got.push(r); } }
      d.mx = Math.max(d.mx, t1);
      await putDoc("rank", uid, d);
      if (xp > 0) { const cur = (await getDoc("xp", uid)) || {}; await putDoc("xp", uid, { v: Math.min(1e9, Math.max(0, Math.floor(+cur.v || 0)) + xp) }); }
      return { d: delta, p: d.p, t0, t1, xp, shield, got };
    });
  }

  const cfg = () => ({ rw: TH.map((_, i) => rewardsOf(i)), th: TH, names: NAMES, label: LABEL, season: SEASON, pts: PTS, xp: TH.map((_, i) => rewardXp(i)) });

  async function api(b) {
    const uid = String(b.uid || "");
    if (!(await checkAuth(uid, String(b.secret || "")))) return [403, { error: "akkaunt tasdiqlanmadi" }];
    const op = String(b.op || "");
    if (op === "me") { const d = await load(uid), now = Date.now(), own = {}; for (const k of Object.keys(d.own)) if (d.own[k].u === 0 || d.own[k].u > now) own[k] = d.own[k].u; return [200, { ...view(d), sh: d.sh, cp: d.cp, own, now, cfg: b.cfg ? cfg() : undefined }]; }
    if (op === "peek") {
      const t = String(b.target || "");
      if (!/^u[a-f0-9]{16}$/.test(t)) return bad("noto'g'ri akkaunt");
      return [200, view(await load(t))];
    }
    return bad("op");
  }

  // juda qisqa ko'rinish: komanda a'zolari va profil uchun (faqat daraja raqami)
  const brief = async (uid) => { try { const d = await load(uid); return tierOf(d.p); } catch (e) { return 0; } };

  return { api, award, takeCoupons, brief, view, load, calc, cfg, TH, checkAuth };
};
module.exports.TH = TH;
