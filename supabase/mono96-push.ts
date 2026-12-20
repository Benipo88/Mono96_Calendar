// @ts-nocheck  （型の細かい確認は省略。動作は確認済み）
// MONO96 カレンダー：通知を送る係（Supabase Edge Function「mono96-push」）
// ・mode "key"  ：通知用の公開鍵を返す（はじめての時は鍵を作って保存する）
// ・mode "test" ：ログイン中の本人に、テスト通知を送る
// ・mode "cron" ：30分ごと（毎時0分・30分）に時計係（pg_cron）から呼ばれ、時間になった通知を送る
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const APP_URL = "https://benipo88.github.io/mono96_calendar/";
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-cron-secret",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });

// ---------- 小さな道具 ----------
const te = new TextEncoder();
const b64u = (b: ArrayBuffer | Uint8Array) => {
  const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = ""; for (const c of u) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (s: string) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const cat = (...a: Uint8Array[]) => {
  const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0;
  for (const x of a) { o.set(x, i); i += x.length; } return o;
};
async function hkdf(salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, len: number) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}

// ---------- 通知用の鍵（VAPID） ----------
type Keys = { pub: string; priv: JsonWebKey };
let keysCache: Keys | null = null;
async function getKeys(): Promise<Keys> {
  if (keysCache) return keysCache;
  const { data, error } = await db.from("push_config").select("vapid_public,vapid_private").eq("id", 1).single();
  if (error) throw error;
  if (data.vapid_public && data.vapid_private) return (keysCache = { pub: data.vapid_public, priv: data.vapid_private });
  // はじめての時：鍵を作って、Supabaseの中だけに保存する（外には出さない）
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pub = b64u(await crypto.subtle.exportKey("raw", kp.publicKey));
  const priv = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const up = await db.from("push_config").update({ vapid_public: pub, vapid_private: priv }).eq("id", 1).is("vapid_public", null);
  if (up.error) throw up.error;
  keysCache = null; // ほかの呼び出しが先に作っていたら、そちらを使う
  const again = await db.from("push_config").select("vapid_public,vapid_private").eq("id", 1).single();
  if (again.error) throw again.error;
  return (keysCache = { pub: again.data.vapid_public, priv: again.data.vapid_private });
}

async function vapidAuth(endpoint: string, k: Keys) {
  const aud = new URL(endpoint).origin;
  const head = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(te.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: APP_URL })));
  const key = await crypto.subtle.importKey("jwk", k.priv, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(head + "." + body));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${k.pub}`;
}

// ---------- 通知の中身を暗号にする（RFC 8291 aes128gcm） ----------
export async function encrypt(payload: Uint8Array, p256dh: string, auth: string) {
  const ua = unb64u(p256dh), secret = unb64u(auth);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", ua, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(secret, shared, cat(te.encode("WebPush: info\0"), ua, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aes, cat(payload, new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // 4096
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}

type Sub = { id: number; user_id: string; endpoint: string; p256dh: string; auth: string };
// 1つのスマホに送る。もう使われていない受け取り先は消す
async function sendOne(s: Sub, msg: { title: string; body?: string; tag?: string }, k: Keys) {
  const body = await encrypt(te.encode(JSON.stringify(msg)), s.p256dh, s.auth);
  const r = await fetch(s.endpoint, {
    method: "POST",
    headers: {
      Authorization: await vapidAuth(s.endpoint, k),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: "86400",
      Urgency: "high",
    },
    body,
  });
  if (r.status === 404 || r.status === 410) await db.from("push_subs").delete().eq("id", s.id);
  return r.status;
}

// ---------- いつ・何を知らせるか ----------
const pad = (n: number) => String(n).padStart(2, "0");
const ymd = (d: Date) => `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
// 日本時間の「日づけ＋時刻」を、本当の時刻（ミリ秒）にする
const jst = (date: string, hm: string) => Date.parse(`${date}T${hm}:00+09:00`);
const addDays = (date: string, n: number) => { const d = new Date(date + "T00:00:00Z"); d.setUTCDate(d.getUTCDate() + n); return ymd(d); };
const md = (date: string) => `${+date.slice(5, 7)}/${+date.slice(8, 10)}`;
// 予定名から時刻の書き方（10:30／10時／10時半／午後3時）を外す（時刻は（10:00）の形で後ろに付ける）
const stripTime = (t: string) =>
  t.normalize("NFKC").replace(/(午後|PM|pm)?\s*\d{1,2}時(半|\d{1,2}分)?(から|〜|~)?/, "").replace(/\d{1,2}:\d{2}(から|〜|~)?/, "").replace(/\s+/g, " ").trim();

type Ev = { id: string; owner_id: string; title: string; memo: string; start_date: string; end_date: string | null; start_time: string | null; yearly: boolean; shared: boolean; who: string | null };
type Due = { key: string; at: number; title: string; ev: Ev };

// 送る時刻を、その時の日本時間の日づけで「今日／明日」に言いかえる
function label(at: number, target: string) {
  const today = ymd(new Date(at + 9 * 3600e3));
  if (target === today) return "今日";
  if (target === addDays(today, 1)) return "明日";
  return md(target);
}

export function plan(ev: Ev, whoTxt: string, nowMs: number): Due[] {
  const out: Due[] = [];
  // Supabaseの時刻は「16:40:00」のように秒まで入っているので、「16:40」にそろえる
  if (ev.start_time) ev = { ...ev, start_time: String(ev.start_time).slice(0, 5) };
  const birthday = /誕生日/.test(ev.title + (ev.memo || ""));
  const who = whoTxt && !birthday ? whoTxt + "：" : ""; // 誕生日♥には頭文字を付けない
  const name = (ev.start_time ? stripTime(ev.title) : ev.title.trim()) || ev.title.trim() || "（名前なし）";
  const add = (kind: string, occ: string, at: number, make: (l: string) => string) =>
    out.push({ key: `${ev.id}|${kind}|${occ}`, at, title: make(label(at, occ)), ev });

  // 毎年の予定は、今年と来年の分を考える
  const dates: string[] = [];
  if (ev.yearly && !ev.end_date) {
    const y = new Date(nowMs + 9 * 3600e3).getUTCFullYear();
    for (const yy of [y, y + 1]) {
      let m = ev.start_date.slice(5);
      if (m === "02-29" && !(yy % 4 === 0 && (yy % 100 !== 0 || yy % 400 === 0))) m = "02-28";
      dates.push(`${yy}-${m}`);
    }
  } else dates.push(ev.start_date);

  if (ev.end_date && ev.end_date !== ev.start_date) {
    // 期間の予定：はじめの日の前日20時・はじめの日7時・さいごの日の前日20時・さいごの日7時
    const f = ev.start_date, t = ev.end_date;
    add("s-1", f, jst(addDays(f, -1), "20:00"), (l) => `${l}から｜${who}${name}（〜${md(t)}）`);
    add("s0", f, jst(f, "07:00"), (l) => `${l}から｜${who}${name}（〜${md(t)}）`);
    add("e-1", t, jst(addDays(t, -1), "20:00"), (l) => `${l}まで｜${who}${name}（${md(f)}〜）`);
    add("e0", t, jst(t, "07:00"), (l) => `${l}まで｜${who}${name}（${md(f)}〜）`);
    return out;
  }
  for (const d of dates) {
    const mark = birthday ? "♥" : "";
    const tm = ev.start_time ? `（${ev.start_time}）` : "";
    add("d-1", d, jst(addDays(d, -1), "20:00"), (l) => `${l}｜${who}${mark}${name}${tm}`);
    if (birthday || !ev.start_time) add("d0", d, jst(d, "07:00"), (l) => `${l}｜${who}${mark}${name}${tm}`);
    else add("h-3", d, jst(d, ev.start_time) - 3 * 3600e3, (l) => `${l}｜${who}${mark}${name}${tm}`);
  }
  return out;
}

// ---------- 30分ごとの仕事 ----------
const WINDOW = 65 * 60e3; // 時計係は30分ごと。1回とんでも次で送れるよう、65分前までさかのぼる（同じ通知は2回送らない）
async function runCron() {
  const now = Date.now();
  const today = ymd(new Date(now + 9 * 3600e3));
  const [evs, fam, subs] = await Promise.all([
    db.from("events").select("id,owner_id,title,memo,start_date,end_date,start_time,yearly,shared,who")
      .or(`yearly.eq.true,and(start_date.gte.${addDays(today, -1)},start_date.lte.${addDays(today, 2)}),and(end_date.gte.${addDays(today, -1)},end_date.lte.${addDays(today, 2)})`),
    db.from("family_members").select("user_id,initial"),
    db.from("push_subs").select("id,user_id,endpoint,p256dh,auth"),
  ]);
  if (evs.error) throw evs.error; if (fam.error) throw fam.error; if (subs.error) throw subs.error;
  if (!subs.data.length) return { sent: 0 };
  const ini: Record<string, string> = {}; for (const r of fam.data) ini[r.user_id] = r.initial;
  const due: Due[] = [];
  for (const ev of evs.data as Ev[]) {
    const w = ev.who || ini[ev.owner_id] || "";
    for (const d of plan(ev, w, now)) if (d.at <= now && d.at > now - WINDOW) due.push(d);
  }
  if (!due.length) return { sent: 0 };
  const done = await db.from("push_log").select("key").in("key", due.map((d) => d.key));
  if (done.error) throw done.error;
  const seen = new Set(done.data.map((r) => r.key));
  const k = await getKeys();
  let sent = 0;
  for (const d of due) {
    if (seen.has(d.key)) continue;
    // 先に「送った」と書いてから送る（2回送らないため）
    const ins = await db.from("push_log").insert({ key: d.key });
    if (ins.error) continue; // ほかの呼び出しが先に送った
    // 「家族に見せる」予定は名簿の全員に、「自分だけ」は本人にだけ
    const to = (subs.data as Sub[]).filter((s) => d.ev.shared ? s.user_id in ini : s.user_id === d.ev.owner_id);
    for (const s of to) { try { await sendOne(s, { title: d.title, tag: d.key }, k); sent++; } catch (_) { /* 1台失敗しても続ける */ } }
  }
  // 3日より前の「送った」記録は消す
  await db.from("push_log").delete().lt("sent_at", new Date(now - 3 * 864e5).toISOString());
  return { sent };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  try {
    const { mode } = await req.json().catch(() => ({ mode: "" }));
    if (mode === "key") return json({ key: (await getKeys()).pub });
    if (mode === "test") {
      const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
      const { data: u, error } = await db.auth.getUser(token);
      if (error || !u.user) return json({ error: "ログインしてください" }, 401);
      const { data: subs } = await db.from("push_subs").select("id,user_id,endpoint,p256dh,auth").eq("user_id", u.user.id);
      if (!subs || !subs.length) return json({ error: "通知の受け取り先が登録されていません" }, 400);
      const k = await getKeys();
      const st = [];
      for (const s of subs as Sub[]) st.push(await sendOne(s, { title: "テスト｜MONO96から通知が届きました", tag: "test" }, k));
      return json({ status: st });
    }
    if (mode === "cron") {
      const { data } = await db.from("push_config").select("cron_secret").eq("id", 1).single();
      if (!data || !data.cron_secret || req.headers.get("x-cron-secret") !== data.cron_secret) return json({ error: "forbidden" }, 403);
      return json(await runCron());
    }
    return json({ error: "unknown mode" }, 400);
  } catch (e) {
    return json({ error: String((e as Error)?.message || e) }, 500);
  }
});
