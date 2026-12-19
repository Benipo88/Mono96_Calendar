// MONO96 カレンダー：通知を受け取って表示する係（サービスワーカー）
// 右側の大きい画像はベル（指定しないとAndroidが「B」を出すため）
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { d = { title: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(d.title || "MONO96", {
    body: d.body || "",
    icon: "bell-192.png", // 右側に出る大きい画像
    badge: "badge-96.png", // スマホの上の帯に出る小さいマーク
    tag: d.tag || undefined,
    data: { url: "./" },
  }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((cs) => {
    for (const c of cs) if ("focus" in c) return c.focus();
    return self.clients.openWindow("./");
  }));
});
