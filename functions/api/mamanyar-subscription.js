const CATALOG = {
  monthly: { title: "اشتراک کامل یک‌ماهه", price: 399000, days: 30, grants: ["kitchen_full","monthly","chef","menuchin","meal_plan","foodpack_6-7","foodpack_8-9","foodpack_10-11","foodpack_12+"] },
  quarterly: { title: "اشتراک کامل سه‌ماهه", price: 1066000, days: 90, grants: ["kitchen_full","quarterly","chef","menuchin","meal_plan","foodpack_6-7","foodpack_8-9","foodpack_10-11","foodpack_12+"] },
  six_months: { title: "اشتراک کامل شش‌ماهه", price: 1867000, days: 180, grants: ["kitchen_full","six_months","chef","menuchin","meal_plan","foodpack_6-7","foodpack_8-9","foodpack_10-11","foodpack_12+"] },
  yearly: { title: "اشتراک کامل یک‌ساله", price: 3335000, days: 365, grants: ["kitchen_full","yearly","chef","menuchin","meal_plan","foodpack_6-7","foodpack_8-9","foodpack_10-11","foodpack_12+"] },
  "foodpack_6-7": { title: "بسته غذایی ۶ تا ۷ ماهگی · ۳۱ دستور", price: 100000, days: null, accessType: "permanent", grants: ["foodpack_6-7"] },
  "foodpack_8-9": { title: "بسته غذایی ۸ تا ۹ ماهگی · ۶۷ دستور", price: 220000, days: null, accessType: "permanent", grants: ["foodpack_8-9"] },
  "foodpack_10-11": { title: "بسته غذایی ۱۰ تا ۱۱ ماهگی · ۸۱ دستور", price: 260000, days: null, accessType: "permanent", grants: ["foodpack_10-11"] },
  "foodpack_12+": { title: "بسته غذایی ۱۲ ماه به بالا · ۳۱ دستور", price: 100000, days: null, accessType: "permanent", grants: ["foodpack_12+"] },
  growth: { title: "اشتراک یک‌ماهه بازی‌ها و فعالیت‌های تکاملی کودک", price: 250000, days: 30, grants: ["growth_full"] },
  chef: { title: "دستیار هوشمند آشپز", price: 199000, days: 30, grants: ["chef"] },
  menuchin: { title: "منوچین", price: 149000, days: 30, grants: ["menuchin"] },
  meal_plan: { title: "برنامه غذا", price: 149000, days: 30, grants: ["meal_plan"] },
  allergy: { title: "شروع غذای کمکی و معرفی آلرژن‌ها", price: 110880, days: null, accessType: "permanent", grants: ["allergy"] },
  blw: { title: "تغذیه به روش BLW", price: 299000, days: null, accessType: "permanent", grants: ["blw"] },
  picky_eater: { title: "راهکارهای علمی رفع بدغذایی کودک", price: 77280, days: null, accessType: "permanent", grants: ["picky_eater"] },
  menu: { title: "منوی غذای کمکی کودک", price: 133280, days: null, accessType: "permanent", grants: ["menu"] },
  asqbook: { title: "اشتراک یک‌ماهه بازی‌ها و فعالیت‌های تکاملی کودک", price: 250000, days: 30, grants: ["asqbook"] },
  sawiq_pack: { title: "بسته طب ایرانی: سویق کودک", price: 66080, days: null, accessType: "permanent", grants: ["sawiq_pack"] },
  iranian_weight: { title: "رژیم غذایی ۷ روزه افزایش وزن کودک", price: 299000, days: null, accessType: "permanent", grants: ["iranian_weight"] }
};
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, x-admin-secret",
    "vary": "Origin"
  }
});
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
const hash = async value => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
const encoder = new TextEncoder();
function toBase64(bytes) { let binary = ""; for (const byte of bytes) binary += String.fromCharCode(byte); return btoa(binary); }
function fromBase64(value) { const binary = atob(value); return Uint8Array.from(binary, c => c.charCodeAt(0)); }
async function derivePiiKey(env) {
  if (!env.EITAA_TOKEN) throw new Error("کلید رمزگذاری اطلاعات پرداخت تنظیم نشده است.");
  const master = await crypto.subtle.importKey("raw", encoder.encode(env.EITAA_TOKEN), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: encoder.encode("mamanyar-pii-v1"), info: encoder.encode("payment-personal-data") },
    master, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}
async function encryptPii(value, env) {
  const key = await derivePiiKey(env), iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(String(value || ""))));
  const combined = new Uint8Array(iv.length + cipher.length); combined.set(iv); combined.set(cipher, iv.length);
  return "v1." + toBase64(combined);
}
async function decryptPii(value, env) {
  if (!value || !String(value).startsWith("v1.")) return value || "";
  const packed = fromBase64(String(value).slice(3)), iv = packed.slice(0, 12), cipher = packed.slice(12);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await derivePiiKey(env), cipher);
  return new TextDecoder().decode(plain);
}
async function phoneLookup(phone, env) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.EITAA_TOKEN), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(phone)));
}
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
async function ensureTables(db, env) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS mamanyar_payment_requests (
    id TEXT PRIMARY KEY, payer_name TEXT NOT NULL, phone TEXT NOT NULL,
    tracking_number TEXT NOT NULL, items_json TEXT NOT NULL, amount INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', access_hash TEXT NOT NULL,
    created_at TEXT NOT NULL, reviewed_at TEXT,
    phone_lookup TEXT, privacy_consent_at TEXT
  )`).run();
  try { await db.prepare("ALTER TABLE mamanyar_payment_requests ADD COLUMN phone_lookup TEXT").run(); } catch (_) {}
  try { await db.prepare("ALTER TABLE mamanyar_payment_requests ADD COLUMN privacy_consent_at TEXT").run(); } catch (_) {}
  if (env && env.EITAA_TOKEN) {
    const legacy = await db.prepare("SELECT id,payer_name,phone,tracking_number FROM mamanyar_payment_requests WHERE payer_name NOT LIKE 'v1.%' OR phone NOT LIKE 'v1.%' OR tracking_number NOT LIKE 'v1.%' LIMIT 100").all();
    for (const row of legacy.results || []) {
      const [payerEnc, phoneEnc, trackingEnc, lookup] = await Promise.all([
        encryptPii(row.payer_name, env), encryptPii(row.phone, env), encryptPii(row.tracking_number, env), phoneLookup(row.phone, env)
      ]);
      await db.prepare("UPDATE mamanyar_payment_requests SET payer_name=?,phone=?,tracking_number=?,phone_lookup=? WHERE id=?")
        .bind(payerEnc, phoneEnc, trackingEnc, lookup, row.id).run();
    }
  }
  await db.prepare(`CREATE TABLE IF NOT EXISTS mamanyar_eitaa_welcome (
    user_id TEXT PRIMARY KEY, sent_at TEXT NOT NULL
  )`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS mamanyar_entitlements (
    id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL,
    entitlement_id TEXT NOT NULL, starts_at TEXT NOT NULL, expires_at TEXT NOT NULL,
    UNIQUE(request_id, entitlement_id)
  )`).run();
}
async function sendReceipt(env, message, file) {
  if (!env.EITAA_TOKEN || !env.EITAA_CHAT_ID) throw new Error("تنظیمات ربات ایتا کامل نیست.");
  const base = `https://eitaayar.ir/api/${encodeURIComponent(env.EITAA_TOKEN)}`;
  if (!file) {
    const response = await fetch("https://eitaayar.ir/api/app/sendMessage", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: env.EITAA_TOKEN, chat_id: env.EITAA_CHAT_ID, text: message })
    });
    let result = {}; try { result = await response.json(); } catch {}
    if (!response.ok || result.ok !== true || result.result !== "success") throw new Error("Eitaa sendMessage failed");
    return;
  }
  const form = new FormData();
  form.set("chat_id", env.EITAA_CHAT_ID);
  form.set("title", "رسید پرداخت مامان‌یار");
  form.set("caption", message);
  form.set("file", file, file.name || "mamanyar-receipt");
  const response = await fetch(base + "/sendFile", { method: "POST", body: form });
  const responseText = await response.text();
  let result = {};
  try { result = JSON.parse(responseText); } catch {}
  if (!response.ok || result.ok !== true) {
    const detail = String(result.description || result.error || responseText || "پاسخ نامعتبر از ایتا").slice(0, 300);
    throw new Error("Eitaa API HTTP " + response.status + ": " + detail);
  }
}
function isAdmin(request, env) {
  const secret = request.headers.get("x-admin-secret") || "";
  return Boolean(env.ADMIN_KEY && secret.length >= 16 && secret === env.ADMIN_KEY);
}
const EITAA_REVIEW_COUPON_HASH = "06000c1cf2474053fcc295b3f18d84854fdef6bb47335648c17ce05d352de873";
function getChosenItems(planId, selected) {
  const chosen = planId ? [planId] : Array.isArray(selected) ? [...new Set(selected.map(x => String(x?.id || x)).slice(0, 10))] : [];
  if (!chosen.length || chosen.some(id => !CATALOG[id])) return null;
  if (chosen.length > 1 && chosen.some(id => ["monthly","quarterly","six_months","yearly"].includes(id))) return null;
  return chosen.map(id => ({ id, ...CATALOG[id] }));
}
async function isReviewCouponValid(code) {
  const normalized = String(code || "").normalize("NFKC").replace(/[\\u200B-\\u200D\\uFEFF\\s]/g, "").replace(/[۰-۹]/g, d => String("۰۱۲۳۴۵۶۷۸۹".indexOf(d))).replace(/[٠-٩]/g, d => String("٠١٢٣٤٥٦٧٨٩".indexOf(d))).toUpperCase();
  if (!normalized || normalized.length > 40) return false;
  return (await hash(normalized)) === EITAA_REVIEW_COUPON_HASH;
}
async function validateCoupon(request) {
  let body; try { body = await request.json(); } catch { return json({ error: "درخواست نامعتبر است." }, 400); }
  const items = getChosenItems(String(body.plan_id || "").trim(), body.items);
  if (!items) return json({ error: "بسته انتخاب‌شده معتبر نیست." }, 400);
  if (!await isReviewCouponValid(body.coupon_code)) return json({ error: "کد تخفیف معتبر نیست." }, 400);
  return json({ ok: true, discount: items.reduce((sum, item) => sum + item.price, 0), amount: 0, reviewOnly: true });
}
async function submit(request, env) {
  const form = await request.formData();
  const file = form.get("receipt");
  const payer = String(form.get("payer_name") || "").trim().slice(0, 100);
  const tracking = String(form.get("tracking_number") || "").trim().slice(0, 80);
  const consent = String(form.get("privacy_consent") || "") === "true";
  const planId = String(form.get("plan_id") || "").trim();
  let selected = [];
  try { selected = JSON.parse(String(form.get("items") || "[]")); } catch {}
  const items = getChosenItems(planId, selected);
  if (!items) return json({ error: "بسته انتخاب‌شده معتبر نیست." }, 400);
  const subtotal = items.reduce((sum, item) => sum + item.price, 0);
  const regularAmount = items.length >= 2 ? subtotal - Math.round(subtotal * 0.2) : subtotal;
  const couponCode = String(form.get("coupon_code") || "").trim();
  const couponValid = couponCode ? await isReviewCouponValid(couponCode) : false;
  if (couponCode && !couponValid) return json({ error: "کد تخفیف معتبر نیست." }, 400);
  const amount = couponValid ? 0 : regularAmount;
  if (!couponValid && !env.EITAA_TOKEN) return json({ error: "تنظیمات امن سرور پرداخت کامل نیست." }, 503);
  if (!couponValid && payer.length < 2) return json({ error: "نام پرداخت‌کننده را وارد کنید." }, 400);
  if (!couponValid && !consent) return json({ error: "رضایت ارسال اطلاعات برای بررسی پرداخت ثبت نشده است." }, 400);
  if (amount > 0 && (!file || typeof file.arrayBuffer !== "function" || !/^image\/(jpeg|png|webp)$/.test(file.type) || file.size < 1 || file.size > 5 * 1024 * 1024))
    return json({ error: "برای پرداخت، رسید باید تصویر JPG، PNG یا WebP و حداکثر ۵ مگابایت باشد." }, 400);
  if (amount === 0 && file && typeof file.arrayBuffer !== "function") return json({ error: "فایل رسید معتبر نیست." }, 400);
  const id = crypto.randomUUID();
  const accessKey = hex(crypto.getRandomValues(new Uint8Array(32)));
  const accessHash = await hash(accessKey);
  const lookup = id;
  const now = new Date().toISOString();
  const meta = items.map(x => ({ id: x.id, title: x.title, price: x.price, days: x.days, accessType: x.accessType || "timed", grants: x.grants }));
  const [payerEnc, phoneEnc, trackingEnc] = await Promise.all([
    encryptPii(payer, env), encryptPii("", env), encryptPii(tracking, env)
  ]);
  await env.DB.prepare("INSERT INTO mamanyar_payment_requests (id,payer_name,phone,tracking_number,items_json,amount,status,access_hash,created_at,phone_lookup,privacy_consent_at) VALUES (?,?,?,?,?,?,'pending',?,?,?,?)")
    .bind(id, payerEnc, phoneEnc, trackingEnc, JSON.stringify(meta), amount, accessHash, now, lookup, consent ? now : null).run();
  if (couponValid) {
    const reviewedAt = now;
    await env.DB.prepare("UPDATE mamanyar_payment_requests SET status='approved',reviewed_at=? WHERE id=? AND status='pending'")
      .bind(reviewedAt, id).run();
    const statements = [];
    for (const item of meta) for (const grant of item.grants || []) {
      const expiresAt = item.accessType === "permanent"
        ? "9999-12-31T23:59:59.999Z"
        : new Date(Date.parse(reviewedAt) + Number(item.days || 30) * 86400000).toISOString();
      statements.push(env.DB.prepare("INSERT OR IGNORE INTO mamanyar_entitlements (request_id,entitlement_id,starts_at,expires_at) VALUES (?,?,?,?)")
        .bind(id, grant, reviewedAt, expiresAt));
    }
    if (statements.length) await env.DB.batch(statements);
  }
  const message = [
    couponValid ? "🎟️ درخواست کد تخفیف ۱۰۰٪ مامان‌یار (فعال‌سازی خودکار)" : "🧾 درخواست پرداخت جدید مامان‌یار",
    `شناسه: ${id}`,
    `نام پرداخت‌کننده: ${payer ? esc(payer) : "ثبت نشده (کد تخفیف ۱۰۰٪)"}`,
    tracking ? `شماره پیگیری: ${esc(tracking)}` : "شماره پیگیری: ثبت نشده",
    `بسته: ${meta.map(x => esc(x.title)).join("، ")}`,
    `مبلغ: ${amount.toLocaleString("fa-IR")} تومان`,
    couponValid ? "وضعیت: کد معتبر؛ خرید به‌صورت خودکار تأیید و فعال شد." : "",
    couponValid ? "" : "وضعیت: در انتظار بررسی و تأیید مدیر"
  ].filter(Boolean).join("\n");
  if (!couponValid) {
    try { await sendReceipt(env, message, file); }
    catch (error) {
      // Keep the provider response in server logs for diagnosis; never log the bot token or receipt.
      console.error("Mamanyar Eitaa sendFile failed:", error?.message || "unknown error");
      await env.DB.prepare("DELETE FROM mamanyar_payment_requests WHERE id = ?").bind(id).run();
      return json({ error: "ارسال رسید به ایتا انجام نشد؛ درخواست ثبت نشد. لطفاً چند دقیقه بعد دوباره تلاش کنید." }, 502);
    }
  }
  return json({ ok: true, requestId: id, accessKey, status: couponValid ? "approved" : "pending", amount });
}
async function validateEitaaInitData(raw, token) {
  if (!raw || typeof raw !== "string" || raw.length > 10000 || !token) return null;
  const params = new URLSearchParams(raw);
  const receivedHash = params.get("hash") || "";
  if (!/^[a-f0-9]{64}$/i.test(receivedHash)) return null;
  const pairs = [];
  for (const [key, value] of params.entries()) {
    if (key === "hash") continue;
    pairs.push([key, value]);
  }
  pairs.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  const checkString = pairs.map(([key, value]) => key + "=" + value).join("\n");
  const webAppKey = await crypto.subtle.importKey("raw", encoder.encode("WebAppData"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const secret = await crypto.subtle.sign("HMAC", webAppKey, encoder.encode(token));
  const signingKey = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const calculated = hex(await crypto.subtle.sign("HMAC", signingKey, encoder.encode(checkString)));
  const a = encoder.encode(calculated.toLowerCase()), c = encoder.encode(receivedHash.toLowerCase());
  if (a.length !== c.length) return null;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a[i] ^ c[i];
  if (mismatch !== 0) return null;
  const authDate = Number(params.get("auth_date") || 0);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authDate) || authDate < now - 86400 || authDate > now + 60) return null;
  let user;
  try { user = JSON.parse(params.get("user") || "null"); } catch { return null; }
  if (!user || !/^\d{1,20}$/.test(String(user.id || ""))) return null;
  return user;
}
async function sendWelcome(request, env) {
  let body;
  try { body = await request.json(); } catch { return json({ error: "درخواست نامعتبر است." }, 400); }
  const token = env.EITAA_APP_TOKEN || env.EITAA_TOKEN;
  if (!token) return json({ error: "توکن برنامه ایتا روی سرور تنظیم نشده است." }, 503);
  const user = await validateEitaaInitData(String(body.initData || ""), token);
  if (!user) return json({ error: "اطلاعات ورود ایتا معتبر یا تازه نیست." }, 401);
  const userId = String(user.id);
  const existing = await env.DB.prepare("SELECT user_id FROM mamanyar_eitaa_welcome WHERE user_id=?").bind(userId).first();
  if (existing) return json({ ok: true, alreadySent: true });
  if (user.allows_write_to_pm !== true && body.permissionGranted !== true)
    return json({ ok: false, permissionRequired: true });
  const reserved = await env.DB.prepare("INSERT OR IGNORE INTO mamanyar_eitaa_welcome (user_id,sent_at) VALUES (?,?)")
    .bind(userId, new Date().toISOString()).run();
  if (!(reserved.meta?.changes > 0)) return json({ ok: true, alreadySent: true });
  try {
    const response = await fetch("https://eitaayar.ir/api/app/sendMessage", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        token,
        chat_id: user.id,
        text: "🌷 به ماماهیلا خوش آمدید!\n\nهمراه هوشمند مادر و کودک؛ برای آگاهی از رشد، تغذیه و مراقبت کودک در کنار شما هستیم. امیدواریم تجربه‌ای آرام و کاربردی داشته باشید. 💜"
      })
    });
    let result = {};
    try { result = await response.json(); } catch {}
    if (!response.ok || result.ok !== true || result.result !== "success")
      throw new Error("Eitaa welcome API rejected the message");
    return json({ ok: true, sent: true });
  } catch (error) {
    await env.DB.prepare("DELETE FROM mamanyar_eitaa_welcome WHERE user_id=?").bind(userId).run();
    console.error("Mamanyar welcome message failed:", error?.message || "unknown error");
    return json({ error: "ارسال پیام خوش‌آمدگویی انجام نشد." }, 502);
  }
}
async function getStatus(url, env) {
  const key = url.searchParams.get("key") || "";
  if (!/^[a-f0-9]{64}$/.test(key)) return json({ entitlements: [] });
  const accessHash = await hash(key);
  const result = await env.DB.prepare(
    "SELECT e.entitlement_id AS id,e.starts_at AS startsAt,e.expires_at AS expiresAt,p.items_json AS purchaseItems FROM mamanyar_entitlements e JOIN mamanyar_payment_requests p ON p.id=e.request_id WHERE p.access_hash=? AND p.status='approved' AND e.expires_at>?"
  ).bind(accessHash, new Date().toISOString()).all();
  const entitlements = (result.results || []).filter(item => {
    if (item.id !== "growth_full") return true;
    try {
      const purchases = JSON.parse(item.purchaseItems || "[]");
      return purchases.some(purchase => ["growth", "asqbook"].includes(purchase.id));
    } catch { return false; }
  }).map(({ purchaseItems, ...item }) => item);
  return json({ entitlements });
}
async function adminGet(request, env) {
  if (!isAdmin(request, env)) return json({ error: "رمز مدیریت معتبر نیست." }, 401);
  // رسیدهای تأییدشده پس از ۷ روز از فهرست مدیریت و اطلاعات هویتی پاک می‌شوند.
  // رکورد حداقلی و entitlementها حفظ می‌شوند تا دسترسی خریداری‌شده قطع نشود.
  const retentionCutoff = new Date(Date.now() - 7 * 86400000).toISOString();
  if (env.EITAA_TOKEN) {
    const empty = await encryptPii("", env);
    await env.DB.prepare("UPDATE mamanyar_payment_requests SET payer_name=?,phone=?,tracking_number=? WHERE status='approved' AND reviewed_at IS NOT NULL AND reviewed_at<=?")
      .bind(empty, empty, empty, retentionCutoff).run();
  }
  const result = await env.DB.prepare("SELECT id,payer_name,phone,tracking_number,items_json,amount,status,created_at FROM mamanyar_payment_requests WHERE NOT (status='approved' AND reviewed_at IS NOT NULL AND reviewed_at<=?) ORDER BY created_at DESC LIMIT 100").bind(retentionCutoff).all();
  const requests = await Promise.all((result.results || []).map(async row => ({
    ...row,
    payer_name: await decryptPii(row.payer_name, env),
    phone: await decryptPii(row.phone, env),
    tracking_number: await decryptPii(row.tracking_number, env),
    items: JSON.parse(row.items_json || "[]")
  })));
  return json({ requests });
}
async function adminPost(request, env) {
  if (!isAdmin(request, env)) return json({ error: "رمز مدیریت معتبر نیست." }, 401);
  let body; try { body = await request.json(); } catch { return json({ error: "درخواست نامعتبر است." }, 400); }
  const id = String(body.id || ""), action = String(body.action || "");
  if (!/^[0-9a-f-]{36}$/i.test(id) || !["approve","reject"].includes(action)) return json({ error: "درخواست نامعتبر است." }, 400);
  const row = await env.DB.prepare("SELECT * FROM mamanyar_payment_requests WHERE id=?").bind(id).first();
  if (!row) return json({ error: "درخواست پیدا نشد." }, 404);
  if (row.status !== "pending") return json({ error: "این درخواست قبلاً بررسی شده است." }, 409);
  const now = new Date();
  const changed = await env.DB.prepare("UPDATE mamanyar_payment_requests SET status=?,reviewed_at=? WHERE id=? AND status='pending'")
    .bind(action === "approve" ? "approved" : "rejected", now.toISOString(), id).run();
  if (!(changed.meta?.changes > 0)) return json({ error: "این درخواست هم‌اکنون بررسی شده است." }, 409);
  if (action === "approve") {
    const items = JSON.parse(row.items_json || "[]");
    const statements = [];
    for (const item of items) for (const grant of item.grants || []) {
      const starts = now;
      // خریدهای مستقلِ آموزشی و بسته‌های غذایی دائمی‌اند؛ اشتراک‌ها و خدمات زمان‌دار تاریخ انقضا دارند.
      const expiresAt = item.accessType === "permanent"
        ? "9999-12-31T23:59:59.999Z"
        : new Date(starts.getTime() + Number(item.days || 30) * 86400000).toISOString();
      statements.push(env.DB.prepare("INSERT OR IGNORE INTO mamanyar_entitlements (request_id,entitlement_id,starts_at,expires_at) VALUES (?,?,?,?)")
        .bind(id, grant, starts.toISOString(), expiresAt));
    }
    if (statements.length) await env.DB.batch(statements);
  }
  return json({ ok: true, status: action === "approve" ? "approved" : "rejected" });
}
export async function onRequest({ request, env }) {
  const origin = request.headers.get("Origin") || "";
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
    "access-control-allow-origin": "*", "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, x-admin-secret", "access-control-max-age": "86400", "vary": "Origin"
  }});
  try {
    const url = new URL(request.url);
    if (request.method === "POST" && request.headers.get("content-type")?.includes("application/json")) {
      let actionBody; try { actionBody = await request.clone().json(); } catch { actionBody = {}; }
      // Coupon validation is stateless; do not wait for D1 setup or database availability.
      if (actionBody.action === "coupon_validate") return validateCoupon(request);
      if (actionBody.action === "welcome") {
        if (!env.DB) return json({ error: "پایگاه داده هیلافود در دسترس نیست." }, 503);
        await ensureTables(env.DB, env);
        return sendWelcome(request, env);
      }
    }
    if (!env.DB) return json({ error: "پایگاه داده هیلافود در دسترس نیست." }, 503);
    await ensureTables(env.DB, env);
    if (request.method === "POST" && request.headers.get("content-type")?.includes("multipart/form-data")) return submit(request, env);
    if (request.method === "GET" && url.searchParams.has("key")) return getStatus(url, env);
    if (request.method === "GET") return adminGet(request, env);
    if (request.method === "POST") return adminPost(request, env);
    return json({ error: "روش درخواست پشتیبانی نمی‌شود." }, 405);
  } catch (error) {
    return json({ error: error?.message || "خطای داخلی سرور." }, 500);
  }
}
