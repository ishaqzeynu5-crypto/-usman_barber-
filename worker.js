// worker.js — USMI BARBER Telegram Alert Worker (@Usmanbarberbot)
// Secrets required in Cloudflare Worker Settings (NEVER put in index.html or repo):
//   BOT_TOKEN -> Token from @BotFather for @Usmanbarberbot
//   CHAT_ID   -> Usman's numeric Telegram chat ID

const ALLOWED_ORIGIN = "https://ishaqzeynu5-crypto.github.io";
const RATE_LIMIT_MAX = 3;          // Max 3 bookings per IP
const RATE_LIMIT_WINDOW_SEC = 600; // Per 10 minutes
const DEDUP_WINDOW_SEC = 600;      // Block duplicate submissions for 10 minutes


function json(body, status, origin) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders(origin)
    }
  });
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function validate(data) {
  if (!data || typeof data !== "object") {
    return "Invalid request payload.";
  }

  // Honeypot anti-spam trap
  if (data.website && String(data.website).trim() !== "") {
    return "SPAM_SILENT";
  }

  const name = String(data.name || "").trim();
  const phone = String(data.phone || "").trim();
  const service = String(data.service || "").trim();
  const date = String(data.date || "").trim();
  const time = String(data.time || "").trim();
  const barber = String(data.barber || "").trim();

  if (name.length < 2 || name.length > 60) {
    return "Invalid name.";
  }

  const normalizedPhone = phone.replace(/[\s\-()]/g, "");
  if (!/^(\+?\d{9,15})$/.test(normalizedPhone)) {
    return "Invalid phone number.";
  }

  if (service.length < 2 || service.length > 80) {
    return "Invalid service.";
  }

  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return "Invalid date.";
  }

  const minAllowedMs = Date.now() - 36 * 60 * 60 * 1000;
  const bookingMs = Date.parse(`${date}T00:00:00Z`);
  if (Number.isNaN(bookingMs) || bookingMs < minAllowedMs) {
    return "Past date not allowed.";
  }

  if (time.length < 2 || time.length > 40) {
    return "Invalid time.";
  }

  if (barber.length < 2 || barber.length > 60) {
    return "Invalid barber.";
  }

  return null;
}

async function checkAntiSpam(request, ctx, dedupKey) {
  const cache = caches.default;
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const now = Math.floor(Date.now() / 1000);

  // 1. Per-IP rate limit
  const ipReq = new Request(`https://usmi-barber-limit.internal/ip/${encodeURIComponent(ip)}`);
  const ipHit = await cache.match(ipReq);
  let record = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_SEC };

  if (ipHit) {
    try {
      const parsed = await ipHit.json();
      if (parsed && parsed.resetAt > now) {
        record = parsed;
      }
    } catch (_) {}
  }

  if (record.count >= RATE_LIMIT_MAX) {
    return { ok: false, error: "Too many booking requests. Please try again later." };
  }

  // 2. Duplicate booking guard
  const dupReq = new Request(`https://usmi-barber-limit.internal/dup/${encodeURIComponent(dedupKey)}`);
  const dupHit = await cache.match(dupReq);
  if (dupHit) {
    return { ok: false, error: "Duplicate booking already submitted." };
  }

  record.count += 1;
  const ttl = Math.max(60, record.resetAt - now);

  ctx.waitUntil(
    Promise.all([
      cache.put(
        ipReq,
        new Response(JSON.stringify(record), {
          headers: { "Cache-Control": `public, max-age=${ttl}` }
        })
      ),
      cache.put(
        dupReq,
        new Response("1", {
          headers: { "Cache-Control": `public, max-age=${DEDUP_WINDOW_SEC}` }
        })
      )
    ])
  );

  return { ok: true };
}

const VIDEO_STORE_KEY = "https://usmi-barber-videos.internal/list";

function corsHeaders(origin) {
  if (origin === ALLOWED_ORIGIN) {
    return {
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    };
  }
  return { "Vary": "Origin" };
}

function buildSafeStreamUrl(requestUrl, fileId) {
  const u = new URL(requestUrl);
  return `${u.origin}${u.pathname}?action=stream&file_id=${encodeURIComponent(fileId)}`;
}

async function readVideoList(requestUrl) {
  try {
    const hit = await caches.default.match(new Request(VIDEO_STORE_KEY));
    if (!hit) return [];
    const arr = await hit.json();
    if (!Array.isArray(arr)) return [];
    return arr.map((item) => {
      if (!item || typeof item !== "object") return item;
      const fid = String(item.file_id || "").trim();
      if (fid) {
        return { ...item, url: buildSafeStreamUrl(requestUrl, fid) };
      }
      if (typeof item.url === "string" && item.url.includes("api.telegram.org")) {
        return { ...item, url: "" };
      }
      return item;
    });
  } catch (_) {
    return [];
  }
}

async function writeVideoList(ctx, list) {
  const capped = list.slice(0, 30);
  ctx.waitUntil(
    caches.default.put(
      new Request(VIDEO_STORE_KEY),
      new Response(JSON.stringify(capped), {
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=2592000"
        }
      })
    )
  );
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin") || "";

    // Strict CORS: allow only https://ishaqzeynu5-crypto.github.io
    if (origin !== ALLOWED_ORIGIN) {
      return json({ ok: false, error: "Forbidden origin." }, 403, origin);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    if (!env.BOT_TOKEN || !env.CHAT_ID) {
      return json({ ok: false, error: "Server secrets missing." }, 500, origin);
    }

    const url = new URL(request.url);

    // GET /?action=videos — return stored Telegram videos
    if (request.method === "GET" && url.searchParams.get("action") === "videos") {
      const videos = await readVideoList(request.url);
      return json({ ok: true, videos }, 200, origin);
    }

    // GET /?action=stream&file_id=... — stream stored Telegram video through worker
    if (request.method === "GET" && url.searchParams.get("action") === "stream") {
      const fileId = String(url.searchParams.get("file_id") || "").trim();
      if (!fileId) {
        return json({ ok: false, error: "Missing file_id." }, 400, origin);
      }
      const fileRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/getFile?file_id=${encodeURIComponent(fileId)}`);
      const fileData = await fileRes.json().catch(() => ({}));
      if (!fileRes.ok || !fileData.ok || !fileData.result || !fileData.result.file_path) {
        return json({ ok: false, error: "Telegram file not found." }, 404, origin);
      }
      const tgStreamRes = await fetch(`https://api.telegram.org/file/bot${env.BOT_TOKEN}/${fileData.result.file_path}`);
      if (!tgStreamRes.ok || !tgStreamRes.body) {
        return json({ ok: false, error: "Unable to stream video." }, 502, origin);
      }
      const headers = new Headers(corsHeaders(origin));
      headers.set("Content-Type", tgStreamRes.headers.get("Content-Type") || "video/mp4");
      headers.set("Cache-Control", "public, max-age=3600");
      return new Response(tgStreamRes.body, { status: 200, headers });
    }

    // DELETE /?action=videos&index=N — remove video entry from list
    if (request.method === "DELETE" && url.searchParams.get("action") === "videos") {
      const idx = parseInt(url.searchParams.get("index") || "-1", 10);
      const current = await readVideoList(request.url);
      if (idx >= 0 && idx < current.length) {
        current.splice(idx, 1);
        await writeVideoList(ctx, current);
      }
      return json({ ok: true, videos: current }, 200, origin);
    }

    if (request.method !== "POST") {
      return json({ ok: false, error: "Method not allowed." }, 405, origin);
    }

    const contentType = request.headers.get("Content-Type") || "";

    // POST multipart/form-data — upload video file directly to Telegram via sendVideo
    if (contentType.includes("multipart/form-data")) {
      let formData;
      try {
        formData = await request.formData();
      } catch (_) {
        return json({ ok: false, error: "Invalid multipart form data." }, 400, origin);
      }

      const file = formData.get("video");
      if (!file || typeof file.arrayBuffer !== "function") {
        return json({ ok: false, error: "Missing video file." }, 400, origin);
      }

      const rawMime = String(file.type || "");
      const rawName = String(file.name || "video.mp4");
      if (rawMime && !/^video\//i.test(rawMime) && !/\.(mp4|mov|webm|m4v|3gp|avi|mkv|ogg)$/i.test(rawName)) {
        return json({ ok: false, error: "Only video/* files are allowed." }, 400, origin);
      }

      const title = String(formData.get("title") || "Haircut Video").trim().slice(0, 80);
      const duration = String(formData.get("duration") || "").trim().slice(0, 20);
      const thumb = String(formData.get("thumb") || "").trim();

      const tgForm = new FormData();
      tgForm.append("chat_id", String(env.CHAT_ID));
      tgForm.append("video", file, rawName);
      tgForm.append("caption", `💈 USMI BARBER — ${title}`);
      tgForm.append("supports_streaming", "true");

      const sendRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendVideo`, {
        method: "POST",
        body: tgForm
      });
      const sendData = await sendRes.json().catch(() => ({}));
      if (!sendRes.ok || !sendData.ok || !sendData.result) {
        return json({ ok: false, error: "Telegram video upload failed." }, 502, origin);
      }

      const tgVideo = sendData.result.video || sendData.result.animation || sendData.result.document || {};
      const fileId = tgVideo.file_id || "";
      if (!fileId) {
        return json({ ok: false, error: "No Telegram file_id returned." }, 502, origin);
      }

      const streamUrl = buildSafeStreamUrl(request.url, fileId);

      const videoItem = {
        id: String(sendData.result.message_id || Date.now()),
        file_id: fileId,
        title,
        titleEn: title,
        duration,
        thumb,
        url: streamUrl
      };

      const existing = await readVideoList(request.url);
      existing.push(videoItem);
      await writeVideoList(ctx, existing);

      return json({ ok: true, video: videoItem, videos: existing }, 200, origin);
    }

    let payload;
    try {
      payload = await request.json();
    } catch (_) {
      return json({ ok: false, error: "Invalid JSON." }, 400, origin);
    }

    const err = validate(payload);
    if (err === "SPAM_SILENT") {
      return json({ ok: true }, 200, origin);
    }
    if (err) {
      return json({ ok: false, error: err }, 400, origin);
    }

    const name = String(payload.name).trim();
    const phone = String(payload.phone).trim();
    const cleanPhone = phone.replace(/[\s\-()]/g, "");
    const service = String(payload.service).trim();
    const date = String(payload.date).trim();
    const time = String(payload.time).trim();
    const barber = String(payload.barber).trim();

    const spamCheck = await checkAntiSpam(request, ctx, `${cleanPhone}_${date}_${time}`);
    if (!spamCheck.ok) {
      return json({ ok: false, error: spamCheck.error }, 429, origin);
    }

    const alertText = [
      "💈 <b>NEW BOOKING — USMI BARBER</b>",
      "━━━━━━━━━━━━━━━━━━━━",
      `👤 <b>Name:</b> ${escapeHtml(name)}`,
      `📞 <b>Phone:</b> <a href="tel:${escapeHtml(cleanPhone)}">${escapeHtml(phone)}</a>`,
      `✂️ <b>Service:</b> ${escapeHtml(service)}`,
      `💈 <b>Barber:</b> ${escapeHtml(barber)}`,
      `📅 <b>Date:</b> ${escapeHtml(date)}`,
      `⏰ <b>Time:</b> ${escapeHtml(time)}`,
      "━━━━━━━━━━━━━━━━━━━━",
      "📍 <i>ሎሚ ሜዳ፣ ከዳሽን ባንክ ዝቅ ብሎ</i>"
    ].join("\n");

    const tgRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: env.CHAT_ID,
        text: alertText,
        parse_mode: "HTML",
        disable_web_page_preview: true
      })
    });

    const tgData = await tgRes.json().catch(() => ({}));
    if (!tgRes.ok || !tgData.ok) {
      return json({ ok: false, error: "Telegram delivery failed." }, 502, origin);
    }

    return json({ ok: true }, 200, origin);
  }
};
