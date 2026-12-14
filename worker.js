// worker.js — USMI BARBER Telegram Alert & Video Proxy Worker (@Usmanbarberbot)
// Secrets required in Cloudflare Worker Settings (NEVER put in index.html or repo):
//   BOT_TOKEN -> Token from @BotFather for @Usmanbarberbot
//   CHAT_ID   -> Usman's numeric Telegram chat ID
// Optional Secret:
//   ADMIN_PIN -> Override barber PIN (defaults to SHA-256 hash of 1995)

const ALLOWED_ORIGIN = "https://ishaqzeynu5-crypto.github.io";
const DEFAULT_ADMIN_PIN_HASH = "e78f27ab3ef177a9926e6b90e572b9853ce6cf4d87512836e9ae85807ec9d7fe";
const RATE_LIMIT_MAX = 3;          // Max 3 bookings per IP
const RATE_LIMIT_WINDOW_SEC = 600; // Per 10 minutes
const DEDUP_WINDOW_SEC = 600;      // Block duplicate submissions for 10 minutes
const FILE_PATH_CACHE_TTL = 2700;  // 45 minutes (Telegram file_path stays valid >= 1 hour)

function corsHeaders(origin) {
  const allowOrigin = origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : ALLOWED_ORIGIN;
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Range, X-Admin-Pin",
    "Access-Control-Expose-Headers": "Accept-Ranges, Content-Length, Content-Range, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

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

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function verifyAdminPin(pin, env) {
  const candidate = String(pin || "").trim();
  if (!candidate) return false;
  if (env.ADMIN_PIN && String(env.ADMIN_PIN).trim() !== "") {
    return candidate === String(env.ADMIN_PIN).trim();
  }
  const hashed = await sha256Hex(candidate);
  return hashed === DEFAULT_ADMIN_PIN_HASH;
}

function buildSafeStreamUrl(requestUrl, fileId) {
  const u = new URL(requestUrl);
  return `${u.origin}${u.pathname}?action=stream&file_id=${encodeURIComponent(fileId)}`;
}

async function resolveTelegramFilePath(fileId, botToken, ctx) {
  const cache = caches.default;
  const cacheReq = new Request(`https://usmi-barber-tgfile.internal/${encodeURIComponent(fileId)}`);
  const hit = await cache.match(cacheReq);
  if (hit) {
    const cachedPath = await hit.text().catch(() => "");
    if (cachedPath) return { ok: true, filePath: cachedPath };
  }

  const fileRes = await fetch(
    `https://api.telegram.org/bot${botToken}/getFile?file_id=${encodeURIComponent(fileId)}`
  );
  const fileData = await fileRes.json().catch(() => ({}));
  if (!fileRes.ok || !fileData.ok || !fileData.result || !fileData.result.file_path) {
    return {
      ok: false,
      error: fileData.description || "Telegram file not found."
    };
  }

  const filePath = String(fileData.result.file_path);
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(
      cache.put(
        cacheReq,
        new Response(filePath, {
          headers: { "Cache-Control": `public, max-age=${FILE_PATH_CACHE_TTL}` }
        })
      )
    );
  }
  return { ok: true, filePath };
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

async function deleteTelegramMessage(messageId, env) {
  const cleanId = String(messageId || "").trim();
  if (!cleanId || !/^\d+$/.test(cleanId)) return;
  await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/deleteMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: env.CHAT_ID,
      message_id: Number(cleanId)
    })
  }).catch(() => {});
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin") || "";
    const url = new URL(request.url);
    const isStreamMethod = request.method === "GET" || request.method === "HEAD";
    const isStreamReq = isStreamMethod && url.searchParams.get("action") === "stream";

    // Strict CORS: allow only https://ishaqzeynu5-crypto.github.io
    // Note: native HTML5 <video src="..."> requests often omit the Origin header
    if (origin && origin !== ALLOWED_ORIGIN) {
      return json({ ok: false, error: "Forbidden origin." }, 403, origin);
    }
    if (!origin && !isStreamReq) {
      return json({ ok: false, error: "Forbidden origin." }, 403, origin);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(origin || ALLOWED_ORIGIN) });
    }

    if (!env.BOT_TOKEN || !env.CHAT_ID) {
      return json({ ok: false, error: "Server secrets (BOT_TOKEN / CHAT_ID) missing." }, 500, origin || ALLOWED_ORIGIN);
    }

    // GET/HEAD /?action=stream&file_id=... — stream stored Telegram video with HTTP Range / 206 support
    if (isStreamReq) {
      const fileId = String(url.searchParams.get("file_id") || "").trim();
      if (!fileId || !/^[A-Za-z0-9_=-]{8,250}$/.test(fileId)) {
        return json({ ok: false, error: "Invalid file_id." }, 400, origin || ALLOWED_ORIGIN);
      }

      const resolved = await resolveTelegramFilePath(fileId, env.BOT_TOKEN, ctx);
      if (!resolved.ok) {
        return json({ ok: false, error: resolved.error }, 404, origin || ALLOWED_ORIGIN);
      }

      const upstreamHeaders = {};
      const rangeHeader = request.headers.get("Range");
      if (rangeHeader) {
        upstreamHeaders["Range"] = rangeHeader;
      }

      const tgStreamRes = await fetch(
        `https://api.telegram.org/file/bot${env.BOT_TOKEN}/${resolved.filePath}`,
        {
          method: request.method,
          headers: upstreamHeaders
        }
      );

      if ((!tgStreamRes.ok && tgStreamRes.status !== 206) || (!tgStreamRes.body && request.method === "GET")) {
        return json({ ok: false, error: "Unable to stream video." }, 502, origin || ALLOWED_ORIGIN);
      }

      const headers = new Headers(corsHeaders(origin || ALLOWED_ORIGIN));
      const upstreamType = tgStreamRes.headers.get("Content-Type") || "";
      headers.set("Content-Type", upstreamType.startsWith("video/") ? upstreamType : "video/mp4");
      headers.set("Accept-Ranges", tgStreamRes.headers.get("Accept-Ranges") || "bytes");
      headers.set("Cache-Control", "public, max-age=3600");

      const contentLength = tgStreamRes.headers.get("Content-Length");
      if (contentLength) {
        headers.set("Content-Length", contentLength);
      }

      const contentRange = tgStreamRes.headers.get("Content-Range");
      if (contentRange) {
        headers.set("Content-Range", contentRange);
      }

      const outStatus = tgStreamRes.status === 206 ? 206 : 200;
      return new Response(request.method === "HEAD" ? null : tgStreamRes.body, {
        status: outStatus,
        headers
      });
    }

    // DELETE /?action=delete_video — PIN-protected Telegram message cleanup when deleting a video
    if (request.method === "DELETE" && url.searchParams.get("action") === "delete_video") {
      const providedPin = request.headers.get("X-Admin-Pin") || url.searchParams.get("pin") || "";
      if (!(await verifyAdminPin(providedPin, env))) {
        return json({ ok: false, error: "Unauthorized PIN." }, 401, origin);
      }

      const messageId = url.searchParams.get("message_id") || "";
      await deleteTelegramMessage(messageId, env);
      return json({ ok: true }, 200, origin);
    }

    if (request.method !== "POST") {
      return json({ ok: false, error: "Method not allowed." }, 405, origin);
    }

    const contentType = request.headers.get("Content-Type") || "";

    // POST multipart/form-data — PIN-protected upload of video file directly to Telegram via sendVideo
    if (contentType.includes("multipart/form-data")) {
      let formData;
      try {
        formData = await request.formData();
      } catch (_) {
        return json({ ok: false, error: "Invalid multipart form data." }, 400, origin);
      }

      const providedPin = request.headers.get("X-Admin-Pin") || formData.get("pin") || "";
      if (!(await verifyAdminPin(providedPin, env))) {
        return json({ ok: false, error: "Unauthorized PIN." }, 401, origin);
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

      const videoBytes = await file.arrayBuffer();
      if (!videoBytes || videoBytes.byteLength === 0) {
        return json({ ok: false, error: "Uploaded video file is empty." }, 400, origin);
      }
      if (videoBytes.byteLength > 50 * 1024 * 1024) {
        return json({ ok: false, error: "Video exceeds Telegram 50 MB limit." }, 413, origin);
      }

      const isWebm = /webm/i.test(rawMime) || /\.webm$/i.test(rawName);
      const cleanMime = isWebm ? "video/webm" : "video/mp4";
      const safeFileName = (rawName.replace(/[^A-Za-z0-9._-]/g, "_").replace(/\.[^.]+$/, "") || "video") + (isWebm ? ".webm" : ".mp4");
      const cleanBlob = new Blob([videoBytes], { type: cleanMime });

      const title = String(formData.get("title") || "Haircut Video").trim().slice(0, 80);
      const duration = String(formData.get("duration") || "").trim().slice(0, 20);
      const thumb = String(formData.get("thumb") || "").trim();

      const tgForm = new FormData();
      tgForm.append("chat_id", String(env.CHAT_ID));
      tgForm.append("video", cleanBlob, safeFileName);
      tgForm.append("caption", `💈 USMI BARBER — ${title}`);
      tgForm.append("supports_streaming", "true");

      let sendRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendVideo`, {
        method: "POST",
        body: tgForm
      });
      let sendData = await sendRes.json().catch(() => ({}));

      // Fallback to sendDocument if Telegram rejects container format on sendVideo
      if (!sendRes.ok || !sendData.ok || !sendData.result) {
        const docForm = new FormData();
        docForm.append("chat_id", String(env.CHAT_ID));
        docForm.append("document", cleanBlob, safeFileName);
        docForm.append("caption", `💈 USMI BARBER — ${title}`);
        const docRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendDocument`, {
          method: "POST",
          body: docForm
        });
        const docData = await docRes.json().catch(() => ({}));
        if (docRes.ok && docData.ok && docData.result) {
          sendRes = docRes;
          sendData = docData;
        } else {
          return json(
            { ok: false, error: sendData.description || docData.description || "Telegram video upload failed." },
            502,
            origin
          );
        }
      }

      const tgVideo = sendData.result.video || sendData.result.animation || sendData.result.document || {};
      const fileId = tgVideo.file_id || "";
      if (!fileId) {
        return json({ ok: false, error: "No Telegram file_id returned." }, 502, origin);
      }

      const streamUrl = buildSafeStreamUrl(request.url, fileId);

      const videoItem = {
        id: String(sendData.result.message_id || Date.now()),
        message_id: String(sendData.result.message_id || ""),
        file_id: fileId,
        title,
        titleEn: title,
        duration,
        thumb,
        url: streamUrl
      };

      return json({ ok: true, video: videoItem }, 200, origin);
    }

    let payload;
    try {
      payload = await request.json();
    } catch (_) {
      return json({ ok: false, error: "Invalid JSON." }, 400, origin);
    }

    // Optional JSON-based PIN-protected delete fallback
    if (payload && payload.action === "delete_video") {
      const providedPin = request.headers.get("X-Admin-Pin") || payload.pin || "";
      if (!(await verifyAdminPin(providedPin, env))) {
        return json({ ok: false, error: "Unauthorized PIN." }, 401, origin);
      }
      await deleteTelegramMessage(payload.message_id || "", env);
      return json({ ok: true }, 200, origin);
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
      return json({ ok: false, error: tgData.description || "Telegram delivery failed." }, 502, origin);
    }

    return json({ ok: true }, 200, origin);
  }
};
