// worker.js — USMI BARBER Telegram Alert, Video & Photo Proxy Worker (@Usmanbarberbot)
// Secrets required in Cloudflare Worker Settings (NEVER put in index.html or repo):
//   BOT_TOKEN -> Token from @BotFather for @Usmanbarberbot
//   CHAT_ID   -> Usman's numeric Telegram chat ID
//   ADMIN_PIN -> Required for barber login, uploads and deletes only.

const ALLOWED_ORIGIN = "https://ishaqzeynu5-crypto.github.io";
const PIN_FAILURE_LIMIT = 5;
const PIN_WINDOW_SEC = 600;
const checkingIPs = new Set();
const RATE_LIMIT_MAX = 3;          // Max 3 bookings per IP
const RATE_LIMIT_WINDOW_SEC = 600; // Per 10 minutes
const DEDUP_WINDOW_SEC = 600;      // Block duplicate submissions for 10 minutes
const FILE_PATH_CACHE_TTL = 2700;  // 45 minutes (Telegram file_path stays valid >= 1 hour)
const VIDEO_BLOB_CACHE_TTL = 3600; // 1 hour edge cache for fast Range/206 seeking

function isAllowedOrigin(origin) {
  if (!origin) return false;
  if (origin === ALLOWED_ORIGIN) return true;
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) return true;
  return false;
}

function corsHeaders(origin, allowAnyOrigin = false) {
  const allowOrigin = allowAnyOrigin
    ? (origin || "*")
    : (isAllowedOrigin(origin) ? origin : ALLOWED_ORIGIN);
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Range, X-Admin-Pin",
    "Access-Control-Expose-Headers": "Accept-Ranges, Content-Length, Content-Range, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function json(body, status, origin, allowAnyOrigin = false) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders(origin, allowAnyOrigin)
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

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

// Use the same rolling failure window for login, uploads and both delete routes.
async function checkBarberAccess(request, env, origin) {
  if (!isAllowedOrigin(origin)) {
    return json({ ok: false, error: "Forbidden origin." }, 403, origin, true);
  }
  if (typeof env.ADMIN_PIN !== "string" || !/^\d{4,8}$/.test(env.ADMIN_PIN)) {
    return json({ ok: false, code: "pin_setup", error: "Set ADMIN_PIN in Cloudflare to enable barber access." }, 503, origin);
  }

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const limited = () => json({ ok: false, error: "Too many PIN attempts. Try again later." }, 429, origin);
  // Reject overlapping checks for this IP while this isolate updates the edge cache.
  if (checkingIPs.has(ip)) return limited();
  checkingIPs.add(ip);
  try {
    const key = new Request(`https://usmi-barber-limit.internal/barber/${encodeURIComponent(ip)}`);
    const hit = await caches.default.match(key);
    const now = Date.now();
    const failures = hit ? (await hit.json()).filter(t => t > now - PIN_WINDOW_SEC * 1000) : [];
    if (failures.length >= PIN_FAILURE_LIMIT) return limited();

    const submitted = request.headers.get("X-Admin-Pin") || "";
    if (/^\d{4,8}$/.test(submitted)) {
      const [a, b] = await Promise.all([sha256(submitted), sha256(env.ADMIN_PIN)]);
      let difference = 0;
      for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
      if (difference === 0) return null;
    }

    failures.push(now);
    await caches.default.put(key, new Response(JSON.stringify(failures), {
      headers: { "Cache-Control": `public, max-age=${PIN_WINDOW_SEC}` }
    }));
    return json({ ok: false, error: "Incorrect PIN." }, 401, origin);
  } catch {
    return json({ ok: false, error: "Barber verification unavailable." }, 503, origin);
  } finally {
    checkingIPs.delete(ip);
  }
}

function buildSafeStreamUrl(requestUrl, fileId) {
  const u = new URL(requestUrl);
  return `${u.origin}${u.pathname}?action=stream&file_id=${encodeURIComponent(fileId)}`;
}

async function resolveTelegramFilePath(fileId, botToken, ctx, bypassCache = false) {
  const cache = caches.default;
  const cacheReq = new Request(`https://usmi-barber-tgfile.internal/${encodeURIComponent(fileId)}`);

  if (bypassCache) {
    await cache.delete(cacheReq).catch(() => {});
  } else {
    const hit = await cache.match(cacheReq);
    if (hit) {
      const cachedPath = await hit.text().catch(() => "");
      if (cachedPath) return { ok: true, filePath: cachedPath, fromCache: true };
    }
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
  return { ok: true, filePath, fromCache: false };
}

function parseByteRange(rangeHeader, totalBytes) {
  if (!rangeHeader || typeof rangeHeader !== "string") return null;
  const m = rangeHeader.trim().match(/^bytes=(\d*)-(\d*)$/i);
  if (!m) return { invalid: true };
  const startStr = m[1];
  const endStr = m[2];
  if (startStr === "" && endStr === "") return { invalid: true };

  let start;
  let end;
  if (startStr === "") {
    // Suffix byte range: bytes=-500
    const suffixLen = Number(endStr);
    if (!Number.isFinite(suffixLen) || suffixLen <= 0) return { invalid: true };
    start = Math.max(0, totalBytes - suffixLen);
    end = totalBytes - 1;
  } else {
    start = Number(startStr);
    end = endStr === "" ? totalBytes - 1 : Number(endStr);
  }

  if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= totalBytes || end < start) {
    return { unsatisfiable: true };
  }
  if (end >= totalBytes) {
    end = totalBytes - 1;
  }
  return { start, end };
}

async function handleVideoStream(request, url, env, ctx, origin) {
  const fileId = String(url.searchParams.get("file_id") || "").trim();
  if (!fileId || !/^[A-Za-z0-9_=-]{8,250}$/.test(fileId)) {
    return json({ ok: false, error: "Invalid file_id." }, 400, origin, true);
  }

  const rangeHeader = request.headers.get("Range");
  const cache = caches.default;
  const videoCacheReq = new Request(`https://usmi-barber-tgvideo.internal/${encodeURIComponent(fileId)}`);

  // Serve directly from edge cache when available for instant Range / 206 seeking
  const cachedFull = await cache.match(videoCacheReq);
  if (cachedFull) {
    const buf = await cachedFull.arrayBuffer();
    const total = buf.byteLength;
    const cType = cachedFull.headers.get("Content-Type") || "video/mp4";
    const baseHeaders = new Headers(corsHeaders(origin, true));
    baseHeaders.set("Content-Type", cType);
    baseHeaders.set("Accept-Ranges", "bytes");
    baseHeaders.set("Cache-Control", `public, max-age=${VIDEO_BLOB_CACHE_TTL}`);

    if (rangeHeader) {
      const parsed = parseByteRange(rangeHeader, total);
      if (parsed && parsed.unsatisfiable) {
        baseHeaders.set("Content-Range", `bytes */${total}`);
        return new Response(null, { status: 416, headers: baseHeaders });
      }
      if (parsed && !parsed.invalid) {
        const chunk = buf.slice(parsed.start, parsed.end + 1);
        baseHeaders.set("Content-Range", `bytes ${parsed.start}-${parsed.end}/${total}`);
        baseHeaders.set("Content-Length", String(chunk.byteLength));
        return new Response(request.method === "HEAD" ? null : chunk, {
          status: 206,
          headers: baseHeaders
        });
      }
    }

    baseHeaders.set("Content-Length", String(total));
    return new Response(request.method === "HEAD" ? null : buf, {
      status: 200,
      headers: baseHeaders
    });
  }

  let resolved = await resolveTelegramFilePath(fileId, env.BOT_TOKEN, ctx, false);
  if (!resolved.ok) {
    return json({ ok: false, error: resolved.error }, 404, origin, true);
  }

  const upstreamHeaders = {};
  if (rangeHeader) {
    upstreamHeaders["Range"] = rangeHeader;
  }

  let tgStreamRes = await fetch(
    `https://api.telegram.org/file/bot${env.BOT_TOKEN}/${resolved.filePath}`,
    {
      method: request.method,
      headers: upstreamHeaders
    }
  );

  // If cached Telegram file_path expired early, refresh getFile once and retry
  if ((tgStreamRes.status === 404 || tgStreamRes.status === 400) && resolved.fromCache) {
    resolved = await resolveTelegramFilePath(fileId, env.BOT_TOKEN, ctx, true);
    if (resolved.ok) {
      tgStreamRes = await fetch(
        `https://api.telegram.org/file/bot${env.BOT_TOKEN}/${resolved.filePath}`,
        {
          method: request.method,
          headers: upstreamHeaders
        }
      );
    }
  }

  if (tgStreamRes.status === 416) {
    const headers416 = new Headers(corsHeaders(origin, true));
    const cr = tgStreamRes.headers.get("Content-Range");
    if (cr) headers416.set("Content-Range", cr);
    return new Response(null, { status: 416, headers: headers416 });
  }

  if ((!tgStreamRes.ok && tgStreamRes.status !== 206) || (!tgStreamRes.body && request.method === "GET")) {
    return json({ ok: false, error: "Unable to stream video." }, 502, origin, true);
  }

  const upstreamType = (tgStreamRes.headers.get("Content-Type") || "").toLowerCase();
  const fpLower = String(resolved.filePath || "").toLowerCase();
  let safeContentType = "video/mp4";
  if (upstreamType.startsWith("video/") || upstreamType.startsWith("image/")) {
    safeContentType = upstreamType;
  } else if (/\.(jpe?g)(\?|$)/.test(fpLower)) {
    safeContentType = "image/jpeg";
  } else if (/\.png(\?|$)/.test(fpLower)) {
    safeContentType = "image/png";
  } else if (/\.webp(\?|$)/.test(fpLower)) {
    safeContentType = "image/webp";
  }

  // Case 1: Telegram returned native 206 Partial Content -> stream body directly
  if (tgStreamRes.status === 206) {
    const headers = new Headers(corsHeaders(origin, true));
    headers.set("Content-Type", safeContentType);
    headers.set("Accept-Ranges", "bytes");
    headers.set("Cache-Control", `public, max-age=${VIDEO_BLOB_CACHE_TTL}`);

    const contentLength = tgStreamRes.headers.get("Content-Length");
    if (contentLength) headers.set("Content-Length", contentLength);

    const contentRange = tgStreamRes.headers.get("Content-Range");
    if (contentRange) headers.set("Content-Range", contentRange);

    return new Response(request.method === "HEAD" ? null : tgStreamRes.body, {
      status: 206,
      headers
    });
  }

  // Case 2: Telegram returned 200 OK (full body) even though client requested a byte Range (e.g. iOS Safari bytes=0-1)
  if (rangeHeader && request.method === "GET") {
    const fullBuf = await tgStreamRes.arrayBuffer();
    const total = fullBuf.byteLength;

    if (ctx && typeof ctx.waitUntil === "function" && total > 0 && total <= 50 * 1024 * 1024) {
      ctx.waitUntil(
        cache.put(
          videoCacheReq,
          new Response(fullBuf.slice(0), {
            headers: {
              "Content-Type": safeContentType,
              "Cache-Control": `public, max-age=${VIDEO_BLOB_CACHE_TTL}`
            }
          })
        )
      );
    }

    const parsed = parseByteRange(rangeHeader, total);
    const headers = new Headers(corsHeaders(origin, true));
    headers.set("Content-Type", safeContentType);
    headers.set("Accept-Ranges", "bytes");
    headers.set("Cache-Control", `public, max-age=${VIDEO_BLOB_CACHE_TTL}`);

    if (parsed && parsed.unsatisfiable) {
      headers.set("Content-Range", `bytes */${total}`);
      return new Response(null, { status: 416, headers });
    }
    if (parsed && !parsed.invalid) {
      const sliced = fullBuf.slice(parsed.start, parsed.end + 1);
      headers.set("Content-Range", `bytes ${parsed.start}-${parsed.end}/${total}`);
      headers.set("Content-Length", String(sliced.byteLength));
      return new Response(sliced, { status: 206, headers });
    }

    headers.set("Content-Length", String(total));
    return new Response(fullBuf, { status: 200, headers });
  }

  // Case 3: Standard full 200 GET or HEAD response
  const headers = new Headers(corsHeaders(origin, true));
  headers.set("Content-Type", safeContentType);
  headers.set("Accept-Ranges", "bytes");
  headers.set("Cache-Control", `public, max-age=${VIDEO_BLOB_CACHE_TTL}`);
  const contentLength = tgStreamRes.headers.get("Content-Length");
  if (contentLength) headers.set("Content-Length", contentLength);

  return new Response(request.method === "HEAD" ? null : tgStreamRes.body, {
    status: 200,
    headers
  });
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
    try {
      const url = new URL(request.url);
      const isStreamMethod = request.method === "GET" || request.method === "HEAD";
      const isStreamReq = isStreamMethod && url.searchParams.get("action") === "stream";

      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: corsHeaders(origin, true)
        });
      }

      if (url.searchParams.get("action") === "verify_pin") {
        if (request.method !== "POST") {
          return json({ ok: false, error: "Method not allowed." }, 405, origin, true);
        }
        const denied = await checkBarberAccess(request, env, origin);
        return denied || json({ ok: true }, 200, origin);
      }

      const telegramError = (!env.BOT_TOKEN || !env.CHAT_ID) ? json(
        { ok: false, error: "Server secrets (BOT_TOKEN / CHAT_ID) missing in Cloudflare Worker." },
        500, origin, true
      ) : null;

      // GET/HEAD /?action=stream&file_id=... — stream stored Telegram video with HTTP Range / 206 support
      if (isStreamReq) {
        if (telegramError) return telegramError;
        return handleVideoStream(request, url, env, ctx, origin);
      }

      // DELETE /?action=delete_video — PIN-protected Telegram message cleanup when deleting a video
      if (request.method === "DELETE" && (url.searchParams.get("action") === "delete_video" || url.searchParams.get("action") === "delete_photo")) {
        const denied = await checkBarberAccess(request, env, origin);
        if (denied) return denied;
        if (telegramError) return telegramError;
        const messageId = url.searchParams.get("message_id") || "";
        await deleteTelegramMessage(messageId, env);
        return json({ ok: true }, 200, origin, true);
      }

      if (request.method !== "POST") {
        return json({ ok: false, error: "Method not allowed." }, 405, origin, true);
      }

      const contentType = request.headers.get("Content-Type") || "";

      // POST multipart/form-data — PIN-protected upload of video file directly to Telegram via sendVideo
      if (contentType.includes("multipart/form-data")) {
        const denied = await checkBarberAccess(request, env, origin);
        if (denied) return denied;
        if (telegramError) return telegramError;
        let formData;
        try {
          formData = await request.formData();
        } catch (fdErr) {
          return json(
            { ok: false, error: "Invalid multipart form data: " + (fdErr && fdErr.message ? fdErr.message : "parse error") },
            400,
            origin,
            true
          );
        }

        const photoFile = formData.get("photo");
        if (photoFile && typeof photoFile === "object" && typeof photoFile.size === "number") {
          const pMime = String(photoFile.type || "");
          const pName = String(photoFile.name || "barber.jpg");
          if (pMime && pMime !== "application/octet-stream" && !/^image\//i.test(pMime) && !/\.(jpe?g|png|webp|gif)$/i.test(pName)) {
            return json({ ok: false, error: `Unsupported image type (${pMime || pName}).` }, 400, origin, true);
          }
          const pSize = Number(photoFile.size || 0);
          if (pSize <= 0) {
            return json({ ok: false, error: "Uploaded photo is empty (0 bytes)." }, 400, origin, true);
          }
          if (pSize > 10 * 1024 * 1024) {
            return json({ ok: false, error: "Photo exceeds 10 MB limit." }, 413, origin, true);
          }

          const barberName = String(formData.get("name") || "Barber").trim().slice(0, 60);
          const safePhotoName = (pName.replace(/[^A-Za-z0-9._-]/g, "_").replace(/\.[^.]+$/, "") || "barber") + ".jpg";
          const cleanPhotoBlob = typeof photoFile.slice === "function" ? photoFile.slice(0, pSize, pMime || "image/jpeg") : photoFile;

          const tgPhotoForm = new FormData();
          tgPhotoForm.append("chat_id", String(env.CHAT_ID));
          tgPhotoForm.append("photo", cleanPhotoBlob, safePhotoName);
          tgPhotoForm.append("caption", `💈 USMI BARBER — Barber: ${barberName}`);

          let pRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendPhoto`, {
            method: "POST",
            body: tgPhotoForm
          });
          let pData = await pRes.json().catch(() => ({}));

          if (!pRes.ok || !pData.ok || !pData.result) {
            const docBlob = typeof photoFile.slice === "function" ? photoFile.slice(0, pSize, pMime || "image/jpeg") : cleanPhotoBlob;
            const docForm = new FormData();
            docForm.append("chat_id", String(env.CHAT_ID));
            docForm.append("document", docBlob, safePhotoName);
            docForm.append("caption", `💈 USMI BARBER — Barber: ${barberName}`);
            const dRes = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendDocument`, {
              method: "POST",
              body: docForm
            });
            const dData = await dRes.json().catch(() => ({}));
            if (dRes.ok && dData.ok && dData.result) {
              pRes = dRes;
              pData = dData;
            } else {
              const e1 = pData.description || `HTTP ${pRes.status}`;
              const e2 = dData.description || `HTTP ${dRes.status}`;
              return json({ ok: false, error: `Telegram photo upload failed: ${e1 === e2 ? e1 : e1 + " / " + e2}` }, 502, origin, true);
            }
          }

          const photoArr = Array.isArray(pData.result.photo) ? pData.result.photo : [];
          const bestPhoto = photoArr.length > 0 ? photoArr[photoArr.length - 1] : (pData.result.document || {});
          const photoFileId = bestPhoto.file_id || "";
          if (!photoFileId) {
            return json({ ok: false, error: "Telegram succeeded but returned no photo file_id." }, 502, origin, true);
          }

          return json({
            ok: true,
            photo: {
              message_id: String(pData.result.message_id || ""),
              file_id: photoFileId,
              url: buildSafeStreamUrl(request.url, photoFileId)
            }
          }, 200, origin, true);
        }

        const file = formData.get("video");
        if (!file || typeof file !== "object" || typeof file.size !== "number") {
          return json({ ok: false, error: "Missing video file in form data." }, 400, origin, true);
        }

        const rawMime = String(file.type || "");
        const rawName = String(file.name || "video.mp4");
        if (rawMime && rawMime !== "application/octet-stream" && !/^video\//i.test(rawMime) && !/\.(mp4|mov|webm|m4v|3gp|avi|mkv|ogg)$/i.test(rawName)) {
          return json({ ok: false, error: `Unsupported file type (${rawMime || rawName}). Only video files are allowed.` }, 400, origin, true);
        }

        const fileSize = Number(file.size || 0);
        if (fileSize <= 0) {
          return json({ ok: false, error: "Uploaded video file is empty (0 bytes)." }, 400, origin, true);
        }
        if (fileSize > 50 * 1024 * 1024) {
          return json({ ok: false, error: `Video (${(fileSize / (1024 * 1024)).toFixed(1)} MB) exceeds Telegram 50 MB limit.` }, 413, origin, true);
        }

        const isWebm = /webm/i.test(rawMime) || /\.webm$/i.test(rawName);
        const cleanMime = isWebm ? "video/webm" : "video/mp4";
        const safeFileName = (rawName.replace(/[^A-Za-z0-9._-]/g, "_").replace(/\.[^.]+$/, "") || "video") + (isWebm ? ".webm" : ".mp4");
        const cleanBlob = typeof file.slice === "function" ? file.slice(0, fileSize, cleanMime) : file;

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
          const docBlob = typeof file.slice === "function" ? file.slice(0, fileSize, cleanMime) : cleanBlob;
          const docForm = new FormData();
          docForm.append("chat_id", String(env.CHAT_ID));
          docForm.append("document", docBlob, safeFileName);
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
            const err1 = sendData.description || `HTTP ${sendRes.status}`;
            const err2 = docData.description || `HTTP ${docRes.status}`;
            const combined = err1 === err2 ? err1 : `${err1} / ${err2}`;
            return json(
              { ok: false, error: `Telegram upload failed: ${combined}` },
              502,
              origin,
              true
            );
          }
        }

        const tgVideo = sendData.result.video || sendData.result.animation || sendData.result.document || {};
        const fileId = tgVideo.file_id || "";
        if (!fileId) {
          return json({ ok: false, error: "Telegram succeeded but returned no file_id." }, 502, origin, true);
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

        return json({ ok: true, video: videoItem }, 200, origin, true);
      }

      let payload;
      try {
        payload = await request.json();
      } catch (_) {
        return json({ ok: false, error: "Invalid JSON." }, 400, origin, true);
      }

      // JSON-based PIN-protected delete (supports both action=delete_video and ?action=delete_video)
      if ((payload && (payload.action === "delete_video" || payload.action === "delete_photo")) || url.searchParams.get("action") === "delete_video" || url.searchParams.get("action") === "delete_photo") {
        const denied = await checkBarberAccess(request, env, origin);
        if (denied) return denied;
        if (telegramError) return telegramError;
        await deleteTelegramMessage((payload && payload.message_id) || url.searchParams.get("message_id") || "", env);
        return json({ ok: true }, 200, origin, true);
      }

      if (telegramError) return telegramError;
      // Strict origin check for public booking alerts (reflect origin on 403 so client sees real error)
      if (!isAllowedOrigin(origin)) {
        return json({ ok: false, error: `Forbidden origin: ${origin || "none"}` }, 403, origin, true);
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
    } catch (unhandledErr) {
      return json(
        { ok: false, error: "Worker internal error: " + (unhandledErr && unhandledErr.message ? unhandledErr.message : String(unhandledErr)) },
        500,
        origin,
        true
      );
    }
  }
};
