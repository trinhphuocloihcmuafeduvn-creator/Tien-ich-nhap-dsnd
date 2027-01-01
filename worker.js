/**
 * AgriSheet AI — Server-Side Access Gate (Cloudflare Workers)
 * Copyright (c) 2027 AgriSheet AI. All Rights Reserved.
 *
 * Tính năng:
 * - Hỗ trợ nhiều mật khẩu riêng cách nhau bằng dấu phẩy trong Secret APP_PASSWORD
 *   (xóa mật khẩu của ai -> chỉ người đó bị đăng xuất, người khác không bị ảnh hưởng).
 * - Tương thích cài đặt PWA mượt trên Android Chrome, iOS Safari và Máy tính (Chrome/Edge).
 * - Bảo vệ tuyệt đối mã nguồn: chưa đăng nhập không trả về bất kỳ byte nào của index.html / sw.js.
 */

const COOKIE_NAME = 'agrisheet_auth';
const MAX_AGE_SEC = 60 * 60 * 24 * 30; // Tự nhớ đăng nhập 30 ngày trên Android, iOS & Máy tính

const BLOCKED_PATHS = new Set([
  '/worker.js',
  '/wrangler.jsonc',
  '/wrangler.toml',
  '/progress.md',
  '/readme.md',
  '/license',
]);

// Chỉ mở 3 file icon/manifest PWA để Android, iOS & Desktop nhận diện biểu tượng cài đặt (0 dòng code app)
const PUBLIC_PWA_ASSETS = new Set([
  '/manifest.json',
  '/icon-192.png',
  '/icon-512.png',
]);

function parseAllowedPasswords(raw) {
  return String(raw || '')
    .split(/[\n,;]+/)
    .map((p) => p.trim())
    .filter(Boolean);
}

async function computeSessionToken(password) {
  const data = new TextEncoder().encode(`agrisheet-ai-lock-v2:${password}`);
  const hashBuf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function isTokenInList(candidate, validTokens) {
  let matched = false;
  for (const tok of validTokens) {
    if (timingSafeEqual(candidate, tok)) matched = true;
  }
  return matched;
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return '';
}

function renderLoginHtml(errorMsg = '') {
  const errHtml = errorMsg
    ? `<p class="err" role="alert">${errorMsg.replace(/[<>&"]/g, '')}</p>`
    : '';
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="robots" content="noindex, nofollow" />
  <meta name="theme-color" content="#168043" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="default" />
  <meta name="apple-mobile-web-app-title" content="AgriSheet AI" />
  <link rel="manifest" href="./manifest.json" />
  <link rel="icon" type="image/png" href="./icon-192.png" />
  <link rel="apple-touch-icon" href="./icon-192.png" />
  <title>Đăng nhập — AgriSheet AI</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; min-height: 100dvh;
      display: flex; align-items: center; justify-content: center;
      padding: 20px; background: #F4F7F5; color: #16231B;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .box {
      width: 100%; max-width: 390px; background: #FFFFFF; border: 1px solid #DCE5DF;
      border-radius: 20px; padding: 28px 24px; box-shadow: 0 12px 32px rgba(22, 35, 27, 0.08);
      text-align: center;
    }
    .logo {
      width: 56px; height: 56px; margin: 0 auto 12px; border-radius: 16px;
      background: linear-gradient(135deg, #1E9E55 0%, #168043 100%);
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 4px 14px rgba(22, 128, 67, 0.25);
    }
    h1 { margin: 0; font-size: 21px; font-weight: 800; letter-spacing: -0.02em; }
    .sub { margin: 5px 0 20px; font-size: 13px; color: #5C6F63; }
    .pw-wrap { position: relative; margin-bottom: 12px; }
    input {
      width: 100%; height: 48px; padding: 0 44px 0 14px; border-radius: 12px;
      border: 1.5px solid #C5D5CB; font-size: 16px; outline: none; background: #FFFFFF;
      -webkit-appearance: none;
    }
    input:focus { border-color: #168043; box-shadow: 0 0 0 3px rgba(22, 128, 67, 0.14); }
    .eye {
      position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
      width: 36px; height: 36px; border: none; background: transparent;
      color: #5C6F63; cursor: pointer; display: flex; align-items: center; justify-content: center;
      border-radius: 8px; padding: 0;
    }
    .submit-btn {
      width: 100%; height: 48px; border: none; border-radius: 12px;
      background: #168043; color: #FFFFFF; font-size: 15px; font-weight: 700; cursor: pointer;
    }
    .submit-btn:active { transform: scale(0.985); }
    .err {
      margin: 0 0 12px; padding: 10px 12px; border-radius: 10px;
      background: #FEF2F2; color: #B91C1C; border: 1px solid #FECACA; font-size: 13px; font-weight: 600;
    }
    .note { margin: 14px 0 0; font-size: 11.5px; color: #5C6F63; line-height: 1.45; }
  </style>
</head>
<body>
  <form class="box" method="POST" action="/__auth_login">
    <div class="logo" aria-hidden="true">
      <svg width="34" height="34" viewBox="0 0 64 64" fill="none">
        <path d="M32 7L34.3 13.7L41 16L34.3 18.3L32 25L29.7 18.3L23 16L29.7 13.7L32 7Z" fill="#FFFFFF" />
        <path d="M31.4 38.5C31.4 28.5 24 21 12.5 20.5C12.8 31.8 20.5 38.5 31.4 38.5Z" fill="#FFFFFF" />
        <path d="M32.6 38.5C32.6 28.5 40 21 51.5 20.5C51.2 31.8 43.5 38.5 32.6 38.5Z" fill="#FFFFFF" />
        <path d="M31.4 57.5C31.4 47.5 24 40 12.5 39.5C12.8 50.8 20.5 57.5 31.4 57.5Z" fill="#FFFFFF" />
        <path d="M32.6 57.5C32.6 47.5 40 40 51.5 39.5C51.2 50.8 43.5 57.5 32.6 57.5Z" fill="#FFFFFF" />
      </svg>
    </div>
    <h1>AgriSheet AI</h1>
    <p class="sub">Ứng dụng nội bộ — vui lòng nhập mật khẩu</p>
    ${errHtml}
    <div class="pw-wrap">
      <input id="pw" type="password" name="password" placeholder="Nhập mật khẩu truy cập..." required autofocus autocomplete="current-password" />
      <button type="button" class="eye" aria-label="Hiện mật khẩu" onclick="var i=document.getElementById('pw');i.type=i.type==='password'?'text':'password';">👁</button>
    </div>
    <button type="submit" class="submit-btn">Mở khóa AgriSheet AI</button>
    <p class="note">Tự nhớ đăng nhập 30 ngày trên Android, iOS &amp; Máy tính.<br />&copy; 2027 AgriSheet AI · All Rights Reserved</p>
  </form>
</body>
</html>`;
}

const LOGIN_HEADERS = {
  'Content-Type': 'text/html; charset=UTF-8',
  'Cache-Control': 'no-store',
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Content-Type-Options': 'nosniff',
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathLower = url.pathname.toLowerCase();

    // Không bao giờ cho tải file cấu hình hay mã nguồn phụ
    if (BLOCKED_PATHS.has(pathLower) || pathLower.startsWith('/.')) {
      return new Response('Not Found', { status: 404 });
    }

    // Cho phép icon & manifest PWA để Android, iOS & Desktop nhận diện cài ứng dụng mượt (không lộ code app)
    if (PUBLIC_PWA_ASSETS.has(pathLower)) {
      return env.ASSETS.fetch(request);
    }

    const allowedPasswords = parseAllowedPasswords(env?.APP_PASSWORD);
    if (allowedPasswords.length === 0) {
      return new Response(
        renderLoginHtml('Chưa cài đặt biến bí mật APP_PASSWORD trong Cloudflare Settings -> Runtime variables and secrets.'),
        { status: 503, headers: LOGIN_HEADERS }
      );
    }

    const validTokens = await Promise.all(allowedPasswords.map((pw) => computeSessionToken(pw)));

    // Đăng xuất thủ công nếu cần khóa lại máy lạ: mở /__auth_logout
    if (pathLower === '/__auth_logout') {
      return new Response(null, {
        status: 303,
        headers: {
          Location: '/',
          'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
          'Cache-Control': 'no-store',
        },
      });
    }

    // Kiểm tra mật khẩu đăng nhập (hỗ trợ nhiều mật khẩu riêng cách nhau bằng dấu phẩy)
    if (pathLower === '/__auth_login' && request.method === 'POST') {
      try {
        const form = await request.formData();
        const submitted = String(form.get('password') || '').trim();
        const submittedToken = await computeSessionToken(submitted);
        if (submitted && isTokenInList(submittedToken, validTokens)) {
          return new Response(null, {
            status: 303,
            headers: {
              Location: '/',
              'Set-Cookie': `${COOKIE_NAME}=${submittedToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE_SEC}`,
              'Cache-Control': 'no-store',
            },
          });
        }
      } catch {}
      return new Response(renderLoginHtml('Mật khẩu chưa đúng hoặc đã bị thu hồi, vui lòng kiểm tra lại.'), {
        status: 401,
        headers: LOGIN_HEADERS,
      });
    }

    // Chưa đăng nhập -> chặn hoàn toàn mã nguồn; trả HTTP 200 kèm trang khóa để Chrome Android / iOS / Desktop vẫn cho cài đặt PWA mượt mà
    const cookieToken = getCookie(request, COOKIE_NAME);
    if (!isTokenInList(cookieToken, validTokens)) {
      // Nếu là file JS/SW (không phải điều hướng trang HTML) thì từ chối rõ ràng 403
      if (pathLower.endsWith('.js')) {
        return new Response('Unauthorized', { status: 403, headers: { 'Cache-Control': 'no-store' } });
      }
      return new Response(renderLoginHtml(), {
        status: 200,
        headers: LOGIN_HEADERS,
      });
    }

    // Đã xác thực hợp lệ -> trả đúng ứng dụng AgriSheet AI
    return env.ASSETS.fetch(request);
  },
};