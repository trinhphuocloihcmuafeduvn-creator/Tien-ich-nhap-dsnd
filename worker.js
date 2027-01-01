const COOKIE_NAME = 'agrisheet_auth';
const MAX_AGE_SEC = 60 * 60 * 24 * 30; // Tự nhớ đăng nhập 30 ngày trên điện thoại
const BLOCKED_PATHS = new Set([
  '/worker.js',
  '/wrangler.jsonc',
  '/wrangler.toml',
  '/progress.md',
  '/readme.md',
  '/license',
]);
const PUBLIC_PWA_ASSETS = new Set([
  '/manifest.json',
  '/icon-192.png',
  '/icon-512.png',
]);

async function computeSessionToken(password) {
  const data = new TextEncoder().encode(`agrisheet-ai-lock-v1:${password}`);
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
    ? `<p class="err">${errorMsg.replace(/[<>&"]/g, '')}</p>`
    : '';
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>Đăng nhập — AgriSheet AI</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 20px; background: #F4F7F5; color: #16231B;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .box {
      width: 100%; max-width: 380px; background: #FFFFFF; border: 1px solid #DCE5DF;
      border-radius: 18px; padding: 26px 22px; box-shadow: 0 10px 30px rgba(22, 35, 27, 0.08);
      text-align: center;
    }
    .logo {
      width: 54px; height: 54px; margin: 0 auto 12px; border-radius: 15px;
      background: linear-gradient(135deg, #1E9E55 0%, #168043 100%);
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 4px 12px rgba(22, 128, 67, 0.25);
    }
    h1 { margin: 0; font-size: 20px; font-weight: 800; }
    .sub { margin: 4px 0 18px; font-size: 13px; color: #5C6F63; }
    input {
      width: 100%; height: 48px; padding: 0 14px; border-radius: 12px;
      border: 1.5px solid #C5D5CB; font-size: 16px; outline: none; margin-bottom: 12px;
    }
    input:focus { border-color: #168043; box-shadow: 0 0 0 3px rgba(22, 128, 67, 0.14); }
    button {
      width: 100%; height: 48px; border: none; border-radius: 12px;
      background: #168043; color: #FFFFFF; font-size: 15px; font-weight: 700; cursor: pointer;
    }
    button:active { transform: scale(0.985); }
    .err {
      margin: 0 0 12px; padding: 9px 12px; border-radius: 10px;
      background: #FEF2F2; color: #B91C1C; border: 1px solid #FECACA; font-size: 13px; font-weight: 600;
    }
    .note { margin: 14px 0 0; font-size: 11.5px; color: #5C6F63; }
  </style>
</head>
<body>
  <form class="box" method="POST" action="/__auth_login">
    <div class="logo" aria-hidden="true">
      <svg width="32" height="32" viewBox="0 0 64 64" fill="none">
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
    <input type="password" name="password" placeholder="Nhập mật khẩu truy cập..." required autofocus autocomplete="current-password" />
    <button type="submit">Mở khóa AgriSheet AI</button>
    <p class="note">Tự nhớ đăng nhập 30 ngày trên thiết bị này.</p>
  </form>
</body>
</html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathLower = url.pathname.toLowerCase();

    // Không bao giờ cho tải file cấu hình hay mã nguồn phụ
    if (BLOCKED_PATHS.has(pathLower) || pathLower.startsWith('/.')) {
      return new Response('Not Found', { status: 404 });
    }

    // Cho phép icon & manifest PWA để cài màn hình chính mượt trên Android/iOS (không lộ 1 dòng code app)
    if (PUBLIC_PWA_ASSETS.has(pathLower)) {
      return env.ASSETS.fetch(request);
    }

    const secretPassword = String(env?.APP_PASSWORD || '').trim();
    if (!secretPassword) {
      return new Response(
        renderLoginHtml('Chưa cài đặt biến bí mật APP_PASSWORD trong Cloudflare Settings -> Variables and Secrets.'),
        { status: 503, headers: { 'Content-Type': 'text/html; charset=UTF-8', 'Cache-Control': 'no-store' } }
      );
    }

    const expectedToken = await computeSessionToken(secretPassword);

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

    // Kiểm tra mật khẩu đăng nhập
    if (pathLower === '/__auth_login' && request.method === 'POST') {
      try {
        const form = await request.formData();
        const submitted = String(form.get('password') || '').trim();
        const submittedToken = await computeSessionToken(submitted);
        if (timingSafeEqual(submittedToken, expectedToken)) {
          return new Response(null, {
            status: 303,
            headers: {
              Location: '/',
              'Set-Cookie': `${COOKIE_NAME}=${expectedToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE_SEC}`,
              'Cache-Control': 'no-store',
            },
          });
        }
      } catch {}
      return new Response(renderLoginHtml('Mật khẩu chưa đúng, vui lòng thử lại.'), {
        status: 401,
        headers: { 'Content-Type': 'text/html; charset=UTF-8', 'Cache-Control': 'no-store' },
      });
    }

    // Chưa đăng nhập -> chặn hoàn toàn, chỉ trả màn hình khóa mật khẩu
    const cookieToken = getCookie(request, COOKIE_NAME);
    if (!timingSafeEqual(cookieToken, expectedToken)) {
      return new Response(renderLoginHtml(), {
        status: 401,
        headers: { 'Content-Type': 'text/html; charset=UTF-8', 'Cache-Control': 'no-store' },
      });
    }

    // Đã xác thực -> trả đúng ứng dụng AgriSheet AI
    return env.ASSETS.fetch(request);
  },
};
