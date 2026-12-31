// Service Worker tối giản (chỉ để Chrome cho phép Cài đặt PWA, KHÔNG lưu cache bản cũ)
self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  // Luôn lấy thẳng từ mạng để mỗi khi sửa code trên GitHub là tự cập nhật ngay
  event.respondWith(fetch(event.request));
});