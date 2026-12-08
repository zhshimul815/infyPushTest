'use strict';

/**
 * sw.js — the smallest honest service worker for Web Push.
 *
 * A subscription only works while this file is served from the same
 * origin as index.html. It receives the decrypted payload (the browser
 * decrypts it for us) and shows a notification.
 */

self.addEventListener('push', (event) => {
  let data = { title: 'infyPushTest', body: 'You received a push with no readable payload.' };
  if (event.data) {
    try {
      data = { ...data, ...event.data.json() };
    } catch {
      data = { ...data, body: event.data.text() };
    }
  }

  const options = {
    body: data.body || '',
    icon: data.icon || undefined,
    data: { url: data.url || '/' },
  };
  event.waitUntil(self.registration.showNotification(data.title || 'infyPushTest', options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || '/';
  event.waitUntil(clients.openWindow(target));
});
