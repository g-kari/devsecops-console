import html from './index.html';

const mark = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="4" fill="#18191b"/><path d="M4 4h9a8 8 0 1 1 0 16H4v-5h9a3 3 0 0 0 0-6H4z" stroke="white" stroke-width="1.8" fill="none"/></svg>';

export default {
  fetch(request) {
    const path = new URL(request.url).pathname;
    if (!['GET', 'HEAD'].includes(request.method)) {
      return new Response(null, { status: 405, headers: { Allow: 'GET, HEAD' } });
    }
    const icon = path === '/mark.svg' || path === '/favicon.ico';
    if (!icon && path !== '/' && path !== '/index.html') {
      return new Response('Not found', { status: 404 });
    }
    return new Response(request.method === 'HEAD' ? null : icon ? mark : html, {
      headers: {
        'Content-Type': icon ? 'image/svg+xml' : 'text/html; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; img-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      },
    });
  },
};
