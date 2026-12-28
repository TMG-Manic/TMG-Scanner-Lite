'use strict';
const crypto = require('crypto');

const MIN_TOKEN = 24;
const HEADERS = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};
const PAGES = {
  '/': ['web/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['web/app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['web/style.css', 'text/css; charset=utf-8'],
};

const digest = (value) => crypto.createHash('sha256').update(String(value)).digest();

function createHandler({ token, loadPage, getReport }) {
  if (!token || token.length < MIN_TOKEN) throw new Error('token too short');
  const expected = digest(token);

  return (req, res) => {
    const send = (status, type, body) => {
      res.writeHead(status, Object.assign({ 'Content-Type': type }, HEADERS));
      res.send(body);
    };
    if (req.method !== 'GET') return send(405, 'text/plain', 'Method not allowed');
    const route = String(req.path || '/').split('?')[0];

    if (route === '/report') {
      const headers = req.headers || {};
      const key = Object.keys(headers).find((h) => h.toLowerCase() === 'x-scanner-token');
      const given = key ? headers[key] : '';
      if (!crypto.timingSafeEqual(digest(given), expected)) return send(401, 'text/plain', 'Wrong token');
      return send(200, 'application/json', JSON.stringify(getReport()));
    }
    const page = Object.prototype.hasOwnProperty.call(PAGES, route) ? PAGES[route] : null;
    const body = page && loadPage(page[0]);
    return body ? send(200, page[1], body) : send(404, 'text/plain', 'Not found');
  };
}

module.exports = { createHandler, MIN_TOKEN };
