const ALLOWED = ['sarrast.com'];
const ok = h => ALLOWED.some(a => h === a || h.endsWith('.' + a));

export default {
  async fetch(req) {
    const u = new URL(req.url), self = u.origin;
    let host = 'sarrast.com', path = u.pathname;
    const m = path.match(/^\/_h\/([^/]+)(\/.*)?$/);
    if (m) { host = m[1]; path = m[2] || '/'; }
    if (!ok(host)) return new Response('forbidden', { status: 403 });

    const h = new Headers(req.headers);
    h.set('Host', host);
    h.set('Referer', 'https://' + host + '/');
    h.set('Origin', 'https://' + host);
    h.delete('cookie');

    const res = await fetch('https://' + host + path + u.search, {
      method: req.method, headers: h, redirect: 'manual',
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : req.body,
    });

    const rw = s => s.replace(/(https?:)?\/\/([a-z0-9.-]+)/gi, (all, _p, hh) =>
      ok(hh) ? (hh === 'sarrast.com' ? self : self + '/_h/' + hh) : all);

    const out = new Headers(res.headers);
    ['content-security-policy', 'x-frame-options', 'content-length'].forEach(k => out.delete(k));
    out.set('access-control-allow-origin', '*');
    const loc = out.get('location');
    if (loc) out.set('location', rw(new URL(loc, 'https://' + host).href));

    const ct = out.get('content-type') || '';
    if (/text\/html|text\/css|javascript|json|xml/.test(ct)) {
      out.delete('content-encoding');
      let t = rw(await res.text());
      if (ct.includes('html'))
        t = t.replace('</head>', '<style>header,footer{display:none!important}</style></head>');
      return new Response(t, { status: res.status, headers: out });
    }
    return new Response(res.body, { status: res.status, headers: out });
  },
};
