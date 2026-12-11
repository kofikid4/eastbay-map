/* Loader: derives a key from the passcode, decrypts the page bundle, and starts it. */
(async function () {
  const $ = (s) => document.querySelector(s);
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const msg = $('#gmsg'), form = $('#gform'), err = $('#gerr');
  let man, files = {};
  try {
    man = await (await fetch('data/manifest.json', { cache: 'no-cache' })).json();
  } catch (e) {
    msg.textContent = 'Could not load the page data. Check your connection and reload.';
    return;
  }
  if (!(window.crypto && crypto.subtle && window.DecompressionStream)) {
    msg.textContent = 'This browser is too old for this page. Use a current Chrome, Edge, Safari, or Firefox.';
    return;
  }
  const salt = b64(man.salt);
  async function derive(pass) {
    const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: man.iter, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }
  async function open(file, key) {
    const r = await fetch('data/' + file + '?b=' + man.b);
    if (!r.ok) throw new Error('fetch ' + r.status);
    const buf = new Uint8Array(await r.arrayBuffer());
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12));
    return new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip')));
  }
  function hashParams() {
    const o = {};
    for (const part of location.hash.replace(/^#/, '').split('&')) {
      if (!part) continue;
      const i = part.indexOf('=');
      if (i < 0) o.k = o.k || decodeURIComponent(part); else o[part.slice(0, i)] = decodeURIComponent(part.slice(i + 1));
    }
    return o;
  }
  async function attempt(pass) {
    if (!pass) return null;
    try {
      const key = await derive(pass);
      files = (await (await open('k.bin', key)).json()).files;
      return key;
    } catch (e) { return null; }
  }
  let pass = hashParams().k || null, key = await attempt(pass);
  if (!key) {
    let saved = null;
    try { saved = localStorage.getItem('sm.k'); } catch (e) {}
    if (saved) { pass = saved; key = await attempt(pass); }
  }
  if (!key) {
    msg.style.display = 'none'; form.style.display = 'flex';
    key = await new Promise((res) => {
      window.addEventListener('hashchange', async () => { const p = hashParams().k, k = await attempt(p); if (k) { pass = p; res(k); } });
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault(); err.textContent = '';
        const p = $('#gpass').value.trim(), k = await attempt(p);
        if (k) { pass = p; res(k); } else err.textContent = 'That passcode did not work.';
      });
    });
    form.style.display = 'none'; msg.style.display = ''; msg.textContent = 'Loading…';
  }
  try { localStorage.setItem('sm.k', pass); } catch (e) {}
  window.SM = {
    pass, man,
    hashParams,
    load: async (name) => (await open(files[name].f, key)).json(),
  };
  try {
    const app = await (await open(man.app, key)).json();
    const st = document.createElement('style'); st.textContent = app.css; document.head.appendChild(st);
    document.body.insertAdjacentHTML('beforeend', app.html);
    const sc = document.createElement('script'); sc.textContent = app.js + '\n//# sourceURL=app.js'; document.body.appendChild(sc);
  } catch (e) {
    msg.textContent = 'Could not start the page: ' + e.message;
  }
})();
